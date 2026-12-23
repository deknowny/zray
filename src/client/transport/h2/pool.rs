//! Connections shared by proxied connections, renewed from time to time.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use zray_machine::{DialError, Duplex, Env, LinkId, LinkState, Links, Reason, Stage};

use super::connection::{Connection, Health};

/// A connection nobody uses is closed after this long.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Connections whose server never said a word: with this many a request waits for one of them
/// instead of opening another.
const MAX_UNHEARD: usize = 3;

/// With so many requests waiting for the only connection, still opening, the next ones open the
/// second. See [`Second::Crowded`].
const CROWD: u32 = 4;
/// A second connection nobody uses is closed after this long.
const SECOND_IDLE: Duration = Duration::from_secs(60);
/// No second connection for so long after the network or the server refused one or fell silent.
const AFTER_TROUBLE: Duration = Duration::from_secs(600);
/// The same when only nobody could pay for a handshake.
const AFTER_BUDGET: Duration = Duration::from_secs(10);
/// The same after any handshake. A network may punish the third one within a minute, and one may
/// still be needed when it falls silent and takes both connections with it.
const AFTER_HANDSHAKE: Duration = Duration::from_secs(60);
/// A request waits for an opening connection no longer than this after another one, begun at the
/// same time or later, is open.
const HEAD_START: Duration = Duration::from_millis(50);

/// When there are two connections instead of one. The server's window is for a whole connection,
/// so two carry twice as much; never more than two. Every step includes the ones before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Second {
    /// As many as the other settings say.
    Never,
    /// When the window holds uploads back.
    Limited,
    /// Also in advance: when many are on the only one and the window held uploads back before on
    /// this network, and when many wait for the first one to open, since later they cannot move.
    /// The latter leaves no handshake in reserve for the first minute.
    Crowded,
}

/// A setting given as a number or as a range to roll in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Span {
    pub low: u32,
    pub high: u32,
}

impl Span {
    pub(crate) const fn new(low: u32, high: u32) -> Self {
        Self { low, high }
    }

    pub(crate) fn roll(self, env: &mut Env<'_>) -> u32 {
        env.range(self.low, self.high)
    }

    /// A limit: zero means there is none.
    fn limit(self, env: &mut Env<'_>) -> u32 {
        match self.roll(env) {
            0 => u32::MAX,
            limit => limit,
        }
    }
}

/// How connections are shared (XHTTP's `xmux`). Zero: no limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sharing {
    /// Proxied connections at a time on one connection.
    pub concurrency: Span,
    /// Connections opened before any is shared.
    pub connections: Span,
    /// Proxied connections one connection carries in its life.
    pub reuses: Span,
    /// Requests one connection carries in its life.
    pub requests: Span,
    /// Seconds after which a connection gets no new requests.
    pub seconds: Span,
    /// Silence before a `PING` while the connection is in use.
    pub keep_alive: Option<Duration>,
    pub second: Second,
}

impl Default for Sharing {
    /// A new connection now and then, so none lives long enough to stand out.
    fn default() -> Self {
        Self {
            concurrency: Span::new(16, 32),
            connections: Span::default(),
            reuses: Span::default(),
            requests: Span::new(600, 900),
            seconds: Span::new(1800, 3000),
            keep_alive: Some(Duration::from_secs(45)),
            second: Second::Never,
        }
    }
}

#[derive(Debug)]
struct Member {
    /// `None` while connecting.
    connection: Option<Connection>,
    failed: Option<DialError>,
    /// See [`Connection::is_replacement`].
    is_replacement: bool,
    /// Opened beside another one for speed.
    is_second: bool,
    begun: Instant,
    opened: Option<Instant>,
    users: u32,
    max_users: u32,
    reuses: u32,
    requests: u32,
    /// No new requests from then on.
    until: Option<Instant>,
    idle_since: Instant,
}

impl Member {
    fn is_retired(&self, now: Instant) -> bool {
        self.failed.is_some()
            || self.reuses == 0
            || self.requests == 0
            || self.until.is_some_and(|until| now >= until)
            || self.connection.as_ref().is_some_and(Connection::is_leaving)
    }

    fn accepts(&self, now: Instant) -> bool {
        !self.is_retired(now)
            && self.users < self.max_users
            && self.connection.as_ref().is_none_or(Connection::has_place)
            && !self.is_doubtful()
    }

    fn is_doubtful(&self) -> bool {
        self.connection
            .as_ref()
            .is_some_and(Connection::is_doubtful)
    }

    /// Takes a request, as far as anybody knows.
    fn has_place(&self) -> bool {
        let connection = self.connection.as_ref();
        self.failed.is_none() && connection.is_some_and(Connection::has_place)
    }

    /// When an unused connection is closed.
    fn ends_at(&self) -> Instant {
        let limit = if self.is_second {
            SECOND_IDLE
        } else {
            IDLE_TIMEOUT
        };
        let idle = self.idle_since + limit;
        self.until.map_or(idle, |until| until.min(idle))
    }
}

/// The connections of one transport.
#[derive(Debug)]
pub(crate) struct Pool {
    sharing: Sharing,
    /// Rolled at the first use.
    connections: Option<u32>,
    members: BTreeMap<LinkId, Member>,
    /// On this network the server's window held uploads back.
    is_limited: bool,
    /// No second connection until then.
    alone_until: Option<Instant>,
    last_handshake: Option<Instant>,
    /// See [`Pool::head_start_ends`]; `None` when it is over.
    head_start: Option<Instant>,
}

impl Pool {
    pub(crate) const fn new(sharing: Sharing) -> Self {
        Self {
            sharing,
            connections: None,
            members: BTreeMap::new(),
            is_limited: false,
            alone_until: None,
            last_handshake: None,
            head_start: None,
        }
    }

    /// Reads what came on every connection.
    pub(super) fn receive(&mut self, now: Instant, links: &mut Links) {
        self.receive_all(now, links);
        self.watch_for_trouble(now);
        let late: Vec<LinkId> = self.late().collect();
        for (id, member) in &mut self.members {
            member.is_replacement &= late.iter().any(|other| other != id);
            if let Some(connection) = &mut member.connection {
                connection.is_replacement = member.is_replacement;
            }
        }
    }

    /// Connections that owe an answer.
    fn late(&self) -> impl Iterator<Item = LinkId> {
        let is_late = |member: &Member| {
            let connection = member.connection.as_ref();
            member.failed.is_none() && connection.is_some_and(Connection::is_late)
        };
        let late = self.members.iter().filter(move |(_, one)| is_late(one));
        late.map(|(id, _)| *id)
    }

    fn receive_all(&mut self, now: Instant, links: &mut Links) {
        for (id, member) in &mut self.members {
            let Some(entry) = links.get_mut(*id) else {
                continue;
            };
            if member.failed.is_some() {
                continue;
            }
            if member.connection.is_none()
                && let LinkState::Open { alpn } = &entry.state
            {
                match alpn.as_deref() {
                    None | Some("h2") => {
                        let keep_alive = self.sharing.keep_alive;
                        let new = Connection::new(now, keep_alive, &mut entry.pipes);
                        member.connection = Some(new);
                        member.opened = Some(now);
                    }
                    Some(other) => {
                        member.failed = Some(DialError::new(
                            Stage::Transport,
                            Reason::Unsupported,
                            format!("the server chose {other}, the transport needs h2"),
                        ));
                    }
                }
            }
            if let Some(connection) = &mut member.connection
                && let Err(error) = connection.receive(now, &mut entry.pipes)
            {
                member.failed = Some(error);
            }
            if let LinkState::Failed(error) = &entry.state {
                member.failed = Some(error.clone());
            }
        }
    }

    /// Finds a connection ready for a request; `place` remembers which one between the calls,
    /// and holds a place on it. `None`: wait.
    pub(crate) fn ready(
        &mut self,
        env: &mut Env<'_>,
        links: &mut Links,
        place: &mut Option<LinkId>,
    ) -> Result<Option<LinkId>, DialError> {
        loop {
            let id = match *place {
                Some(id) => id,
                None => match self.enter(env, links) {
                    Some(id) => *place.insert(id),
                    None => return Ok(None),
                },
            };
            let (Some(member), Some(entry)) = (self.members.get_mut(&id), links.get_mut(id)) else {
                *place = None;
                continue;
            };
            let Some(connection) = &mut member.connection else {
                match &member.failed {
                    None => {
                        let mut other = None;
                        let begun = member.begun;
                        if self.head_start_ends(begun).is_some_and(|at| env.now >= at)
                            && self.join(env.now, &mut other)
                        {
                            self.leave(env.now, place);
                            *place = other;
                            continue;
                        }
                        return Ok(None);
                    }
                    Some(error) => {
                        let error = error.clone();
                        self.leave(env.now, place);
                        // There may be no second connection, but the first one works, or still may.
                        if self.join(env.now, place) || self.wait_for_opening(env.now, place) {
                            continue;
                        }
                        return Err(error);
                    }
                }
            };
            // A connection that died or filled up before it saw the request costs nothing:
            // take another.
            if member.failed.is_none() && connection.has_place() {
                match connection.check(&mut entry.pipes) {
                    Health::Good => return Ok(Some(id)),
                    Health::Asked => {
                        self.ask_all(links);
                        return Ok(None);
                    }
                    // Another is opened beside it, and the request takes whichever is ready.
                    Health::Late => {
                        let wants_spare = connection.wants_spare();
                        let mut other = None;
                        if self.join(env.now, &mut other) {
                            self.leave(env.now, place);
                            *place = other;
                            continue;
                        }
                        // While an earlier one is still in doubt, the network is rather slow than
                        // dead: this one gets its whole patience.
                        let is_enough = |one: &Member| {
                            one.failed.is_none() && (one.connection.is_none() || one.is_doubtful())
                        };
                        if wants_spare && !self.members.values().any(is_enough) {
                            // One for all who wait, whichever connection they asked.
                            let asked = self.members.values_mut();
                            for one in asked.filter_map(|one| one.connection.as_mut()) {
                                one.wants_spare();
                            }
                            self.open(env, links);
                        }
                        self.ask_all(links);
                        return Ok(None);
                    }
                    // Nothing of the request was sent there: it goes to another.
                    Health::Doubtful => {
                        self.leave(env.now, place);
                        continue;
                    }
                }
            }
            // One that never took a request at all is the server's answer, not bad luck: another
            // would end the same way, and so on for ever.
            if connection.is_fresh() {
                let error = match &member.failed {
                    Some(error) => error.clone(),
                    None if connection.is_leaving() => DialError::new(
                        Stage::Transport,
                        Reason::Closed,
                        "the server said goodbye before the first request",
                    ),
                    // No streams allowed so far; the server may still raise the limit.
                    None => return Ok(None),
                };
                self.leave(env.now, place);
                return Err(error);
            }
            self.leave(env.now, place);
        }
    }

    /// Asks all quiet connections at once, not one after another.
    fn ask_all(&mut self, links: &mut Links) {
        for (id, member) in &mut self.members {
            if member.failed.is_none()
                && let (Some(connection), Some(entry)) =
                    (&mut member.connection, links.get_mut(*id))
            {
                connection.check(&mut entry.pipes);
            }
        }
    }

    /// The device moved to another network. New requests do not wait for what was open.
    pub(super) fn network_changed(&mut self, now: Instant) {
        self.is_limited = false;
        self.alone_until = None;
        self.last_handshake = None;
        for member in self.members.values_mut() {
            match &mut member.connection {
                Some(connection) => connection.question(true),
                None => member.until = Some(now),
            }
        }
    }

    /// The process slept. New requests wait until the connections answer.
    pub(super) fn revive(&mut self) {
        for member in self.members.values_mut() {
            if let Some(connection) = &mut member.connection {
                connection.question(false);
            }
        }
    }

    /// `None`: the server is silent on every connection, and there are enough of them.
    fn enter(&mut self, env: &mut Env<'_>, links: &mut Links) -> Option<LinkId> {
        let now = env.now;
        let connections = match self.connections {
            Some(rolled) => rolled,
            None => *self.connections.insert(self.sharing.connections.roll(env)),
        };
        let alive = self
            .members
            .values()
            .filter(|one| !one.is_retired(now) && !one.is_doubtful())
            .count();
        let shared = self
            .members
            .iter_mut()
            .filter(|(_, member)| member.accepts(now))
            // Nobody waits for one that opens while another is open.
            .min_by_key(|(_, member)| (member.connection.is_none(), member.users));
        if alive >= connections as usize
            && let Some((id, member)) = shared
        {
            let (mut id, users) = (*id, member.users);
            let is_opening = member.connection.is_none();
            let is_worth = self.sharing.second >= Second::Crowded
                && users >= CROWD
                && (is_opening || self.is_limited);
            if is_worth && self.may_have_second(now) && (is_opening || self.has_reserve(now)) {
                let second = self.open_second(env, links);
                if is_opening {
                    id = second;
                }
            }
            let member = self.members.get_mut(&id)?;
            member.users += 1;
            member.reuses -= 1;
            return Some(id);
        }
        let is_unheard = |member: &&Member| {
            let connection = member.connection.as_ref();
            member.failed.is_none()
                && connection.is_some_and(|one| one.is_unheard() && one.is_doubtful())
        };
        if self.members.values().filter(is_unheard).count() >= MAX_UNHEARD {
            return None;
        }
        let id = self.open(env, links);
        if let Some(member) = self.members.get_mut(&id) {
            member.users += 1;
            member.reuses -= 1;
        }
        Some(id)
    }

    /// Whether there is one connection, a good or an opening one, and room for another.
    fn may_have_second(&self, now: Instant) -> bool {
        let mut alive = self.members.values().filter(|one| !one.is_retired(now));
        let is_well = |one: &Member| one.connection.as_ref().is_none_or(Connection::is_good);
        self.sharing.second > Second::Never
            && self.alone_until.is_none_or(|until| now >= until)
            && alive.next().is_some_and(is_well)
            && alive.next().is_none()
    }

    /// Whether a handshake now leaves one for a network that falls silent.
    fn has_reserve(&self, now: Instant) -> bool {
        self.last_handshake
            .is_none_or(|at| now >= at + AFTER_HANDSHAKE)
    }

    fn open_second(&mut self, env: &mut Env<'_>, links: &mut Links) -> LinkId {
        let id = self.open(env, links);
        if let Some(member) = self.members.get_mut(&id) {
            member.is_second = true;
        }
        id
    }

    /// Opens the second connection for the next requests if the window holds uploads back on the
    /// only one. What runs stays where it is.
    pub(super) fn relieve(&mut self, env: &mut Env<'_>, links: &mut Links) {
        if self.sharing.second == Second::Never {
            return;
        }
        let mut is_new = false;
        for connection in self
            .members
            .values_mut()
            .filter_map(|one| one.connection.as_mut())
        {
            is_new |= connection.take_limited();
        }
        self.is_limited |= is_new;
        if is_new && self.may_have_second(env.now) && self.has_reserve(env.now) {
            self.open_second(env, links);
        }
    }

    /// Where a handshake or an answer failed to come, one more handshake may do harm.
    fn watch_for_trouble(&mut self, now: Instant) {
        for member in self.members.values() {
            let connection = member.connection.as_ref();
            // Closed by the server while nobody used it, or left behind on another network.
            let is_harmless = connection.is_some_and(|one| member.users == 0 || one.is_suspect());
            let pause = match &member.failed {
                Some(error) if error.reason == Reason::BudgetSpent => AFTER_BUDGET,
                Some(_) if !is_harmless => AFTER_TROUBLE,
                None if connection.is_some_and(Connection::is_silent) => AFTER_TROUBLE,
                _ => continue,
            };
            self.alone_until = self.alone_until.max(Some(now + pause));
        }
    }

    /// Until then those who wait for a connection begun at `begun` leave alone what opened since.
    /// They never go to one that was open before: it may be the reason why another was begun.
    fn head_start_ends(&self, begun: Instant) -> Option<Instant> {
        let good = self.members.values().filter(|one| {
            one.failed.is_none() && one.connection.as_ref().is_some_and(Connection::is_good)
        });
        good.filter_map(|one| one.opened)
            .filter(|at| *at >= begun)
            .min()
            .map(|at| at + HEAD_START)
    }

    /// Takes a place on a connection that is still opening, if there is one.
    fn wait_for_opening(&mut self, now: Instant, place: &mut Option<LinkId>) -> bool {
        let mut opening = self
            .members
            .iter_mut()
            .filter(|(_, one)| one.connection.is_none() && one.accepts(now));
        if let Some((id, member)) = opening.next() {
            member.users += 1;
            member.reuses -= 1;
            *place = Some(*id);
        }
        place.is_some()
    }

    /// Takes a place on a connection that needs no questions, if there is one.
    fn join(&mut self, now: Instant, place: &mut Option<LinkId>) -> bool {
        let good = self.members.iter_mut().filter(|(_, member)| {
            member.accepts(now) && member.connection.as_ref().is_some_and(Connection::is_good)
        });
        if let Some((id, member)) = good.min_by_key(|(_, member)| member.users) {
            member.users += 1;
            member.reuses -= 1;
            *place = Some(*id);
        }
        place.is_some()
    }

    fn open(&mut self, env: &mut Env<'_>, links: &mut Links) -> LinkId {
        let now = env.now;
        let is_replacement = self.late().next().is_some();
        let id = links.open();
        self.last_handshake = Some(now);
        let seconds = self.sharing.seconds.roll(env);
        self.members.insert(
            id,
            Member {
                connection: None,
                failed: None,
                is_replacement,
                is_second: false,
                begun: now,
                opened: None,
                users: 0,
                max_users: self.sharing.concurrency.limit(env),
                reuses: self.sharing.reuses.limit(env),
                requests: self.sharing.requests.limit(env),
                until: (seconds > 0).then(|| now + Duration::from_secs(u64::from(seconds))),
                idle_since: now,
            },
        );
        id
    }

    /// Gives the place back.
    pub(crate) fn leave(&mut self, now: Instant, place: &mut Option<LinkId>) {
        if let Some(id) = place.take()
            && let Some(member) = self.members.get_mut(&id)
        {
            member.users -= 1;
            member.idle_since = now;
        }
    }

    /// Whether a request still gets through, although the connection has carried its share.
    pub(crate) fn has_room(&self, id: LinkId) -> bool {
        self.members.get(&id).is_some_and(Member::has_place)
    }

    /// The connection was asked and is silent.
    pub(crate) fn is_doubtful(&self, id: LinkId) -> bool {
        self.members.get(&id).is_some_and(Member::is_doubtful)
    }

    /// The connection should get no more requests: its life is over.
    pub(crate) fn is_retired(&self, now: Instant, id: LinkId) -> bool {
        self.members.get(&id).is_none_or(|one| one.is_retired(now))
    }

    /// The connection takes one more request.
    pub(crate) fn takes(&self, now: Instant, id: LinkId) -> bool {
        self.members.get(&id).is_some_and(|member| {
            !member.is_retired(now) && member.has_place() && !member.is_doubtful()
        })
    }

    /// The connection and its bytes.
    pub(crate) fn get<'a>(
        &'a mut self,
        links: &'a mut Links,
        id: LinkId,
    ) -> Option<(&'a mut Connection, &'a mut Duplex)> {
        let connection = self.members.get_mut(&id)?.connection.as_mut()?;
        Some((connection, &mut links.get_mut(id)?.pipes))
    }

    /// Counts a request.
    pub(crate) fn count(&mut self, id: LinkId) {
        if let Some(member) = self.members.get_mut(&id) {
            member.requests = member.requests.saturating_sub(1);
        }
    }

    /// Why the connection broke, if it did.
    pub(crate) fn failure(&self, id: LinkId) -> Option<DialError> {
        match self.members.get(&id) {
            Some(member) => member.failed.clone(),
            None => Some(DialError::new(
                Stage::Transport,
                Reason::Closed,
                "the connection is gone",
            )),
        }
    }

    /// Returns flow control windows and closes what nobody needs.
    pub(super) fn settle(&mut self, now: Instant, links: &mut Links) {
        let awaited = self
            .members
            .values()
            .filter(|one| one.failed.is_none() && one.connection.is_none() && one.users > 0);
        self.head_start = awaited
            .filter_map(|one| self.head_start_ends(one.begun))
            .filter(|at| *at > now)
            .min();
        // The second one is the only one now.
        if !self
            .members
            .values()
            .any(|one| !one.is_second && !one.is_retired(now))
        {
            for member in self.members.values_mut() {
                member.is_second = false;
            }
        }
        self.members.retain(|id, member| {
            let is_needed = member.users > 0 || (!member.is_retired(now) && now < member.ends_at());
            if !is_needed {
                links.close(*id);
            } else if member.failed.is_none()
                && let (Some(connection), Some(entry)) =
                    (&mut member.connection, links.get_mut(*id))
            {
                connection.credit(&mut entry.pipes);
            }
            is_needed
        });
    }

    pub(super) fn wake_at(&self) -> Option<Instant> {
        let member_wakes = |member: &Member| {
            let own = member
                .connection
                .as_ref()
                .filter(|_| member.failed.is_none())
                .and_then(Connection::wake_at);
            let end = (member.users == 0).then(|| member.ends_at());
            own.into_iter().chain(end).min()
        };
        let members = self.members.values().filter_map(member_wakes);
        members.chain(self.head_start).min()
    }
}
