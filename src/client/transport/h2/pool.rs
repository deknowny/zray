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

#[cfg(test)]
thread_local! {
    /// An experiment: the number of streams of rule 1, whether there is rule 2, and how much of the window
    /// large uploads leave to small ones.
    pub(crate) static RULES: std::cell::Cell<(u32, bool, i64)> = const { std::cell::Cell::new((0, true, 0)) };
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
    /// With so many on a connection that is still opening, the next ones open the second. Also
    /// the second is opened when uploads wait for the window of the only one. Zero: neither.
    pub crowd: u32,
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
            crowd: 0,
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
        let idle = self.idle_since + IDLE_TIMEOUT;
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
}

impl Pool {
    pub(crate) const fn new(sharing: Sharing) -> Self {
        Self {
            sharing,
            connections: None,
            members: BTreeMap::new(),
        }
    }

    /// Reads what came on every connection.
    pub(super) fn receive(&mut self, now: Instant, links: &mut Links) {
        self.receive_all(now, links);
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
                    None => return Ok(None),
                    Some(error) => {
                        let error = error.clone();
                        self.leave(env.now, place);
                        // There may be no second connection, but the first one works.
                        if self.join(env.now, place) {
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
            .min_by_key(|(_, member)| member.users);
        // Another opens in the same time, and the server's window is per connection.
        let is_crowded = |member: &Member| {
            let crowd = self.sharing.crowd;
            #[cfg(test)]
            let crowd = crowd.min(RULES.get().0);
            crowd > 0 && alive == 1 && member.connection.is_none() && member.users >= crowd
        };
        if alive >= connections as usize
            && let Some((id, member)) = shared
            && !is_crowded(member)
        {
            member.users += 1;
            member.reuses -= 1;
            return Some(*id);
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
        let seconds = self.sharing.seconds.roll(env);
        self.members.insert(
            id,
            Member {
                connection: None,
                failed: None,
                is_replacement,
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

    /// Uploads fill the window the server gives the only connection: the next ones, and chats,
    /// find a second one ready. Nobody waits for it.
    pub(super) fn relieve(&mut self, env: &mut Env<'_>, links: &mut Links) {
        #[cfg(test)]
        if !RULES.get().1 {
            return;
        }
        let mut alive = self.members.values().filter(|one| !one.is_retired(env.now));
        let is_starved = |member: &Member| {
            let connection = member.connection.as_ref();
            connection.is_some_and(Connection::is_starved)
        };
        if self.sharing.crowd > 0 && alive.next().is_some_and(is_starved) && alive.next().is_none()
        {
            self.open(env, links);
        }
    }

    /// Returns flow control windows and closes what nobody needs.
    pub(super) fn settle(&mut self, now: Instant, links: &mut Links) {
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
        self.members.values().filter_map(member_wakes).min()
    }
}
