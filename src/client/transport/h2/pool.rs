//! Connections shared by proxied connections, renewed from time to time.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use zray_machine::{DialError, Env, LinkId, LinkState, Reason, Stage, StreamId};

use super::super::carrier::{Carrier, Health, Lines, Pulse, Wire};
use super::servers_limit::{Bounds, ServersLimit};
use crate::client::security::{Second, wrong_protocol};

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
/// How long after waking up the second connection may come back by itself. Later it would be there for
/// nobody.
const AWAITED_FOR: Duration = Duration::from_secs(10);
/// No second connection for so long after the network or the server refused one or fell silent.
const AFTER_TROUBLE: Duration = Duration::from_secs(600);
/// The same when only nobody could pay for a handshake.
const AFTER_BUDGET: Duration = Duration::from_secs(10);
/// The same after any handshake. A network may punish the third one within a minute, and one may
/// still be needed when it falls silent and takes both connections with it.
const AFTER_HANDSHAKE: Duration = Duration::from_secs(60);
/// How many requests a worn-out connection carries while there is no other, before they go one by one.
/// nginx takes 1000 and drops those that are on their way when it says so. A server that has shown another
/// limit gets [`Bounds`] of its own.
const SERVERS_SHARE: u32 = 980;
/// After a connection in place of a worn-out one failed: the first time and later. The old one still
/// takes some requests, but a server may allow few more than our share.
const RENEWAL_PAUSES: (Duration, Duration) = (Duration::from_secs(2), Duration::from_secs(60));
/// A request waits for an opening connection no longer than this after another one, begun at the
/// same time or later, is open.
const HEAD_START: Duration = Duration::from_millis(50);

/// How often a request that waits to be saved looks for a connection that can.
const RESCUE_PAUSE: Duration = Duration::from_millis(300);

/// Milliseconds before the first further try to connect for those who wait while the network is
/// away, and before the later ones. Clients that lost it at one moment do not all come back at one
/// moment. [`Sharing::tries`] says how many there are; later only a new request begins a connection.
const AWAY_PAUSES: (Span, Span) = (Span::new(0, 1_000), Span::new(2_000, 4_000));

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
    /// The link says so.
    pub is_keep_alive_set: bool,
    pub second: Second,
    /// The server may hang up on a client with too many `PING`s, as gRPC servers do.
    pub counts_pings: bool,
    /// See [`crate::client::Limits::tries`].
    pub tries: u32,
    /// See [`crate::client::Limits::knock`].
    pub knock: bool,
    /// See [`crate::client::Limits::silence`].
    pub silence: Duration,
    /// The server begins its response to a request without a body before the target has said anything, so
    /// such a request shows whether a silent connection is alive.
    pub has_early_answers: bool,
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
            is_keep_alive_set: false,
            second: Second::Never,
            counts_pings: false,
            tries: 1,
            knock: false,
            silence: Duration::from_secs(30),
            has_early_answers: false,
        }
    }
}

#[derive(Debug)]
struct Member<C> {
    /// `None` while connecting.
    connection: Option<C>,
    failed: Option<DialError>,
    /// When it was first seen that it had. It may stay long after that, until somebody has read what
    /// came over it.
    failed_at: Option<Instant>,
    /// Still connecting when the device moved to another network. Nobody waits for it.
    is_outdated: bool,
    /// See [`Carrier::set_replacement`].
    is_replacement: bool,
    /// Opened beside another one for speed, so it is closed sooner when nobody uses it.
    is_second: bool,
    /// Takes a request though it [`Carrier::is_unsure`]: another could not be opened.
    is_last_resort: bool,
    /// Its wire was used since the last [`Pool::settle`].
    is_stirred: bool,
    begun: Instant,
    opened: Option<Instant>,
    users: u32,
    /// Users that have sent everything, get nothing and only wait for the server's end.
    resting: u32,
    max_users: u32,
    reuses: u32,
    /// How many wait for it beyond `reuses`, see [`Pool::enter`].
    excess: u32,
    requests: u32,
    /// What `requests` was at first.
    share: u32,
    /// Requests beyond that share.
    beyond: u32,
    /// So many at most while there is no other, before they go one by one.
    spare: u32,
    /// The server's limit made the share smaller than we wish, and `spare` is that limit.
    is_bounded: bool,
    /// See [`Bounds::probe`].
    probe: Option<u32>,
    /// What it said last of [`Carrier::took_at_most`].
    took_at_most: Option<u32>,
    /// The last `POST` of an upload.
    last_post: Option<u64>,
    /// Uploads that send one after another, see [`Pool::may_follow`].
    line: VecDeque<StreamId>,
    /// No new requests from then on.
    until: Option<Instant>,
    idle_since: Instant,
}

impl<C: Carrier> Member<C> {
    fn is_retired(&self, now: Instant) -> bool {
        self.failed.is_some()
            || self.reuses == 0
            || self.requests == 0
            || self.is_past(now)
            || self.connection.as_ref().is_some_and(C::is_leaving)
    }

    /// The time that the link gives a connection is over.
    fn is_past(&self, now: Instant) -> bool {
        self.until.is_some_and(|until| now >= until)
    }

    /// Nothing the others do or hear matters to it, and it does not matter to them.
    fn is_calm(&self) -> bool {
        self.failed.is_none()
            && !self.is_replacement
            && self.connection.as_ref().is_none_or(C::is_calm)
    }

    /// When it wants its turn even if nothing happens.
    fn wake_at(&self) -> Option<Instant> {
        let connection = self.connection.as_ref();
        let own = connection
            .filter(|_| self.failed.is_none())
            .and_then(C::wake_at);
        let end = (self.users == 0).then(|| self.ends_at());
        // Then others need not wait for it any more.
        let written_off = connection.filter(|_| self.users == 0 && self.failed.is_none());
        let written_off = written_off.and_then(|one| one.overdue_at().filter(|at| *at > one.now()));
        own.into_iter().chain(end).chain(written_off).min()
    }

    fn accepts(&self, now: Instant) -> bool {
        self.takes_blindly(now) && !self.is_unsure()
    }

    /// The same, whether anybody knows that it is alive or not.
    fn takes_blindly(&self, now: Instant) -> bool {
        !self.is_retired(now)
            && self.users < self.max_users
            && self.connection.as_ref().is_none_or(C::has_place)
            && !self.is_doubtful()
    }

    fn is_doubtful(&self) -> bool {
        self.connection.as_ref().is_some_and(C::is_doubtful)
    }

    /// Nobody uses it, and it is dead rather than slow: it says nothing about the network any more, though it
    /// stays until its question is given up.
    fn is_written_off(&self) -> bool {
        let connection = self.connection.as_ref().filter(|_| self.users == 0);
        connection.is_some_and(|one| one.overdue_at().is_some_and(|at| one.now() >= at))
    }

    fn is_unsure(&self) -> bool {
        self.connection.as_ref().is_some_and(C::is_unsure)
    }

    fn is_forgotten(&self) -> bool {
        self.connection.as_ref().is_some_and(C::is_forgotten)
    }

    fn is_clogged(&self) -> bool {
        self.connection.as_ref().is_some_and(C::is_clogged)
    }

    /// Users that new ones would share the connection with.
    const fn busy(&self) -> u32 {
        self.users.saturating_sub(self.resting)
    }

    /// Takes a request, as far as anybody knows.
    fn has_place(&self) -> bool {
        let connection = self.connection.as_ref();
        self.failed.is_none() && connection.is_some_and(C::has_place)
    }

    fn carried(&self) -> u32 {
        (self.share - self.requests).saturating_add(self.beyond)
    }

    /// Whether it takes one more though its share is used up.
    fn has_spare(&self) -> bool {
        self.has_place() && self.carried() < self.spare
    }

    /// The server takes no more than this, as others have shown.
    fn bound(&mut self, bounds: Bounds) {
        if self.beyond == 0 {
            let carried = self.carried();
            self.is_bounded |= bounds.share <= self.share;
            self.share = self.share.min(bounds.share.max(carried));
            self.requests = self.share - carried;
        }
        self.spare = self.spare.min(bounds.spare);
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

/// After so many in a row, requests are no questions any more: see [`Sharing::has_early_answers`].
const HELD_ANSWERS: u32 = 2;

/// The connections of one transport.
#[derive(Debug)]
pub(crate) struct Pool<C> {
    sharing: Sharing,
    /// Rolled at the first use.
    connections: Option<u32>,
    members: BTreeMap<LinkId, Member<C>>,
    /// On this network the server's window held uploads back.
    is_limited: bool,
    /// The application woke up where uploads needed the second connection before: once the server
    /// answers, it opens again, ahead of the uploads. Until then.
    awaited_until: Option<Instant>,
    /// No second connection until then.
    alone_until: Option<Instant>,
    last_handshake: Option<Instant>,
    /// See [`Pool::head_start_ends`]; `None` when it is over.
    head_start: Option<Instant>,
    /// A connection was opened to save a request, and no server has said a word since: then it
    /// is the network, and more connections would not help.
    has_rescued: bool,
    /// The server has said something on this network.
    has_worked: bool,
    /// The last try to connect got no answer: one at a time is enough to find out when that ends.
    is_away: bool,
    /// The next try begins no sooner.
    try_at: Option<Instant>,
    /// How many further tries have begun since the server was last heard. An open TCP connection
    /// alone is no word from it.
    tries: u32,
    /// Why those got no connection of their own who now wait for the answer of a silent one.
    refusals: BTreeMap<StreamId, DialError>,
    /// See [`Pool::renewed`].
    is_renewing: bool,
    /// How many tried requests in a row got no early answer, up to [`HELD_ANSWERS`].
    held_answers: u32,
    /// The last one that has shown anything got an early answer.
    is_answered_early: bool,
    /// In a row.
    failed_renewals: u32,
    renew_at: Option<Instant>,
    servers_limit: ServersLimit,
    /// The first of the members' wakes as [`Pool::settle`] left them; `None`: changed since.
    first_wake: Option<Option<Instant>>,
}

/// Nobody answered an attempt to connect; over QUIC that is said of UDP.
fn is_unanswered(error: &DialError) -> bool {
    error.stage == Stage::Connect && matches!(error.reason, Reason::Timeout | Reason::UdpBlocked)
}

impl<C: Carrier> Pool<C> {
    pub(crate) const fn new(sharing: Sharing) -> Self {
        Self {
            sharing,
            connections: None,
            members: BTreeMap::new(),
            is_limited: false,
            awaited_until: None,
            alone_until: None,
            last_handshake: None,
            head_start: None,
            has_rescued: false,
            has_worked: false,
            is_away: false,
            try_at: None,
            tries: 0,
            refusals: BTreeMap::new(),
            is_renewing: false,
            held_answers: 0,
            is_answered_early: false,
            failed_renewals: 0,
            renew_at: None,
            servers_limit: ServersLimit::new(),
            first_wake: None,
        }
    }

    /// Reads what came on every connection.
    pub(super) fn receive(&mut self, env: &mut Env<'_>, links: &mut C::Lines) {
        let now = env.now;
        self.first_wake = None;
        let is_calm = self.receive_all(env, links);
        self.try_at = self.try_at.filter(|at| self.is_away && now < *at);
        // The usual case, and with many connections every walk over them costs.
        if is_calm {
            return;
        }
        self.compare(now);
        self.watch_for_trouble(now);
        let late: Vec<LinkId> = self.late().collect();
        for (id, member) in &mut self.members {
            member.is_replacement &= late.iter().any(|other| other != id);
            if let Some(connection) = &mut member.connection {
                connection.set_replacement(member.is_replacement);
            }
        }
    }

    /// Connections that owe an answer, but for those that are written off.
    fn late(&self) -> impl Iterator<Item = LinkId> {
        let is_late = |member: &Member<C>| {
            let connection = member.connection.as_ref();
            member.failed.is_none()
                && !member.is_written_off()
                && connection.is_some_and(C::is_late)
        };
        let late = self.members.iter().filter(move |(_, one)| is_late(one));
        late.map(|(id, _)| *id)
    }

    /// Tells the silent connections that the network works for others.
    fn compare(&mut self, now: Instant) {
        let has_news = |one: &Member<C>| {
            let connection = one.connection.as_ref();
            one.failed.is_none() && (one.opened == Some(now) || connection.is_some_and(C::has_news))
        };
        if !self.members.values().any(has_news) {
            return;
        }
        for member in self.members.values_mut() {
            if !has_news(member)
                && let Some(connection) = &mut member.connection
            {
                connection.heard_elsewhere();
            }
        }
    }

    /// `true`: every member is calm.
    fn receive_all(&mut self, env: &mut Env<'_>, links: &mut C::Lines) -> bool {
        let now = env.now;
        // Most connections are silent, and to look one up for every frame costs.
        let touched = links.take_touched();
        let (mut is_calm, mut has_learned) = (true, false);
        for (id, member) in &mut self.members {
            if member.failed.is_some() {
                is_calm = false;
                continue;
            }
            if touched.as_ref().is_some_and(|ids| !ids.contains(id))
                && member.connection.as_mut().is_none_or(|one| one.rest(now))
            {
                is_calm &= member.is_calm();
                continue;
            }
            let Some((state, mut wire)) = links.get(*id) else {
                is_calm = false;
                continue;
            };
            member.is_stirred = true;
            if member.connection.is_none()
                && let LinkState::Open { alpn } = state
                && let Some(wire) = &mut wire
            {
                if let Some(error) = wrong_protocol(alpn.as_deref(), C::ALPN) {
                    member.failed = Some(error);
                } else {
                    member.connection = Some(C::new(env, &self.sharing, wire));
                    member.opened = Some(now);
                    self.is_away = false;
                }
            }
            if let LinkState::Failed(error) = state {
                if let Some(connection) = &mut member.connection {
                    connection.fail(now, error, wire);
                }
                member.failed = Some(error.clone());
            } else if let (Some(connection), Some(wire)) = (&mut member.connection, wire)
                && let Err(error) = connection.receive(now, wire)
            {
                member.failed = Some(error);
            }
            if member.connection.as_ref().is_some_and(C::has_news) {
                self.has_rescued = false;
                self.has_worked = true;
                self.tries = 0;
            }
            if let Some(connection) = &member.connection {
                self.servers_limit.exceeded(connection.answered());
                let took_at_most = connection.took_at_most();
                if took_at_most != member.took_at_most
                    && let Some(taken) = took_at_most
                {
                    self.servers_limit.learn(now, taken, member.probe.is_some());
                    has_learned = true;
                }
                member.took_at_most = took_at_most;
            }
            is_calm &= member.is_calm();
        }
        if has_learned {
            // Another one may have shown before that the server takes more.
            let connections = self.members.values();
            for connection in connections.filter_map(|one| one.connection.as_ref()) {
                self.servers_limit.exceeded(connection.answered());
            }
        }
        if has_learned && let Some(bounds) = self.servers_limit.bounds() {
            for member in self.members.values_mut() {
                member.bound(bounds);
            }
        }
        if self.tries() {
            let connections = self.members.values_mut();
            for connection in connections.filter_map(|one| one.connection.as_mut()) {
                match connection.take_held() {
                    Some(true) => {
                        self.held_answers += 1;
                        self.is_answered_early = false;
                    }
                    Some(false) => {
                        self.held_answers = 0;
                        self.is_answered_early = true;
                    }
                    None => {}
                }
                connection.trust_answers(self.is_answered_early);
            }
            if !self.tries() {
                let connections = self.members.values_mut();
                for connection in connections.filter_map(|one| one.connection.as_mut()) {
                    connection.stop_trying();
                }
            }
        }
        is_calm
    }

    /// Whether a request is sent on a silent connection without a question before it, see
    /// [`Sharing::has_early_answers`].
    pub(crate) const fn tries(&self) -> bool {
        C::TRIES && self.sharing.has_early_answers && self.held_answers < HELD_ANSWERS
    }

    /// The last tried request got no early answer. The next one shows whether that was chance.
    pub(crate) const fn may_hold_answers(&self) -> bool {
        self.held_answers > 0
    }

    /// See [`Carrier::answer_due`].
    pub(super) fn answer_due(&self, id: LinkId) -> Option<Instant> {
        let connection = self.members.get(&id)?.connection.as_ref()?;
        connection.answer_due()
    }

    /// The requests something happened to since the last time: `None` stands for all of the
    /// connection's.
    pub(super) fn take_changed(&mut self) -> Vec<(LinkId, Option<u64>)> {
        let (mut changed, mut ids) = (Vec::new(), Vec::new());
        for (link, member) in &mut self.members {
            let Some(connection) = &mut member.connection else {
                continue;
            };
            if connection.take_changed(&mut ids) && member.failed.is_none() {
                changed.extend(ids.drain(..).map(|id| (*link, Some(id))));
            } else {
                ids.clear();
                changed.push((*link, None));
            }
        }
        changed
    }

    /// Finds a connection ready for a request; `place` remembers which one between the calls,
    /// and holds a place on it. `None`: wait.
    pub(crate) fn ready(
        &mut self,
        env: &mut Env<'_>,
        links: &mut C::Lines,
        stream: StreamId,
        place: &mut Option<LinkId>,
    ) -> Result<Option<LinkId>, DialError> {
        self.find(env, links, Some(stream), place)
    }

    /// The same for an open upload that needs another connection than `first`. If `first` works but
    /// has carried its share and a new one is begun, no opening pays for it.
    pub(crate) fn renewed(
        &mut self,
        env: &mut Env<'_>,
        links: &mut C::Lines,
        first: LinkId,
        place: &mut Option<LinkId>,
    ) -> Result<Option<LinkId>, DialError> {
        self.is_renewing = self.is_retired(env.now, first)
            && self.failure(first).is_none()
            && !self.is_doubtful(first);
        let found = self.find(env, links, None, place);
        self.is_renewing = false;
        match found {
            Ok(Some(_)) => self.failed_renewals = 0,
            Err(_) if self.renews_at(env.now).is_none() => {
                let pause = if self.failed_renewals == 0 {
                    RENEWAL_PAUSES.0
                } else {
                    RENEWAL_PAUSES.1
                };
                self.failed_renewals += 1;
                self.renew_at = Some(env.now + pause);
            }
            _ => {}
        }
        found
    }

    /// When an upload that needs a new connection may ask for one; `None`: now. All uploads
    /// together ask no more often.
    pub(crate) fn renews_at(&self, now: Instant) -> Option<Instant> {
        self.renew_at.filter(|at| now < *at)
    }

    /// The last connection in place of a worn-out one failed: the room on the old one is dear.
    pub(crate) const fn is_short(&self) -> bool {
        self.failed_renewals > 0
    }

    /// `stream`: who asks, unless it is an open upload.
    fn find(
        &mut self,
        env: &mut Env<'_>,
        links: &mut C::Lines,
        stream: Option<StreamId>,
        place: &mut Option<LinkId>,
    ) -> Result<Option<LinkId>, DialError> {
        // An open upload has data that must not be sent twice.
        let tries = stream.is_some() && self.tries();
        loop {
            // The silent one did not answer either, so the refusal stands. Another try would end the same.
            if place.is_none()
                && let Some(error) = stream.and_then(|one| self.refusals.remove(&one))
                && !self.join(env.now, place)
                && !self.wait_for_opening(env.now, place)
            {
                return Err(error);
            }
            let has_refusal = stream.is_some_and(|one| self.refusals.contains_key(&one));
            let id = match *place {
                Some(id) => id,
                None => match self.enter(env, links) {
                    Some(id) => *place.insert(id),
                    None => return Ok(None),
                },
            };
            let member = self.members.get_mut(&id);
            let Some(member) = member.filter(|_| links.get(id).is_some()) else {
                *place = None;
                continue;
            };
            let Some(connection) = &mut member.connection else {
                match &member.failed {
                    None if member.is_outdated => {
                        self.leave(env.now, place);
                        continue;
                    }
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
                        // The network may be away. Who came late has not waited long, and a new
                        // try is answered sooner than an old one that is repeated less and less
                        // often. The openings' own deadlines and budgets end this.
                        if is_unanswered(&error) && (self.has_worked || self.sharing.knock) {
                            self.is_away = true;
                            // All who waited for the same one share the next.
                            if self.try_at.is_some() || self.opening().is_some() {
                                continue;
                            }
                            if self.sharing.knock || self.tries < self.sharing.tries {
                                let (first, later) = AWAY_PAUSES;
                                let pause = if self.tries == 0 { first } else { later };
                                self.tries = self.tries.saturating_add(1);
                                let pause = Duration::from_millis(u64::from(pause.roll(env)));
                                self.try_at = Some(env.now + pause);
                                continue;
                            }
                        }
                        // Whoever refused has answered: the network is there, and so may be the old one.
                        if !is_unanswered(&error) && self.join_open(env.now, place, true) {
                            if let Some(stream) = stream.filter(|_| C::IS_LAST_RESORT) {
                                self.refusals.insert(stream, error);
                            }
                            continue;
                        }
                        return Err(error);
                    }
                }
            };
            // More waited for it than it takes, see [`Pool::enter`].
            if member.excess > 0 || member.users > member.max_users {
                // Whoever goes has not used it.
                if member.excess > 0 {
                    member.excess -= 1;
                } else {
                    member.reuses = member.reuses.saturating_add(1);
                }
                self.leave(env.now, place);
                continue;
            }
            // A connection that died or filled up before it saw the request costs nothing:
            // take another.
            if member.failed.is_none()
                && connection.has_place()
                && let Some(wire) = links.wire(id)
            {
                member.is_stirred = true;
                let health = if tries {
                    connection.look()
                } else {
                    connection.check(wire)
                };
                if tries && matches!(health, Health::Late | Health::Doubtful) {
                    connection.ask_late(wire);
                }
                match health {
                    Health::Good | Health::Quiet => {
                        let is_last_resort = std::mem::take(&mut member.is_last_resort);
                        if connection.is_unsure() && !is_last_resort {
                            self.leave(env.now, place);
                            continue;
                        }
                        if let Some(stream) = stream {
                            self.forget_refusal(stream);
                        }
                        return Ok(Some(id));
                    }
                    Health::Asked => {
                        if !tries {
                            self.ask_all(links);
                        }
                        return Ok(None);
                    }
                    // Another is opened beside it, and the request takes whichever is ready.
                    Health::Late => {
                        let wants_spare = !has_refusal && connection.wants_spare();
                        let mut other = None;
                        if self.join(env.now, &mut other)
                            || tries && self.join_quiet(env.now, &mut other)
                        {
                            self.leave(env.now, place);
                            *place = other;
                            continue;
                        }
                        // While an earlier one is still in doubt, the network is rather slow than
                        // dead: this one gets its whole patience.
                        let is_enough = |one: &Member<C>| {
                            one.failed.is_none()
                                && !one.is_written_off()
                                && (one.connection.is_none() || one.is_doubtful())
                        };
                        if wants_spare && !self.members.values().any(is_enough) {
                            // One for all who wait, whichever connection they asked.
                            let asked = self.members.values_mut();
                            for one in asked.filter_map(|one| one.connection.as_mut()) {
                                one.wants_spare();
                            }
                            self.open(env, links);
                        }
                        if !tries {
                            self.ask_all(links);
                        }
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
                // It may be a spare one that nobody has used for minutes, and the others work.
                if self.join(env.now, place)
                    || self.wait_for_opening(env.now, place)
                    || self.join_open(env.now, place, false)
                {
                    continue;
                }
                return Err(error);
            }
            self.leave(env.now, place);
        }
    }

    /// Asks all quiet connections at once, not one after another, as far as they may be asked.
    fn ask_all(&mut self, links: &mut C::Lines) {
        for (id, member) in &mut self.members {
            if member.failed.is_none()
                && let (Some(connection), Some(wire)) = (&mut member.connection, links.wire(*id))
            {
                member.is_stirred = true;
                connection.ask_beside(wire);
            }
        }
    }

    /// The time as the connection knows it.
    pub(super) fn clock(&self, id: LinkId) -> Option<Instant> {
        let member = self.members.get(&id)?;
        member.connection.as_ref().map(C::now)
    }

    /// A request went out on `id` at `since` and nothing came back. [`Pulse::Silent`]: it may be
    /// sent again, and will find another connection.
    pub(super) fn rescue(&mut self, id: LinkId, since: Instant, links: &mut C::Lines) -> Pulse {
        let member = self.members.get_mut(&id);
        let (Some(member), Some(wire)) = (member, links.wire(id)) else {
            return Pulse::Alive;
        };
        let Some(connection) = member
            .connection
            .as_mut()
            .filter(|_| member.failed.is_none())
        else {
            return Pulse::Alive;
        };
        member.is_stirred = true;
        let pulse = connection.pulse(since, wire);
        let now = connection.now();
        // The others are asked at the same time: what killed this one may have killed them too,
        // and a request is saved only once.
        let mut undecided = Vec::new();
        for (other, member) in &mut self.members {
            if member.failed.is_none()
                && let (Some(connection), Some(wire)) =
                    (&mut member.connection, links.wire(*other))
                // One just opened, for this or another lost request, has its time.
                && !connection.is_unheard()
            {
                member.is_stirred = true;
                match connection.pulse(since, wire) {
                    Pulse::Alive => {}
                    Pulse::Unknown(at) => undecided.push((*other, at)),
                    Pulse::Silent => connection.shun(),
                }
            }
        }
        if pulse != Pulse::Silent {
            return pulse;
        }
        let is_undecided = |id: &LinkId| undecided.iter().any(|(one, _)| one == id);
        let is_sure = self
            .members
            .iter()
            .any(|(id, one)| one.accepts(now) && !is_undecided(id));
        if !is_sure {
            // Rather a little later on one of them than on one more connection.
            let soonest = undecided
                .iter()
                .filter(|(id, _)| self.members.get(id).is_some_and(|one| one.accepts(now)))
                .map(|(_, at)| *at)
                .min();
            if let Some(at) = soonest {
                return Pulse::Unknown(at);
            }
        }
        for (id, _) in &undecided {
            if let Some(connection) = self
                .members
                .get_mut(id)
                .and_then(|one| one.connection.as_mut())
            {
                connection.shun();
            }
        }
        // Whoever comes later shares the connection the first one asked for.
        if self.members.values().any(|one| one.accepts(now)) {
            return Pulse::Silent;
        }
        if std::mem::replace(&mut self.has_rescued, true) {
            return Pulse::Unknown(now + RESCUE_PAUSE);
        }
        Pulse::Silent
    }

    /// The device moved to another network. New requests do not wait for what was open.
    pub(super) fn network_changed(&mut self, now: Instant) {
        self.is_limited = false;
        self.awaited_until = None;
        self.alone_until = None;
        self.last_handshake = None;
        self.has_rescued = false;
        self.has_worked = false;
        self.is_away = false;
        self.try_at = None;
        self.tries = 0;
        self.refusals.clear();
        self.first_wake = None;
        for member in self.members.values_mut() {
            match &mut member.connection {
                Some(connection) => connection.question(true),
                None => {
                    member.until = Some(now);
                    member.is_outdated = true;
                }
            }
        }
    }

    /// The process slept. New requests wait until the connections answer.
    pub(super) fn revive(&mut self, now: Instant) {
        self.first_wake = None;
        let is_awaited = self.is_limited && self.members.len() == 1;
        self.awaited_until = is_awaited.then(|| now + AWAITED_FOR);
        for member in self.members.values_mut() {
            if let Some(connection) = &mut member.connection {
                connection.question(false);
            }
        }
    }

    /// `None`: the server is silent on every connection, and there are enough of them.
    fn enter(&mut self, env: &mut Env<'_>, links: &mut C::Lines) -> Option<LinkId> {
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
            .min_by_key(|(_, member)| {
                (
                    member.connection.is_none(),
                    member.is_clogged(),
                    member.busy(),
                )
            });
        if alive >= connections as usize
            && let Some((id, member)) = shared
        {
            let (mut id, users) = (*id, member.users);
            let is_opening = member.connection.is_none();
            let wants_relief = member.connection.as_ref().is_some_and(C::wants_relief);
            let is_worth = self.sharing.second >= Second::Crowded
                && users >= CROWD
                && (is_opening || self.is_limited);
            if is_worth && self.may_have_second(now) && (is_opening || self.has_reserve(now)) {
                let second = self.open_second(env, links);
                if is_opening {
                    id = second;
                }
            } else if wants_relief && self.is_alone(now) && self.has_reserve(now) {
                // For the next requests. This one gets through beside two unread answers; where three
                // have taken the whole window, it waits until one of them is read. It is not marked as
                // the second: closed after a minute, it would be gone before a rare request comes, and
                // each of those would open one more.
                self.open(env, links);
            }
            let member = self.members.get_mut(&id)?;
            member.users += 1;
            member.reuses -= 1;
            return Some(id);
        }
        let is_unheard = |member: &&Member<C>| {
            let connection = member.connection.as_ref();
            member.failed.is_none()
                && connection.is_some_and(|one| one.is_unheard() && one.is_doubtful())
        };
        if self.members.values().filter(is_unheard).count() >= MAX_UNHEARD {
            return None;
        }
        if self.is_away {
            if self.try_at.is_some_and(|at| now < at) {
                return None;
            }
            // Also more than it takes: they learn with the others whether the network is back, and
            // then some get another.
            if let Some(id) = self.opening()
                && let Some(member) = self.members.get_mut(&id)
            {
                member.users += 1;
                if member.reuses > 0 {
                    member.reuses -= 1;
                } else {
                    member.excess += 1;
                }
                return Some(id);
            }
        }
        let id = self.open(env, links);
        if let Some(member) = self.members.get_mut(&id) {
            member.users += 1;
            member.reuses -= 1;
        }
        Some(id)
    }

    /// A connection that is still opening on this network.
    fn opening(&self) -> Option<LinkId> {
        let is_opening =
            |one: &Member<C>| one.connection.is_none() && one.failed.is_none() && !one.is_outdated;
        let mut opening = self.members.iter().filter(|(_, one)| is_opening(one));
        opening.next().map(|(id, _)| *id)
    }

    /// Whether there is one connection, a good or an opening one, and room for another.
    fn may_have_second(&self, now: Instant) -> bool {
        let is_well = |one: &Member<C>| one.connection.as_ref().is_none_or(C::is_good);
        let mut alive = self.members.values().filter(|one| !one.is_retired(now));
        self.is_alone(now) && alive.next().is_some_and(is_well)
    }

    /// Whether there is one connection, whatever its state, and room for another.
    fn is_alone(&self, now: Instant) -> bool {
        self.sharing.second > Second::Never
            && self.alone_until.is_none_or(|until| now >= until)
            && self
                .members
                .values()
                .filter(|one| !one.is_retired(now))
                .count()
                == 1
    }

    /// Whether a handshake now leaves one for a network that falls silent.
    fn has_reserve(&self, now: Instant) -> bool {
        self.last_handshake
            .is_none_or(|at| now >= at + AFTER_HANDSHAKE)
    }

    fn open_second(&mut self, env: &mut Env<'_>, links: &mut C::Lines) -> LinkId {
        let id = self.open(env, links);
        if let Some(member) = self.members.get_mut(&id) {
            member.is_second = true;
        }
        id
    }

    /// Opens the second connection for the next requests if the window holds uploads back on the
    /// only one. What runs stays where it is.
    pub(super) fn relieve(&mut self, env: &mut Env<'_>, links: &mut C::Lines) {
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
        let is_awaited = self.awaited_until.is_some_and(|until| env.now < until);
        if (is_new || is_awaited) && self.may_have_second(env.now) {
            self.awaited_until = None;
            if self.has_reserve(env.now) {
                // After waking up there may be no opening yet that could pay for it.
                self.is_renewing = is_awaited;
                self.open_second(env, links);
                self.is_renewing = false;
            }
        }
    }

    /// Where a handshake or an answer failed to come, one more handshake may do harm.
    fn watch_for_trouble(&mut self, now: Instant) {
        for member in self.members.values_mut() {
            let connection = member.connection.as_ref();
            // Closed by the server while nobody used it, or left behind on another network.
            let is_harmless = connection.is_some_and(|one| member.users == 0 || one.is_suspect());
            let pause = match &member.failed {
                Some(error) if error.reason == Reason::BudgetSpent => AFTER_BUDGET,
                Some(_) if !is_harmless => AFTER_TROUBLE,
                None if connection.is_some_and(C::is_silent) => AFTER_TROUBLE,
                _ => continue,
            };
            let since = match &member.failed {
                Some(_) => *member.failed_at.get_or_insert(now),
                None => now,
            };
            self.alone_until = self.alone_until.max(Some(since + pause));
        }
    }

    /// Until then those who wait for a connection begun at `begun` leave alone what opened since.
    /// They never go to one that was open before: it may be the reason why another was begun.
    fn head_start_ends(&self, begun: Instant) -> Option<Instant> {
        let good = self
            .members
            .values()
            .filter(|one| one.failed.is_none() && one.connection.as_ref().is_some_and(C::is_good));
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
            member.accepts(now) && member.connection.as_ref().is_some_and(C::is_good)
        });
        if let Some((id, member)) =
            good.min_by_key(|(_, member)| (member.is_clogged(), member.busy()))
        {
            member.users += 1;
            member.reuses -= 1;
            *place = Some(*id);
        }
        place.is_some()
    }

    /// Takes a place on a silent connection that no request has tried since. The next one shows whether it
    /// is alive, and that costs no other connection.
    fn join_quiet(&mut self, now: Instant, place: &mut Option<LinkId>) -> bool {
        let quiet = self.members.iter_mut().filter(|(_, member)| {
            let connection = member.connection.as_ref();
            member.accepts(now) && connection.is_some_and(|one| one.look() == Health::Quiet)
        });
        if let Some((id, member)) = quiet.min_by_key(|(_, member)| member.busy()) {
            member.users += 1;
            member.reuses -= 1;
            *place = Some(*id);
        }
        place.is_some()
    }

    /// Takes a place on an open connection, also on one that has yet to answer, and if there is no
    /// better one and `may_be_dead`, on one that [`Carrier::is_unsure`]. One in use that
    /// [`Carrier::is_forgotten`] is left out: whoever comes has an error already, and there it would only
    /// come later.
    fn join_open(&mut self, now: Instant, place: &mut Option<LinkId>, may_be_dead: bool) -> bool {
        // The first request there has asked for all: whoever comes next finds one that waits for its
        // answer, not one that is unsure.
        let open = self.members.iter_mut().filter(|(_, one)| {
            one.connection.is_some()
                && one.takes_blindly(now)
                && (!one.is_forgotten() || may_be_dead && one.is_unsure())
        });
        let best = open.min_by_key(|(_, one)| (one.is_unsure(), one.is_clogged(), one.busy()));
        if let Some((id, member)) = best {
            member.is_last_resort = member.is_unsure();
            member.users += 1;
            member.reuses -= 1;
            *place = Some(*id);
        }
        place.is_some()
    }

    fn open(&mut self, env: &mut Env<'_>, links: &mut C::Lines) -> LinkId {
        let now = env.now;
        let is_replacement = self.late().next().is_some();
        // Tries after silence are at the expense of the openings, whose budgets end them.
        let id = if self.is_renewing && self.tries == 0 {
            links.renew()
        } else {
            links.open()
        };
        self.last_handshake = Some(now);
        let seconds = self.sharing.seconds.roll(env);
        let max_users = self.sharing.concurrency.limit(env);
        let reuses = self.sharing.reuses.limit(env);
        let requests = self.sharing.requests.limit(env);
        // A smaller number of our own stands above finding out.
        let bounds = self.servers_limit.for_next(now);
        let bounds = bounds.filter(|one| one.probe.is_none() || one.share <= requests);
        let bounds = bounds.or_else(|| self.servers_limit.bounds());
        let is_bounded = bounds.is_some_and(|bounds| bounds.share <= requests);
        let requests = bounds.map_or(requests, |bounds| requests.min(bounds.share));
        self.members.insert(
            id,
            Member {
                connection: None,
                failed: None,
                failed_at: None,
                is_outdated: false,
                is_replacement,
                is_second: false,
                is_last_resort: false,
                is_stirred: true,
                begun: now,
                opened: None,
                users: 0,
                resting: 0,
                max_users,
                reuses,
                excess: 0,
                requests,
                share: requests,
                beyond: 0,
                spare: bounds.map_or(SERVERS_SHARE, |bounds| bounds.spare),
                is_bounded,
                probe: bounds.and_then(|bounds| bounds.probe),
                took_at_most: None,
                last_post: None,
                line: VecDeque::new(),
                until: (seconds > 0).then(|| now + Duration::from_secs(u64::from(seconds))),
                idle_since: now,
            },
        );
        id
    }

    /// Whether the one who has this place is finished with it, though it cannot leave yet.
    pub(crate) fn rest(&mut self, id: LinkId, is_resting: bool) {
        if let Some(member) = self.members.get_mut(&id) {
            member.resting = if is_resting {
                member.resting + 1
            } else {
                member.resting.saturating_sub(1)
            };
        }
    }

    /// Gives the place back.
    pub(crate) fn leave(&mut self, now: Instant, place: &mut Option<LinkId>) {
        if let Some(id) = place.take()
            && let Some(member) = self.members.get_mut(&id)
        {
            member.users -= 1;
            member.idle_since = now;
            // One less waits for what it does not take.
            if member.connection.is_none() {
                member.excess = member.excess.saturating_sub(1);
            }
        }
    }

    /// Whether a request still gets through, although the connection has carried its share.
    pub(crate) fn has_room(&self, id: LinkId) -> bool {
        self.members.get(&id).is_some_and(Member::has_place)
    }

    /// The same for one that has carried its share, as long as a usual server still takes more.
    pub(crate) fn has_spare(&self, id: LinkId) -> bool {
        self.members.get(&id).is_some_and(Member::has_spare)
    }

    /// Whether an upload goes on there though the next connection is open: the server has shown how many requests it
    /// takes, and these are left. Not beyond the time that the link gives a connection.
    pub(crate) fn has_rest(&self, now: Instant, id: LinkId) -> bool {
        self.members.get(&id).is_some_and(|one| {
            one.is_bounded && one.has_spare() && !one.is_doubtful() && !one.is_past(now)
        })
    }

    /// Whether a `POST` that can go out again shall go there, to find out if the server takes more by now.
    pub(crate) fn probes(&self, now: Instant, id: LinkId) -> bool {
        self.members.get(&id).is_some_and(|member| {
            let is_worn_out = member.requests == 0 && !member.is_past(now);
            let until = member.probe.filter(|_| is_worn_out).unwrap_or(0);
            member.has_place() && !member.is_doubtful() && member.carried() < until
        })
    }

    /// Whether the last `POST` there has its answer and it is the turn of `stream`, so that its next
    /// one goes alone: a server that takes no more has said so by then. Who asks stands in line until
    /// its `POST` is sent.
    pub(crate) fn may_follow(&mut self, id: LinkId, stream: StreamId) -> bool {
        let Some(member) = self.members.get_mut(&id).filter(|one| one.has_place()) else {
            return false;
        };
        if !member.line.contains(&stream) {
            member.line.push_back(stream);
        }
        let last = member.last_post;
        let is_free = member
            .connection
            .as_mut()
            .is_some_and(|connection| last.is_none_or(|post| connection.reply(post).is_none()));
        is_free && member.line.front() == Some(&stream)
    }

    pub(crate) fn note_post(&mut self, id: LinkId, post: u64, stream: StreamId) {
        self.leave_line(stream);
        if let Some(member) = self.members.get_mut(&id) {
            member.last_post = Some(post);
        }
    }

    /// Whether an upload waits for its turn, see [`Pool::may_follow`].
    pub(crate) fn has_line(&self) -> bool {
        self.members.values().any(|member| !member.line.is_empty())
    }

    /// The upload does not wait for its turn any more.
    pub(crate) fn leave_line(&mut self, stream: StreamId) {
        for member in self.members.values_mut() {
            member.line.retain(|one| *one != stream);
        }
    }

    pub(super) fn forget_refusal(&mut self, stream: StreamId) {
        self.refusals.remove(&stream);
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

    /// The connection and its wire.
    pub(crate) fn get<'a>(
        &'a mut self,
        links: &'a mut C::Lines,
        id: LinkId,
    ) -> Option<(&'a mut C, &'a mut Wire<C>)> {
        let member = self.members.get_mut(&id)?;
        member.is_stirred = true;
        Some((member.connection.as_mut()?, links.wire(id)?))
    }

    /// No connection takes another request now, not even one that is still opening.
    pub(super) fn is_full(&self, now: Instant) -> bool {
        !self.members.values().any(|one| one.accepts(now))
    }

    /// Whether the connection failed to open. Who waits for it looks for another one in its next turn.
    pub(super) fn has_not_opened(&self, id: LinkId) -> bool {
        let member = self.members.get(&id);
        member.is_some_and(|one| one.connection.is_none() && one.failed.is_some())
    }

    /// Whether it takes another request as soon as one of those it has is over.
    pub(super) fn is_only_full(&self, now: Instant, id: LinkId) -> bool {
        self.members.get(&id).is_some_and(|one| {
            let connection = one.connection.as_ref();
            !one.is_retired(now)
                && one.users <= one.max_users
                && connection.is_some_and(C::has_place_after_one)
        })
    }

    /// See [`Carrier::line`].
    pub(super) fn line(links: &mut C::Lines, id: LinkId) -> (u64, usize) {
        links.wire(id).map_or((0, 0), |wire| C::line(wire))
    }

    /// Counts a request.
    pub(crate) fn count(&mut self, id: LinkId) {
        if let Some(member) = self.members.get_mut(&id) {
            if member.requests == 0 {
                member.beyond = member.beyond.saturating_add(1);
            }
            member.requests = member.requests.saturating_sub(1);
        }
    }

    /// See [`Carrier::is_refused`]. Holds after the connection broke, too.
    pub(crate) fn is_refused(&self, id: LinkId, request: u64) -> bool {
        let connection = self
            .members
            .get(&id)
            .and_then(|one| one.connection.as_ref());
        connection.is_some_and(|connection| connection.is_refused(request))
    }

    /// See [`Carrier::unread`].
    pub(crate) fn unread(&self, id: LinkId, request: u64) -> usize {
        let connection = self
            .members
            .get(&id)
            .and_then(|one| one.connection.as_ref());
        connection.map_or(0, |connection| connection.unread(request))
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
    pub(super) fn settle(&mut self, now: Instant, links: &mut C::Lines) {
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
        let mut first_wake: Option<Instant> = None;
        self.members.retain(|id, member| {
            // Kept, one left behind would look like one that owes an answer, and the others would be waited for
            // longer.
            let is_left_behind = member.connection.as_ref().is_some_and(C::is_left_behind);
            let is_useful = !member.is_retired(now) && !is_left_behind;
            let is_needed = member.users > 0 || (is_useful && now < member.ends_at());
            if !is_needed {
                links.close(*id, member.connection.as_ref().map_or(0, C::close_code));
            } else if std::mem::take(&mut member.is_stirred)
                && member.failed.is_none()
                && let (Some(connection), Some(wire)) = (&mut member.connection, links.wire(*id))
            {
                connection.credit(wire);
            }
            if is_needed {
                first_wake = first_wake.into_iter().chain(member.wake_at()).min();
            }
            is_needed
        });
        self.first_wake = Some(first_wake);
    }

    pub(super) fn wake_at(&self) -> Option<Instant> {
        let members = || self.members.values().filter_map(Member::wake_at).min();
        let first = self.first_wake.unwrap_or_else(members);
        debug_assert_eq!(first, members(), "changed since it was settled");
        let members = first.into_iter();
        members.chain(self.head_start).chain(self.try_at).min()
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::{Links, SeededRandom};

    use super::super::connection::Connection;
    use super::*;

    fn env(now: Instant, random: &mut SeededRandom) -> Env<'_> {
        Env {
            now,
            unix_time: Duration::ZERO,
            random,
        }
    }

    /// A connection that broke stays as long as somebody reads what came over it. The pause before a
    /// second one begins with the failure, not with every look at it.
    #[test]
    fn a_failure_that_is_still_read_does_not_prolong_the_pause() {
        let sharing = Sharing {
            second: Second::Limited,
            ..Sharing::default()
        };
        let mut pool: Pool<Connection> = Pool::new(sharing);
        let mut links = Links::default();
        let mut random = SeededRandom(1);
        let start = Instant::now();
        let begun = &mut env(start, &mut random);
        let mut place = None;
        assert_eq!(
            pool.ready(begun, &mut links, StreamId(0), &mut place),
            Ok(None)
        );
        let broken = place.unwrap();
        links.get_mut(broken).unwrap().state = LinkState::Open { alpn: None };
        pool.receive(begun, &mut links);
        let found = pool.ready(begun, &mut links, StreamId(0), &mut place);
        assert_eq!(found, Ok(Some(broken)));

        let error = DialError::new(Stage::Transport, Reason::Closed, "gone");
        links.get_mut(broken).unwrap().state = LinkState::Failed(error);
        let later = &mut env(start + Duration::from_secs(1), &mut random);
        pool.receive(later, &mut links);
        // Another one is there, and there would be room for a second.
        let mut other = None;
        assert_eq!(
            pool.ready(later, &mut links, StreamId(0), &mut other),
            Ok(None)
        );
        for (seconds, is_alone) in [(200, false), (400, false), (600, false), (601, true)] {
            let now = start + Duration::from_secs(seconds);
            pool.receive(&mut env(now, &mut random), &mut links);
            assert_eq!(pool.is_alone(now), is_alone, "{seconds} s");
        }
    }

    /// Its two `PING`s are used up, and it was silent for half a minute. A request goes there only when
    /// the server refuses another connection.
    #[test]
    fn a_connection_that_may_not_ask_is_the_last_choice() {
        let mut pool: Pool<Connection> = Pool::new(Sharing::default());
        let mut links = Links::default();
        let mut random = SeededRandom(1);
        let start = Instant::now();
        let begun = &mut env(start, &mut random);
        let mut place = None;
        assert_eq!(
            pool.ready(begun, &mut links, StreamId(0), &mut place),
            Ok(None)
        );
        let old = place.unwrap();
        links.get_mut(old).unwrap().state = LinkState::Open { alpn: None };
        pool.receive(begun, &mut links);
        assert_eq!(
            pool.ready(begun, &mut links, StreamId(0), &mut place),
            Ok(Some(old))
        );
        links
            .get_mut(old)
            .unwrap()
            .pipes
            .down
            .push_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        pool.receive(begun, &mut links);
        // Two requests ask and are given up before they are sent.
        for second in [2, 4] {
            let now = &mut env(start + Duration::from_secs(second), &mut random);
            pool.receive(now, &mut links);
            assert_eq!(
                pool.ready(now, &mut links, StreamId(0), &mut place),
                Ok(None)
            );
            let pipes = &mut links.get_mut(old).unwrap().pipes;
            let sent = std::iter::from_fn(|| pipes.up.pop());
            let ping = sent.filter(|frame| frame[3] == 6).last().unwrap();
            pipes.down.push_slice(&[0, 0, 8, 6, 1, 0, 0, 0, 0]);
            pipes.down.push_slice(&ping[9..]);
            pool.receive(now, &mut links);
            assert_eq!(
                pool.ready(now, &mut links, StreamId(0), &mut place),
                Ok(Some(old))
            );
        }
        let later = &mut env(start + Duration::from_secs(40), &mut random);
        pool.receive(later, &mut links);
        assert_eq!(
            pool.ready(later, &mut links, StreamId(0), &mut place),
            Ok(None)
        );
        let new = place.unwrap();
        assert_ne!(new, old);
        let mut other = None;
        assert_eq!(
            pool.ready(later, &mut links, StreamId(1), &mut other),
            Ok(None)
        );
        assert_eq!(other, Some(new));
        let error = DialError::new(Stage::Connect, Reason::Refused, "no more");
        links.get_mut(new).unwrap().state = LinkState::Failed(error);
        pool.receive(later, &mut links);
        assert_eq!(
            pool.ready(later, &mut links, StreamId(0), &mut place),
            Ok(Some(old))
        );
        // All who waited get there, also after the first has sent its request.
        let connection = pool.members.get_mut(&old).unwrap().connection.as_mut();
        let wire = &mut links.get_mut(old).unwrap().pipes;
        connection
            .unwrap()
            .request(&[(":method".into(), "GET".into())], true, wire);
        let found = pool.ready(later, &mut links, StreamId(1), &mut other);
        assert!(found.is_ok(), "{found:?}");
        assert_eq!(other, Some(old));
    }

    /// The spare connection was forgotten on the way, and the reset comes in answer to the question
    /// before its first request.
    #[test]
    fn a_dead_spare_connection_costs_a_request_nothing() {
        let mut pool: Pool<Connection> = Pool::new(Sharing::default());
        let mut links = Links::default();
        let mut random = SeededRandom(1);
        let start = Instant::now();
        let begun = &mut env(start, &mut random);
        let mut place = None;
        assert_eq!(
            pool.ready(begun, &mut links, StreamId(0), &mut place),
            Ok(None)
        );
        let first = place.unwrap();
        let spare = pool.open(begun, &mut links);
        for link in [first, spare] {
            let entry = links.get_mut(link).unwrap();
            entry.state = LinkState::Open { alpn: None };
            entry.pipes.down.push_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        }
        pool.receive(begun, &mut links);
        assert_eq!(
            pool.ready(begun, &mut links, StreamId(0), &mut place),
            Ok(Some(first))
        );
        let connection = pool.members.get_mut(&first).unwrap().connection.as_mut();
        let wire = &mut links.get_mut(first).unwrap().pipes;
        connection
            .unwrap()
            .request(&[(":method".into(), "GET".into())], true, wire);
        // It lives: its question is answered. The spare one is asked by nobody.
        let sent = std::iter::from_fn(|| wire.up.pop());
        let ping = sent.filter(|frame| frame[3] == 6).last().unwrap();
        wire.down.push_slice(&[0, 0, 8, 6, 1, 0, 0, 0, 0]);
        wire.down.push_slice(&ping[9..]);
        pool.receive(begun, &mut links);

        let later = &mut env(start + Duration::from_secs(30), &mut random);
        pool.receive(later, &mut links);
        let mut other = None;
        assert_eq!(
            pool.ready(later, &mut links, StreamId(1), &mut other),
            Ok(None)
        );
        assert_eq!(other, Some(spare));
        let error = DialError::new(Stage::Transport, Reason::Closed, "reset");
        links.get_mut(spare).unwrap().state = LinkState::Failed(error);
        pool.receive(later, &mut links);
        let found = pool.ready(later, &mut links, StreamId(1), &mut other);
        assert!(found.is_ok(), "{found:?}");
        assert_eq!(other, Some(first));
    }

    /// A new connection dies before its first request. The old one is in use and may not be asked, and
    /// nothing was heard there for half a minute: the request does not go there to fail later. After a
    /// shorter silence it does.
    #[test]
    fn a_dead_new_connection_sends_nobody_to_one_that_is_probably_dead() {
        for silence in [0, 5, 29, 31] {
            let mut pool: Pool<Connection> = Pool::new(Sharing::default());
            let mut links = Links::default();
            let mut random = SeededRandom(1);
            let start = Instant::now();
            let begun = &mut env(start, &mut random);
            let mut place = None;
            let found = pool.ready(begun, &mut links, StreamId(0), &mut place);
            assert_eq!(found, Ok(None));
            let old = place.unwrap();
            let entry = links.get_mut(old).unwrap();
            entry.state = LinkState::Open { alpn: None };
            entry.pipes.down.push_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
            pool.receive(begun, &mut links);
            let found = pool.ready(begun, &mut links, StreamId(0), &mut place);
            assert_eq!(found, Ok(Some(old)));
            let connection = pool.members.get_mut(&old).unwrap().connection.as_mut();
            let wire = &mut links.get_mut(old).unwrap().pipes;
            connection
                .unwrap()
                .request(&[(":method".into(), "GET".into())], true, wire);
            // The question beside that request, and the one of another that is given up.
            let mut other = None;
            for second in [0, 2] {
                let now = &mut env(start + Duration::from_secs(second), &mut random);
                pool.receive(now, &mut links);
                if second > 0 {
                    let found = pool.ready(now, &mut links, StreamId(1), &mut other);
                    assert_eq!(found, Ok(None));
                }
                let pipes = &mut links.get_mut(old).unwrap().pipes;
                let sent = std::iter::from_fn(|| pipes.up.pop());
                let ping = sent.filter(|frame| frame[3] == 6).last().unwrap();
                pipes.down.push_slice(&[0, 0, 8, 6, 1, 0, 0, 0, 0]);
                pipes.down.push_slice(&ping[9..]);
                pool.receive(now, &mut links);
            }
            pool.leave(start + Duration::from_secs(2), &mut other);

            let later = &mut env(start + Duration::from_secs(2 + silence), &mut random);
            pool.receive(later, &mut links);
            let new = pool.open(later, &mut links);
            let entry = links.get_mut(new).unwrap();
            entry.state = LinkState::Open { alpn: None };
            entry.pipes.down.push_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
            pool.receive(later, &mut links);
            let found = pool.ready(later, &mut links, StreamId(1), &mut other);
            assert_eq!(found, Ok(Some(new)));
            let error = DialError::new(Stage::Transport, Reason::Closed, "reset");
            links.get_mut(new).unwrap().state = LinkState::Failed(error.clone());
            pool.receive(later, &mut links);
            let found = pool.ready(later, &mut links, StreamId(1), &mut other);
            let expected = if silence < 30 {
                Ok(Some(old))
            } else {
                Err(error)
            };
            assert_eq!(found, expected, "{silence} s");
        }
    }

    /// Two connections: nothing was heard on the first since `start`, and it is asked 2 s later. The second is
    /// opened instead of it after 400 ms more, and answers. With `is_used` the first request stays on the first.
    fn one_silent(
        start: Instant,
        is_used: bool,
    ) -> (Pool<Connection>, Links, SeededRandom, [LinkId; 2]) {
        let mut pool: Pool<Connection> = Pool::new(Sharing::default());
        let mut links = Links::default();
        let mut random = SeededRandom(1);
        let greet = |links: &mut Links, id| {
            let entry = links.get_mut(id).unwrap();
            entry.state = LinkState::Open { alpn: None };
            entry.pipes.down.push_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        };
        let begun = &mut env(start, &mut random);
        let mut place = None;
        let found = pool.ready(begun, &mut links, StreamId(0), &mut place);
        assert_eq!(found, Ok(None));
        let first = place.unwrap();
        greet(&mut links, first);
        pool.receive(begun, &mut links);
        let found = pool.ready(begun, &mut links, StreamId(0), &mut place);
        assert_eq!(found, Ok(Some(first)));
        let mut other = None;
        for after in [2_000, 2_400] {
            let now = &mut env(start + Duration::from_millis(after), &mut random);
            pool.receive(now, &mut links);
            let found = pool.ready(now, &mut links, StreamId(1), &mut other);
            assert_eq!(found, Ok(None), "{after} ms");
        }
        let second = *pool.members.keys().find(|id| **id != first).unwrap();
        greet(&mut links, second);
        let now = &mut env(start + Duration::from_millis(2_400), &mut random);
        pool.receive(now, &mut links);
        let found = pool.ready(now, &mut links, StreamId(1), &mut other);
        assert_eq!(found, Ok(Some(second)));
        if !is_used {
            pool.leave(now.now, &mut place);
        }
        (pool, links, random, [first, second])
    }

    /// The connection opened instead of a silent one has the longest patience only as long as that one may be
    /// slow, or somebody waits there.
    #[test]
    fn a_dead_connection_nobody_uses_gives_no_patience() {
        for is_used in [false, true] {
            let start = Instant::now();
            let (mut pool, mut links, mut random, [_, second]) = one_silent(start, is_used);
            for (after, has_patience) in [(6_400, true), (6_600, is_used)] {
                let now = &mut env(start + Duration::from_millis(after), &mut random);
                pool.receive(now, &mut links);
                let member = &pool.members[&second];
                assert_eq!(member.is_replacement, has_patience, "{is_used}, {after} ms");
            }
        }
    }

    /// The second falls silent, too. A third is opened as soon as the answer is late, unless the first may
    /// still be slow or somebody waits there. Who has asked before that gets a turn when it may not be slow any
    /// more, and from then on the second has only the usual second to answer.
    #[test]
    fn a_dead_connection_nobody_uses_is_no_reason_to_wait() {
        for (is_used, asked, connections) in
            [(false, 6_600, 3), (true, 6_600, 2), (false, 6_000, 2)]
        {
            let start = Instant::now();
            let (mut pool, mut links, mut random, _) = one_silent(start, is_used);
            let mut place = None;
            for after in [asked, asked + 400] {
                let now = &mut env(start + Duration::from_millis(after), &mut random);
                pool.receive(now, &mut links);
                let found = pool.ready(now, &mut links, StreamId(2), &mut place);
                assert_eq!(found, Ok(None), "{is_used}, {after} ms");
            }
            assert_eq!(pool.members.len(), connections, "{is_used}, {asked} ms");
            if !is_used && connections == 2 {
                let at = pool.wake_at().unwrap();
                assert_eq!(at, start + Duration::from_millis(6_500));
                let now = &mut env(at, &mut random);
                pool.receive(now, &mut links);
                let found = pool.ready(now, &mut links, StreamId(2), &mut place);
                assert_eq!((found, pool.members.len()), (Ok(None), 2));
                let at = pool.wake_at().unwrap();
                assert_eq!(at, start + Duration::from_millis(asked + 1_000));
                let now = &mut env(at, &mut random);
                pool.receive(now, &mut links);
                let found = pool.ready(now, &mut links, StreamId(2), &mut place);
                assert_eq!((found, pool.members.len()), (Ok(None), 3));
            }
        }
    }

    /// The second connection that waking up brings back costs no opening anything. It comes when the
    /// server answers soon, or not at all.
    #[test]
    fn waking_up_brings_the_second_connection_at_once_or_not_at_all() {
        for is_late in [false, true] {
            let mut pool: Pool<Connection> = Pool::new(Sharing {
                second: Second::Limited,
                ..Sharing::default()
            });
            let mut links = Links::default();
            let mut random = SeededRandom(1);
            let start = Instant::now();
            let begun = &mut env(start, &mut random);
            let mut place = None;
            assert_eq!(
                pool.ready(begun, &mut links, StreamId(0), &mut place),
                Ok(None)
            );
            let first = place.unwrap();
            let entry = links.get_mut(first).unwrap();
            entry.state = LinkState::Open { alpn: None };
            entry.pipes.down.push_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
            pool.receive(begun, &mut links);
            pool.is_limited = true;

            let woken = start + Duration::from_secs(70);
            pool.revive(woken);
            let now = &mut env(woken, &mut random);
            pool.receive(now, &mut links);
            pool.relieve(now, &mut links);
            assert_eq!(pool.members.len(), 1, "nobody knows yet if it lives");
            let pipes = &mut links.get_mut(first).unwrap().pipes;
            let sent = std::iter::from_fn(|| pipes.up.pop());
            let ping = sent.filter(|frame| frame[3] == 6).last().unwrap();
            let mut answered = woken + Duration::from_millis(100);
            if is_late {
                answered = woken + Duration::from_secs(5);
                let now = &mut env(answered - Duration::from_secs(1), &mut random);
                pool.receive(now, &mut links);
                pool.relieve(now, &mut links);
                assert!(pool.alone_until.is_some(), "it is silent");
            }
            let pipes = &mut links.get_mut(first).unwrap().pipes;
            pipes.down.push_slice(&[0, 0, 8, 6, 1, 0, 0, 0, 0]);
            pipes.down.push_slice(&ping[9..]);
            let now = &mut env(answered, &mut random);
            pool.receive(now, &mut links);
            pool.relieve(now, &mut links);
            if is_late {
                assert_eq!(pool.members.len(), 1);
                // Ten minutes later nothing forbids another one, and nobody needs it.
                let later = answered + AFTER_TROUBLE + Duration::from_secs(1);
                let pipes = &mut links.get_mut(first).unwrap().pipes;
                pipes.down.push_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
                let now = &mut env(later, &mut random);
                pool.receive(now, &mut links);
                assert!(pool.may_have_second(later));
                pool.relieve(now, &mut links);
                assert_eq!(pool.members.len(), 1, "one for nobody");
            } else {
                let second = *pool.members.keys().find(|id| **id != first).unwrap();
                assert!(links.get_mut(second).unwrap().is_renewal);
            }
        }
    }

    /// What uploads needed on the former network says nothing about this one, though the connection
    /// lived through the change.
    #[test]
    fn a_change_of_network_ends_the_wait_for_the_second_connection() {
        let mut pool: Pool<Connection> = Pool::new(Sharing {
            second: Second::Limited,
            ..Sharing::default()
        });
        let mut links = Links::default();
        let mut random = SeededRandom(1);
        let start = Instant::now();
        let begun = &mut env(start, &mut random);
        let mut place = None;
        assert_eq!(
            pool.ready(begun, &mut links, StreamId(0), &mut place),
            Ok(None)
        );
        let first = place.unwrap();
        let entry = links.get_mut(first).unwrap();
        entry.state = LinkState::Open { alpn: None };
        entry.pipes.down.push_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        pool.receive(begun, &mut links);
        pool.is_limited = true;

        let woken = start + Duration::from_secs(70);
        pool.revive(woken);
        pool.network_changed(woken);
        pool.receive(&mut env(woken, &mut random), &mut links);
        let pipes = &mut links.get_mut(first).unwrap().pipes;
        let sent = std::iter::from_fn(|| pipes.up.pop());
        let ping = sent.filter(|frame| frame[3] == 6).last().unwrap();
        pipes.down.push_slice(&[0, 0, 8, 6, 1, 0, 0, 0, 0]);
        pipes.down.push_slice(&ping[9..]);
        let answered = woken + Duration::from_millis(100);
        let now = &mut env(answered, &mut random);
        pool.receive(now, &mut links);
        assert!(pool.may_have_second(answered) && pool.has_reserve(answered));
        pool.relieve(now, &mut links);
        assert_eq!(pool.members.len(), 1, "one for another network");
    }

    /// A pool whose servers are played by hand. Times are in milliseconds.
    struct Bench {
        pool: Pool<Connection>,
        links: Links,
        random: SeededRandom,
        start: Instant,
    }

    impl Bench {
        fn new(sharing: Sharing) -> Self {
            Self {
                pool: Pool::new(sharing),
                links: Links::default(),
                random: SeededRandom(1),
                start: Instant::now(),
            }
        }

        fn receive(&mut self, at: u64) {
            let now = self.start + Duration::from_millis(at);
            let env = &mut env(now, &mut self.random);
            self.pool.receive(env, &mut self.links);
        }

        fn ready(
            &mut self,
            at: u64,
            stream: StreamId,
            place: &mut Option<LinkId>,
        ) -> Result<Option<LinkId>, DialError> {
            let now = self.start + Duration::from_millis(at);
            let env = &mut env(now, &mut self.random);
            self.pool.ready(env, &mut self.links, stream, place)
        }

        /// A connection that is still opening.
        fn begin(&mut self, at: u64) -> LinkId {
            let now = self.start + Duration::from_millis(at);
            let env = &mut env(now, &mut self.random);
            self.pool.open(env, &mut self.links)
        }

        /// One whose server has greeted us.
        fn open(&mut self, at: u64) -> LinkId {
            let id = self.begin(at);
            let entry = self.links.get_mut(id).unwrap();
            entry.state = LinkState::Open { alpn: None };
            entry.pipes.down.push_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
            self.receive(at);
            id
        }

        fn fail(&mut self, at: u64, id: LinkId, error: &DialError) {
            self.links.get_mut(id).unwrap().state = LinkState::Failed(error.clone());
            self.receive(at);
        }

        /// Somebody has a place there.
        fn place(&mut self, id: LinkId) -> Option<LinkId> {
            self.pool.members.get_mut(&id).unwrap().users += 1;
            Some(id)
        }

        /// A request goes out there, and a `PING` with it.
        fn request(&mut self, id: LinkId) {
            let (connection, wire) = self.pool.get(&mut self.links, id).unwrap();
            connection.request(&[(":method".into(), "GET".into())], true, wire);
        }

        /// The server answers the last `PING`.
        fn answer(&mut self, at: u64, id: LinkId) {
            let pipes = &mut self.links.get_mut(id).unwrap().pipes;
            let sent = std::iter::from_fn(|| pipes.up.pop());
            let ping = sent.filter(|frame| frame[3] == 6).last().unwrap();
            pipes.down.push_slice(&[0, 0, 8, 6, 1, 0, 0, 0, 0]);
            pipes.down.push_slice(&ping[9..]);
            self.receive(at);
        }

        /// Somebody asks there and has the answer at once, and no request follows.
        fn ask(&mut self, at: u64, id: LinkId) {
            self.receive(at);
            let (connection, wire) = self.pool.get(&mut self.links, id).unwrap();
            assert_eq!(connection.check(wire), Health::Asked);
            self.answer(at, id);
        }
    }

    /// The application says that the network has changed while a stream is there. If the connection has answered since,
    /// it stays when the last stream ends. If not, it goes with it.
    #[test]
    fn a_connection_that_answers_on_the_new_network_stays() {
        for has_answered in [true, false] {
            let mut bench = Bench::new(Sharing {
                has_early_answers: true,
                ..Sharing::default()
            });
            let id = bench.open(0);
            let mut place = bench.place(id);
            bench.request(id);
            bench.answer(0, id);
            bench.pool.network_changed(bench.start);
            bench.receive(10);
            if has_answered {
                bench.answer(50, id);
            }
            let now = bench.start + Duration::from_millis(60);
            bench.pool.settle(now, &mut bench.links);
            let (connection, wire) = bench.pool.get(&mut bench.links, id).unwrap();
            assert_eq!(connection.is_suspect(), !has_answered);
            connection.forget(1, wire);
            bench.pool.leave(now, &mut place);
            bench.pool.settle(now, &mut bench.links);
            assert_eq!(bench.pool.members.contains_key(&id), has_answered);
        }
    }

    /// Whoever waits for a dead connection beside one in use goes there as soon as that has answered,
    /// and nobody opens a third.
    #[test]
    fn a_used_connection_is_asked_beside_another_with_its_last_question() {
        let mut bench = Bench::new(Sharing::default());
        let used = bench.open(0);
        bench.place(used);
        bench.request(used);
        bench.answer(0, used);
        let dead = bench.open(0);

        bench.receive(2_000);
        let mut place = None;
        assert_eq!(bench.ready(2_000, StreamId(1), &mut place), Ok(None));
        assert_eq!(place, Some(dead));
        bench.answer(2_050, used);
        bench.receive(2_400);
        let found = bench.ready(2_400, StreamId(1), &mut place);
        assert_eq!(found, Ok(Some(used)));
        assert_eq!(bench.pool.members.len(), 2);
    }

    /// A tunnel without traffic is silent between its keep-alives, and its two `PING`s are soon used up.
    /// That is no reason for another handshake.
    #[test]
    fn a_silent_connection_in_use_takes_the_next_request() {
        let mut bench = Bench::new(Sharing::default());
        let used = bench.open(0);
        bench.place(used);
        bench.request(used);
        bench.answer(0, used);
        bench.ask(2_000, used);

        bench.receive(40_000);
        let mut place = None;
        let found = bench.ready(40_000, StreamId(1), &mut place);
        assert_eq!(found, Ok(Some(used)));
        assert_eq!(bench.pool.members.len(), 1);
    }

    /// The last `PING` goes out after a long silence: until its answer is late, it is not a connection
    /// that may not ask.
    #[test]
    fn the_answer_to_the_last_question_is_awaited_by_all() {
        let mut bench = Bench::new(Sharing::default());
        let link = bench.open(0);
        bench.ask(2_000, link);

        bench.receive(40_000);
        let (mut first, mut second) = (None, None);
        assert_eq!(bench.ready(40_000, StreamId(0), &mut first), Ok(None));
        assert_eq!(bench.ready(40_000, StreamId(1), &mut second), Ok(None));
        assert_eq!((first, second), (Some(link), Some(link)));
        assert_eq!(bench.pool.members.len(), 1);
        bench.answer(40_050, link);
        for (stream, place) in [(0, &mut first), (1, &mut second)] {
            let found = bench.ready(40_050, StreamId(stream), place);
            assert_eq!(found, Ok(Some(link)));
        }
    }

    /// Nobody has answered the new connection, so the network may be away: the request does not go blindly
    /// to an old one that is probably dead too.
    #[test]
    fn a_network_that_does_not_answer_sends_nobody_to_a_forgotten_connection() {
        let mut bench = Bench::new(Sharing {
            tries: 0,
            ..Sharing::default()
        });
        let old = bench.open(0);
        bench.ask(2_000, old);
        bench.ask(4_000, old);

        bench.receive(40_000);
        let mut place = None;
        assert_eq!(bench.ready(40_000, StreamId(1), &mut place), Ok(None));
        let new = place.unwrap();
        assert_ne!(new, old);
        let error = DialError::new(Stage::Connect, Reason::Timeout, "nobody answers");
        bench.fail(41_000, new, &error);
        let found = bench.ready(41_000, StreamId(1), &mut place);
        assert_eq!(found, Err(error));
    }

    /// Its server has hung up before the first request. One that lives is better than one that opens,
    /// and that is better than an error.
    #[test]
    fn a_dead_new_connection_leaves_the_others() {
        for has_good in [true, false] {
            let mut bench = Bench::new(Sharing::default());
            let dead = bench.open(0);
            let mut place = None;
            let found = bench.ready(0, StreamId(1), &mut place);
            assert_eq!(found, Ok(Some(dead)));
            let good = has_good.then(|| bench.open(10));
            let opening = bench.begin(10);
            let error = DialError::new(Stage::Transport, Reason::Closed, "reset");
            bench.fail(20, dead, &error);
            assert_eq!(bench.ready(20, StreamId(1), &mut place), Ok(good));
            assert_eq!(place, Some(good.unwrap_or(opening)));
        }
    }

    /// The same when the only other one is unused and may not ask: the server has hung up on us just now,
    /// and nobody has heard the other for half a minute.
    #[test]
    fn a_dead_new_connection_sends_nobody_to_a_forgotten_one() {
        let mut bench = Bench::new(Sharing::default());
        let old = bench.open(0);
        bench.ask(2_000, old);
        bench.ask(4_000, old);

        let new = bench.open(40_000);
        let mut place = None;
        let found = bench.ready(40_000, StreamId(1), &mut place);
        assert_eq!(found, Ok(Some(new)));
        let error = DialError::new(Stage::Transport, Reason::Closed, "reset");
        bench.fail(40_010, new, &error);
        let found = bench.ready(40_010, StreamId(1), &mut place);
        assert_eq!(found, Err(error));
    }

    /// The server refuses a new connection. Of the old ones, one that can be asked goes before one that
    /// cannot, though more requests share it.
    #[test]
    fn a_refused_request_asks_before_it_goes_blindly() {
        let mut bench = Bench::new(Sharing::default());
        let used = bench.open(0);
        bench.place(used);
        bench.request(used);
        bench.answer(0, used);
        let forgotten = bench.open(0);
        bench.ask(2_000, forgotten);
        bench.ask(4_000, forgotten);

        let new = bench.begin(40_000);
        let mut place = bench.place(new);
        let error = DialError::new(Stage::Connect, Reason::Refused, "no more");
        bench.fail(40_000, new, &error);
        assert_eq!(bench.ready(40_000, StreamId(1), &mut place), Ok(None));
        assert_eq!(place, Some(used));
    }

    /// And one with room in its window goes before one that is full of unread answers.
    #[test]
    fn a_refused_request_leaves_unread_answers_alone() {
        let mut bench = Bench::new(Sharing::default());
        let clogged = bench.open(0);
        let (connection, _) = bench.pool.get(&mut bench.links, clogged).unwrap();
        connection.clog();
        let used = bench.open(0);
        bench.place(used);

        let new = bench.begin(2_000);
        let mut place = bench.place(new);
        let error = DialError::new(Stage::Connect, Reason::Refused, "no more");
        bench.fail(2_000, new, &error);
        assert_eq!(bench.ready(2_000, StreamId(1), &mut place), Ok(None));
        assert_eq!(place, Some(used));
    }

    #[test]
    fn silence_is_no_answer_over_tcp_and_over_udp() {
        let is_silence = |stage, reason| is_unanswered(&DialError::new(stage, reason, "a test"));
        assert!(is_silence(Stage::Connect, Reason::Timeout));
        assert!(is_silence(Stage::Connect, Reason::UdpBlocked));
        assert!(!is_silence(Stage::Security, Reason::Timeout));
        assert!(!is_silence(Stage::Connect, Reason::BudgetSpent));
    }
}
