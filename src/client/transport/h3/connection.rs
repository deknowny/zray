//! One HTTP/3 connection and whether it is still alive.
//!
//! The requests are `zray_http3`'s. Here is what a pool needs to choose between connections: the
//! rules are those of HTTP/2, only the question and the answer differ. QUIC repeats a lost
//! question itself, and any packet that comes after it is an answer.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use zray_http3::connection::{self as http3, RequestId};
use zray_machine::quic::{Liveness, QuicLinks, QuicMultiplexer, QuicStreams};
use zray_machine::{DialError, Env, LinkId, LinkState, Pipe, Reason, Stage, Streams};

use super::super::carrier::{Carrier, Health, Lines, Pulse, Reply};
use super::super::h2::Field;
use super::super::h2::pool::Sharing;
use super::super::h2::tunnels::Tunnels;

/// A connection silent for this long is asked whether it is alive before a new request.
const QUIET_AFTER: Duration = Duration::from_secs(1);
/// How long the answer to any question may take at least. Then the connection is dead, if the network
/// is known to work or has changed.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);
/// Silence after a question that makes the connection doubtful: three round trips, but not
/// less than the first, nor more than the second while a round trip is unknown or short.
const LEAST_PATIENCE: Duration = Duration::from_millis(300);
const PATIENCE: Duration = Duration::from_secs(1);
/// Whatever the round trip was measured to be: the process may have slept meanwhile.
const MOST_PATIENCE: Duration = Duration::from_secs(3);
/// For a connection opened instead of a silent one that is still in doubt.
const REPLACEMENT_PATIENCE: Duration = Duration::from_millis(4_500);
/// Without an answer for one and a half round trips, but not less than this, another connection
/// is opened to be there in case the answer never comes.
const LEAST_SPARE_DELAY: Duration = Duration::from_millis(50);
/// The shortest pause between two looks at a connection that owes an answer.
const LEAST_PAUSE: Duration = Duration::from_millis(10);
/// `H3_NO_ERROR` (RFC 9114, 8.1).
const NO_ERROR: u32 = 0x100;
/// QUIC gives up a connection after 30 s of silence, as our transport parameters say. One in use
/// speaks three times as often, so that two losses do not end it.
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// So nothing is gained by giving it up sooner while nobody hears anything: after a pause of 15 s
/// the server may be heard only 21 s after its last word, because QUIC repeats less and less
/// often. Requests that come meanwhile do not wait for it.
const SILENCE: Duration = Duration::from_secs(30);

/// A body full for this long is one that nobody reads, or not as fast as it comes.
const UNREAD_AFTER: Duration = Duration::from_secs(1);
/// So many of them may hold 12 MiB of the connection's window of 15. QUIC does not say how much it
/// really is.
const MANY_UNREAD: usize = 2;

/// Something the server has to answer.
#[derive(Debug)]
struct Question {
    sent: Instant,
    /// When the connection is given up unless the server is heard.
    deadline: Instant,
    /// New requests wait for the answer even if the connection spoke a moment ago.
    must_wait: bool,
    /// Another connection was opened because the answer is late.
    has_spare: bool,
}

/// The connection. QUIC itself is the driver's and given to every call.
pub(crate) struct Connection<Q: QuicStreams> {
    http: http3::Connection<Q::Stream>,
    is_fresh: bool,
    question: Option<Question>,
    asked_at: Option<Instant>,
    last_heard: Instant,
    /// The last [`Connection::receive`] found that something had come.
    has_news: bool,
    /// Nothing has come since the handshake.
    is_unheard: bool,
    round_trip: Option<Duration>,
    /// A request got no sign of life here. Until there is one, new requests go elsewhere.
    is_shunned: bool,
    /// The network under it changed: doubtful until it answers a new question.
    is_suspect: bool,
    is_replacement: bool,
    /// Ask at the next occasion.
    must_ask: bool,
    /// The time of the last [`Connection::receive`].
    now: Instant,
    keep_alive: Duration,
    /// Something was left unread for want of room, and there is room now.
    has_more: bool,
    /// Since when the bodies that are full have been so.
    full_since: BTreeMap<RequestId, Instant>,
}

impl<Q: QuicStreams + Liveness> Connection<Q> {
    fn note_full(&mut self) {
        let mut before = std::mem::take(&mut self.full_since);
        let since = |id| (id, before.remove(&id).unwrap_or(self.now));
        self.full_since = self.http.held().map(since).collect();
    }

    fn ask(&mut self, must_wait: bool, quic: &mut Q) {
        quic.check(self.now);
        self.asked_at = Some(self.now);
        let least = self.now + ANSWER_TIMEOUT;
        self.question = Some(Question {
            sent: self.now,
            // Moved to another network, a connection seldom comes back.
            deadline: if self.is_suspect {
                least
            } else {
                least.max(self.last_heard + SILENCE)
            },
            must_wait,
            has_spare: false,
        });
    }

    /// Asks behind something that needs a living connection, so that whoever comes next knows.
    /// Not every time.
    fn ask_along(&mut self, quic: &mut Q) {
        let is_soon = self
            .asked_at
            .is_some_and(|at| self.now.saturating_duration_since(at) < LEAST_PATIENCE);
        if self.question.is_none() && !is_soon {
            self.ask(false, quic);
        }
    }

    fn must_wait(&self) -> bool {
        self.question.as_ref().is_some_and(|one| one.must_wait)
    }

    fn after_sending(&mut self, has_moved: bool, quic: &mut Q) -> bool {
        if has_moved && self.is_quiet() {
            self.ask_along(quic);
        }
        has_moved
    }

    fn is_quiet(&self) -> bool {
        self.now.saturating_duration_since(self.last_heard) >= QUIET_AFTER
    }

    fn patience(&self) -> Duration {
        if self.is_replacement {
            return REPLACEMENT_PATIENCE;
        }
        self.round_trip.map_or(PATIENCE, |trip| {
            (trip * 3).clamp(LEAST_PATIENCE, (trip * 2).clamp(PATIENCE, MOST_PATIENCE))
        })
    }

    fn spare_at(&self) -> Option<Instant> {
        let delay = self.round_trip.map_or(LEAST_PATIENCE, |trip| {
            (trip * 3 / 2).max(LEAST_SPARE_DELAY).min(self.patience())
        });
        self.question.as_ref().map(|one| one.sent + delay)
    }

    fn doubt_at(&self) -> Option<Instant> {
        self.question.as_ref().map(|one| one.sent + self.patience())
    }

    fn keep_alive_at(&self) -> Option<Instant> {
        // An idle connection may die in peace: `check` finds out when it is needed.
        (!self.http.is_unused()).then(|| self.last_heard + self.keep_alive)
    }
}

impl<Q: QuicStreams + Liveness + Send + 'static> Carrier for Connection<Q> {
    const ALPN: &'static str = "h3";
    type Lines = QuicLinks<Q>;

    fn new(env: &mut Env<'_>, sharing: &Sharing, quic: &mut Q) -> Self {
        let now = env.now;
        let mut connection = Self {
            http: http3::Connection::like_chrome(env.bytes()),
            is_fresh: true,
            question: None,
            asked_at: None,
            last_heard: now,
            has_news: false,
            is_unheard: true,
            round_trip: quic.round_trip(),
            is_shunned: false,
            is_suspect: false,
            is_replacement: false,
            must_ask: false,
            now,
            keep_alive: sharing
                .keep_alive
                .map_or(KEEP_ALIVE, |period| period.min(KEEP_ALIVE)),
            has_more: false,
            full_since: BTreeMap::new(),
        };
        connection.ask(false, quic);
        connection
    }

    fn has_news(&self) -> bool {
        self.has_news
    }

    fn heard_elsewhere(&mut self) {
        if !self.is_doubtful() {
            return;
        }
        let (now, last_heard) = (self.now, self.last_heard);
        if let Some(question) = &mut self.question {
            // The network may have been away and be back: QUIC too repeats what was lost less and
            // less often. Later news only make this later, so the first count.
            let pause = now.saturating_duration_since(question.sent.max(last_heard));
            let end = (question.sent + ANSWER_TIMEOUT).max(now + pause);
            question.deadline = question.deadline.min(end);
        }
    }

    fn receive(&mut self, now: Instant, quic: &mut Q) -> Result<(), DialError> {
        self.now = now;
        self.has_more = false;
        self.round_trip = quic.round_trip();
        let heard_at = quic.heard_at().filter(|at| *at > self.last_heard);
        self.has_news = heard_at.is_some();
        if let Some(at) = heard_at {
            self.last_heard = at;
            self.is_unheard = false;
            self.is_shunned = false;
        }
        if self
            .question
            .as_ref()
            .is_some_and(|one| self.last_heard > one.sent)
        {
            self.question = None;
            // An answer to an older question says nothing about the new network.
            self.is_suspect &= self.must_ask;
        }
        self.http.advance(quic)?;
        self.note_full();
        // An old question may be overdue only because the process slept.
        if std::mem::take(&mut self.must_ask) {
            self.ask(true, quic);
        }
        match &self.question {
            Some(question) if now >= question.deadline => {
                let error = DialError::new(
                    Stage::Transport,
                    Reason::Timeout,
                    "the server says nothing over QUIC",
                );
                self.http.fail(error.clone());
                return Err(error);
            }
            None if self.keep_alive_at().is_some_and(|at| now >= at) => self.ask(false, quic),
            _ => {}
        }
        Ok(())
    }

    fn fail(&mut self, now: Instant, error: &DialError, quic: Option<&mut Q>) {
        self.now = now;
        if let Some(quic) = quic {
            // Its own complaint about a dead connection adds nothing.
            let _ = self.http.advance(quic);
        }
        self.http.fail(error.clone());
    }

    fn drain(&mut self, id: u64, quic: &mut Q) -> bool {
        self.http.drain(RequestId(id), quic)
    }

    fn credit(&mut self, _: &mut Q) {
        // QUIC gives the server new room itself, once we have read what waits there.
        self.has_more = self.http.has_room_again();
    }

    fn now(&self) -> Instant {
        self.now
    }

    fn close_code(&self) -> u32 {
        self.http.close_code()
    }

    fn request(&mut self, fields: &[Field], is_last: bool, quic: &mut Q) -> u64 {
        self.is_fresh = false;
        let id = self.http.request(fields, is_last, quic);
        self.ask_along(quic);
        id.0
    }

    fn send_from(&mut self, id: u64, from: &mut Pipe, quic: &mut Q) -> bool {
        let has_moved = self.http.send_from(RequestId(id), from, quic);
        self.after_sending(has_moved, quic)
    }

    fn send_data(&mut self, id: u64, from: &mut Pipe, quic: &mut Q) -> bool {
        let has_moved = self.http.send_data(RequestId(id), from, quic);
        self.after_sending(has_moved, quic)
    }

    fn is_sent(&self, id: u64) -> bool {
        self.http.is_sent(RequestId(id))
    }

    fn is_cut(&self, id: u64) -> bool {
        self.http.is_cut(RequestId(id))
    }

    fn has_unsent(&self, id: u64) -> bool {
        self.http.has_unsent(RequestId(id))
    }

    fn is_unconfirmed(&self, id: u64) -> bool {
        self.http.is_unconfirmed(RequestId(id))
    }

    fn reply(&mut self, id: u64) -> Option<Reply<'_>> {
        let exchange = self.http.exchange(RequestId(id))?;
        let answer = exchange.answer.as_ref();
        Some(Reply {
            status: answer.map(|answer| answer.status),
            fields: answer.map_or(&[], |answer| &answer.fields),
            trailers: &[],
            body: &mut exchange.body,
            broken: exchange.broken.as_ref(),
        })
    }

    fn forget(&mut self, id: u64, quic: &mut Q) {
        self.full_since.remove(&RequestId(id));
        self.http.forget(RequestId(id), quic);
    }

    fn has_place(&self) -> bool {
        self.http.has_place()
    }

    fn is_clogged(&self) -> bool {
        let is_unread = |since: &&Instant| self.now >= **since + UNREAD_AFTER;
        self.full_since.values().filter(is_unread).count() >= MANY_UNREAD
    }

    /// It may well be quiet: the server has sent all it could.
    fn wants_relief(&self) -> bool {
        self.is_clogged() && !self.is_doubtful() && !self.must_wait()
    }

    fn is_leaving(&self) -> bool {
        self.http.is_leaving()
    }

    fn is_fresh(&self) -> bool {
        self.is_fresh
    }

    fn is_unheard(&self) -> bool {
        self.is_unheard
    }

    fn check(&mut self, quic: &mut Q) -> Health {
        if self.is_doubtful() {
            return Health::Doubtful;
        }
        if !self.is_quiet() && !self.must_wait() {
            return Health::Good;
        }
        if self.question.is_none() {
            self.ask(false, quic);
        }
        if self.is_late() {
            Health::Late
        } else {
            Health::Asked
        }
    }

    fn is_good(&self) -> bool {
        self.has_place() && !self.is_doubtful() && !self.is_quiet() && !self.must_wait()
    }

    fn is_late(&self) -> bool {
        self.is_doubtful() || self.spare_at().is_some_and(|at| self.now >= at)
    }

    fn is_doubtful(&self) -> bool {
        self.is_suspect || self.is_shunned || self.doubt_at().is_some_and(|at| self.now >= at)
    }

    fn is_silent(&self) -> bool {
        !self.is_suspect && self.is_doubtful()
    }

    fn is_suspect(&self) -> bool {
        self.is_suspect
    }

    fn wants_spare(&mut self) -> bool {
        let question = self.question.as_mut();
        question.is_some_and(|one| !std::mem::replace(&mut one.has_spare, true))
    }

    fn question(&mut self, is_suspect: bool) {
        self.is_suspect |= is_suspect;
        self.must_ask = true;
    }

    fn shun(&mut self) {
        self.is_shunned = true;
    }

    fn set_replacement(&mut self, is_replacement: bool) {
        self.is_replacement = is_replacement;
    }

    fn pulse(&mut self, since: Instant, quic: &mut Q) -> Pulse {
        if self.question.is_none() {
            if self.asked_at.is_some_and(|at| at >= since) {
                return Pulse::Alive;
            }
            self.ask(false, quic);
        }
        let Some(question) = &self.question else {
            return Pulse::Alive;
        };
        // QUIC tells the usual round trip, not how much it varies: twice as much on top, as
        // RFC 6298 assumes after the first measurement.
        let delay = self
            .round_trip
            .map_or(LEAST_PATIENCE, |trip| trip * 3)
            .clamp(LEAST_SPARE_DELAY, REPLACEMENT_PATIENCE);
        let at = question.sent.max(since) + delay;
        if self.now >= at {
            Pulse::Silent
        } else {
            Pulse::Unknown(at.max(self.now + LEAST_PAUSE))
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        if self.has_more || self.http.is_holding() {
            return Some(self.now);
        }
        let deadline = self.question.as_ref().map(|one| one.deadline);
        let steps = [self.spare_at(), self.doubt_at()].into_iter().flatten();
        let end = deadline.or_else(|| self.keep_alive_at());
        steps.filter(|at| *at > self.now).chain(end).min()
    }
}

impl<Q> Lines for QuicLinks<Q> {
    type Wire = Q;

    fn open(&mut self) -> LinkId {
        Self::open(self)
    }

    fn renew(&mut self) -> LinkId {
        Self::renew(self)
    }

    fn close(&mut self, id: LinkId, code: u32) {
        Self::close(self, id, code);
    }

    fn get(&mut self, id: LinkId) -> Option<(&LinkState, Option<&mut Q>)> {
        let link = self.get_mut(id)?;
        Some((&link.state, link.quic.as_mut()))
    }
}

impl<Q: QuicStreams + Liveness + Send + 'static> QuicMultiplexer<Q> for Tunnels<Connection<Q>> {
    fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut QuicLinks<Q>) {
        self.run(env, streams, links);
    }

    fn wake_at(&self) -> Option<Instant> {
        self.next_wake()
    }

    fn network_changed(&mut self, now: Instant) {
        self.leave_network(now);
    }

    fn revive(&mut self, now: Instant) {
        self.wake_up(now);
    }

    fn close_code(&self) -> u32 {
        NO_ERROR
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::{Arc, Mutex};
    use std::task::Context;

    use bytes::{Bytes, BytesMut};
    use zray_http3::message;
    use zray_http3::qpack::NeverIndex;
    use zray_machine::quic::{Read, Sending, Stopped};
    use zray_machine::{Host, SeededRandom, StreamState, Target, Upload};

    use crate::client::ServerSettings;
    use crate::client::parting::{Parting, is_end_answered, is_reach_told};
    use crate::client::security::Second;
    use crate::client::settings::{Protocol, ShadowsocksMethod, ShadowsocksSettings, XhttpMode};
    use crate::link::Link;

    use super::super::super::direct::{Application, Muxed, layers, vless};
    use super::super::super::h2::pool::Span;
    use super::super::super::h2::tunnels::Body;
    use super::super::super::http2::OneRequest;
    use super::super::super::xhttp::plain_tunnels;
    use super::*;

    const TRIP: Duration = Duration::from_millis(200);

    /// A server that speaks when the test says so.
    #[derive(Default)]
    struct Server {
        sent: BTreeMap<u64, Vec<u8>>,
        incoming: BTreeMap<u64, VecDeque<Bytes>>,
        /// The first request's answer ends after what has come.
        is_ended: bool,
        /// Nothing more goes out.
        is_closed: bool,
        opened: u64,
        /// It lets us open no more than so many.
        most: Option<u64>,
        opened_uni: u64,
        questions: usize,
        heard_at: Option<Instant>,
        /// Takes no more than this for now.
        room: Option<usize>,
        /// Streams with an end from us.
        finished: Vec<u64>,
        /// What was sent has not arrived yet.
        is_slow: bool,
        /// Every second stream is slow.
        is_uneven: bool,
        stopped: Vec<u64>,
        /// Streams that we have given up without an end.
        reset: Vec<u64>,
    }

    impl QuicStreams for Server {
        type Stream = u64;

        fn open_bi(&mut self) -> Option<u64> {
            if self.most == Some(self.opened) {
                return None;
            }
            self.opened += 1;
            Some((self.opened - 1) * 4)
        }

        fn open_uni(&mut self) -> Option<u64> {
            self.opened_uni += 1;
            Some(self.opened_uni * 4 - 2)
        }

        fn accept_uni(&mut self) -> Option<u64> {
            None
        }

        fn read(&mut self, stream: u64, _: usize) -> Read {
            let next = self.incoming.entry(stream).or_default().pop_front();
            match next {
                Some(end) if end.is_empty() => Read::End,
                Some(data) => Read::Data(data),
                None if self.is_ended && stream == 0 => Read::End,
                None => Read::Blocked,
            }
        }

        fn write(&mut self, stream: u64, data: &[u8]) -> Result<usize, Stopped> {
            if self.is_closed {
                return Ok(0);
            }
            let count = self.room.map_or(data.len(), |room| room.min(data.len()));
            self.room = self.room.map(|room| room - count);
            let sent = self.sent.entry(stream).or_default();
            sent.extend_from_slice(&data[..count]);
            Ok(count)
        }

        fn finish(&mut self, stream: u64) {
            self.finished.push(stream);
        }
        fn is_confirmed(&self, stream: u64) -> bool {
            !self.is_slow && !(self.is_uneven && stream.is_multiple_of(8))
        }
        fn reset(&mut self, stream: u64, _: u32) {
            self.reset.push(stream);
        }
        fn stop(&mut self, stream: u64, _: u32) {
            self.stopped.push(stream);
        }
    }

    impl Liveness for Server {
        fn check(&mut self, _: Instant) {
            self.questions += 1;
        }

        fn heard_at(&self) -> Option<Instant> {
            self.heard_at
        }

        fn round_trip(&self) -> Option<Duration> {
            Some(TRIP)
        }

        fn sending(&self) -> Sending {
            Sending::default()
        }
    }

    struct Bench {
        start: Instant,
        server: Server,
        connection: Connection<Server>,
    }

    impl Bench {
        /// The server has answered the first question after 100 ms.
        fn new() -> Self {
            let start = Instant::now();
            let mut server = Server::default();
            let mut env = Env {
                now: start,
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            let connection =
                <Connection<_> as Carrier>::new(&mut env, &Sharing::default(), &mut server);
            let mut bench = Self {
                start,
                server,
                connection,
            };
            assert!(bench.connection.is_unheard());
            bench.packet(100).unwrap();
            assert!(!bench.connection.is_unheard());
            bench
        }

        fn at(&mut self, ms: u64) -> Result<(), DialError> {
            let now = self.start + Duration::from_millis(ms);
            self.connection.receive(now, &mut self.server)
        }

        /// A packet comes.
        fn packet(&mut self, ms: u64) -> Result<(), DialError> {
            self.server.heard_at = Some(self.start + Duration::from_millis(ms));
            self.at(ms)?;
            assert!(self.connection.has_news());
            // The same moment again: that is no news any more.
            self.at(ms)?;
            assert!(!self.connection.has_news());
            Ok(())
        }

        fn check(&mut self) -> Health {
            self.connection.check(&mut self.server)
        }

        fn request(&mut self) -> u64 {
            let fields = [(":method".to_owned(), "GET".to_owned())];
            self.connection.request(&fields, true, &mut self.server)
        }

        fn pulse(&mut self, since: u64) -> Pulse {
            let since = self.start + Duration::from_millis(since);
            self.connection.pulse(since, &mut self.server)
        }
    }

    #[test]
    fn a_request_and_its_answer() {
        let mut bench = Bench::new();
        assert!(bench.connection.is_fresh() && bench.connection.is_good());
        let id = bench.request();
        assert!(!bench.connection.is_fresh());
        assert!(!bench.server.sent[&0].is_empty());
        let mut answer = message::request(&[(":status", b"200", NeverIndex(false))]);
        answer.extend(b"\x00\x05hello");
        bench
            .server
            .incoming
            .entry(0)
            .or_default()
            .push_back(answer.into());
        bench.packet(300).unwrap();
        let reply = bench.connection.reply(id).unwrap();
        assert_eq!(reply.status, Some(200));
        assert_eq!(reply.body.pop_up_to(100).unwrap(), "hello");
    }

    #[test]
    fn a_quiet_connection_is_asked_first() {
        let mut bench = Bench::new();
        bench.at(1_000).unwrap();
        assert_eq!(bench.check(), Health::Good);
        bench.at(1_100).unwrap();
        assert_eq!(bench.check(), Health::Asked);
        assert!(!bench.connection.is_good());
        let questions = bench.server.questions;
        assert_eq!(bench.check(), Health::Asked);
        assert_eq!(bench.server.questions, questions);
        bench.packet(1_300).unwrap();
        assert_eq!(bench.check(), Health::Good);
    }

    #[test]
    fn a_late_answer_brings_one_spare_and_then_doubt() {
        let mut bench = Bench::new();
        bench.at(2_000).unwrap();
        assert_eq!(bench.check(), Health::Asked);
        let spare = bench.start + Duration::from_millis(2_300);
        assert_eq!(bench.connection.wake_at(), Some(spare));
        bench.at(2_300).unwrap();
        assert_eq!(bench.check(), Health::Late);
        assert!(bench.connection.wants_spare() && !bench.connection.wants_spare());
        bench.at(2_600).unwrap();
        assert_eq!(bench.check(), Health::Doubtful);
        assert!(bench.connection.is_silent());
        bench.connection.set_replacement(true);
        assert_eq!(bench.check(), Health::Late);
        bench.connection.set_replacement(false);
        bench.packet(2_700).unwrap();
        assert_eq!(bench.check(), Health::Good);
    }

    #[test]
    fn a_new_network_puts_it_in_doubt_until_it_answers() {
        let mut bench = Bench::new();
        bench.at(1_200).unwrap();
        assert_eq!(bench.check(), Health::Asked);
        bench.connection.question(true);
        // The answer to the old question.
        bench.packet(1_250).unwrap();
        assert!(bench.connection.is_suspect() && !bench.connection.is_silent());
        assert_eq!(bench.check(), Health::Doubtful);
        bench.packet(1_450).unwrap();
        assert!(!bench.connection.is_suspect());
        assert_eq!(bench.check(), Health::Good);
    }

    #[test]
    fn silence_ends_it_but_sleep_does_not() {
        let mut bench = Bench::new();
        let id = bench.request();
        bench.at(15_099).unwrap();
        // The process slept over the deadline: the server gets another chance.
        bench.connection.question(false);
        bench.at(60_000).unwrap();
        assert_eq!(bench.check(), Health::Asked);
        bench.at(74_999).unwrap();
        let error = bench.at(75_000).unwrap_err();
        assert_eq!(error.reason, Reason::Timeout);
        assert!(bench.connection.reply(id).unwrap().broken.is_some());
    }

    /// Asked at 2 s, 1.9 s after the server's last word, and another connection hears something
    /// `news` seconds later and then every second. When this one is given up, in seconds.
    fn given_up_after(news: u64) -> u64 {
        let mut bench = Bench::new();
        bench.at(2_000).unwrap();
        assert_eq!(bench.check(), Health::Asked);
        for second in 1..100 {
            if bench.at(2_000 + second * 1_000).is_err() {
                return second;
            }
            if second >= news {
                bench.connection.heard_elsewhere();
            }
        }
        panic!("never given up");
    }

    #[test]
    fn a_silent_connection_is_given_up_sooner_if_the_network_works() {
        assert_eq!(given_up_after(1_000), 29);
        // Only this connection is dead.
        assert_eq!(given_up_after(1), 15);
        // The network was away and is back.
        assert_eq!(given_up_after(9), 18);
        assert_eq!(given_up_after(25), 29);
    }

    #[test]
    fn on_a_new_network_it_is_not_given_more_time() {
        let mut bench = Bench::new();
        bench.connection.question(true);
        bench.at(1_000).unwrap();
        bench.at(15_999).unwrap();
        assert!(bench.at(16_000).is_err());
    }

    #[test]
    fn only_a_connection_in_use_is_kept_alive() {
        let mut bench = Bench::new();
        let questions = bench.server.questions;
        bench.at(20_000).unwrap();
        assert_eq!(bench.server.questions, questions);
        assert_eq!(bench.connection.wake_at(), None);
        let id = bench.request();
        bench.packet(20_200).unwrap();
        let next = bench.start + Duration::from_millis(30_200);
        assert_eq!(bench.connection.wake_at(), Some(next));
        let questions = bench.server.questions;
        bench.at(30_200).unwrap();
        assert_eq!(bench.server.questions, questions + 1);
        bench.packet(30_400).unwrap();
        bench.connection.forget(id, &mut bench.server);
        assert_eq!(bench.connection.wake_at(), None);
    }

    #[test]
    fn a_slow_target_is_not_a_silent_server() {
        let mut bench = Bench::new();
        bench.at(1_000).unwrap();
        bench.request();
        let look = bench.start + Duration::from_millis(1_600);
        assert_eq!(bench.pulse(1_000), Pulse::Unknown(look));
        bench.packet(1_200).unwrap();
        assert_eq!(bench.pulse(1_000), Pulse::Alive);

        bench.at(2_000).unwrap();
        bench.request();
        bench.at(2_600).unwrap();
        assert_eq!(bench.pulse(2_000), Pulse::Silent);
        bench.connection.shun();
        assert_eq!(bench.check(), Health::Doubtful);
        bench.packet(2_700).unwrap();
        assert_eq!(bench.check(), Health::Good);
    }

    #[test]
    fn what_came_before_the_end_is_kept() {
        let mut bench = Bench::new();
        let id = bench.request();
        let answer = message::request(&[(":status", b"200", NeverIndex(false))]);
        bench
            .server
            .incoming
            .entry(0)
            .or_default()
            .push_back(answer.into());
        let error = DialError::new(Stage::Transport, Reason::Closed, "gone");
        let (now, server) = (bench.start, &mut bench.server);
        bench.connection.fail(now, &error, Some(server));
        let reply = bench.connection.reply(id).unwrap();
        assert!(reply.status.is_some());
        assert_eq!(reply.broken.unwrap().reason, Reason::Closed);
    }

    /// What the application has written when the connection ends, or writes later.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Writes {
        /// All of it has left.
        Before,
        /// The last of it was taken and could not leave.
        Stuck,
        /// 200 KiB more follow.
        After,
    }

    /// What the application got, whether that was all, the failure it heard of and what became of its
    /// upload.
    type Rest = (usize, bool, Option<DialError>, Upload);

    /// An answer of 300 000 bytes has come when the connection ends, and the application begins to read
    /// only then.
    fn read_after_the_end(mode: XhttpMode, is_whole: bool, writes: Writes) -> Rest {
        let mut machine: Tunnels<Connection<Server>> = plain_tunnels(mode, Sharing::default());
        let (mut streams, mut links) = (Streams::default(), QuicLinks::default());
        let mut random = SeededRandom(1);
        let start = Instant::now();
        let id = streams.add();
        streams.get_mut(id).unwrap().pipes.up.push_slice(b"first");
        let mut length = 0;
        let mut unwritten = if writes == Writes::After {
            200 * 1024
        } else {
            0
        };
        for step in 0..100_u32 {
            let mut env = Env {
                now: start + Duration::from_millis(10) * step,
                unix_time: Duration::ZERO,
                random: &mut random,
            };
            machine.advance(&mut env, &mut streams, &mut links);
            for (_, link) in links.iter_mut() {
                if step == 0 {
                    let mut server = Server::default();
                    let mut answer = message::request(&[(":status", b"200", NeverIndex(false))]);
                    for _ in 0..30 {
                        // A DATA frame of 10 000 bytes.
                        answer.extend(b"\x00\x67\x10");
                        answer.extend([7; 10_000]);
                    }
                    let pieces = answer.chunks(1_200).map(Bytes::copy_from_slice);
                    server.incoming.insert(0, pieces.collect());
                    server.is_ended = is_whole;
                    if mode == XhttpMode::PacketUp {
                        // Nothing of the upload waits for an answer when the connection ends.
                        let head = message::request(&[(":status", b"200", NeverIndex(false))]);
                        let answer = [Bytes::from(head), Bytes::new()];
                        server.incoming.insert(4, answer.into());
                    }
                    link.quic = Some(server);
                    link.state = LinkState::Open {
                        alpn: Some("h3".to_owned()),
                    };
                }
                if step == 5 && writes == Writes::Stuck {
                    link.quic.as_mut().unwrap().room = Some(0);
                    let entry = streams.get_mut(id).unwrap();
                    entry.pipes.up.push_slice(b"more");
                }
                if step == 10 {
                    let error = DialError::new(Stage::Transport, Reason::Closed, "gone");
                    link.state = LinkState::Failed(error);
                    link.quic.as_mut().unwrap().is_closed = true;
                }
            }
            if step > 10
                && let Some(entry) = streams.get_mut(id)
            {
                let count = entry.pipes.up.room().min(unwritten);
                entry.pipes.up.push_slice(&vec![0; count]);
                unwritten -= count;
            }
            if step == 20 {
                assert_eq!(unwritten, 0, "the writer waits for the reader");
                // The writer hears of a loss before anybody reads.
                let is_cut = streams.get_mut(id).unwrap().upload == Upload::Cut;
                assert_eq!(is_cut, writes != Writes::Before, "{mode:?}, {writes:?}");
            }
            if step > 20
                && let Some(entry) = streams.get_mut(id)
            {
                while let Some(data) = entry.pipes.down.pop() {
                    length += data.len();
                }
            }
        }
        let entry = streams.get_mut(id).unwrap();
        let error = match &entry.state {
            StreamState::Failed(error) => Some(error.clone()),
            _ => None,
        };
        (length, entry.pipes.down.is_finished(), error, entry.upload)
    }

    #[test]
    fn a_slow_reader_gets_what_came_before_the_end() {
        for mode in [
            XhttpMode::StreamOne,
            XhttpMode::StreamUp,
            XhttpMode::PacketUp,
        ] {
            let whole = read_after_the_end(mode, true, Writes::After);
            assert_eq!(whole, (300_000, true, None, Upload::Cut), "{mode:?}");
            let (length, is_finished, error, _) = read_after_the_end(mode, false, Writes::After);
            assert_eq!((length, is_finished), (300_000, false), "{mode:?}");
            assert_eq!(error.unwrap().reason, Reason::Closed, "{mode:?}");
        }
    }

    /// The end of the connection is a loss only for what had not left: then the writer has to know, and
    /// otherwise nobody hears of an error after a whole answer.
    #[test]
    fn the_end_of_the_connection_is_a_loss_only_for_what_had_not_left() {
        for mode in [
            XhttpMode::StreamOne,
            XhttpMode::StreamUp,
            XhttpMode::PacketUp,
        ] {
            for (writes, upload) in [
                (Writes::Before, Upload::Taken),
                (Writes::Stuck, Upload::Cut),
            ] {
                let whole = read_after_the_end(mode, true, writes);
                let expected = (300_000, true, None, upload);
                assert_eq!(whole, expected, "{mode:?}, {writes:?}");
            }
        }
    }

    /// The `POST`s go over another connection than the download, and that one ends with a part of one
    /// `POST` still here. The loss is told in the same turn, even if the server has answered that `POST`.
    #[test]
    fn a_post_that_did_not_leave_whole_is_lost_with_its_connection() {
        let head = || Bytes::from(message::request(&[(":status", b"200", NeverIndex(false))]));
        // The second size does not fit into one frame, so the rest is still in the tunnel.
        for (size, is_answered) in [(12_000, false), (12_000, true), (20_000, true)] {
            let what = format!("{size} bytes, answered: {is_answered}");
            let sharing = Sharing {
                requests: Span::new(1, 1),
                ..Sharing::default()
            };
            let mut machine: Tunnels<Connection<Server>> =
                plain_tunnels(XhttpMode::PacketUp, sharing);
            let (mut streams, mut links) = (Streams::default(), QuicLinks::default());
            let mut random = SeededRandom(1);
            let start = Instant::now();
            let id = streams.add();
            streams.get_mut(id).unwrap().pipes.up.push_slice(b"first");
            for step in 0..13_u32 {
                let now = start + Duration::from_millis(50) * step;
                let mut env = Env {
                    now,
                    unix_time: Duration::ZERO,
                    random: &mut random,
                };
                machine.advance(&mut env, &mut streams, &mut links);
                if step == 9 {
                    let second = links.get_mut(LinkId(1)).unwrap().quic.as_mut().unwrap();
                    assert!(second.sent[&0].len() > 9_000, "{what}");
                    assert_eq!(second.room, Some(0), "{what}");
                }
                if step < 12 {
                    let upload = streams.get(id).unwrap().upload;
                    assert_ne!(upload, Upload::Cut, "{what}, step {step}");
                }
                for (_, link) in links.iter_mut() {
                    if link.state == LinkState::Connecting {
                        // Both the download and the first `POST` are on the first connection.
                        let incoming: BTreeMap<u64, VecDeque<Bytes>> = if link.is_renewal {
                            BTreeMap::new()
                        } else {
                            [(0, [head()].into()), (4, [head(), Bytes::new()].into())].into()
                        };
                        link.quic = Some(Server {
                            incoming,
                            ..Server::default()
                        });
                        link.state = LinkState::Open {
                            alpn: Some("h3".to_owned()),
                        };
                    }
                    if let Some(server) = &mut link.quic {
                        server.heard_at = Some(now);
                    }
                }
                let entry = streams.get_mut(id).unwrap();
                let Some(second) = links.get_mut(LinkId(1)) else {
                    continue;
                };
                let server = second.quic.as_mut().unwrap();
                match step {
                    8 => {
                        entry.pipes.up.push_slice(&vec![7; size]);
                        server.room = Some(10_000);
                    }
                    9 if is_answered => {
                        server.incoming.insert(0, [head(), Bytes::new()].into());
                    }
                    11 => {
                        let error = DialError::new(Stage::Transport, Reason::Closed, "gone");
                        second.state = LinkState::Failed(error);
                        server.is_closed = true;
                    }
                    _ => {}
                }
            }
            let entry = streams.get(id).unwrap();
            assert_eq!(entry.upload, Upload::Cut, "{what}");
            // The answer may still come over the other one.
            assert_eq!(entry.state, StreamState::Open, "{what}");
        }
    }

    /// `count` answers of 300 000 bytes come first, and nobody reads them. How many requests each
    /// connection has got after one more at 70 s and another at 72 s.
    fn requests_beside_unread(count: usize, second: Second) -> Vec<u64> {
        const STEP: Duration = Duration::from_millis(100);
        let sharing = Sharing {
            second,
            ..Sharing::default()
        };
        let mut machine: Tunnels<Connection<Server>> = plain_tunnels(XhttpMode::StreamOne, sharing);
        let (mut streams, mut links) = (Streams::default(), QuicLinks::default());
        let mut random = SeededRandom(1);
        let start = Instant::now();
        for _ in 0..count {
            streams.add();
        }
        for step in 0..750 {
            let now = start + STEP * step;
            if step == 700 || step == 720 {
                streams.add();
            }
            let mut env = Env {
                now,
                unix_time: Duration::ZERO,
                random: &mut random,
            };
            machine.advance(&mut env, &mut streams, &mut links);
            for (_, link) in links.iter_mut() {
                let quic = link.quic.get_or_insert_with(|| {
                    let mut server = Server::default();
                    let mut answer = message::request(&[(":status", b"200", NeverIndex(false))]);
                    for _ in 0..30 {
                        answer.extend(b"\x00\x67\x10");
                        answer.extend([7; 10_000]);
                    }
                    for id in 0..count as u64 {
                        let answer = Bytes::from(answer.clone());
                        server.incoming.insert(id * 4, VecDeque::from([answer]));
                    }
                    server
                });
                quic.heard_at = Some(now);
                link.state = LinkState::Open {
                    alpn: Some("h3".to_owned()),
                };
            }
        }
        let quics = links.iter_mut().filter_map(|(_, link)| link.quic.as_ref());
        quics.map(|quic| quic.opened).collect()
    }

    #[test]
    fn the_next_requests_leave_unread_answers_alone() {
        // One leaves room enough.
        assert_eq!(requests_beside_unread(1, Second::Limited), [3]);
        assert_eq!(requests_beside_unread(2, Second::Limited), [3, 1]);
        assert_eq!(requests_beside_unread(2, Second::Never), [4]);
    }

    #[test]
    fn a_body_counts_as_unread_after_a_second_and_until_it_is_read() {
        let mut bench = Bench::new();
        let ids = [bench.request(), bench.request()];
        for stream in [0, 4] {
            let mut answer = message::request(&[(":status", b"200", NeverIndex(false))]);
            answer.extend(b"\x00\x80\x04\x93\xe0");
            answer.extend([7; 300_000]);
            let pieces = answer.chunks(1_200).map(Bytes::copy_from_slice);
            bench.server.incoming.insert(stream, pieces.collect());
        }
        bench.packet(200).unwrap();
        assert!(!bench.connection.is_clogged());
        bench.packet(1_100).unwrap();
        assert!(!bench.connection.is_clogged());
        bench.packet(1_200).unwrap();
        assert!(bench.connection.is_clogged() && bench.connection.wants_relief());
        let mut length = 0;
        while let Some(piece) = bench.connection.reply(ids[0]).unwrap().body.pop() {
            length += piece.len();
            bench.at(1_300).unwrap();
        }
        assert_eq!(length, 300_000);
        assert!(!bench.connection.is_clogged());
        assert_eq!(bench.connection.full_since.len(), 1);
        bench.connection.forget(ids[1], &mut bench.server);
        assert!(bench.connection.full_since.is_empty());
    }

    /// Three minutes of requests to a server that is not there: every attempt ends with `error`
    /// after `patience`, every request waits for 30 s. How many connections began in each minute,
    /// and how long the first request waited for its error.
    fn requests_to_nobody(
        seed: u64,
        (knock, each_second): (bool, u32),
        (patience, error): (Duration, &DialError),
    ) -> (Vec<usize>, Option<Duration>) {
        const STEP: Duration = Duration::from_millis(50);
        let sharing = Sharing {
            knock,
            ..Sharing::default()
        };
        let fields = || vec![(":method".to_owned(), "POST".to_owned())];
        let mut machine: Tunnels<Connection<Server>> = Tunnels::new(
            sharing,
            Box::new(move |_| Box::new(OneRequest::new(fields(), Body::ends_at_once()))),
        );
        let (mut streams, mut links) = (Streams::default(), QuicLinks::default());
        let mut random = SeededRandom(seed);
        let start = Instant::now();
        let mut waiting = BTreeMap::new();
        let mut attempts = BTreeMap::new();
        let (mut minutes, mut first_error, mut before) = (Vec::new(), None, 0);
        for step in 0..3 * 60 * 20 {
            let time = STEP * step;
            if step % (20 / each_second) == 0 {
                waiting.insert(streams.add(), time);
            }
            let mut env = Env {
                now: start + time,
                unix_time: Duration::ZERO,
                random: &mut random,
            };
            machine.advance(&mut env, &mut streams, &mut links);
            for (id, link) in links.iter_mut() {
                let begun = *attempts.entry(id).or_insert(time);
                if time >= begun + patience {
                    link.state = LinkState::Failed(error.clone());
                }
            }
            waiting.retain(|id, since| {
                let Some(entry) = streams.get_mut(*id) else {
                    return false;
                };
                let is_failed = matches!(entry.state, StreamState::Failed(_));
                if is_failed {
                    first_error.get_or_insert(time - *since);
                }
                entry.abandoned = is_failed || time >= *since + Duration::from_secs(30);
                !entry.abandoned
            });
            if (step + 1) % (60 * 20) == 0 {
                minutes.push(attempts.len() - before);
                before = attempts.len();
            }
        }
        (minutes, first_error)
    }

    /// However many ask, one connection at a time knocks for all of them. An attempt over QUIC is
    /// shorter than one over TCP, so there are more of them.
    #[test]
    fn knocking_over_quic_has_a_rate() {
        let silence = DialError::new(Stage::Connect, Reason::UdpBlocked, "no answer");
        let patience = Duration::from_secs(5);
        for seed in 0..8 {
            for each_second in [1, 4] {
                let (minutes, error) =
                    requests_to_nobody(seed, (true, each_second), (patience, &silence));
                println!("{each_second} a second: {minutes:?} connections a minute");
                assert!(
                    minutes.iter().all(|count| (1..=9).contains(count)),
                    "seed {seed}, {each_second} a second: {minutes:?}"
                );
                assert_eq!(error, None, "they wait to the end");
            }
        }
        // Without it the error comes with the first attempt.
        let (_, error) = requests_to_nobody(1, (false, 1), (patience, &silence));
        assert!(error.unwrap() < Duration::from_millis(5_200), "{error:?}");
    }

    #[test]
    fn a_refusal_over_quic_is_told_at_once() {
        let refusal = DialError::new(Stage::Security, Reason::Certificate, "another name");
        let patience = Duration::from_millis(100);
        for knock in [false, true] {
            let (_, error) = requests_to_nobody(1, (knock, 1), (patience, &refusal));
            assert!(error.unwrap() < Duration::from_millis(300), "{error:?}");
        }
    }

    /// A request waits on a connection that falls silent for good at 1 s, another request comes at
    /// 2 s. A new connection is either answered or not. When the second request has its answer or
    /// its error, and when the first has its error.
    fn after_death(does_server_live: bool) -> (Duration, Duration) {
        const STEP: Duration = Duration::from_millis(20);
        let at = Duration::from_millis;
        let fields = || vec![(":method".to_owned(), "POST".to_owned())];
        let mut machine: Tunnels<Connection<Server>> = Tunnels::new(
            Sharing::default(),
            Box::new(move |_| Box::new(OneRequest::new(fields(), Body::ends_at_once()))),
        );
        let (mut streams, mut links) = (Streams::default(), QuicLinks::default());
        let mut random = SeededRandom(1);
        let start = Instant::now();
        let mut begun = BTreeMap::new();
        let first = streams.add();
        let (mut second, mut ends) = (None, [None; 2]);
        for step in 0..50 * 60 {
            let time = STEP * step;
            if time == at(2_000) {
                second = Some(streams.add());
            }
            let mut env = Env {
                now: start + time,
                unix_time: Duration::ZERO,
                random: &mut random,
            };
            machine.advance(&mut env, &mut streams, &mut links);
            for (id, link) in links.iter_mut() {
                let count = begun.len();
                let (number, since) = *begun.entry(id).or_insert((count, time));
                let is_answered = number == 0 || does_server_live;
                if link.state == LinkState::Connecting {
                    if is_answered && time >= since + at(200) {
                        link.state = LinkState::Open {
                            alpn: Some("h3".to_owned()),
                        };
                        link.quic = Some(Server::default());
                    } else if time >= since + at(5_000) {
                        let error = DialError::new(Stage::Connect, Reason::UdpBlocked, "silence");
                        link.state = LinkState::Failed(error);
                    }
                }
                let Some(server) = &mut link.quic else {
                    continue;
                };
                if number == 0 && time < at(1_000) {
                    server.heard_at = Some(start + time);
                } else if number > 0 {
                    server.heard_at = Some(start + time);
                    if server.sent.contains_key(&0) && !server.incoming.contains_key(&4) {
                        let mut answer =
                            message::request(&[(":status", b"200", NeverIndex(false))]);
                        answer.extend(b"\x00\x05hello");
                        let to = server.incoming.entry(0).or_default();
                        to.push_back(answer.into());
                        // Once is enough.
                        server.incoming.entry(4).or_default();
                    }
                }
            }
            for (end, id) in ends.iter_mut().zip([Some(first), second]) {
                let entry = id.and_then(|id| streams.get(id));
                if let Some(entry) = entry
                    && end.is_none()
                    && (matches!(entry.state, StreamState::Failed(_))
                        || !entry.pipes.down.is_empty())
                {
                    *end = Some(time);
                }
            }
        }
        (ends[1].unwrap(), ends[0].unwrap())
    }

    /// What a server does next, and how much of an upload it has.
    #[derive(Default)]
    struct Script {
        takes_all: bool,
        ends: bool,
        received: usize,
        /// Requests with an end from us, and those given up without one.
        finished: Vec<u64>,
        reset: Vec<u64>,
    }

    /// XHTTP over a connection to a server that takes little until its script goes on.
    struct Scripted {
        machine: Tunnels<Connection<Server>>,
        links: QuicLinks<Server>,
        script: Arc<Mutex<Script>>,
        has_ended: bool,
    }

    impl Muxed for Scripted {
        const HAS_ONE_LIMIT: bool = false;

        fn turn(&mut self, env: &mut Env<'_>, streams: &mut Streams, _: &mut Context<'_>) -> bool {
            self.machine.advance(env, streams, &mut self.links);
            // Another connection never opens.
            let Some(link) = self.links.get_mut(LinkId(0)) else {
                return false;
            };
            let head = || Bytes::from(message::request(&[(":status", b"200", NeverIndex(false))]));
            let mut moved = false;
            if link.state == LinkState::Connecting {
                let alpn = Some("h3".to_owned());
                link.state = LinkState::Open { alpn };
                link.quic = Some(Server {
                    room: Some(30_000),
                    incoming: [(0, [head()].into())].into(),
                    ..Server::default()
                });
                moved = true;
            }
            let server = link.quic.as_mut().unwrap();
            server.heard_at = Some(env.now);
            let mut script = self.script.lock().unwrap();
            if script.takes_all && server.room.take().is_some() {
                moved = true;
            }
            for post in std::mem::take(&mut server.finished) {
                script.finished.push(post);
                if post % 4 == 0 && post > 0 {
                    let answer = server.incoming.entry(post).or_default();
                    answer.extend([head(), Bytes::new()]);
                    moved = true;
                }
            }
            for id in std::mem::take(&mut server.reset) {
                if !script.finished.contains(&id) {
                    script.reset.push(id);
                }
            }
            if script.ends && !std::mem::replace(&mut self.has_ended, true) {
                let answer = server.incoming.entry(0).or_default();
                answer.extend([Bytes::from_static(b"\x00\x05hello"), Bytes::new()]);
                moved = true;
            }
            let posts = server.sent.iter().filter(|(id, _)| **id % 4 == 0);
            script.received = posts.map(|(_, sent)| sent.len()).sum();
            moved
        }
    }

    /// The same as over HTTP/2: the application's end does not wait for a server that takes nothing,
    /// nothing is thrown away, and a loss is an error after the whole answer.
    #[tokio::test(start_paused = true)]
    async fn the_end_of_an_application_does_not_wait_for_a_target_that_waits() {
        let mut wrong = Vec::new();
        for limit in [150_000, usize::MAX] {
            for is_cut in [false, true] {
                let what = format!("{limit} bytes at most, cut: {is_cut}");
                let script = Arc::<Mutex<Script>>::default();
                let sharing = Sharing {
                    second: Second::Crowded,
                    ..Sharing::default()
                };
                let mut application = Application::new(Scripted {
                    machine: plain_tunnels(XhttpMode::PacketUp, sharing),
                    links: QuicLinks::default(),
                    script: script.clone(),
                    has_ended: false,
                });
                let sent = application.fill(limit).await;
                assert!(sent == limit || limit == usize::MAX, "{what}: {sent}");
                let ended = application.end().await;
                if !matches!(ended, Ok(took) if took.as_millis().abs_diff(2_000) < 100) {
                    wrong.push(format!("{what}, {sent} bytes: {ended:?}"));
                    continue;
                }
                assert_eq!(application.end().await, Ok(Duration::ZERO), "{what}");
                assert!(script.lock().unwrap().received < 40_000, "{what}");
                script.lock().unwrap().takes_all = !is_cut;
                let later = async {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    script.lock().unwrap().ends = true;
                };
                let ((got, end), ()) = tokio::join!(application.read(), later);
                assert_eq!(got, b"hello", "{what}");
                if is_cut {
                    assert!(end.unwrap_err().contains("whole upload"), "{what}");
                } else {
                    assert_eq!(end, Ok(()), "{what}");
                    assert!(script.lock().unwrap().received > sent, "{what}");
                }
            }
        }
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }

    /// Over HTTP/2 there is the same test: Trojan and Shadowsocks tell the end late, and what the server
    /// then does not take is an error after the answer.
    #[tokio::test]
    async fn an_end_told_late_hides_no_loss() {
        const MUCH: usize = 100_000;
        let link = "trojan://secret@192.0.2.1:443?security=tls&sni=front.test\
                    &type=xhttp&path=/p&mode=packet-up#x";
        let ServerSettings::Stream(mut server) = Link::parse(link).unwrap().settings else {
            panic!("not a stream server");
        };
        let shadowsocks = Protocol::Shadowsocks(ShadowsocksSettings {
            method: ShadowsocksMethod::None,
            password: String::new(),
        });
        let mut wrong = Vec::new();
        for (name, protocol) in [
            ("Trojan", server.protocol.clone()),
            ("Shadowsocks", shadowsocks),
        ] {
            server.protocol = protocol;
            for is_cut in [false, true] {
                let target = Target::new(Host::parse("chat.example"), 443);
                let layer = crate::client::protocol::protocol(&server).unwrap();
                let layer = layer.tcp(&target).unwrap();
                let script = Arc::<Mutex<Script>>::default();
                let sharing = Sharing {
                    second: Second::Crowded,
                    ..Sharing::default()
                };
                let scripted = Scripted {
                    machine: plain_tunnels(XhttpMode::PacketUp, sharing),
                    links: QuicLinks::default(),
                    script: script.clone(),
                    has_ended: false,
                };
                let parting = Parting::new(is_end_answered(&server), is_reach_told(&server));
                let mut application = Application::over(scripted, layer).parting(parting);
                let what = format!("{name}, HTTP/3, cut: {is_cut}");
                assert_eq!(application.fill(MUCH).await, MUCH, "{what}");
                let shut = application.end().await.expect(&what);
                script.lock().unwrap().takes_all = !is_cut;
                let later = async {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    script.lock().unwrap().ends = true;
                    Instant::now()
                };
                let ((got, end), ended_at) = tokio::join!(application.read(), later);
                let (taken, took) = (script.lock().unwrap().received, ended_at.elapsed());
                let line = format!(
                    "{what}: shut after {shut:?}, the server took {taken}, {got:?} came back, {end:?} after {took:?}"
                );
                println!("{line}");
                let is_good = if is_cut {
                    taken < MUCH && end.is_err_and(|error| error.contains("whole upload"))
                } else {
                    taken >= MUCH && end.is_ok() && took < Duration::from_secs(1)
                };
                if !is_good || got != b"hello" || shut > Duration::from_secs(1) {
                    wrong.push(line);
                }
            }
        }
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }

    /// The same as over HTTP/2: when the application has ended and gone, a protocol that tells the end late
    /// tells it at once, behind all of the data.
    #[tokio::test(start_paused = true)]
    async fn an_upload_over_a_late_end_outlives_its_application() {
        let mut wrong = Vec::new();
        for mode in [
            XhttpMode::StreamOne,
            XhttpMode::StreamUp,
            XhttpMode::PacketUp,
        ] {
            for (limit, takes) in [(150_000, true), (usize::MAX, true), (usize::MAX, false)] {
                for (name, head, layer) in layers().into_iter().chain([vless()]) {
                    let script = Arc::<Mutex<Script>>::default();
                    let sharing = Sharing {
                        second: Second::Crowded,
                        ..Sharing::default()
                    };
                    let scripted = Scripted {
                        machine: plain_tunnels(mode, sharing),
                        links: QuicLinks::default(),
                        script: script.clone(),
                        has_ended: false,
                    };
                    let mut application = Application::over(scripted, layer);
                    let sent = application.fill(limit).await + head;
                    let shut = application.end().await;
                    let before = script.lock().unwrap().received;
                    script.lock().unwrap().takes_all = takes;
                    let stayed = application.leave_for(Duration::from_secs(1)).await;
                    let script = script.lock().unwrap();
                    // The download ends at once if it is a request of its own.
                    let is_upload = |id: &&u64| {
                        id.is_multiple_of(4) && (mode == XhttpMode::StreamOne || **id > 0)
                    };
                    let ends = script.finished.iter().filter(is_upload).count();
                    let resets = script.reset.iter().filter(is_upload).count();
                    let is_told = ends == 1 || (mode == XhttpMode::PacketUp && ends > 1);
                    // With the heads of requests and frames it is a little more.
                    let is_whole = before < 40_000 && script.received > sent;
                    let is_well = if takes {
                        is_told && resets == 0 && is_whole
                    } else {
                        // As long as the other protocols' streams stay.
                        script.received < 40_000 && (9_900..30_300).contains(&stayed.as_millis())
                    };
                    if shut.is_err() || !is_well {
                        wrong.push(format!(
                            "{name}, {mode:?}, the server takes it: {takes}: shut after {shut:?}, kept {stayed:?}, the server had {before} and took {} of {sent}, {ends} ends, {resets} resets",
                            script.received
                        ));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }

    /// An application sends, and ends and leaves after `leaves` ms. The target answers after a second with
    /// a word, or `is_long`, without an end. Everything has arrived at the server after `arrives` ms. When
    /// the request is given up. With `packet-up` the server answers the upload as soon as it has arrived.
    fn given_up_after_leaving(mode: XhttpMode, arrives: u64, leaves: u64, is_long: bool) -> u64 {
        const STEP: u64 = 20;
        let mut machine: Tunnels<Connection<Server>> = plain_tunnels(mode, Sharing::default());
        let (mut streams, mut links) = (Streams::default(), QuicLinks::default());
        let mut random = SeededRandom(1);
        let start = Instant::now();
        let id = streams.add();
        let entry = streams.get_mut(id).unwrap();
        entry.pipes.up.push_slice(b"the last word");
        for time in (0..60_000).step_by(STEP as usize) {
            let now = start + Duration::from_millis(time);
            let mut env = Env {
                now,
                unix_time: Duration::ZERO,
                random: &mut random,
            };
            machine.advance(&mut env, &mut streams, &mut links);
            for (_, link) in links.iter_mut() {
                if link.state == LinkState::Connecting {
                    link.state = LinkState::Open {
                        alpn: Some("h3".to_owned()),
                    };
                    link.quic = Some(Server::default());
                }
                let server = link.quic.as_mut().unwrap();
                if !server.stopped.is_empty() {
                    return time;
                }
                server.heard_at = Some(now);
                server.is_slow = time < arrives;
                if mode == XhttpMode::PacketUp && time == arrives {
                    let answer = message::request(&[(":status", b"200", NeverIndex(false))]);
                    let to = server.incoming.entry(4).or_default();
                    to.extend([answer.into(), Bytes::new()]);
                }
                if time == 1_000 {
                    let mut answer = message::request(&[(":status", b"200", NeverIndex(false))]);
                    answer.extend(b"\x00\x05hello");
                    let to = server.incoming.entry(0).or_default();
                    to.push_back(answer.into());
                }
            }
            if is_long && time > 1_000 {
                for (_, link) in links.iter_mut() {
                    let mut part = b"\x00\x80\x00\x40\x00".to_vec();
                    part.extend([1; 16 * 1024]);
                    let server = link.quic.as_mut().unwrap();
                    server.incoming.entry(0).or_default().push_back(part.into());
                }
            }
            if time == leaves {
                let entry = streams.get_mut(id).unwrap();
                entry.pipes.up.finish();
                entry.abandoned = true;
            } else if time < leaves {
                // It reads all.
                let down = &mut streams.get_mut(id).unwrap().pipes.down;
                down.skip(down.len());
            }
        }
        panic!("never given up");
    }

    /// A stream given up makes no room until the server says so.
    #[test]
    fn those_who_left_make_no_room() {
        let mut machine: Tunnels<Connection<Server>> =
            plain_tunnels(XhttpMode::StreamOne, Sharing::default());
        let (mut streams, mut links) = (Streams::default(), QuicLinks::default());
        let mut random = SeededRandom(1);
        let start = Instant::now();
        let left = [streams.add(), streams.add()];
        for id in left {
            let up = &mut streams.get_mut(id).unwrap().pipes.up;
            up.push_slice(b"the last word");
            up.finish();
        }
        for step in 0..10_u32 {
            if step == 3 {
                for id in left {
                    streams.get_mut(id).unwrap().abandoned = true;
                }
            }
            // The first of them waits for a stream there, so the second gets another connection.
            if step == 5 || step == 6 {
                streams.add();
            }
            let now = start + Duration::from_millis(100) * step;
            let mut env = Env {
                now,
                unix_time: Duration::ZERO,
                random: &mut random,
            };
            machine.advance(&mut env, &mut streams, &mut links);
            if let Some(link) = links.get_mut(LinkId(0)) {
                if link.state == LinkState::Connecting {
                    let alpn = Some("h3".to_owned());
                    link.state = LinkState::Open { alpn };
                    link.quic = Some(Server {
                        most: Some(2),
                        ..Server::default()
                    });
                }
                link.quic.as_mut().unwrap().heard_at = Some(now);
            }
            if step == 7 {
                let error = DialError::new(Stage::Connect, Reason::Closed, "refused");
                links.get_mut(LinkId(1)).unwrap().state = LinkState::Failed(error);
            }
        }
        assert!(left.iter().all(|id| streams.get(*id).is_some()));
        let server = links.get_mut(LinkId(0)).unwrap().quic.as_ref().unwrap();
        assert!(server.stopped.is_empty());
    }

    /// What QUIC has taken may still be here for long, and giving the request up overtakes it.
    #[test]
    fn a_request_is_not_given_up_before_all_of_it_has_arrived() {
        for (arrives, from, to) in [
            (0, 2_100, 2_200),
            (5_000, 6_900, 7_100),
            (14_000, 15_900, 16_100),
            // Not for ever.
            (60_000, 30_000, 30_200),
        ] {
            let end = given_up_after_leaving(XhttpMode::StreamOne, arrives, 100, false);
            assert!((from..=to).contains(&end), "{arrives}: {end}");
        }
        // Long taken by QUIC, but it arrives only now, and so much of the answer is no sign that it had.
        let end = given_up_after_leaving(XhttpMode::StreamOne, 5_000, 3_000, true);
        assert!((6_900..=7_100).contains(&end), "{end}");
        // A cancelled download.
        let end = given_up_after_leaving(XhttpMode::StreamOne, 0, 3_000, true);
        assert!((3_300..=3_500).contains(&end), "{end}");
        // The target says nothing to it, so 10 s pass after the last sign of it.
        let end = given_up_after_leaving(XhttpMode::PacketUp, 14_000, 100, false);
        assert!((23_900..=24_200).contains(&end), "{end}");
    }

    /// The first connection falls silent, so the request goes out on another one, too. The application has
    /// ended before that and leaves while there are two. What either of them carries may still arrive.
    #[test]
    fn two_requests_are_not_given_up_before_they_have_arrived() {
        const ARRIVES: u64 = 14_000;
        for mode in [XhttpMode::PacketUp, XhttpMode::StreamOne] {
            let mut machine: Tunnels<Connection<Server>> = plain_tunnels(mode, Sharing::default());
            let (mut streams, mut links) = (Streams::default(), QuicLinks::default());
            let mut random = SeededRandom(1);
            let start = Instant::now();
            let id = streams.add();
            let entry = streams.get_mut(id).unwrap();
            entry.pipes.up.push_slice(b"the last word");
            entry.pipes.up.finish();
            entry.replay = Some(BytesMut::from(&b"the last word"[..]));
            let mut gone_at = None;
            for time in (0..60_000).step_by(20) {
                let now = start + Duration::from_millis(time);
                let mut env = Env {
                    now,
                    unix_time: Duration::ZERO,
                    random: &mut random,
                };
                machine.advance(&mut env, &mut streams, &mut links);
                if streams.get(id).is_none() {
                    gone_at = Some(time);
                    break;
                }
                for (link_id, link) in links.iter_mut() {
                    let is_new = link.state == LinkState::Connecting;
                    if is_new {
                        link.state = LinkState::Open {
                            alpn: Some("h3".to_owned()),
                        };
                        link.quic = Some(Server::default());
                    }
                    if let Some(server) = &mut link.quic {
                        server.is_slow = time < ARRIVES;
                        if is_new || link_id != LinkId(0) {
                            server.heard_at = Some(now);
                        }
                    }
                }
                if time == 3_000 {
                    let second = links.get_mut(LinkId(1)).expect("no second one");
                    assert!(second.quic.as_ref().unwrap().opened > 0, "{mode:?}");
                    streams.get_mut(id).unwrap().abandoned = true;
                }
            }
            let gone_at = gone_at.expect("never given up");
            assert!((23_900..=24_200).contains(&gone_at), "{mode:?}: {gone_at}");
        }
    }

    /// When more leave than may stay, those go first whose data has arrived.
    #[test]
    fn who_has_not_arrived_is_the_last_to_make_room() {
        let fields = || vec![(":method".to_owned(), "POST".to_owned())];
        let mut machine: Tunnels<Connection<Server>> = Tunnels::new(
            Sharing::default(),
            Box::new(move |_| Box::new(OneRequest::new(fields(), Body::ends_at_once()))),
        );
        let (mut streams, mut links) = (Streams::default(), QuicLinks::default());
        let mut random = SeededRandom(1);
        let start = Instant::now();
        let mut all = Vec::new();
        for _ in 0..300 {
            let id = streams.add();
            let entry = streams.get_mut(id).unwrap();
            entry.pipes.up.push_slice(b"the last word");
            entry.pipes.up.finish();
            all.push(id);
        }
        let mut stopped = Vec::new();
        for time in (0..2_000).step_by(20) {
            let now = start + Duration::from_millis(time);
            let mut env = Env {
                now,
                unix_time: Duration::ZERO,
                random: &mut random,
            };
            machine.advance(&mut env, &mut streams, &mut links);
            for (_, link) in links.iter_mut() {
                if link.state == LinkState::Connecting {
                    link.state = LinkState::Open {
                        alpn: Some("h3".to_owned()),
                    };
                    link.quic = Some(Server {
                        is_uneven: true,
                        ..Server::default()
                    });
                }
                let server = link.quic.as_mut().unwrap();
                server.heard_at = Some(now);
                stopped.append(&mut server.stopped);
            }
            if time == 1_000 {
                assert!(stopped.is_empty());
                for id in &all {
                    streams.get_mut(*id).unwrap().abandoned = true;
                }
            }
        }
        assert_eq!(stopped.len(), 300 - 256);
        assert!(stopped.iter().all(|stream| stream % 8 == 4), "{stopped:?}");
    }

    /// The long patience is only for who already waits on the silent connection.
    #[test]
    fn a_dead_connection_keeps_nobody_else_waiting() {
        let (second, first) = after_death(true);
        println!("the server lives: the second at {second:?}, the first at {first:?}");
        // Asked, and beside it a new connection, long before anything is given up.
        assert!(second < Duration::from_secs(4), "{second:?}");
        assert!(first < Duration::from_secs(20), "{first:?}");

        let (second, first) = after_death(false);
        println!("the server is gone: the second at {second:?}, the first at {first:?}");
        // Two attempts of 5 s and a pause of a second at most.
        assert!(second < Duration::from_secs(15), "{second:?}");
        assert!(first < Duration::from_secs(32), "{first:?}");
    }
}
