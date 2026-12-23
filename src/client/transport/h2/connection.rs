//! One HTTP/2 connection (RFC 9113), the client's side.
//!
//! Its first bytes and its flow control windows are Chrome's: the TLS below introduces itself
//! as that browser, and a CDN in the middle sees both.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use zray_machine::{DialError, Duplex, Pipe, Reason, Stage};

use super::super::carrier::{Health, Pulse};
use super::hpack::{Decoder, Encoder, Field};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// `SETTINGS` Chrome sends: the header table, no push, the stream window, the header list.
const SETTINGS: [(u16, u32); 4] = [
    (0x1, HEADER_TABLE as u32),
    (0x2, 0),
    (0x4, STREAM_WINDOW as u32),
    (0x6, 262_144),
];
const HEADER_TABLE: usize = 65_536;
const STREAM_WINDOW: usize = 6 * 1024 * 1024;
const CONNECTION_WINDOW: usize = 15 * 1024 * 1024;

/// What both windows are before anybody changes them.
const INITIAL_WINDOW: i64 = 65_535;
const MAX_WINDOW: i64 = 0x7fff_ffff;

const FRAME_HEADER: usize = 9;
/// The largest frame both sides must take; we never announce more, nor use it if offered.
const MAX_FRAME: usize = 16_384;
/// The most data in one frame of ours: with its header it fills one TLS record.
pub(crate) const MAX_DATA: usize = MAX_FRAME - FRAME_HEADER;

/// A header block in pieces may not grow beyond this.
const MAX_BLOCK: usize = 256 * 1024;
/// Answers to `PING` and `SETTINGS` the server does not take pile up to here at most.
const MAX_REPLIES: usize = 256 * 1024;

/// A connection silent for this long is asked whether it is alive before a new request.
const QUIET_AFTER: Duration = Duration::from_secs(1);
/// How long the answer to any question may take while the network works. Then the connection
/// is dead.
const PING_TIMEOUT: Duration = Duration::from_secs(15);
/// Silence that ends a connection while nothing says that the network works. It may come back, and
/// the requests with it: after half a minute away TCP needs up to half a minute more.
const GIVE_UP: Duration = Duration::from_secs(60);
/// Silence after a question that makes the connection doubtful: three round trips, but not
/// less than the first, nor more than the second while a round trip is unknown or short.
const LEAST_PATIENCE: Duration = Duration::from_millis(300);
const PATIENCE: Duration = Duration::from_secs(1);
/// Whatever the round trip was measured to be: the process may have slept meanwhile.
const MOST_PATIENCE: Duration = Duration::from_secs(3);
/// For a connection opened instead of a silent one that is still in doubt. On a jammed 12 KB/s
/// network such a one was silent for more than 3 s and less than 4 s, and alive.
const REPLACEMENT_PATIENCE: Duration = Duration::from_millis(4_500);
/// Without an answer for one and a half round trips, but not less than this, another connection
/// is opened to be there in case the answer never comes.
const LEAST_SPARE_DELAY: Duration = Duration::from_millis(50);
/// The server's window holds uploads back if, whenever it is used up, the server takes this share of
/// it (percent) in little more than the shortest round trip (percent of that). When the line is the
/// limit it takes longer: what is on its way waits in a queue.
const TAKEN_SHARE: i64 = 95;
const TAKEN_WITHIN: u32 = 115;
/// Margin over the usual round trip before a lost request is given up for lost.
const LEAST_MARGIN: Duration = Duration::from_millis(10);
/// So much more before a request is sent again: TCP repeats a single lost packet by itself.
const LOSS_MARGIN: Duration = Duration::from_millis(150);
/// Uploads this small in front of a question do not delay its answer.
const FEW: u64 = 2_048;
/// Fewer do not show how fast the network is, only that it is not slower than this.
const ENOUGH: u64 = 8_192;
/// Bytes a second, until an answer has told more. Faster networks show it at once.
const SLOW_RATE: u64 = 12_000;
/// Downloads at this many bytes a second or more show that the network is not a slow one.
const FAST_RATE: u64 = 4 * SLOW_RATE;
/// After a longer pause it is unknown how long the next bytes were on their way.
const BURST_GAP: Duration = Duration::from_millis(250);
/// `PING`s that go along with requests until the server sends headers or data. gRPC servers
/// hang up on a client that asks for the third time without any.
const MAX_ASKS: u32 = 2;
/// So many more while a request waits for its target, unless the server is one of those.
const MORE_ASKS: u32 = 3;

mod kind {
    pub const DATA: u8 = 0;
    pub const HEADERS: u8 = 1;
    pub const RST_STREAM: u8 = 3;
    pub const SETTINGS: u8 = 4;
    pub const PUSH_PROMISE: u8 = 5;
    pub const PING: u8 = 6;
    pub const GOAWAY: u8 = 7;
    pub const WINDOW_UPDATE: u8 = 8;
    pub const CONTINUATION: u8 = 9;
}

mod flag {
    pub const ACK: u8 = 0x1;
    pub const END_STREAM: u8 = 0x1;
    pub const END_HEADERS: u8 = 0x4;
    pub const PADDED: u8 = 0x8;
    pub const PRIORITY: u8 = 0x20;
}

const CANCEL: u32 = 8;

/// The final response headers.
#[derive(Clone, Debug)]
pub(crate) struct Answer {
    pub status: u16,
    pub fields: Vec<Field>,
}

/// The value of the first field with this name.
pub(crate) fn value<'a>(fields: &'a [Field], name: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(field, _)| field == name)
        .map(|(_, value)| value.as_str())
}

/// One request and its response.
#[derive(Debug)]
pub(crate) struct Exchange {
    pub answer: Option<Answer>,
    pub trailers: Vec<Field>,
    /// The response body; ends with the response.
    pub body: Pipe,
    /// The server (or its nonsense) ended the exchange early.
    pub broken: Option<DialError>,
    window: i64,
    is_sent: bool,
    /// Body bytes the server was not yet given new window for.
    owed: usize,
}

impl Exchange {
    const fn is_over(&self) -> bool {
        self.broken.is_some() || (self.is_sent && self.body.is_ended())
    }

    fn take_block(&mut self, fields: Vec<Field>, is_last: bool) -> Result<(), DialError> {
        if self.body.is_ended() {
            return Err(protocol("headers after the end of a response"));
        }
        if self.answer.is_some() {
            if !is_last {
                return Err(protocol("trailers without the end of a response"));
            }
            self.trailers = fields;
        } else {
            let status = value(&fields, ":status")
                .and_then(|status| status.parse().ok())
                .ok_or_else(|| protocol("a response without a status"))?;
            if (100..200).contains(&status) && !is_last {
                return Ok(());
            }
            self.answer = Some(Answer { status, fields });
        }
        if is_last {
            self.body.finish();
        }
        Ok(())
    }
}

/// A `DATA` frame arriving in pieces.
#[derive(Clone, Copy, Debug)]
struct Incoming {
    id: u32,
    data: usize,
    padding: usize,
    is_last: bool,
}

/// A header block arriving in pieces.
#[derive(Debug)]
struct Block {
    id: u32,
    is_last: bool,
    bytes: Vec<u8>,
}

/// Something the server has to answer.
#[derive(Debug)]
struct Question {
    /// Inside the `PING`. `None`: our first bytes or a request, and anything is an answer.
    ping: Option<u64>,
    sent: Instant,
    /// No answer until then: the connection is dead. `None`: the server may take its time.
    deadline: Option<Instant>,
    /// New requests wait for the answer even if the connection spoke a moment ago.
    must_wait: bool,
    /// Another connection was opened because the answer is late.
    has_spare: bool,
    /// Body bytes sent before it on this connection.
    behind: u64,
}

/// Body bytes on their way up, as far as the server's answers tell.
#[derive(Debug, Default)]
struct Uploads {
    sent: u64,
    /// The server has these: it answered a `PING` behind them, or gave their window back.
    arrived: u64,
    /// The window it gave back so far.
    returned: u64,
    /// Since when something is on its way, and how many bytes had arrived then.
    since: Option<(Instant, u64)>,
    /// Bytes a second, at least.
    rate: Option<u64>,
}

impl Uploads {
    fn send(&mut self, now: Instant, bytes: u64) {
        self.since.get_or_insert((now, self.arrived));
        self.sent += bytes;
    }

    fn arrive(&mut self, now: Instant, count: u64) {
        let count = count.min(self.sent);
        let Some((at, before)) = self.since.filter(|_| count > self.arrived) else {
            return;
        };
        self.arrived = count;
        let bytes = count - before;
        let time = now.saturating_duration_since(at).as_millis().max(1) as u64;
        let rate = bytes * 1_000 / time;
        self.rate = Some(if bytes < ENOUGH {
            rate.max(self.rate.unwrap_or(SLOW_RATE))
        } else {
            rate.max(1)
        });
        if count == self.sent {
            self.since = None;
        }
    }

    /// How long they may keep the answer to a question back that was sent after `behind` bytes.
    fn queue(&self, behind: u64) -> Duration {
        let bytes = behind.saturating_sub(self.arrived).saturating_sub(FEW);
        Duration::from_millis(bytes * 1_000 / self.rate.unwrap_or(SLOW_RATE))
    }
}

/// How fast the server's bytes come while they come without a pause.
#[derive(Debug, Default)]
struct Downloads {
    burst: Option<Burst>,
    /// What the last [`ENOUGH`] bytes in a row showed.
    is_fast: Option<bool>,
}

#[derive(Debug)]
struct Burst {
    since: Instant,
    last: Instant,
    /// Came after `since`.
    bytes: u64,
}

impl Downloads {
    fn arrive(&mut self, now: Instant, bytes: u64) {
        let new = Burst {
            since: now,
            last: now,
            bytes: 0,
        };
        let burst = self.burst.get_or_insert(new);
        if now.saturating_duration_since(burst.last) >= BURST_GAP {
            burst.since = now;
            burst.bytes = 0;
        } else if now > burst.since || burst.bytes > 0 {
            burst.bytes += bytes;
        }
        burst.last = now;
        if burst.bytes >= ENOUGH {
            let time = now.saturating_duration_since(burst.since).as_millis() as u64;
            self.is_fast = Some(burst.bytes * 1_000 >= FAST_RATE * time);
            burst.since = now;
            burst.bytes = 0;
        }
    }
}

/// What other connections to the server heard while this one owed an answer.
#[derive(Debug)]
struct Elsewhere {
    last: Instant,
    /// TCP repeats what was lost less and less often. After a pause of the whole network it may
    /// take as long again until this connection has its turn.
    wait_until: Instant,
    /// They heard something when the answer should have been here.
    is_proof: bool,
}

/// The connection. Its bytes travel through the link's [`Duplex`], given to every call.
#[derive(Debug)]
pub(crate) struct Connection {
    encoder: Encoder,
    decoder: Decoder,
    incoming: Option<Incoming>,
    block: Option<Block>,
    exchanges: BTreeMap<u32, Exchange>,
    next_id: u32,
    window: i64,
    peer_stream_window: i64,
    peer_max_streams: u32,
    owed: usize,
    is_leaving: bool,
    last_heard: Instant,
    /// Bytes of an unfinished frame that were there the last time.
    unread: usize,
    question: Option<Question>,
    /// The server has not said a word yet.
    is_unheard: bool,
    /// Bytes that waited to be sent the last time.
    unsent: usize,
    /// `PING`s so far.
    pings: u64,
    /// `PING`s since the last headers or data.
    asks: u32,
    asked_at: Option<Instant>,
    /// When our settings went out, until the server confirms them.
    hello_at: Option<Instant>,
    round_trip: Option<Duration>,
    /// The shortest one so far, most likely without queues.
    least_trip: Option<Duration>,
    /// The most the server ever let us send ahead.
    top_window: i64,
    /// Since the window was used up: when that was and how much the server took.
    full: Option<(Instant, i64)>,
    /// The window was what held uploads back, and nobody was told yet.
    was_limited: bool,
    /// The usual round trip and how much it varies, as RFC 6298 smooths them for TCP.
    usual_trip: Option<(Duration, Duration)>,
    /// A request got no sign of life here. Until there is one, new requests go elsewhere.
    is_shunned: bool,
    uploads: Uploads,
    downloads: Downloads,
    /// See [`crate::client::Limits::probe`].
    pub(super) probe_after: Option<Duration>,
    /// Another connection was asked for because of the present silence.
    is_probed: bool,
    /// The network under it changed: doubtful until it answers a new `PING`.
    is_suspect: bool,
    /// Opened because another one fell silent, and that one is still in doubt. When both are
    /// silent the network is rather slow than dead: this one gets the longest patience.
    pub(super) is_replacement: bool,
    /// The server may hang up on a client with too many `PING`s.
    pub(super) counts_pings: bool,
    /// Send a `PING` at the next occasion.
    must_ask: bool,
    elsewhere: Option<Elsewhere>,
    /// The last [`Connection::receive`] found something new.
    has_news: bool,
    /// The time of the last [`Connection::receive`].
    now: Instant,
    keep_alive: Option<Duration>,
}

impl Connection {
    /// Says hello. `keep_alive`: how long a connection in use may be silent before a `PING`.
    pub(crate) fn new(now: Instant, keep_alive: Option<Duration>, wire: &mut Duplex) -> Self {
        let mut hello = BytesMut::from(PREFACE);
        put_header(&mut hello, SETTINGS.len() * 6, kind::SETTINGS, 0, 0);
        for (name, setting) in SETTINGS {
            hello.put_u16(name);
            hello.put_u32(setting);
        }
        put_header(&mut hello, 4, kind::WINDOW_UPDATE, 0, 0);
        hello.put_u32((CONNECTION_WINDOW as i64 - INITIAL_WINDOW) as u32);
        wire.up.push(hello);
        Self {
            encoder: Encoder::new(),
            decoder: Decoder::new(HEADER_TABLE),
            incoming: None,
            block: None,
            exchanges: BTreeMap::new(),
            next_id: 1,
            window: INITIAL_WINDOW,
            peer_stream_window: INITIAL_WINDOW,
            // Until the server says otherwise (Chrome assumes the same).
            peer_max_streams: 100,
            owed: 0,
            is_leaving: false,
            last_heard: now,
            unread: 0,
            question: Some(Question {
                ping: None,
                sent: now,
                deadline: Some(now + PING_TIMEOUT),
                must_wait: false,
                has_spare: false,
                behind: 0,
            }),
            is_unheard: true,
            unsent: 0,
            pings: 0,
            asks: 0,
            asked_at: None,
            hello_at: Some(now),
            round_trip: None,
            least_trip: None,
            top_window: INITIAL_WINDOW,
            full: None,
            was_limited: false,
            usual_trip: None,
            is_shunned: false,
            uploads: Uploads::default(),
            downloads: Downloads::default(),
            probe_after: None,
            is_probed: false,
            is_suspect: false,
            is_replacement: false,
            counts_pings: true,
            must_ask: false,
            elsewhere: None,
            has_news: false,
            now,
            keep_alive,
        }
    }

    /// Whether the server takes one more request now.
    pub(crate) fn has_place(&self) -> bool {
        let active = self.exchanges.values().filter(|one| !one.is_over()).count();
        !self.is_leaving && active < self.peer_max_streams as usize
    }

    /// Whether it has seen no request yet.
    pub(crate) const fn is_fresh(&self) -> bool {
        self.next_id == 1
    }

    /// The server closes the connection when the running requests end.
    pub(crate) const fn is_leaving(&self) -> bool {
        self.is_leaving
    }

    /// Whether a new request may go here now. Asks a connection that is quiet if it is alive.
    pub(crate) fn check(&mut self, wire: &mut Duplex) -> Health {
        if self.is_doubtful() {
            return Health::Doubtful;
        }
        let must_wait = self.question.as_ref().is_some_and(|one| one.must_wait);
        if !self.is_quiet() && !must_wait {
            return Health::Good;
        }
        if self.question.is_none() {
            if self.asks >= MAX_ASKS {
                return Health::Good;
            }
            self.send_ping(false, wire);
        }
        if self.spare_at().is_some_and(|at| self.now >= at) {
            Health::Late
        } else {
            Health::Asked
        }
    }

    /// Takes a request now, without questions.
    pub(crate) fn is_good(&self) -> bool {
        let must_wait = self.question.as_ref().is_some_and(|one| one.must_wait);
        self.has_place() && !self.is_doubtful() && !self.is_quiet() && !must_wait
    }

    /// Whether another connection should be opened because of the present question. Once.
    pub(crate) fn wants_spare(&mut self) -> bool {
        let question = self.question.as_mut();
        question.is_some_and(|one| !std::mem::replace(&mut one.has_spare, true))
    }

    fn spare_at(&self) -> Option<Instant> {
        let delay = self.round_trip.map_or(LEAST_PATIENCE, |trip| {
            (trip * 3 / 2).max(LEAST_SPARE_DELAY).min(self.patience())
        });
        self.question.as_ref().map(|one| one.sent + delay)
    }

    /// Silent for longer than an answer takes.
    pub(crate) fn is_doubtful(&self) -> bool {
        self.is_suspect || self.is_shunned || self.doubt_at().is_some_and(|at| self.now >= at)
    }

    /// Whether the connection shows a sign of life after the request sent at `since`: any answer
    /// counts, the one to a `PING` too. A slow target is not a silent server.
    pub(crate) fn pulse(&mut self, since: Instant, wire: &mut Duplex) -> Pulse {
        if self.question.is_none() {
            let most = if self.counts_pings {
                MAX_ASKS
            } else {
                MAX_ASKS + MORE_ASKS
            };
            if self.asked_at.is_some_and(|at| at >= since) || self.asks >= most {
                return Pulse::Alive;
            }
            self.send_ping(false, wire);
        }
        let Some(question) = &self.question else {
            return Pulse::Alive;
        };
        let (usual, varies) = self.usual_trip.unwrap_or((LEAST_PATIENCE, Duration::ZERO));
        let delay = if wire.up.is_empty() {
            (usual + (varies * 4).max(LEAST_MARGIN)).max(LEAST_SPARE_DELAY)
        } else {
            // The system is full. It takes more in large steps, with pauses on a slow network.
            self.patience()
        };
        // The first round trip may hold a server that has just started: nobody waits longer than
        // a living connection was ever silent.
        let queue = self.uploads.queue(question.behind);
        if queue > REPLACEMENT_PATIENCE {
            // The line is slow, not dead. One more connection would only take its share of it.
            return Pulse::Alive;
        }
        let delay = (delay + LOSS_MARGIN).min(REPLACEMENT_PATIENCE) + queue;
        let at = question.sent.max(self.last_heard).max(since) + delay;
        if self.now >= at {
            Pulse::Silent
        } else {
            Pulse::Unknown(at.max(self.now + LEAST_MARGIN))
        }
    }

    pub(crate) const fn now(&self) -> Instant {
        self.now
    }

    /// Sends new requests elsewhere until something comes.
    pub(crate) const fn shun(&mut self) {
        self.is_shunned = true;
    }

    /// An answer to what went out at `sent`.
    fn measured(&mut self, sent: Instant) {
        let trip = self.now.saturating_duration_since(sent);
        // Queues come and go: what was slow once is trusted to be fast slowly.
        let before = self.round_trip.unwrap_or_default();
        self.round_trip = Some(trip.max(before * 7 / 8));
        self.least_trip = Some(self.least_trip.map_or(trip, |one| one.min(trip)));
        self.usual_trip = Some(match self.usual_trip {
            None => (trip, trip / 2),
            Some((usual, varies)) => (
                (usual * 7 + trip) / 8,
                (varies * 3 + usual.abs_diff(trip)) / 4,
            ),
        });
    }

    /// The network has shown that it is not a slow one, where one more connection does harm.
    fn is_fast(&self) -> bool {
        let is_upload_fast = || self.uploads.rate.is_some_and(|rate| rate >= FAST_RATE);
        self.downloads.is_fast.unwrap_or_else(is_upload_fast)
    }

    /// When another connection should find out whether the network works, if that can end this one
    /// sooner and somebody waits for it.
    fn probe_at(&self) -> Option<Instant> {
        let after = self.probe_after?;
        let is_known = self.elsewhere.as_ref().is_some_and(|one| one.is_proof);
        if self.is_probed || self.is_suspect || is_known || !self.is_fast() {
            return None;
        }
        let question = self.question.as_ref().filter(|one| one.ping.is_some())?;
        let since = question.sent.max(self.last_heard);
        let queue = self.uploads.queue(question.behind);
        // Only a doubtful connection takes the other one for a proof.
        let at = (since + after + queue).max(self.doubt_at()?);
        let is_sooner = self.deadline()? > at.max(since + PING_TIMEOUT);
        let is_awaited = self.exchanges.values().any(|one| !one.is_over());
        (is_sooner && is_awaited).then_some(at)
    }

    pub(super) fn wants_probe(&self) -> bool {
        self.probe_at().is_some_and(|at| self.now >= at)
    }

    pub(super) const fn set_probed(&mut self) {
        self.is_probed = true;
    }

    pub(super) const fn is_probed(&self) -> bool {
        self.is_probed
    }

    /// The server has not said a word yet.
    pub(crate) const fn is_unheard(&self) -> bool {
        self.is_unheard
    }

    /// Asks again whether the connection is alive. `is_suspect`: it probably is not, so new
    /// requests do not even wait for the answer.
    pub(crate) const fn question(&mut self, is_suspect: bool) {
        self.is_suspect |= is_suspect;
        self.must_ask = true;
    }

    fn is_quiet(&self) -> bool {
        self.now.saturating_duration_since(self.last_heard) >= QUIET_AFTER
    }

    /// Asked, and the answer should have been here.
    pub(crate) fn is_late(&self) -> bool {
        self.is_doubtful() || self.spare_at().is_some_and(|at| self.now >= at)
    }

    fn patience(&self) -> Duration {
        if self.is_replacement {
            return REPLACEMENT_PATIENCE;
        }
        self.round_trip.map_or(PATIENCE, |trip| {
            (trip * 3).clamp(LEAST_PATIENCE, (trip * 2).clamp(PATIENCE, MOST_PATIENCE))
        })
    }

    fn doubt_at(&self) -> Option<Instant> {
        let question = self.question.as_ref()?;
        Some(question.sent.max(self.last_heard) + self.patience())
    }

    /// When a `PING` sent now is given up if no other connection hears anything. Moved to
    /// another network, a connection seldom comes back.
    fn last_chance(&self) -> Instant {
        let least = self.now + PING_TIMEOUT;
        if self.is_suspect {
            least
        } else {
            least.max(self.last_heard + GIVE_UP)
        }
    }

    fn send_ping(&mut self, must_wait: bool, wire: &mut Duplex) {
        self.pings += 1;
        self.asks = self.asks.saturating_add(1);
        self.asked_at = Some(self.now);
        push_frame(wire, kind::PING, 0, 0, &self.pings.to_be_bytes());
        self.question = Some(Question {
            ping: Some(self.pings),
            sent: self.now,
            deadline: Some(self.last_chance()),
            must_wait,
            has_spare: false,
            behind: self.uploads.sent,
        });
    }

    /// Sends a `PING` behind something that needs a living connection, so that whoever comes
    /// next knows. Not for every frame.
    fn ask_along(&mut self, wire: &mut Duplex) {
        let is_soon = self
            .asked_at
            .is_some_and(|at| self.now.saturating_duration_since(at) < LEAST_PATIENCE);
        if self.question.is_none() && self.asks < MAX_ASKS && !is_soon {
            self.send_ping(false, wire);
        }
    }

    /// Sends a request's headers; `is_last`: it has no body.
    pub(crate) fn request(&mut self, fields: &[Field], is_last: bool, wire: &mut Duplex) -> u32 {
        let id = self.next_id;
        self.next_id += 2;
        // Request numbers do not come back: the next request needs another connection.
        self.is_leaving |= self.next_id > 0x7fff_ff00;
        let mut block = vec![0x80, 0, 0, 0, 219];
        block.extend(self.encoder.encode(fields));
        let end = if is_last { flag::END_STREAM } else { 0 };
        let mut parts = block.chunks(MAX_FRAME).peekable();
        let mut kind = kind::HEADERS;
        let mut flags = flag::PRIORITY | end;
        while let Some(part) = parts.next() {
            if parts.peek().is_none() {
                flags |= flag::END_HEADERS;
            }
            push_frame(wire, kind, flags, id, part);
            (kind, flags) = (kind::CONTINUATION, 0);
        }
        self.exchanges.insert(
            id,
            Exchange {
                answer: None,
                trailers: Vec::new(),
                body: Pipe::new(STREAM_WINDOW),
                broken: None,
                window: self.peer_stream_window,
                is_sent: is_last,
                owed: 0,
            },
        );
        self.ask_along(wire);
        // Too many `PING`s already: then the request itself is the question.
        if self.question.is_none() && self.asks >= MAX_ASKS {
            self.question = Some(Question {
                ping: None,
                sent: self.now,
                deadline: None,
                must_wait: false,
                has_spare: false,
                behind: self.uploads.sent,
            });
        }
        id
    }

    pub(crate) fn exchange(&mut self, id: u32) -> Option<&mut Exchange> {
        self.exchanges.get_mut(&id)
    }

    /// How much of the request's body may go out now.
    pub(crate) fn quota(&self, id: u32, wire: &Duplex) -> usize {
        match self.exchanges.get(&id) {
            Some(one) if !one.is_sent && one.broken.is_none() && wire.up.room() > 0 => {
                one.window.min(self.window).clamp(0, MAX_DATA as i64) as usize
            }
            _ => 0,
        }
    }

    /// Sends a piece of the request's body, not above [`Connection::quota`].
    pub(crate) fn send(&mut self, id: u32, data: &[u8], is_last: bool, wire: &mut Duplex) {
        let Some(one) = self.exchanges.get_mut(&id) else {
            return;
        };
        if one.is_sent || one.broken.is_some() {
            return;
        }
        self.uploads.send(self.now, data.len() as u64);
        one.window -= data.len() as i64;
        self.window -= data.len() as i64;
        if self.window <= 0 {
            self.full.get_or_insert((self.now, 0));
        }
        one.is_sent = is_last;
        let flags = if is_last { flag::END_STREAM } else { 0 };
        push_frame(wire, kind::DATA, flags, id, data);
        if self.is_quiet() {
            self.ask_along(wire);
        }
    }

    /// The server lets `more` go on the way.
    fn taken(&mut self, more: i64) {
        if self.window > self.top_window {
            // Not what it took: the window itself has grown.
            self.top_window = self.window;
            self.full = None;
            return;
        }
        self.uploads.returned += more as u64;
        self.uploads.arrive(self.now, self.uploads.returned);
        let Some((since, taken)) = &mut self.full else {
            return;
        };
        *taken += more;
        if *taken * 100 >= self.top_window * TAKEN_SHARE {
            let time = self.now.saturating_duration_since(*since);
            let trip = self.least_trip.unwrap_or_default();
            self.was_limited |= time * 100 <= trip * TAKEN_WITHIN;
            self.full = None;
        }
    }

    /// Whether the server's window, not the line, held several uploads back. Says so once.
    pub(crate) fn take_limited(&mut self) -> bool {
        let is_unsent = |one: &&Exchange| !one.is_sent && one.broken.is_none();
        std::mem::take(&mut self.was_limited)
            && self.exchanges.values().filter(is_unsent).nth(1).is_some()
    }

    /// Silent for too long, and not because we know that the network changed.
    pub(crate) fn is_silent(&self) -> bool {
        !self.is_suspect && self.is_doubtful()
    }

    /// The network under it changed, and it has not answered since.
    pub(crate) const fn is_suspect(&self) -> bool {
        self.is_suspect
    }

    /// Whether the request can take no more body: all sent, or the server does not want it.
    pub(crate) fn is_sent(&self, id: u32) -> bool {
        self.exchanges
            .get(&id)
            .is_none_or(|one| one.is_sent || one.broken.is_some())
    }

    /// Moves a request's body from a pipe, one frame at most; the pipe's end ends the request.
    pub(crate) fn send_from(&mut self, id: u32, from: &mut Pipe, wire: &mut Duplex) -> bool {
        let data = from.pop_up_to(self.quota(id, wire));
        let is_last = from.is_finished();
        if data.is_none() && (!is_last || self.is_sent(id)) {
            return false;
        }
        self.send(id, &data.unwrap_or_default(), is_last, wire);
        true
    }

    /// Nobody needs the exchange any more.
    pub(crate) fn forget(&mut self, id: u32, wire: &mut Duplex) {
        if let Some(one) = self.exchanges.remove(&id)
            && !one.is_over()
        {
            push_frame(wire, kind::RST_STREAM, 0, id, &CANCEL.to_be_bytes());
        }
    }

    /// Reads what came. An error is the end of the connection; what arrived before it is in
    /// the exchanges.
    pub(crate) fn receive(&mut self, now: Instant, wire: &mut Duplex) -> Result<(), DialError> {
        self.now = now;
        // A connection may freeze in the middle of a frame: what already lay here is no news.
        let is_news = wire.down.len() > self.unread;
        self.has_news = is_news;
        if is_news {
            self.is_unheard = false;
            self.is_shunned = false;
            self.is_probed = false;
            let bytes = wire.down.len() - self.unread;
            self.downloads.arrive(now, bytes as u64);
            if self.question.as_ref().is_some_and(|one| one.ping.is_none()) {
                self.question = None;
            }
        }
        // The system takes only a part of what waits: it is full, and gets room from what the
        // server confirms. Our question stands behind all that.
        let is_draining = !wire.up.is_empty() && wire.up.len() < self.unsent;
        if is_news || is_draining {
            self.last_heard = now;
            self.elsewhere = None;
            let last_chance = self.last_chance();
            // The answer, too, may stand behind a lot of data on a slow network.
            if let Some(Question {
                deadline: Some(deadline),
                ping,
                ..
            }) = &mut self.question
            {
                let end = if ping.is_some() {
                    last_chance
                } else {
                    now + PING_TIMEOUT
                };
                *deadline = (*deadline).max(end);
            }
        }
        while self.receive_one(wire)? {}
        self.unread = wire.down.len();
        if wire.down.is_ended() {
            return Err(DialError::new(
                Stage::Transport,
                Reason::Closed,
                "the server closed the HTTP/2 connection",
            ));
        }
        // An old question may be overdue only because the process slept.
        if std::mem::take(&mut self.must_ask) {
            self.send_ping(true, wire);
        }
        if let Some(question) = &self.question
            && let Some(deadline) = self.deadline()
        {
            if now >= deadline {
                let detail = if question.ping.is_some() {
                    "no answer to an HTTP/2 ping"
                } else {
                    "the server says nothing in HTTP/2"
                };
                return Err(DialError::new(Stage::Transport, Reason::Timeout, detail));
            }
        } else if self.keep_alive_at().is_some_and(|at| now >= at) {
            self.send_ping(false, wire);
        }
        Ok(())
    }

    /// Whether the last [`Connection::receive`] found something new from the server. The next
    /// one may be at the same moment, and then it is old.
    pub(super) const fn has_news(&self) -> bool {
        self.has_news
    }

    /// Another connection to the server has heard something.
    pub(super) fn heard_elsewhere(&mut self) {
        let Some(question) = self.question.as_ref().filter(|one| one.ping.is_some()) else {
            return;
        };
        let since = question.sent.max(self.last_heard);
        let is_proof = self.is_doubtful();
        let now = self.now;
        let seen = self.elsewhere.get_or_insert(Elsewhere {
            last: since,
            wait_until: since,
            is_proof: false,
        });
        let pause = now.saturating_duration_since(seen.last);
        // Later pauses are only the application's.
        if pause >= QUIET_AFTER && !seen.is_proof {
            seen.wait_until = seen.wait_until.max(now + pause);
        }
        seen.last = now;
        seen.is_proof |= is_proof;
    }

    /// When the connection is given up unless the server is heard.
    fn deadline(&self) -> Option<Instant> {
        let question = self.question.as_ref()?;
        let deadline = question.deadline?;
        let seen = self.elsewhere.as_ref().filter(|one| one.is_proof);
        let dead_at = seen.map(|one| {
            let since = question.sent.max(self.last_heard);
            one.wait_until.max(since + PING_TIMEOUT)
        });
        Some(match dead_at {
            Some(at) if self.is_suspect => at.min(deadline),
            Some(at) => at,
            None => deadline,
        })
    }

    fn keep_alive_at(&self) -> Option<Instant> {
        // An idle connection may die in peace: `check` finds out when it is needed.
        let is_used = self.exchanges.values().any(|one| !one.is_over());
        self.keep_alive
            .filter(|_| is_used)
            .map(|period| self.last_heard + period)
    }

    pub(crate) fn wake_at(&self) -> Option<Instant> {
        let deadline = self.deadline();
        let steps = [self.spare_at(), self.doubt_at(), self.probe_at()];
        let steps = steps.into_iter().flatten();
        let end = deadline.or_else(|| self.keep_alive_at());
        steps.filter(|at| *at > self.now).chain(end).min()
    }

    /// One step of reading; `false`: more bytes are needed.
    fn receive_one(&mut self, wire: &mut Duplex) -> Result<bool, DialError> {
        if let Some(incoming) = &mut self.incoming {
            if incoming.data > 0 {
                let Some(data) = wire.down.pop_up_to(incoming.data) else {
                    return Ok(false);
                };
                incoming.data -= data.len();
                if let Some(one) = self.exchanges.get_mut(&incoming.id)
                    && one.broken.is_none()
                {
                    one.body.push(data);
                }
                return Ok(true);
            }
            if incoming.padding > 0 {
                let skipped = wire.down.skip(incoming.padding);
                incoming.padding -= skipped;
                return Ok(skipped > 0);
            }
            if incoming.is_last
                && let Some(one) = self.exchanges.get_mut(&incoming.id)
            {
                one.body.finish();
            }
            self.incoming = None;
            return Ok(true);
        }

        let Some(header) = wire.down.peek(FRAME_HEADER) else {
            return Ok(false);
        };
        let length =
            usize::from(header[0]) << 16 | usize::from(header[1]) << 8 | usize::from(header[2]);
        let (kind, flags) = (header[3], header[4]);
        let id = u32::from_be_bytes([header[5] & 0x7f, header[6], header[7], header[8]]);
        if length > MAX_FRAME {
            return Err(protocol("a frame larger than allowed (is it HTTP/2?)"));
        }
        if self.block.is_some() && kind != kind::CONTINUATION {
            return Err(protocol("a header block interrupted"));
        }
        if kind == kind::DATA {
            return self.begin_data(length, flags, id, wire);
        }
        let Some(frame) = wire.down.take(FRAME_HEADER + length) else {
            return Ok(false);
        };
        self.control(kind, flags, id, &frame[FRAME_HEADER..], wire)?;
        Ok(true)
    }

    fn begin_data(
        &mut self,
        length: usize,
        flags: u8,
        id: u32,
        wire: &mut Duplex,
    ) -> Result<bool, DialError> {
        self.known(id)?;
        self.asks = 0;
        let mut padding = 0;
        let mut head = FRAME_HEADER;
        if flags & flag::PADDED != 0 {
            if length == 0 {
                return Err(protocol("padding without its length"));
            }
            head += 1;
            let Some(bytes) = wire.down.peek(head) else {
                return Ok(false);
            };
            padding = usize::from(bytes[FRAME_HEADER]);
        }
        let data = (length + FRAME_HEADER - head)
            .checked_sub(padding)
            .ok_or_else(|| protocol("more padding than frame"))?;
        wire.down.skip(head);
        self.owed += length;
        if self.owed > CONNECTION_WINDOW {
            return Err(protocol("more data than the connection's window"));
        }
        if let Some(one) = self.exchanges.get_mut(&id)
            && one.broken.is_none()
        {
            if one.answer.is_none() || one.body.is_ended() {
                return Err(protocol("data outside a response"));
            }
            one.owed += length;
            if one.owed > STREAM_WINDOW {
                return Err(protocol("more data than the stream's window"));
            }
        }
        self.incoming = Some(Incoming {
            id,
            data,
            padding,
            is_last: flags & flag::END_STREAM != 0,
        });
        Ok(true)
    }

    /// Frames other than `DATA`, whole.
    fn control(
        &mut self,
        kind: u8,
        flags: u8,
        id: u32,
        payload: &[u8],
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        match kind {
            kind::HEADERS => {
                self.known(id)?;
                self.asks = 0;
                let mut block = payload;
                let mut padding = 0;
                if flags & flag::PADDED != 0 {
                    let (&first, rest) = block
                        .split_first()
                        .ok_or_else(|| protocol("padding without its length"))?;
                    (padding, block) = (usize::from(first), rest);
                }
                if flags & flag::PRIORITY != 0 {
                    block = block
                        .get(5..)
                        .ok_or_else(|| protocol("a priority cut off"))?;
                }
                let length = block
                    .len()
                    .checked_sub(padding)
                    .ok_or_else(|| protocol("more padding than frame"))?;
                self.block = Some(Block {
                    id,
                    is_last: flags & flag::END_STREAM != 0,
                    bytes: block[..length].to_vec(),
                });
                self.end_block(flags, wire)?;
            }
            kind::CONTINUATION => {
                let block = self
                    .block
                    .as_mut()
                    .filter(|block| block.id == id)
                    .ok_or_else(|| protocol("a continuation of nothing"))?;
                block.bytes.extend_from_slice(payload);
                if block.bytes.len() > MAX_BLOCK {
                    return Err(protocol("endless headers"));
                }
                self.end_block(flags, wire)?;
            }
            kind::RST_STREAM => {
                let code = number(payload)?;
                self.known(id)?;
                if let Some(one) = self.exchanges.get_mut(&id) {
                    if one.body.is_ended() {
                        // The response is whole; the server does not want the rest of the body.
                        one.is_sent = true;
                    } else if one.broken.is_none() {
                        one.broken = Some(DialError::new(
                            Stage::Transport,
                            Reason::Closed,
                            format!("the server reset the HTTP/2 stream: {}", error_name(code)),
                        ));
                    }
                }
            }
            kind::SETTINGS => self.settings(flags, id, payload, wire)?,
            kind::PUSH_PROMISE => return Err(protocol("a push we refused")),
            kind::PING => {
                if payload.len() != 8 || id != 0 {
                    return Err(protocol("a malformed ping"));
                }
                if flags & flag::ACK != 0 {
                    // Answers to older questions say nothing about the last one.
                    let number = self.question.as_ref().and_then(|one| one.ping);
                    if let Some(question) = &self.question
                        && number.is_some_and(|number| payload == number.to_be_bytes())
                    {
                        let (sent, behind) = (question.sent, question.behind);
                        self.measured(sent);
                        self.uploads.arrive(self.now, behind);
                        self.question = None;
                        self.is_suspect = false;
                    }
                } else {
                    reply(wire, kind::PING, flag::ACK, payload)?;
                }
            }
            kind::GOAWAY => {
                let last = number(payload.get(..4).unwrap_or_default())? & 0x7fff_ffff;
                let code = number(payload.get(4..8).unwrap_or_default())?;
                self.is_leaving = true;
                for (_, one) in self.exchanges.range_mut(last.saturating_add(1)..) {
                    if !one.is_over() {
                        one.broken = Some(DialError::new(
                            Stage::Transport,
                            Reason::Closed,
                            format!("the server is leaving: {}", error_name(code)),
                        ));
                    }
                }
            }
            kind::WINDOW_UPDATE => {
                let more = i64::from(number(payload)? & 0x7fff_ffff);
                if more == 0 {
                    return Err(protocol("an empty window update"));
                }
                if id == 0 {
                    self.window += more;
                    if self.window > MAX_WINDOW {
                        return Err(protocol("a window without measure"));
                    }
                    self.taken(more);
                } else {
                    self.known(id)?;
                    if let Some(one) = self.exchanges.get_mut(&id) {
                        one.window += more;
                        if one.window > MAX_WINDOW {
                            return Err(protocol("a window without measure"));
                        }
                    }
                }
            }
            // Priorities and whatever was invented later.
            _ => {}
        }
        Ok(())
    }

    fn settings(
        &mut self,
        flags: u8,
        id: u32,
        payload: &[u8],
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        if id != 0 || !payload.len().is_multiple_of(6) {
            return Err(protocol("malformed settings"));
        }
        if flags & flag::ACK != 0 {
            if let Some(sent) = self.hello_at.take() {
                self.measured(sent);
            }
            return Ok(());
        }
        for setting in payload.as_chunks::<6>().0 {
            let name = u16::from_be_bytes([setting[0], setting[1]]);
            let value = number(&setting[2..])?;
            match name {
                0x1 => self.encoder.set_limit(value as usize),
                0x3 => self.peer_max_streams = value,
                0x4 => {
                    let window = i64::from(value);
                    if window > MAX_WINDOW {
                        return Err(protocol("a window without measure"));
                    }
                    let change = window - self.peer_stream_window;
                    self.peer_stream_window = window;
                    for one in self.exchanges.values_mut() {
                        one.window += change;
                        if one.window > MAX_WINDOW {
                            return Err(protocol("a window without measure"));
                        }
                    }
                }
                _ => {}
            }
        }
        reply(wire, kind::SETTINGS, flag::ACK, &[])
    }

    fn end_block(&mut self, flags: u8, wire: &mut Duplex) -> Result<(), DialError> {
        if flags & flag::END_HEADERS == 0 {
            return Ok(());
        }
        let Some(block) = self.block.take() else {
            return Ok(());
        };
        // Even for a forgotten exchange: the table must see every block.
        let fields = self
            .decoder
            .decode(&block.bytes)
            .map_err(|_| protocol("a header block that does not decode"))?;
        if let Some(one) = self.exchanges.get_mut(&block.id)
            && one.broken.is_none()
            && let Err(error) = one.take_block(fields, block.is_last)
        {
            one.broken = Some(error);
            push_frame(wire, kind::RST_STREAM, 0, block.id, &1_u32.to_be_bytes());
        }
        Ok(())
    }

    /// A stream must be one of ours.
    fn known(&self, id: u32) -> Result<(), DialError> {
        if id % 2 == 1 && id < self.next_id {
            Ok(())
        } else {
            Err(protocol("a stream nobody opened"))
        }
    }

    /// Gives the server new window for what the exchanges' readers took.
    pub(crate) fn credit(&mut self, wire: &mut Duplex) {
        self.return_window(wire);
        self.unsent = wire.up.len();
    }

    fn return_window(&mut self, wire: &mut Duplex) {
        let mut waiting = 0;
        for (id, one) in &mut self.exchanges {
            waiting += one.body.len();
            let taken = one.owed.saturating_sub(one.body.len());
            if taken >= STREAM_WINDOW / 2 && !one.body.is_ended() && one.broken.is_none() {
                one.owed -= taken;
                push_frame(
                    wire,
                    kind::WINDOW_UPDATE,
                    0,
                    *id,
                    &(taken as u32).to_be_bytes(),
                );
            }
        }
        let taken = self.owed.saturating_sub(waiting);
        if taken >= CONNECTION_WINDOW / 2 {
            self.owed -= taken;
            push_frame(
                wire,
                kind::WINDOW_UPDATE,
                0,
                0,
                &(taken as u32).to_be_bytes(),
            );
        }
    }
}

fn protocol(detail: &str) -> DialError {
    DialError::new(
        Stage::Transport,
        Reason::Protocol,
        format!("HTTP/2: {detail}"),
    )
}

fn number(bytes: &[u8]) -> Result<u32, DialError> {
    <[u8; 4]>::try_from(bytes)
        .map(u32::from_be_bytes)
        .map_err(|_| protocol("a frame of the wrong size"))
}

fn put_header(out: &mut BytesMut, length: usize, kind: u8, flags: u8, id: u32) {
    out.put_uint(length as u64, 3);
    out.put_u8(kind);
    out.put_u8(flags);
    out.put_u32(id);
}

/// Every frame is a chunk of its own, so TLS makes it a record of its own.
fn push_frame(wire: &mut Duplex, kind: u8, flags: u8, id: u32, payload: &[u8]) {
    let mut frame = BytesMut::with_capacity(FRAME_HEADER + payload.len());
    put_header(&mut frame, payload.len(), kind, flags, id);
    frame.extend_from_slice(payload);
    wire.up.push(frame);
}

fn reply(wire: &mut Duplex, kind: u8, flags: u8, payload: &[u8]) -> Result<(), DialError> {
    if wire.up.len() > MAX_REPLIES {
        return Err(protocol("more questions than the server takes answers"));
    }
    push_frame(wire, kind, flags, 0, payload);
    Ok(())
}

/// RFC 9113, section 7.
fn error_name(code: u32) -> String {
    const NAMES: [&str; 14] = [
        "no error",
        "protocol error",
        "internal error",
        "flow control error",
        "settings timeout",
        "stream closed",
        "frame size error",
        "refused stream",
        "cancel",
        "compression error",
        "connect error",
        "enhance your calm",
        "inadequate security",
        "HTTP/1.1 required",
    ];
    NAMES
        .get(code as usize)
        .map_or_else(|| format!("code {code}"), |&name| name.to_owned())
}

#[cfg(test)]
mod tests {
    use zray_machine::{Random, SeededRandom};

    use super::*;

    fn start() -> (Connection, Duplex, Instant) {
        let (now, mut wire) = (Instant::now(), Duplex::default());
        let mut connection = Connection::new(now, Some(Duration::from_secs(45)), &mut wire);
        let hello = wire.up.pop().unwrap();
        assert_eq!(hello.len(), 24 + 9 + 24 + 9 + 4);
        assert_eq!(connection.request(&fields(), false, &mut wire), 1);
        wire.up.pop().unwrap();
        (connection, wire, now)
    }

    fn fields() -> Vec<Field> {
        vec![
            (":method".into(), "POST".into()),
            (":path".into(), "/x".into()),
        ]
    }

    fn come(wire: &mut Duplex, kind: u8, flags: u8, id: u32, payload: &[u8]) {
        let mut other = Duplex::default();
        push_frame(&mut other, kind, flags, id, payload);
        other.up.forward(&mut wire.down);
    }

    const OK: &[u8] = &[0x88];

    #[test]
    fn a_response_comes_in_any_pieces() {
        let (mut connection, mut wire, now) = start();
        let mut other = Duplex::default();
        let all = flag::END_HEADERS;
        push_frame(&mut other, kind::SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 1]);
        push_frame(&mut other, kind::HEADERS, all, 1, OK);
        push_frame(&mut other, kind::DATA, flag::PADDED, 1, b"\x03hello\0\0\0");
        push_frame(&mut other, kind::DATA, flag::END_STREAM, 1, b" world");
        while let Some(chunk) = other.up.pop() {
            for byte in chunk {
                wire.down.push_slice(&[byte]);
                connection.receive(now, &mut wire).unwrap();
            }
        }
        assert!(!connection.has_place());
        let one = connection.exchange(1).unwrap();
        assert_eq!(one.answer.as_ref().unwrap().status, 200);
        assert_eq!(one.body.take(11).as_deref(), Some(&b"hello world"[..]));
        assert!(one.body.is_finished());
        // The settings were acknowledged.
        assert_eq!(
            wire.up.pop().as_deref(),
            Some(&[0, 0, 0, 4, 1, 0, 0, 0, 0][..])
        );
    }

    #[test]
    fn the_body_waits_for_window() {
        let (mut connection, mut wire, now) = start();
        let mut body = Pipe::default();
        body.push(BytesMut::zeroed(70_000));
        body.finish();
        let mut sent = 0;
        while connection.send_from(1, &mut body, &mut wire) {
            sent += wire.up.pop().unwrap().len() - FRAME_HEADER;
        }
        assert_eq!(sent, 65_535);
        come(&mut wire, kind::WINDOW_UPDATE, 0, 1, &[0, 0, 0x80, 0]);
        connection.receive(now, &mut wire).unwrap();
        assert!(!connection.send_from(1, &mut body, &mut wire));
        come(&mut wire, kind::WINDOW_UPDATE, 0, 0, &[0, 0, 0x80, 0]);
        connection.receive(now, &mut wire).unwrap();
        assert!(connection.send_from(1, &mut body, &mut wire));
        assert_eq!(wire.up.pop().unwrap()[4], flag::END_STREAM);
        assert!(connection.is_sent(1) && body.is_finished());
    }

    #[test]
    fn window_returns_when_the_reader_takes_the_data() {
        let (mut connection, mut wire, now) = start();
        come(&mut wire, kind::HEADERS, flag::END_HEADERS, 1, OK);
        for _ in 0..STREAM_WINDOW / 2 / MAX_FRAME {
            come(&mut wire, kind::DATA, 0, 1, &[0; MAX_FRAME]);
            connection.receive(now, &mut wire).unwrap();
        }
        connection.credit(&mut wire);
        assert!(wire.up.is_empty());
        let body = &mut connection.exchange(1).unwrap().body;
        body.skip(body.len());
        connection.credit(&mut wire);
        assert_eq!(
            wire.up.pop().as_deref(),
            Some(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0x30, 0, 0][..])
        );
        assert!(wire.up.is_empty());
    }

    /// A connection whose server spoke, with one request on it.
    fn heard() -> (Connection, Duplex, Instant) {
        let (mut connection, mut wire, now) = start();
        come(&mut wire, kind::HEADERS, flag::END_HEADERS, 1, OK);
        connection.receive(now, &mut wire).unwrap();
        (connection, wire, now)
    }

    #[test]
    fn a_quiet_connection_is_asked_doubted_and_given_up() {
        let (mut connection, mut wire, now) = heard();
        assert_eq!(connection.check(&mut wire), Health::Good);
        let later = now + QUIET_AFTER;
        connection.receive(later, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Asked);
        assert_eq!(connection.check(&mut wire), Health::Asked);
        let ping = wire.up.pop().unwrap();
        assert_eq!(ping[3], kind::PING);
        assert!(wire.up.is_empty());
        assert_eq!(connection.wake_at(), Some(later + LEAST_PATIENCE));
        let late = later + LEAST_PATIENCE;
        connection.receive(late, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Late);
        assert!(connection.wants_spare() && !connection.wants_spare());
        assert_eq!(connection.wake_at(), Some(later + PATIENCE));

        connection.receive(later + PATIENCE, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Doubtful);
        assert_eq!(connection.wake_at(), Some(now + GIVE_UP));
        // It may still come back.
        come(&mut wire, kind::PING, flag::ACK, 0, &ping[FRAME_HEADER..]);
        connection.receive(later + PATIENCE, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Good);

        let (mut connection, mut wire, now) = heard();
        let later = now + QUIET_AFTER;
        connection.receive(later, &mut wire).unwrap();
        connection.check(&mut wire);
        let error = connection.receive(now + GIVE_UP, &mut wire);
        assert_eq!(error.unwrap_err().reason, Reason::Timeout);
    }

    #[test]
    fn a_freeze_inside_a_frame_is_silence() {
        let (mut connection, mut wire, now) = heard();
        // The head of a PING frame, and never the rest.
        wire.down.push_slice(&[0, 0, 8, kind::PING, 0]);
        connection.receive(now, &mut wire).unwrap();
        let later = now + QUIET_AFTER;
        connection.receive(later, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Asked);
        let end = now + GIVE_UP;
        assert!(connection.receive(end, &mut wire).is_err());
    }

    #[test]
    fn news_is_news_once() {
        let (mut connection, mut wire, now) = heard();
        come(&mut wire, kind::PING, 0, 0, &[1; 8]);
        connection.receive(now, &mut wire).unwrap();
        assert!(connection.has_news());
        connection.receive(now, &mut wire).unwrap();
        assert!(!connection.has_news());
        // The head of a frame is news, and what lies here from then on is not.
        wire.down.push_slice(&[0, 0, 8, kind::PING, 0]);
        connection.receive(now, &mut wire).unwrap();
        assert!(connection.has_news());
        connection.receive(now, &mut wire).unwrap();
        assert!(!connection.has_news());
    }

    /// Asked, and other connections hear something after so many seconds each. When this one is
    /// given up, in seconds.
    fn given_up_after(news: &[u64]) -> u64 {
        let (mut connection, mut wire, now) = heard();
        let asked = now + QUIET_AFTER;
        connection.receive(asked, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Asked);
        for second in 1..200 {
            let time = asked + Duration::from_secs(second);
            if connection.receive(time, &mut wire).is_err() {
                return second;
            }
            if news.contains(&second) {
                connection.heard_elsewhere();
            }
        }
        panic!("never given up");
    }

    #[test]
    fn after_a_change_of_network_nobody_waits_for_the_old_one() {
        let (mut connection, mut wire, now) = heard();
        connection.question(true);
        connection.receive(now, &mut wire).unwrap();
        let end = now + PING_TIMEOUT;
        assert!(connection.receive(end - LEAST_MARGIN, &mut wire).is_ok());
        assert!(connection.receive(end, &mut wire).is_err());
    }

    #[test]
    fn a_silent_connection_is_given_up_when_the_network_works() {
        // The others work all the time: only this one is dead.
        let always: Vec<u64> = (1..200).collect();
        assert_eq!(given_up_after(&always), PING_TIMEOUT.as_secs());
        // Nobody hears anything: the network may come back.
        assert_eq!(given_up_after(&[]), (GIVE_UP - QUIET_AFTER).as_secs());
        // The others have little to do. Their pauses do not keep the dead one.
        let seldom: Vec<u64> = (1..40).map(|number| number * 5).collect();
        assert_eq!(given_up_after(&seldom), PING_TIMEOUT.as_secs());
        // It is back after half a minute. TCP may need as long again.
        for back in [30, 50] {
            let later: Vec<u64> = (back..200).collect();
            assert_eq!(given_up_after(&later), back * 2);
        }
    }

    #[test]
    fn only_a_silent_connection_in_use_wants_a_probe() {
        let after = Duration::from_secs(5);
        let asked = || {
            let (mut connection, mut wire, now) = heard();
            connection.probe_after = Some(after);
            connection.downloads.is_fast = Some(true);
            let asked = now + QUIET_AFTER;
            connection.receive(asked, &mut wire).unwrap();
            assert_eq!(connection.check(&mut wire), Health::Asked);
            (connection, wire, asked)
        };
        let (mut connection, mut wire, at) = asked();
        assert_eq!(connection.probe_at(), Some(at + after));
        connection.receive(at + after, &mut wire).unwrap();
        assert!(connection.wants_probe());
        connection.set_probed();
        assert!(!connection.wants_probe());

        // The target thinks, the server answers.
        let (mut connection, mut wire, at) = asked();
        let ping = wire.up.pop().unwrap();
        come(&mut wire, kind::PING, flag::ACK, 0, &ping[FRAME_HEADER..]);
        connection.receive(at + after, &mut wire).unwrap();
        assert!(!connection.wants_probe());

        // Nobody waits, or the network is slow.
        let (mut connection, mut wire, _) = asked();
        connection.forget(1, &mut wire);
        assert_eq!(connection.probe_at(), None);
        let (mut connection, _, _) = asked();
        connection.downloads.is_fast = Some(false);
        assert_eq!(connection.probe_at(), None);
    }

    /// Bytes that come together after a pause show nothing: they may have waited on the way.
    #[test]
    fn downloads_tell_a_fast_network_from_a_slow_one() {
        let start = Instant::now();
        // So many bytes every so many milliseconds.
        let seen = |bytes, millis: u64| {
            let mut downloads = Downloads::default();
            for number in 0..100 {
                downloads.arrive(start + Duration::from_millis(number * millis), bytes);
            }
            downloads.is_fast
        };
        assert_eq!(seen(1_400, 117), Some(false));
        assert_eq!(seen(1_400, 10), Some(true));
        assert_eq!(seen(14_000, 80), Some(true));
        assert_eq!(seen(14_000, 1_200), None);
        assert_eq!(seen(50, 100), None);
    }

    /// What is on its way delays an answer by as long as the network showed that it takes.
    #[test]
    fn uploads_tell_how_long_an_answer_may_take() {
        let start = Instant::now();
        let after = |millis| start + Duration::from_millis(millis);
        let mut uploads = Uploads::default();
        uploads.send(start, 1_000);
        assert_eq!(uploads.queue(1_000), Duration::ZERO);
        uploads.send(start, 61_000);
        // Nothing is known: a slow network.
        assert_eq!(uploads.queue(62_000), Duration::from_millis(4_996));
        // It is a fast one.
        uploads.arrive(after(100), 20_000);
        assert_eq!(uploads.queue(62_000), Duration::from_millis(199));
        uploads.arrive(after(300), 62_000);
        assert_eq!(uploads.queue(62_000), Duration::ZERO);
        // After a rest the time begins anew, and a few bytes do not make it look slow.
        uploads.send(after(60_000), 500);
        uploads.arrive(after(60_500), 62_500);
        uploads.send(after(61_000), 102_048);
        assert!(uploads.queue(164_548) < Duration::from_millis(600));
        // More window than there were bytes: the server only gave more.
        uploads.arrive(after(61_100), u64::MAX);
        assert_eq!(uploads.arrived, uploads.sent);
    }

    /// Nobody uses the network: the `PING` of the idle connection finds out.
    #[test]
    fn a_connection_that_waits_is_given_up_after_a_minute_of_silence() {
        let (mut connection, mut wire, now) = heard();
        connection.request(&fields(), true, &mut wire);
        for second in 1..60 {
            let time = now + Duration::from_secs(second);
            assert!(connection.receive(time, &mut wire).is_ok(), "{second}");
        }
        assert!(connection.receive(now + GIVE_UP, &mut wire).is_err());
    }

    #[test]
    fn data_that_comes_is_as_good_as_the_answer() {
        let (mut connection, mut wire, now) = heard();
        let later = now + QUIET_AFTER;
        connection.receive(later, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Asked);
        come(&mut wire, kind::PING, 0, 0, &[1; 8]);
        let end = later + PING_TIMEOUT;
        connection.receive(end, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Good);
    }

    /// Bytes from before the change may still lie in the system: only a new answer counts.
    #[test]
    fn after_a_change_of_network_only_a_new_answer_counts() {
        let (mut connection, mut wire, now) = heard();
        connection.question(true);
        assert_eq!(connection.check(&mut wire), Health::Doubtful);
        connection.receive(now, &mut wire).unwrap();
        let ping = wire.up.pop().unwrap();
        come(&mut wire, kind::PING, flag::ACK, 0, &[0; 8]);
        connection.receive(now, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Doubtful);
        come(&mut wire, kind::PING, flag::ACK, 0, &ping[FRAME_HEADER..]);
        connection.receive(now, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Good);

        connection.question(false);
        connection.receive(now, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Asked);
    }

    /// Small data nobody answers: a gRPC server hangs up on the third `PING`.
    #[test]
    fn uploads_do_not_ask_without_end() {
        let (mut connection, mut wire, mut now) = heard();
        let mut pings: u64 = 0;
        for _ in 0..10 {
            now += QUIET_AFTER * 2;
            connection.receive(now, &mut wire).unwrap();
            connection.send(1, b"x", false, &mut wire);
            while let Some(sent) = wire.up.pop() {
                if sent[3] == kind::PING {
                    pings += 1;
                    let number = &sent[FRAME_HEADER..];
                    come(&mut wire, kind::PING, flag::ACK, 0, number);
                }
            }
            connection.receive(now, &mut wire).unwrap();
        }
        assert_eq!(pings, u64::from(MAX_ASKS));

        // Then a request is the question, and any word is the answer.
        assert_eq!(connection.check(&mut wire), Health::Good);
        connection.request(&fields(), true, &mut wire);
        assert_eq!(wire.up.pop().unwrap()[3], kind::HEADERS);
        assert!(wire.up.is_empty());
        connection.receive(now + PATIENCE, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Doubtful);
        // A slow answer is no reason to break the others.
        connection.receive(now + PING_TIMEOUT, &mut wire).unwrap();
        come(&mut wire, kind::HEADERS, flag::END_HEADERS, 3, OK);
        connection.receive(now + PING_TIMEOUT, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Good);
    }

    /// The `PING` stands behind our own data, and the server has nothing to say meanwhile.
    #[test]
    fn a_queue_that_moves_is_a_sign_of_life() {
        let (mut connection, mut wire, mut now) = heard();
        while connection.quota(1, &wire) > 0 {
            connection.send(1, &[0; 5_000], false, &mut wire);
        }
        connection.question(false);
        connection.receive(now, &mut wire).unwrap();
        connection.credit(&mut wire);
        while wire.up.len() > 5_000 {
            now += PATIENCE / 2;
            wire.up.skip(3_000);
            connection.receive(now, &mut wire).unwrap();
            connection.credit(&mut wire);
            assert_ne!(connection.check(&mut wire), Health::Doubtful);
        }
        connection.receive(now + PATIENCE, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Doubtful);
    }

    #[test]
    fn leaving_breaks_only_what_the_server_did_not_see() {
        let (mut connection, mut wire, now) = start();
        assert_eq!(connection.request(&fields(), true, &mut wire), 3);
        come(&mut wire, kind::GOAWAY, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]);
        connection.receive(now, &mut wire).unwrap();
        assert!(connection.is_leaving() && !connection.has_place());
        assert!(connection.exchange(1).unwrap().broken.is_none());
        assert!(connection.exchange(3).unwrap().broken.is_some());
    }

    #[test]
    fn nonsense_is_an_error_and_not_a_panic() {
        let whole = flag::END_HEADERS;
        let bad: [(u8, u8, u32, &[u8]); 13] = [
            (kind::DATA, 0, 1, b"before the headers"),
            (kind::DATA, 0, 5, b"a stream not opened"),
            (kind::DATA, 0, 2, b"a stream of the server"),
            (kind::DATA, flag::PADDED, 1, b""),
            (kind::HEADERS, whole, 0, OK),
            (kind::HEADERS, whole | flag::PADDED, 1, &[9, 0x88]),
            (kind::HEADERS, whole | flag::PRIORITY, 1, &[0, 0]),
            (kind::HEADERS, whole, 1, &[0xff]),
            (kind::CONTINUATION, whole, 1, OK),
            (kind::SETTINGS, 0, 0, &[1]),
            (kind::PUSH_PROMISE, whole, 1, &[0, 0, 0, 2, 0x82]),
            (kind::WINDOW_UPDATE, 0, 0, &[0x7f, 0xff, 0xff, 0xff]),
            (kind::GOAWAY, 0, 0, &[0; 3]),
        ];
        for (kind, flags, id, payload) in bad {
            let (mut connection, mut wire, now) = start();
            come(&mut wire, kind, flags, id, payload);
            let error = connection.receive(now, &mut wire).unwrap_err();
            assert_eq!(error.reason, Reason::Protocol, "{kind} {payload:x?}");
        }

        let mut random = SeededRandom(5);
        for _ in 0..20_000 {
            let (mut connection, mut wire, now) = start();
            come(&mut wire, kind::HEADERS, flag::END_HEADERS, 1, OK);
            for _ in 0..6 {
                let mut bytes = [0; 24];
                random.fill(&mut bytes);
                let size = usize::from(bytes[0] % 20);
                let id = u32::from(bytes[3] % 3);
                come(&mut wire, bytes[1] % 11, bytes[2], id, &bytes[4..4 + size]);
            }
            let _ = connection.receive(now, &mut wire);
        }
    }

    #[test]
    fn a_flood_of_pings_ends() {
        let (mut connection, mut wire, now) = start();
        let flooded = (0..100_000).find_map(|_| {
            come(&mut wire, kind::PING, 0, 0, &[1; 8]);
            connection.receive(now, &mut wire).err()
        });
        assert_eq!(flooded.unwrap().reason, Reason::Protocol);
    }
}
