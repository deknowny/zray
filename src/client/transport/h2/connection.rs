//! One HTTP/2 connection (RFC 9113), the client's side.
//!
//! Its first bytes and its flow control windows are Chrome's: the TLS below introduces itself
//! as that browser, and a CDN in the middle sees both.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use zray_machine::{DialError, Duplex, Pipe, Reason, Stage};

use super::super::carrier::{Health, Pulse, Reach};
use super::super::whole_piece;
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
/// So much of one answer comes before anybody reads.
pub(crate) const STREAM_WINDOW: usize = 6 * 1024 * 1024;
/// And so much over one connection.
pub(crate) const CONNECTION_WINDOW: usize = 15 * 1024 * 1024;

/// What both windows are before anybody changes them.
const INITIAL_WINDOW: i64 = 65_535;
/// Less of the connection's window is not worth a frame, unless there is no more of it.
const LEAST_RETURN: usize = 64 * 1024;
/// Whatever was read of a window goes back with the first read so long after the last time.
const RETURN_AFTER: Duration = Duration::from_secs(5);
/// Behind so much of an answer the rest waits for a reader that does not keep up. One turn of the
/// connection's task reads no more.
const NEAR: usize = 64 * 1024;
/// With more than this unread, the others return the connection's window sooner than by halves.
const MUCH_UNREAD: usize = STREAM_WINDOW / 2;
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
/// The same while the server has not confirmed all we sent: an upload that fell silent asks nothing by
/// itself, and nobody else may come who would. Chrome asks after the same time, but only when it sends.
const UNCONFIRMED_FOR: Duration = Duration::from_secs(10);
/// What is on its way on a slow network keeps an answer back by no more than this.
const MOST_QUEUE: Duration = Duration::from_secs(45);
/// Where the line was measured, it may be more, up to so much silence in all. A living line of 12 KB/s
/// behind a queue of a megabyte was silent for up to 59 s, again and again.
const MOST_SLOW: Duration = Duration::from_secs(90);
/// So long without news of an upload and then some: the line shows how slow it is.
const PAUSE: Duration = Duration::from_secs(5);
/// The speed of an upload is looked at from so long ago, up to twice this, or from before the last pause.
const LATELY: Duration = Duration::from_secs(20);
/// An older measurement says nothing about the line now.
const FRESH: Duration = Duration::from_secs(60);
/// Nanoseconds. What a line carries is reckoned in bytes a second times these, or many small writes would
/// lose a part of it each time.
const SECOND: i128 = 1_000_000_000;
/// How long the answer to any question may take. Then the connection is dead, unless
/// [`Connection::silence`] says otherwise.
const PING_TIMEOUT: Duration = Duration::from_secs(15);
/// The system has just taken something, for the first time in long. A living line takes again within this time, or
/// the server answers. See [`Connection::reprieve`].
const REPRIEVE: Duration = Duration::from_secs(2);
/// More silence than this is not waited for, whatever the application says.
const MOST_SILENCE: Duration = Duration::from_secs(24 * 3600);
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
/// `PING`s that go along with requests until the server sends headers or data. gRPC servers
/// hang up on a client that asks for the third time without any.
const MAX_ASKS: u32 = 2;
/// So many more while a request waits for its target, unless the server is one of those.
const MORE_ASKS: u32 = 3;
/// The answer to a [`Probe`] is not waited for any longer. With what comes after it an application hears of
/// a loss within 90 s.
const PROBE_TIMEOUT: Duration = Duration::from_secs(85);
/// Not more often than this, whatever goes out meanwhile.
const PROBE_PAUSE: Duration = Duration::from_secs(2);
/// A connection nobody uses that was silent for so long, and may not ask any more, gets a request only
/// if there is no other: the strictest networks have forgotten it by then. Sooner it is likelier to
/// live than to be worth another handshake.
const FORGOTTEN_AFTER: Duration = Duration::from_secs(30);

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

const PROTOCOL_ERROR: u32 = 1;
const STREAM_CLOSED: u32 = 5;
const CANCEL: u32 = 8;
const REFUSED_STREAM: u32 = 7;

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
    /// See [`Connection::is_refused`].
    is_refused: bool,
    /// Some headers came, if only of an interim response.
    is_heard: bool,
    window: i64,
    is_sent: bool,
    /// Where the last piece of its body ends among all that was put in the wire.
    sent_to: u64,
    /// The same, and headers that end the request count, too: they may carry the data.
    out_to: u64,
    /// Body bytes sent on the connection up to the last of its own.
    behind: u64,
    /// See [`Connection::reach`]: the server has so many of the connection's body bytes, and since when that
    /// is known.
    there: Option<(u64, Instant)>,
    /// `behind` when somebody began to wait for that, and when.
    waits: Option<(u64, Instant)>,
    /// See [`Connection::is_cut`].
    is_cut: bool,
    /// Body bytes the server was not yet given new window for.
    owed: usize,
    returns: Returns,
    /// The part of [`Connection::queued`] that is in `body`.
    queued: usize,
    /// Counted in [`Connection::running`].
    is_running: bool,
}

/// When a window was given back.
#[derive(Clone, Copy, Debug)]
struct Returns {
    /// The last time, or when the window began.
    at: Instant,
    /// Read since then, at the last look.
    read: usize,
}

impl Returns {
    const fn new(at: Instant) -> Self {
        Self { at, read: 0 }
    }

    /// `read` bytes were not given back yet. Whether they are now: if there are `least`, or if some of them were
    /// read just now and the last time is [`RETURN_AFTER`] ago.
    fn is_due(&mut self, now: Instant, read: usize, least: usize) -> bool {
        let is_news = read > std::mem::replace(&mut self.read, read);
        let is_long = now.saturating_duration_since(self.at) >= RETURN_AFTER;
        let is_due = read > 0 && (read >= least || is_news && is_long);
        if is_due {
            *self = Self::new(now);
        }
        is_due
    }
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
    /// The same without what the line has carried since the last word of the server: an application that
    /// writes little is as slow as a slow line, but has no queue.
    queued: u64,
}

/// A request that is the present [`Question`].
#[derive(Debug)]
struct Tried {
    id: u32,
    sent: Instant,
    /// Inside the `PING` that went out behind it.
    ping: Option<u64>,
    /// When that was answered, and the response had not begun.
    answered_at: Option<Instant>,
    /// When the server first said anything after it.
    heard_at: Option<Instant>,
    /// The connection was silent before, so the application's data waits for that.
    is_alone: bool,
    /// Without a word of the server until then the connection is dead, if [`Connection::is_answered_early`].
    until: Instant,
}

/// A `PING` behind what fills a closed window. The answer says that the server has all of it. It asks
/// nothing about the connection's life: that is what a [`Question`] is for, and none of its times change.
/// But if a server counts `PING`s, there is one question less until it sends headers or data. With others
/// these are counted apart. A server that never answers one gets no other.
#[derive(Debug)]
struct Probe {
    /// Inside the `PING`.
    ping: u64,
    sent: Instant,
    /// Body bytes sent before it on this connection.
    behind: u64,
}

/// When, and how many body bytes had arrived then.
type Mark = (Instant, u64);

/// A time through which something was on its way up.
#[derive(Debug)]
struct Busy {
    /// The speed is reckoned from here.
    from: Mark,
    /// And from here once that is long ago.
    next: Mark,
    last: Mark,
    sent_at: Instant,
}

impl Busy {
    const fn new(mark: Mark) -> Self {
        Self {
            from: mark,
            next: mark,
            last: mark,
            sent_at: mark.0,
        }
    }

    /// More has arrived. A pause that is over counts, with what came before it left out: a line that
    /// was fast a moment ago would look fast for minutes. One that lasts proves nothing, because a
    /// server that is gone is as silent.
    fn arrive(&mut self, mark: Mark) {
        let since = |then: Mark| mark.0.saturating_duration_since(then.0);
        if since(self.last) >= PAUSE {
            self.from = self.last;
            self.next = mark;
        } else if since(self.next) >= LATELY {
            self.from = self.next;
            self.next = mark;
        }
        self.last = mark;
    }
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
    /// The same time as `since`, looked at more closely.
    busy: Option<Busy>,
    /// Bytes a second in the last part of it, and when that was seen. Only how long a silent connection
    /// is kept depends on this: a new request beside it does not wait longer because the line was slow.
    lately: Option<(Instant, u64)>,
    /// When the server was last heard, and what had been sent then or within [`QUIET_AFTER`]: its word may
    /// have made room for more.
    known: Option<(Instant, u64)>,
    /// What was sent later, into the silence, and is not carried yet if the line is as fast as lately, and
    /// when that was so. In bytes times [`SECOND`]. Below zero: one second of the line is free, or an even
    /// stream would look like a queue.
    rest: Option<(Instant, i128)>,
}

impl Uploads {
    /// `true`: it counts as sent at the last word of the server.
    fn send(&mut self, now: Instant, bytes: u64) -> bool {
        self.since.get_or_insert((now, self.arrived));
        let new = Busy::new((now, self.arrived));
        let busy = self.busy.get_or_insert(new);
        // A little may stay unconfirmed while the application has nothing to send: that is no pause of
        // the line.
        let is_long = |then| now.saturating_duration_since(then) >= PAUSE;
        if is_long(busy.sent_at) && is_long(busy.last.0) {
            *busy = Busy::new((now, self.arrived));
        }
        busy.sent_at = now;
        self.sent += bytes;
        if let Some((at, known)) = &mut self.known
            && now.saturating_duration_since(*at) < QUIET_AFTER
        {
            *known = self.sent;
            self.rest = Some((now, 0));
            return true;
        }
        let rest = self.exact_rest(now) + i128::from(bytes) * SECOND;
        self.rest = Some((now, rest));
        false
    }

    /// The server said something.
    const fn hear(&mut self, now: Instant) {
        self.known = Some((now, self.sent));
        self.rest = Some((now, 0));
    }

    /// Whole bytes of [`Uploads::rest`].
    fn rest_at(&self, now: Instant) -> i64 {
        i64::try_from(self.exact_rest(now) / SECOND).unwrap_or(i64::MAX)
    }

    fn exact_rest(&self, now: Instant) -> i128 {
        let (at, rest) = self.rest.unwrap_or((now, 0));
        let rate = self.lately.map_or(0, |(_, rate)| i128::from(rate));
        let time = now.saturating_duration_since(at).as_nanos() as i128;
        rest.saturating_sub(rate.saturating_mul(time))
            .max(-rate * SECOND)
    }

    /// See [`Question::queued`]. `behind`: all that was sent.
    fn queued(&self, now: Instant, behind: u64) -> u64 {
        self.known.map_or(behind, |(_, known)| {
            known.saturating_add_signed(self.rest_at(now).max(0))
        })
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
        if let Some(busy) = &mut self.busy {
            busy.arrive((now, count));
            let (at, before) = busy.from;
            let bytes = count - before;
            let time = now.saturating_duration_since(at);
            let rate = bytes * 1_000 / time.as_millis().max(1) as u64;
            // Few in a long time say it as well, if more were on their way. And few in a short one say
            // that the line is not as slow as it was.
            let is_enough = bytes >= ENOUGH || (time >= PAUSE && self.sent - count >= ENOUGH);
            if is_enough || self.lately.is_some_and(|(_, known)| rate > known) {
                self.lately = Some((now, rate.max(1)));
            }
        }
        if count == self.sent {
            self.since = None;
            self.busy = None;
        }
    }

    /// How long they may keep the answer to a question back that was sent after `behind` bytes.
    fn queue(&self, behind: u64) -> Duration {
        let bytes = behind.saturating_sub(self.arrived).saturating_sub(FEW);
        Duration::from_millis(bytes * 1_000 / self.rate.unwrap_or(SLOW_RATE))
    }

    /// The same for a connection that may say nothing for `silence` anyway, by what the line did lately.
    fn delay(&self, now: Instant, behind: u64, silence: Duration) -> Duration {
        let most = MOST_SLOW.saturating_sub(silence).max(MOST_QUEUE);
        self.measured(now, self.queued(now, behind))
            .map_or_else(|| self.queue(behind).min(MOST_QUEUE), |time| time.min(most))
    }

    /// The same as far as the line was measured shortly before the question, sent at `asked`, or before the
    /// last word of the server if that came later. What was on its way at that word counts, also if it was
    /// sent after the question: what is lost goes out again behind it. `queued`: see [`Question::queued`].
    /// What was sent into the silence after the question does not count, or a dead connection would live by
    /// what is written into it.
    fn measured(&self, asked: Instant, queued: u64) -> Option<Duration> {
        let (heard_at, known) = self.known.unwrap_or((asked, 0));
        let is_fresh = |at| asked.max(heard_at).saturating_duration_since(at) <= FRESH;
        let (_, rate) = self.lately.filter(|(at, _)| is_fresh(*at))?;
        let bytes = known.max(queued).saturating_sub(self.arrived);
        Some(Duration::from_millis(
            bytes.saturating_sub(FEW) * 1_000 / rate,
        ))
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
    /// How many of them are not over.
    running: usize,
    /// Bytes in the bodies of all, as they were at the last [`Connection::credit`].
    queued: usize,
    /// Whose bodies may have changed since then. Most exchanges are silent: nothing done for every
    /// frame may go over all of them.
    stirred: BTreeSet<u32>,
    /// See [`Connection::take_changed`].
    changed: BTreeSet<u32>,
    next_id: u32,
    window: i64,
    peer_stream_window: i64,
    peer_max_streams: u32,
    owed: usize,
    returns: Returns,
    is_leaving: bool,
    /// See [`Connection::took_at_most`].
    took_at_most: Option<u32>,
    /// The highest number of a request with a part of an answer.
    last_answered: u32,
    last_heard: Instant,
    /// Bytes of an unfinished frame that were there the last time.
    unread: usize,
    question: Option<Question>,
    /// The last one, until it is answered.
    probe: Option<Probe>,
    probed_at: Option<Instant>,
    /// How many since the last headers or data, if the server does not count them.
    probes: u32,
    /// The server has so many body bytes, and when it said so.
    reached: Option<(u64, Instant)>,
    /// The server has not said a word yet.
    is_unheard: bool,
    /// Bytes that waited to be sent the last time.
    unsent: usize,
    /// How much the line had taken when somebody [in line](Connection::in_line_until) looked last, and since when
    /// it has been no more.
    stands: Option<(u64, Instant)>,
    /// When the system first took some of them after a silence, and since then no word came. Once
    /// alone proves nothing.
    took_at: Option<Instant>,
    /// See [`Connection::reprieve`]. Until the next word of the server.
    reprieved_until: Option<Instant>,
    /// `PING`s so far.
    pings: u64,
    /// `PING`s since the last headers or data.
    asks: u32,
    /// The last question, a request or a `PING`.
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
    /// Data of an upload has used up a window since the last `PING` about that: the first time.
    stopped: Option<Instant>,
    /// The window was what held uploads back, and nobody was told yet.
    was_limited: bool,
    /// The usual round trip and how much it varies, as RFC 6298 smooths them for TCP.
    usual_trip: Option<(Duration, Duration)>,
    /// A request got no sign of life here. Until there is one, new requests go elsewhere.
    is_shunned: bool,
    uploads: Uploads,
    /// The network under it changed: doubtful until it answers a new `PING`.
    is_suspect: bool,
    /// Opened because another one fell silent, and that one is still in doubt. When both are
    /// silent the network is rather slow than dead: this one gets the longest patience.
    pub(super) is_replacement: bool,
    /// The server may hang up on a client with too many `PING`s.
    pub(super) counts_pings: bool,
    /// Send a `PING` at the next occasion.
    must_ask: bool,
    /// It has said so, and no `PING` has gone out since: one goes behind whatever is sent next.
    is_hinted: bool,
    /// The last request that was a question, until its response begins.
    tried: Option<Tried>,
    /// Those that went out behind it while the server said nothing: the next is the question if it is cancelled.
    tried_later: VecDeque<Tried>,
    /// See [`Carrier::trust_answers`](crate::client::transport::carrier::Carrier::trust_answers).
    is_answered_early: bool,
    /// See [`Carrier::take_held`](crate::client::transport::carrier::Carrier::take_held).
    held: Option<bool>,
    /// How often something came.
    words: u64,
    elsewhere: Option<Elsewhere>,
    /// See [`crate::client::Limits::silence`].
    pub(super) silence: Duration,
    /// The last [`Connection::receive`] found something new.
    has_news: bool,
    /// The time of the last [`Connection::receive`].
    now: Instant,
    /// While data goes out, a `PING` goes only right behind some of it, see [`Connection::ask_behind`].
    pub(super) asks_behind: bool,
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
            running: 0,
            queued: 0,
            stirred: BTreeSet::new(),
            changed: BTreeSet::new(),
            next_id: 1,
            window: INITIAL_WINDOW,
            peer_stream_window: INITIAL_WINDOW,
            // Until the server says otherwise (Chrome assumes the same).
            peer_max_streams: 100,
            owed: 0,
            returns: Returns::new(now),
            is_leaving: false,
            took_at_most: None,
            last_answered: 0,
            last_heard: now,
            unread: 0,
            question: Some(Question {
                ping: None,
                sent: now,
                deadline: Some(now + PING_TIMEOUT),
                must_wait: false,
                has_spare: false,
                behind: 0,
                queued: 0,
            }),
            is_unheard: true,
            unsent: 0,
            stands: None,
            took_at: None,
            reprieved_until: None,
            probe: None,
            probed_at: None,
            probes: 0,
            reached: None,
            pings: 0,
            asks: 0,
            asked_at: None,
            hello_at: Some(now),
            round_trip: None,
            least_trip: None,
            top_window: INITIAL_WINDOW,
            full: None,
            stopped: None,
            was_limited: false,
            usual_trip: None,
            is_shunned: false,
            uploads: Uploads::default(),
            is_suspect: false,
            is_replacement: false,
            counts_pings: true,
            must_ask: false,
            is_hinted: false,
            tried: None,
            tried_later: VecDeque::new(),
            is_answered_early: false,
            held: None,
            words: 0,
            elsewhere: None,
            silence: PING_TIMEOUT,
            has_news: false,
            now,
            asks_behind: false,
            keep_alive,
        }
    }

    /// Whether the server takes one more request now.
    pub(crate) fn has_place(&self) -> bool {
        !self.is_leaving && self.running < self.peer_max_streams as usize
    }

    /// Answers nobody reads hold so much of the window that a new one would hardly get through.
    pub(crate) const fn is_clogged(&self) -> bool {
        self.queued > CONNECTION_WINDOW - STREAM_WINDOW
    }

    /// As if answers that nobody reads held the whole window.
    #[cfg(test)]
    pub(super) const fn clog(&mut self) {
        self.queued = CONNECTION_WINDOW;
    }

    /// See [`Carrier::wants_relief`](crate::client::transport::carrier::Carrier::wants_relief).
    /// It may well be quiet: the server has sent all it could.
    pub(crate) fn wants_relief(&self) -> bool {
        let must_wait = self.question.as_ref().is_some_and(|one| one.must_wait);
        self.is_clogged() && !self.is_doubtful() && !must_wait
    }

    /// Whether it has seen no request yet.
    pub(crate) const fn is_fresh(&self) -> bool {
        self.next_id == 1
    }

    /// How many requests the server took before its last `GOAWAY`, if it came without an error while
    /// some were running: one that closes an idle connection says nothing about a limit. A number that
    /// we have not reached yet neither.
    pub(crate) const fn took_at_most(&self) -> Option<u32> {
        self.took_at_most
    }

    pub(crate) const fn answered(&self) -> u32 {
        self.last_answered.div_ceil(2)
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

    /// See [`Carrier::look`](crate::client::transport::carrier::Carrier::look).
    pub(crate) fn look(&self) -> Health {
        if self.is_doubtful() {
            return Health::Doubtful;
        }
        let must_wait = self.question.as_ref().is_some_and(|one| one.must_wait);
        if !self.is_quiet() && !must_wait {
            Health::Good
        } else if self.spare_at().is_some_and(|at| self.now >= at) {
            Health::Late
        } else if must_wait {
            Health::Asked
        } else {
            Health::Quiet
        }
    }

    pub(crate) const fn words(&self) -> u64 {
        self.words
    }

    pub(crate) const fn take_held(&mut self) -> Option<bool> {
        self.held.take()
    }

    /// See [`Carrier::trust_answers`](crate::client::transport::carrier::Carrier::trust_answers).
    pub(crate) const fn trust_answers(&mut self, is_early: bool) {
        self.is_answered_early = is_early;
    }

    /// The application's data goes out with the server's first word, see [`Tried::is_alone`]. A response that
    /// begins sooner after it than this did not wait for the data.
    fn early(&self) -> Duration {
        self.least_trip.unwrap_or_default() * 3 / 4
    }

    /// When a tried request with a `PING` behind it has waited too long for its response.
    fn held_at(&self) -> Option<Instant> {
        let tried = self.tried.as_ref().filter(|tried| tried.is_alone)?;
        Some(tried.answered_at? + self.early())
    }

    /// The response to a tried request begins now, or the time for that is over.
    fn judge(&mut self) {
        let is_held = self.held_at().is_some_and(|at| self.now >= at);
        let early = self.early();
        let Some(tried) = self.tried.take() else {
            return;
        };
        if is_held {
            // So soon after the request a server may only be a little slow.
            if self.now >= tried.sent + LEAST_SPARE_DELAY {
                self.held = Some(true);
            }
        } else if tried.is_alone && tried.heard_at.is_none_or(|at| self.now < at + early) {
            self.held = Some(false);
        }
    }

    /// See [`Carrier::stop_trying`](crate::client::transport::carrier::Carrier::stop_trying).
    pub(crate) fn stop_trying(&mut self) {
        self.tried = None;
        self.tried_later.clear();
        if self.is_only_tried() {
            self.question = None;
        }
    }

    /// The present question is a request, and nothing ends the connection if no answer comes.
    fn is_only_tried(&self) -> bool {
        let question = self.question.as_ref();
        question.is_some_and(|one| one.ping.is_none() && one.deadline.is_none())
    }

    /// See [`Carrier::ask_late`](crate::client::transport::carrier::Carrier::ask_late).
    pub(crate) fn ask_late(&mut self, wire: &mut Duplex) {
        if self.tried.is_none() || !self.is_only_tried() || !self.may_ask() {
            return;
        }
        self.ask_as_well(wire);
    }

    /// Sends a `PING`, whether there is a question without one or none. That is as late as before.
    fn ask_as_well(&mut self, wire: &mut Duplex) {
        let before = self.question.as_ref().map(|one| (one.sent, one.has_spare));
        self.send_ping(false, wire);
        if let (Some((since, has_spare)), Some(question)) = (before, &mut self.question) {
            question.sent = since;
            question.has_spare = has_spare;
            if let Some(tried) = &mut self.tried {
                tried.ping = Some(self.pings);
            }
        }
    }

    /// Sends a `PING` behind data after more than [`UNCONFIRMED_FOR`] of silence, unless one is under way.
    fn ask_behind(&mut self, wire: &mut Duplex) {
        let silence = self.now.saturating_duration_since(self.last_heard);
        let is_asked = self.question.as_ref().is_some_and(|one| one.ping.is_some());
        let is_due = silence > UNCONFIRMED_FOR || self.is_hinted;
        if is_due && !is_asked && self.probe.is_none() && !self.is_unheard {
            self.ask_as_well(wire);
        }
    }

    /// See [`Carrier::ask_beside`](crate::client::transport::carrier::Carrier::ask_beside). Only a
    /// response makes room for more questions, and a connection nobody uses gets none.
    pub(crate) fn ask_beside(&mut self, wire: &mut Duplex) {
        if self.running > 0 || self.asks + 1 < MAX_ASKS {
            self.check(wire);
        }
    }

    /// See [`Carrier::is_unsure`](crate::client::transport::carrier::Carrier::is_unsure). One in use
    /// is asked by its keep-alive.
    pub(crate) fn is_unsure(&self) -> bool {
        self.running == 0 && self.is_forgotten()
    }

    /// See [`Carrier::is_forgotten`](crate::client::transport::carrier::Carrier::is_forgotten).
    pub(crate) fn is_forgotten(&self) -> bool {
        self.question.is_none()
            && self.asks >= MAX_ASKS
            && self.now.saturating_duration_since(self.last_heard) >= FORGOTTEN_AFTER
    }

    /// Takes a request now, without questions.
    pub(crate) fn is_good(&self) -> bool {
        self.has_place() && self.needs_no_question()
    }

    fn needs_no_question(&self) -> bool {
        let must_wait = self.question.as_ref().is_some_and(|one| one.must_wait);
        !self.is_doubtful() && !self.is_quiet() && !must_wait
    }

    /// See [`Carrier::has_place_after_one`](crate::client::transport::carrier::Carrier::has_place_after_one).
    /// A stream that we reset does not count any more. The server may have lowered its limit: if more than
    /// one has to go before there is a place, the first makes none, so it would be lost for nothing now, and
    /// all of them for one new request.
    pub(crate) fn has_place_after_one(&self) -> bool {
        let has_place = !self.is_leaving && self.running <= self.peer_max_streams as usize;
        has_place && self.needs_no_question()
    }

    /// Whether another connection should be opened because of the present question. Once.
    pub(crate) fn wants_spare(&mut self) -> bool {
        let question = self.question.as_mut();
        question.is_some_and(|one| !std::mem::replace(&mut one.has_spare, true))
    }

    pub(crate) fn spare_at(&self) -> Option<Instant> {
        let delay = self.round_trip.map_or(LEAST_PATIENCE, |trip| {
            (trip * 3 / 2).max(LEAST_SPARE_DELAY).min(self.patience())
        });
        self.question.as_ref().map(|one| one.sent + delay)
    }

    /// Silent for longer than an answer takes.
    pub(crate) fn is_doubtful(&self) -> bool {
        self.is_suspect || self.is_shunned || self.doubt_at().is_some_and(|at| self.now >= at)
    }

    /// See [`Carrier::overdue_at`](crate::client::transport::carrier::Carrier::overdue_at). What was sent before
    /// the `PING` adds its time.
    pub(crate) fn overdue_at(&self) -> Option<Instant> {
        let question = self.question.as_ref().filter(|one| one.ping.is_some())?;
        let patience = REPLACEMENT_PATIENCE + self.uploads.queue(question.behind);
        Some(question.sent.max(self.last_heard) + patience)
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

    pub(crate) fn is_quiet(&self) -> bool {
        self.is_hinted || self.now.saturating_duration_since(self.last_heard) >= QUIET_AFTER
    }

    /// The application has said that the process slept or that the network changed. With
    /// [`Connection::asks_behind`] nothing goes out for that alone, but for a `PING` after a change of network where
    /// somebody waits, and what is under way gets time again.
    fn hinted(&mut self, wire: &mut Duplex) {
        self.is_hinted = true;
        let end = self.now + PING_TIMEOUT;
        for tried in self.tried.iter_mut().chain(&mut self.tried_later) {
            tried.until = tried.until.max(end);
        }
        if self.is_suspect && self.running > 0 {
            // Who waits there sends nothing, and would never learn it.
            self.send_ping(true, wire);
        } else if let Some(question) = &mut self.question {
            question.must_wait = true;
            if let Some(deadline) = &mut question.deadline {
                *deadline = if self.is_suspect {
                    end
                } else {
                    end.max(*deadline)
                };
            }
        }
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
    /// another network, a connection seldom comes back. `behind`: see [`Question::behind`].
    fn last_chance(&self, behind: u64) -> Instant {
        let least = self.now + PING_TIMEOUT;
        if self.is_suspect {
            least
        } else {
            let end = least.max(self.last_heard + self.silence.min(MOST_SILENCE));
            let silence = end.saturating_duration_since(self.last_heard);
            end + self.uploads.delay(self.now, behind, silence)
        }
    }

    /// The answer to a `PING` that is under way may stand behind more than when it was asked for.
    fn prolong(&mut self) {
        let Some(behind) = self.question.as_ref().map(|one| one.behind) else {
            return;
        };
        let last_chance = self.last_chance(behind);
        for tried in self.tried.iter_mut().chain(&mut self.tried_later) {
            tried.until = tried.until.max(last_chance);
        }
        if let Some(Question {
            ping: Some(_),
            deadline: Some(deadline),
            ..
        }) = &mut self.question
        {
            *deadline = (*deadline).max(last_chance);
        }
    }

    fn send_ping(&mut self, must_wait: bool, wire: &mut Duplex) {
        self.is_hinted = false;
        self.pings += 1;
        self.asks = self.asks.saturating_add(1);
        self.asked_at = Some(self.now);
        push_frame(wire, kind::PING, 0, 0, &self.pings.to_be_bytes());
        self.question = Some(Question {
            ping: Some(self.pings),
            sent: self.now,
            deadline: Some(self.last_chance(self.uploads.sent)),
            must_wait,
            has_spare: false,
            behind: self.uploads.sent,
            queued: self.uploads.queued(self.now, self.uploads.sent),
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
        let id = self.send_headers(fields, is_last, wire);
        self.ask_along(wire);
        // Too many `PING`s already: then the request itself is the question.
        if self.question.is_none() && self.asks >= MAX_ASKS {
            self.question = Some(self.request_as_question());
        }
        id
    }

    /// See [`Carrier::try_request`](crate::client::transport::carrier::Carrier::try_request). Behind it goes a
    /// `PING` only after [`UNCONFIRMED_FOR`] of silence or if `asks_along`. A request with a body is no
    /// question: the server may answer after all of it.
    pub(crate) fn try_request(
        &mut self,
        fields: &[Field],
        is_last: bool,
        asks_along: bool,
        wire: &mut Duplex,
    ) -> u32 {
        let id = self.send_headers(fields, is_last, wire);
        if self.question.is_some() {
            if is_last && self.is_only_tried() {
                let later = self.tried(id, false);
                self.tried_later.push_back(later);
            }
            return id;
        }
        self.tried_later.clear();
        let silence = self.now.saturating_duration_since(self.last_heard);
        let is_alone = self.is_quiet();
        let asks_along =
            asks_along && is_last && is_alone || silence > UNCONFIRMED_FOR || self.is_hinted;
        if asks_along && self.may_ask() {
            self.send_ping(false, wire);
        } else if is_last {
            self.question = Some(self.request_as_question());
            self.asked_at = Some(self.now);
        } else {
            return id;
        }
        if is_last {
            self.tried = Some(self.tried(id, is_alone));
        }
        id
    }

    /// The request that has just gone out.
    fn tried(&self, id: u32, is_alone: bool) -> Tried {
        Tried {
            id,
            sent: self.now,
            ping: self.question.as_ref().and_then(|one| one.ping),
            answered_at: None,
            heard_at: None,
            is_alone,
            until: self.last_chance(self.uploads.sent),
        }
    }

    /// The request that was the question is cancelled. After a reset its response shows nothing, but the
    /// server owes one to the next as well, and that has the time from its own beginning. Without a next one a
    /// `PING` asks what is late: nobody else might, and the connection would stay in doubt without an end.
    fn try_next(&mut self, wire: &mut Duplex) {
        // What is late stays late, whoever cancels: new requests go elsewhere.
        let is_late = self.is_late();
        let next = if self.is_only_tried() {
            self.tried_later.pop_front()
        } else {
            // A `PING` has gone out since, and that has a deadline.
            None
        };
        let Some(next) = next else {
            if !is_late {
                self.stop_trying();
            } else if self.is_only_tried() && self.may_ask() {
                self.ask_as_well(wire);
            }
            return;
        };
        if let Some(question) = self.question.as_mut().filter(|_| !is_late) {
            question.sent = next.sent;
        }
        self.tried = Some(next);
    }

    /// Anything is an answer to it.
    fn request_as_question(&self) -> Question {
        Question {
            ping: None,
            sent: self.now,
            deadline: None,
            must_wait: false,
            has_spare: false,
            behind: self.uploads.sent,
            queued: self.uploads.queued(self.now, self.uploads.sent),
        }
    }

    fn send_headers(&mut self, fields: &[Field], is_last: bool, wire: &mut Duplex) -> u32 {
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
                is_refused: false,
                is_heard: false,
                window: self.peer_stream_window,
                is_sent: is_last,
                sent_to: 0,
                out_to: if is_last { wire.up.added() } else { 0 },
                behind: 0,
                there: None,
                waits: None,
                is_cut: false,
                owed: 0,
                returns: Returns::new(self.now),
                queued: 0,
                is_running: true,
            },
        );
        self.running += 1;
        id
    }

    pub(crate) fn exchange(&mut self, id: u32) -> Option<&mut Exchange> {
        let one = self.exchanges.get_mut(&id)?;
        self.stirred.insert(id);
        Some(one)
    }

    /// The exchanges something came for, or that broke, since the last time.
    pub(crate) fn take_changed(&mut self) -> BTreeSet<u32> {
        std::mem::take(&mut self.changed)
    }

    /// Something happened to the exchange. Called after every change but those of its window.
    fn note(&mut self, id: u32) {
        let Some(one) = self.exchanges.get_mut(&id) else {
            return;
        };
        self.changed.insert(id);
        self.stirred.insert(id);
        // What is over does not begin again.
        if one.is_running && one.is_over() {
            one.is_running = false;
            self.running -= 1;
        }
    }

    /// The server has said that it did nothing with the request (RFC 9113, 8.7): its number is above
    /// the last one a `GOAWAY` names, or the stream was reset with `REFUSED_STREAM`.
    pub(crate) fn is_refused(&self, id: u32) -> bool {
        self.exchanges.get(&id).is_some_and(|one| one.is_refused)
    }

    /// The connection broke, and what still waits in the wire goes nowhere.
    pub(super) fn cut(&mut self, wire: &Duplex) {
        for one in self.exchanges.values_mut() {
            one.is_cut |= one.sent_to > wire.up.removed();
        }
    }

    /// Some of the request's body, or the headers of one without a body, waits in the wire, whatever stands
    /// behind it. Or the server lets more of the body out, and the wire has no room for it.
    pub(super) fn is_in_line(&self, id: u32, wire: &Duplex) -> bool {
        self.exchanges.get(&id).is_some_and(|one| {
            let is_let_out = one.window > 0 && self.window > 0;
            let has_more = !one.is_sent && one.broken.is_none();
            one.out_to > wire.up.removed() || has_more && is_let_out && wire.up.room() == 0
        })
    }

    /// See [`Carrier::in_line_until`](super::super::carrier::Carrier::in_line_until). What others hear does not
    /// put it off: the server may go on sending and read nothing.
    pub(super) fn in_line_until(&mut self, id: u32, wire: &Duplex) -> Option<Instant> {
        if !self.is_in_line(id, wire) {
            return None;
        }
        let taken = wire.up.removed();
        let since = match self.stands {
            // Whoever is in line has something before them, so the line has not been empty since then.
            Some((count, since)) if count == taken => since,
            _ => self.now,
        };
        self.stands = Some((taken, since));
        Some(since + PROBE_TIMEOUT)
    }

    /// See [`Carrier::reach`](super::super::carrier::Carrier::reach). The system and the network hold much
    /// that has left the wire, and a server that has not seen it gives no window back.
    pub(super) fn reach_until(&mut self, id: u32, wire: &mut Duplex) -> (Reach, Option<Instant>) {
        let Some(one) = self.exchanges.get_mut(&id) else {
            return (Reach::Unknown, None);
        };
        let is_let_out = one.window > 0 && self.window > 0;
        if one.is_sent || one.broken.is_some() || is_let_out {
            return (Reach::Unknown, None);
        }
        // Its own window waits only for its own data, whatever others do; the connection's for everybody's.
        let is_own = one.window <= 0;
        let behind = if is_own {
            one.behind
        } else {
            self.uploads.sent
        };
        let now = self.now;
        let is_long = |at| now.saturating_duration_since(at) >= PROBE_TIMEOUT;
        // Since its own last data: whatever others do then, they do not put the end off for longer.
        let since = match one.waits {
            Some((count, since)) if count == one.behind => since,
            _ => {
                one.there = None;
                one.waits = Some((one.behind, now));
                now
            }
        };
        let is_over = !is_own && is_long(since);
        if let Some((_, at)) = one.there.filter(|(count, _)| *count == behind || is_over) {
            return (Reach::There(at), None);
        }
        if is_over {
            return (Reach::Unknown, None);
        }
        // Later answers, to questions of others, say nothing new.
        if let Some((_, at)) = self.reached.filter(|(count, _)| *count >= behind) {
            // A late answer does not put the end off beyond that time.
            let at = at.min(since + PROBE_TIMEOUT);
            one.there = Some((behind, at));
            return (Reach::There(at), None);
        }
        if is_long(since) {
            return (Reach::Unknown, None);
        }
        let question = self.question.as_ref();
        let question = question.filter(|one| one.ping.is_some() && one.behind >= behind);
        // One that went out before some of it is waited for as well: then there is another. The time runs from
        // our own question, or one about the connection's life would begin it anew.
        let asked_at = self.probe.as_ref().map(|one| one.sent);
        if let Some(at) = asked_at.or_else(|| question.map(|one| one.sent)) {
            return if is_long(at) {
                (Reach::Unknown, None)
            } else {
                (Reach::Underway, Some(at.min(since) + PROBE_TIMEOUT))
            };
        }
        if let Some(at) = self.probed_at
            && now.saturating_duration_since(at) < PROBE_PAUSE
        {
            let until = (at + PROBE_PAUSE).min(since + PROBE_TIMEOUT);
            return (Reach::Underway, Some(until));
        }
        // One is always left for the question whether the connection lives.
        let may_ask = if self.counts_pings {
            self.asks + 1 < MAX_ASKS
        } else {
            self.probes < MORE_ASKS
        };
        if !may_ask {
            // Nobody can say it, so the time runs out as with a silent server.
            return (Reach::Underway, Some(since + PROBE_TIMEOUT));
        }
        self.pings += 1;
        if self.counts_pings {
            self.asks += 1;
        } else {
            self.probes += 1;
        }
        // No window holds it back, and it stands behind all that has gone out.
        push_frame(wire, kind::PING, 0, 0, &self.pings.to_be_bytes());
        self.probed_at = Some(now);
        self.probe = Some(Probe {
            ping: self.pings,
            sent: now,
            behind: self.uploads.sent,
        });
        (Reach::Underway, Some(since + PROBE_TIMEOUT))
    }

    #[cfg(test)]
    fn reach(&mut self, id: u32, wire: &mut Duplex) -> Reach {
        self.reach_until(id, wire).0
    }

    /// Some of the request's body was in the wire when the connection broke. What the system held is
    /// not known.
    pub(super) fn is_cut(&self, id: u32) -> bool {
        self.exchanges.get(&id).is_some_and(|one| one.is_cut)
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
        self.send_parts(id, &[data], is_last, wire);
    }

    /// [`Connection::send`] of a piece that lies in several places. It is one frame.
    pub(crate) fn send_parts(
        &mut self,
        id: u32,
        parts: &[&[u8]],
        is_last: bool,
        wire: &mut Duplex,
    ) {
        let length: usize = parts.iter().map(|part| part.len()).sum();
        let Some(one) = self.exchanges.get_mut(&id) else {
            return;
        };
        if one.is_sent || one.broken.is_some() {
            return;
        }
        let is_known = self.uploads.send(self.now, length as u64);
        one.window -= length as i64;
        self.window -= length as i64;
        if self.window <= 0 {
            self.full.get_or_insert((self.now, 0));
        }
        if one.window.min(self.window) <= 0 && !is_last && self.asks_behind {
            self.stopped.get_or_insert(self.now);
        }
        one.is_sent = is_last;
        let flags = if is_last { flag::END_STREAM } else { 0 };
        push_frame_parts(wire, kind::DATA, flags, id, parts);
        if length > 0 {
            one.sent_to = wire.up.added();
            one.out_to = one.sent_to;
            one.behind = self.uploads.sent;
        }
        if is_last {
            self.note(id);
        }
        if is_known && !self.is_suspect {
            self.prolong();
        }
        if self.asks_behind {
            if length > 0 {
                self.ask_behind(wire);
            }
        } else if self.is_quiet() {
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

    /// See [`Carrier::is_calm`](super::super::carrier::Carrier::is_calm).
    pub(super) const fn is_calm(&self) -> bool {
        self.question.is_none() && !self.is_suspect && !self.is_shunned && !self.is_replacement
    }

    /// The network under it changed, and it has not answered since.
    pub(crate) const fn is_suspect(&self) -> bool {
        self.is_suspect
    }

    /// See [`Carrier::is_left_behind`](crate::client::transport::carrier::Carrier::is_left_behind). Only with
    /// [`Connection::asks_behind`]: otherwise a `PING` goes out in any case, and the answer makes it useful again. One
    /// may be under way here, too, if the last stream has ended since: that answer is not waited for.
    pub(crate) const fn is_left_behind(&self) -> bool {
        self.is_suspect && self.asks_behind && self.running == 0
    }

    /// Whether the request can take no more body: all sent, or the server does not want it.
    pub(crate) fn is_sent(&self, id: u32) -> bool {
        self.exchanges
            .get(&id)
            .is_none_or(|one| one.is_sent || one.broken.is_some())
    }

    #[cfg(test)]
    pub(crate) fn send_from(&mut self, id: u32, from: &mut Pipe, wire: &mut Duplex) -> bool {
        self.send_body(id, from, true, wire)
    }

    /// Moves a request's body from a pipe, one frame at most. `tells_end`: the pipe's end ends the
    /// request.
    pub(crate) fn send_body(
        &mut self,
        id: u32,
        from: &mut Pipe,
        tells_end: bool,
        wire: &mut Duplex,
    ) -> bool {
        // A body that is all there goes in frames as large as the server lets in. One that still comes
        // goes as it comes: joined chunks would leave a few bytes of a window that opens in the
        // size of a chunk.
        let quota = self.quota(id, wire);
        let data = if from.is_ended() {
            whole_piece(from, quota)
        } else {
            from.pop_up_to(quota)
        };
        let is_last = tells_end && from.is_finished();
        if data.is_none() && (!is_last || self.is_sent(id)) {
            return false;
        }
        self.send(id, &data.unwrap_or_default(), is_last, wire);
        true
    }

    /// How much of the response waits for somebody to read it.
    pub(crate) fn unread(&self, id: u32) -> usize {
        self.exchanges.get(&id).map_or(0, |one| one.body.len())
    }

    /// Nobody needs the exchange any more.
    pub(crate) fn forget(&mut self, id: u32, wire: &mut Duplex) {
        let Some(one) = self.exchanges.remove(&id) else {
            return;
        };
        self.queued -= one.queued;
        self.tried_later.retain(|tried| tried.id != id);
        let was_tried = self.tried.take_if(|tried| tried.id == id).is_some();
        self.stirred.remove(&id);
        self.changed.remove(&id);
        if one.is_running {
            self.running -= 1;
            push_frame(wire, kind::RST_STREAM, 0, id, &CANCEL.to_be_bytes());
        }
        if was_tried {
            self.try_next(wire);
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
            self.words += 1;
            if let Some(tried) = &mut self.tried {
                tried.heard_at.get_or_insert(now);
            }
            self.is_unheard = false;
            self.is_shunned = false;
            // An answer to all of them.
            self.tried_later.clear();
            if self.question.as_ref().is_some_and(|one| one.ping.is_none()) {
                self.question = None;
            }
        }
        // The system takes only a part of what waits: it is full, and gets room from what the
        // server confirms. Our question stands behind all that.
        let has_moved = wire.up.len() < self.unsent;
        let is_draining = !wire.up.is_empty() && has_moved && self.is_flowing();
        if is_news {
            self.took_at = None;
            self.reprieved_until = None;
        }
        if is_news || is_draining {
            self.last_heard = now;
            self.uploads.hear(now);
            self.elsewhere = None;
        }
        if self.held_at().is_some_and(|at| now >= at) {
            self.judge();
        }
        while self.receive_one(wire)? {}
        if is_news || is_draining {
            // What was read may have told how slow the line is.
            let behind = self.question.as_ref().map_or(0, |one| one.behind);
            let last_chance = self.last_chance(behind);
            for tried in self.tried.iter_mut().chain(&mut self.tried_later) {
                tried.until = tried.until.max(now + PING_TIMEOUT);
            }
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
            if self.asks_behind {
                self.hinted(wire);
            } else {
                self.send_ping(true, wire);
            }
        }
        if self.stopped_at().is_some_and(|at| now >= at) {
            self.stopped = None;
            if self.is_stopped() {
                self.ask_as_well(wire);
            }
        }
        if has_moved {
            self.reprieve();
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
        } else if self.unconfirmed_at().is_some_and(|at| now >= at) {
            if self.may_ask() && !self.asks_behind {
                self.send_ping(false, wire);
            } else if !wire.up.is_empty() {
                // No `PING` goes, but what waits here does not move, and that is a question too.
                let behind = self.uploads.sent;
                self.question = Some(Question {
                    ping: None,
                    sent: now,
                    deadline: Some(self.last_chance(behind)),
                    must_wait: false,
                    has_spare: false,
                    behind,
                    queued: self.uploads.queued(now, behind),
                });
            }
        }
        Ok(())
    }

    /// The same as [`Connection::receive`] when nothing happened to the wire and nobody waits for an
    /// answer. `false`: something is due.
    pub(super) fn rest(&mut self, now: Instant) -> bool {
        let is_due = |at: Option<Instant>| at.is_some_and(|at| now >= at);
        if self.question.is_some()
            || self.must_ask
            || is_due(self.held_at())
            || is_due(self.stopped_at())
            || is_due(self.keep_alive_at())
            || is_due(self.unconfirmed_at())
        {
            return false;
        }
        self.now = now;
        self.has_news = false;
        true
    }

    /// The system has taken something. After a silence that may be room it had all the time: Linux
    /// filled half a megabyte 25 s after the server was gone. On a line that is only slow it takes
    /// again, and from then on every time counts.
    fn is_flowing(&mut self) -> bool {
        let is_long = |since| self.now.saturating_duration_since(since) >= QUIET_AFTER;
        !is_long(self.last_heard) || is_long(*self.took_at.get_or_insert(self.now))
    }

    /// The system has taken something when the time is over, or nearly. While the process was frozen the time ran
    /// out and nobody gave the system more, so that a living line had no chance to show itself. It gets one, and
    /// only one until the server is heard: a dead line, too, may take a little now and then. After a change of
    /// network the old line gets none.
    fn reprieve(&mut self) {
        let until = self.now + REPRIEVE;
        let is_ending = self.deadline().is_some_and(|at| at < until);
        if is_ending && self.reprieved_until.is_none() && !self.is_suspect {
            self.reprieved_until = Some(until);
        }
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
        let deadline = question.deadline.or_else(|| self.tried_until())?;
        let seen = self.elsewhere.as_ref().filter(|one| one.is_proof);
        let dead_at = seen.map(|one| {
            let least = question.sent.max(self.last_heard) + PING_TIMEOUT;
            // The others may have the network to themselves while the answer waits behind an upload.
            let queue = self.uploads.measured(question.sent, question.queued);
            let queue = queue.unwrap_or_default();
            // The first limit is for the clock: at a rate of almost nothing the sum would leave its range.
            let slow = least + queue.min(MOST_SLOW);
            // So long after the last word it is over, even if the answer of a living line is still to come. The
            // deadline without the others is a safety net: today it never ends sooner.
            let slow = slow.min(self.last_heard + MOST_SLOW).min(deadline);
            one.wait_until.max(least).max(slow)
        });
        let end = match dead_at {
            Some(at) if self.is_suspect => at.min(deadline),
            Some(at) => at,
            None => deadline,
        };
        Some(self.reprieved_until.map_or(end, |until| end.max(until)))
    }

    /// The same for a request that is the question. With a keepalive of its own a `PING` goes first.
    fn tried_until(&self) -> Option<Instant> {
        let is_trusted = self.is_answered_early && self.keep_alive.is_none();
        let tried = self.tried.as_ref();
        tried
            .filter(|_| is_trusted && self.is_only_tried())
            .map(|tried| tried.until)
    }

    fn keep_alive_at(&self) -> Option<Instant> {
        // An idle connection may die in peace: `check` finds out when it is needed.
        let is_used = self.running > 0;
        self.keep_alive
            .filter(|_| is_used)
            .map(|period| self.last_heard + period)
    }

    /// When an upload has waited long enough for a word of the server. A target that reads slowly
    /// keeps the server silent as well, so this asks and proves nothing.
    fn unconfirmed_at(&self) -> Option<Instant> {
        let is_used = self.running > 0;
        let is_unconfirmed = self.uploads.sent > self.uploads.arrived;
        let is_unasked = self.question.is_none() || self.tried.is_some() && self.is_only_tried();
        (is_used && is_unconfirmed && is_unasked).then(|| self.last_heard + UNCONFIRMED_FOR)
    }

    /// When a `PING` goes behind an upload that waits for window: no data can go that would have one behind it.
    /// One for every time the data has moved on.
    fn stopped_at(&self) -> Option<Instant> {
        let is_unasked = self.question.is_none() || self.is_only_tried();
        let since = self.stopped.filter(|_| is_unasked)?;
        Some(since.max(self.last_heard) + UNCONFIRMED_FOR)
    }

    /// A window is still used up, and the upload behind it has not ended.
    fn is_stopped(&self) -> bool {
        self.exchanges.values().any(|one| {
            let is_open = one.is_running && !one.is_sent && one.broken.is_none();
            is_open && one.sent_to > 0 && one.window.min(self.window) <= 0
        })
    }

    /// Whether one more `PING` does no harm.
    const fn may_ask(&self) -> bool {
        self.asks < MAX_ASKS || self.asks_behind
    }

    pub(crate) fn wake_at(&self) -> Option<Instant> {
        let deadline = self.deadline();
        let steps = [
            self.spare_at(),
            self.doubt_at(),
            self.unconfirmed_at(),
            self.held_at(),
            self.stopped_at(),
        ];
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
                let id = incoming.id;
                if let Some(one) = self.exchanges.get_mut(&id)
                    && one.broken.is_none()
                {
                    one.body.push_waiting(data, NEAR);
                    self.note(id);
                }
                return Ok(true);
            }
            if incoming.padding > 0 {
                let skipped = wire.down.skip(incoming.padding);
                incoming.padding -= skipped;
                return Ok(skipped > 0);
            }
            let (id, is_last) = (incoming.id, incoming.is_last);
            if is_last && let Some(one) = self.exchanges.get_mut(&id) {
                one.body.finish();
                self.note(id);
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
        self.probes = 0;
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
            // nginx may end a response with its headers and once more with an empty frame.
            let is_second_end = one.body.is_ended() && data == 0;
            if (one.answer.is_none() || one.body.is_ended()) && !is_second_end {
                // Only this stream is wrong (RFC 9113, 5.1 and 8.1.1), the others go on.
                one.broken = Some(protocol("data outside a response"));
                let code = if one.body.is_ended() {
                    STREAM_CLOSED
                } else {
                    PROTOCOL_ERROR
                };
                push_frame(wire, kind::RST_STREAM, 0, id, &code.to_be_bytes());
                self.note(id);
            } else {
                one.owed += length;
                if one.owed > STREAM_WINDOW {
                    return Err(protocol("more data than the stream's window"));
                }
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
                self.probes = 0;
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
                    self.tried.take_if(|tried| tried.id == id);
                    if one.body.is_ended() {
                        // The response is whole; the server does not want the rest of the body.
                        one.is_sent = true;
                    } else if one.broken.is_none() {
                        one.is_refused = code == REFUSED_STREAM && !one.is_heard;
                        one.broken = Some(DialError::new(
                            Stage::Transport,
                            Reason::Closed,
                            format!("the server reset the HTTP/2 stream: {}", error_name(code)),
                        ));
                    }
                    self.note(id);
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
                        let behind = question.behind;
                        // Later than the question says, if a request was the question before.
                        self.measured(self.asked_at.unwrap_or(question.sent));
                        if let Some(tried) = &mut self.tried
                            && tried.ping == number
                        {
                            tried.answered_at = Some(self.now);
                        }
                        self.uploads.arrive(self.now, behind);
                        self.reached = Some((behind, self.now));
                        self.question = None;
                        self.is_suspect = false;
                    } else if let Some(probe) = &self.probe
                        && payload == probe.ping.to_be_bytes()
                    {
                        let behind = probe.behind;
                        // Nobody needs to ask for these again.
                        self.uploads.arrive(self.now, behind);
                        self.reached = Some((behind, self.now));
                        self.probe = None;
                    }
                } else {
                    reply(wire, kind::PING, flag::ACK, payload)?;
                }
            }
            kind::GOAWAY => {
                let last = number(payload.get(..4).unwrap_or_default())? & 0x7fff_ffff;
                let code = number(payload.get(4..8).unwrap_or_default())?;
                self.is_leaving = true;
                let is_limit = code == 0 && last < self.next_id && self.running > 0;
                self.took_at_most = is_limit.then(|| last.div_ceil(2));
                let mut refused = Vec::new();
                for (id, one) in self.exchanges.range_mut(last.saturating_add(1)..) {
                    if !one.is_over() {
                        one.is_refused = !one.is_heard;
                        one.broken = Some(DialError::new(
                            Stage::Transport,
                            Reason::Closed,
                            format!("the server is leaving: {}", error_name(code)),
                        ));
                        refused.push(*id);
                    }
                }
                for id in refused {
                    self.note(id);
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
        if let Some(one) = self.exchanges.get_mut(&block.id) {
            one.is_heard = true;
            self.last_answered = self.last_answered.max(block.id);
        }
        if let Some(tried) = self.tried.as_ref().filter(|tried| tried.id == block.id) {
            if tried.answered_at.is_none() {
                self.measured(tried.sent);
            }
            self.judge();
        }
        if let Some(one) = self.exchanges.get_mut(&block.id)
            && one.broken.is_none()
            && let Err(error) = one.take_block(fields, block.is_last)
        {
            one.broken = Some(error);
            push_frame(wire, kind::RST_STREAM, 0, block.id, &1_u32.to_be_bytes());
        }
        self.note(block.id);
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
        for id in std::mem::take(&mut self.stirred) {
            let Some(one) = self.exchanges.get_mut(&id) else {
                continue;
            };
            self.queued -= one.queued;
            one.queued = one.body.len();
            self.queued += one.queued;
            let taken = one.owed.saturating_sub(one.body.len());
            if !one.body.is_ended()
                && one.broken.is_none()
                && one.returns.is_due(self.now, taken, STREAM_WINDOW / 2 + 1)
            {
                one.owed -= taken;
                push_frame(
                    wire,
                    kind::WINDOW_UPDATE,
                    0,
                    id,
                    &(taken as u32).to_be_bytes(),
                );
            }
        }
        debug_assert_eq!(
            (self.queued, self.running),
            self.exchanges.values().fold((0, 0), |(bytes, count), one| {
                (bytes + one.body.len(), count + usize::from(!one.is_over()))
            }),
            "the counts follow the exchanges"
        );
        let taken = self.owed.saturating_sub(self.queued);
        let least = if self.queued > MUCH_UNREAD {
            // What nobody reads holds its part of the window. The others live on the rest, and have to
            // get it back before it is used up.
            let rest = CONNECTION_WINDOW.saturating_sub(self.queued);
            (rest / 2).max(rest.min(LEAST_RETURN))
        } else {
            CONNECTION_WINDOW / 2 + 1
        };
        if self.returns.is_due(self.now, taken, least) {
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
    push_frame_parts(wire, kind, flags, id, &[payload]);
}

fn push_frame_parts(wire: &mut Duplex, kind: u8, flags: u8, id: u32, payload: &[&[u8]]) {
    let length = payload.iter().map(|part| part.len()).sum();
    let mut frame = BytesMut::with_capacity(FRAME_HEADER + length);
    put_header(&mut frame, length, kind, flags, id);
    for part in payload {
        frame.extend_from_slice(part);
    }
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

    /// The queue is everybody's, the loss is not.
    #[test]
    fn a_break_cuts_only_the_bodies_that_wait() {
        let (mut connection, mut wire, _) = start();
        let [one, two, three] = [(); 3].map(|()| connection.request(&fields(), false, &mut wire));
        connection.send(one, b"has left", false, &mut wire);
        wire.up.skip(usize::MAX);
        connection.send(two, b"leaves", false, &mut wire);
        let left = wire.up.len();
        connection.send(three, b"waits", false, &mut wire);
        wire.up.skip(left);
        // An end alone is no data.
        connection.send(one, b"", true, &mut wire);
        connection.cut(&wire);
        let cut = [one, two, three].map(|id| connection.is_cut(id));
        assert_eq!(cut, [false, false, true]);
    }

    /// As nginx does before Xray: the headers end the response, and then an empty frame does.
    #[test]
    fn a_response_may_end_twice() {
        let (mut connection, mut wire, now) = start();
        assert_eq!(connection.request(&fields(), true, &mut wire), 3);
        wire.up.pop().unwrap();
        come(&mut wire, kind::HEADERS, flag::END_HEADERS, 1, OK);
        come(&mut wire, kind::DATA, 0, 1, b"hello");
        let last = flag::END_HEADERS | flag::END_STREAM;
        come(&mut wire, kind::HEADERS, last, 3, OK);
        come(&mut wire, kind::DATA, flag::END_STREAM, 3, b"");
        come(&mut wire, kind::DATA, flag::END_STREAM, 1, b" world");
        connection.receive(now, &mut wire).unwrap();
        assert!(wire.up.is_empty());
        let twice = connection.exchange(3).unwrap();
        assert!(twice.broken.is_none() && twice.body.is_finished());
        assert_eq!(twice.answer.as_ref().unwrap().status, 200);
        let other = connection.exchange(1).unwrap();
        assert_eq!(other.body.take(11).as_deref(), Some(&b"hello world"[..]));
        assert!(other.broken.is_none() && other.body.is_finished());
    }

    /// Data before a response or after its end is the fault of one stream.
    #[test]
    fn data_outside_a_response_breaks_only_its_stream() {
        for is_ended in [false, true] {
            let (mut connection, mut wire, now) = start();
            assert_eq!(connection.request(&fields(), true, &mut wire), 3);
            wire.up.pop().unwrap();
            if is_ended {
                let last = flag::END_HEADERS | flag::END_STREAM;
                come(&mut wire, kind::HEADERS, last, 3, OK);
            }
            come(&mut wire, kind::DATA, 0, 3, b"before the headers");
            come(&mut wire, kind::HEADERS, flag::END_HEADERS, 1, OK);
            come(&mut wire, kind::DATA, flag::END_STREAM, 1, b"hello");
            connection.receive(now, &mut wire).unwrap();
            let broken = connection.exchange(3).unwrap().broken.as_ref();
            assert_eq!(broken.unwrap().reason, Reason::Protocol);
            let code = if is_ended { 5 } else { 1 };
            assert_eq!(
                wire.up.pop().as_deref(),
                Some(&[0, 0, 4, 3, 0, 0, 0, 0, 3, 0, 0, 0, code][..])
            );
            // What came for nobody still counts in the connection's window.
            assert_eq!(connection.owed, 18 + 5);
            let other = connection.exchange(1).unwrap();
            assert_eq!(other.body.take(5).as_deref(), Some(&b"hello"[..]));
            assert!(other.broken.is_none() && other.body.is_finished());
        }
    }

    /// The sizes of the frames that go out now.
    fn sent(connection: &mut Connection, body: &mut Pipe, wire: &mut Duplex) -> Vec<usize> {
        let mut sizes = Vec::new();
        while connection.send_from(1, body, wire) {
            sizes.push(wire.up.pop().unwrap().len() - FRAME_HEADER);
        }
        sizes
    }

    fn widen(connection: &mut Connection, wire: &mut Duplex, now: Instant, by: u32) {
        for id in [0, 1] {
            come(wire, kind::WINDOW_UPDATE, 0, id, &by.to_be_bytes());
        }
        connection.receive(now, wire).unwrap();
    }

    #[test]
    fn a_body_that_is_all_there_goes_in_full_frames() {
        let (mut connection, mut wire, _) = start();
        let mut body = Pipe::default();
        for _ in 0..2 {
            body.push(BytesMut::zeroed(16_384));
        }
        body.push(BytesMut::zeroed(100));
        body.finish();
        let sizes = sent(&mut connection, &mut body, &mut wire);
        assert_eq!(sizes, [MAX_DATA, MAX_DATA, 9 + 9, 100]);
        assert!(connection.is_sent(1));
    }

    /// Whether the application still writes or has written all.
    #[test]
    fn a_window_that_opens_in_halves_makes_no_tiny_frames() {
        for is_ended in [false, true] {
            let (mut connection, mut wire, now) = start();
            let mut body = Pipe::new(1 << 20);
            body.push(BytesMut::zeroed(65_535));
            sent(&mut connection, &mut body, &mut wire);
            for _ in 0..8 {
                body.push(BytesMut::zeroed(16_384));
            }
            if is_ended {
                body.finish();
            }
            for _ in 0..16 {
                widen(&mut connection, &mut wire, now, 8_192);
                assert_eq!(sent(&mut connection, &mut body, &mut wire), [8_192]);
            }
            assert!(body.is_empty());
            assert_eq!(connection.is_sent(1), is_ended);
        }
    }

    #[test]
    fn no_window_holds_the_body_for_ever() {
        for step in [1_000, 8_192, 16_375, 16_384, 20_000, 32_750, 40_000] {
            let (mut connection, mut wire, now) = start();
            let mut body = Pipe::new(1 << 20);
            for _ in 0..20 {
                body.push(BytesMut::zeroed(16_384));
            }
            body.finish();
            let mut total: usize = sent(&mut connection, &mut body, &mut wire).iter().sum();
            while total < 20 * 16_384 {
                widen(&mut connection, &mut wire, now, step);
                let now_sent: usize = sent(&mut connection, &mut body, &mut wire).iter().sum();
                // All that the server lets in.
                assert_eq!(now_sent, (step as usize).min(20 * 16_384 - total));
                total += now_sent;
            }
            assert!(connection.is_sent(1));
        }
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
        // One frame more than half of it.
        for _ in 0..=STREAM_WINDOW / 2 / MAX_FRAME {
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
            Some(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0x30, 0x40, 0][..])
        );
        assert!(wire.up.is_empty());
    }

    /// The window counts bytes: a server that sends them one by one must not cost more memory.
    #[test]
    fn a_body_that_comes_in_bytes_stays_small() {
        let (mut connection, mut wire, now) = heard();
        for _ in 0..100 {
            for _ in 0..1_000 {
                come(&mut wire, kind::DATA, 0, 1, b"x");
            }
            connection.receive(now, &mut wire).unwrap();
        }
        let body = &connection.exchange(1).unwrap().body;
        assert_eq!(body.len(), 100_000);
        assert!(body.chunks() < 100, "{}", body.chunks());
    }

    /// Nor must one that puts a piece just too long to be joined into every read, beside bytes
    /// that do not count.
    #[test]
    fn a_body_does_not_keep_the_reads_it_came_in() {
        const READ: usize = 16 * 1024;
        const PIECE: usize = 1_025;
        const REST: usize = READ - 2 * FRAME_HEADER - PIECE;
        let (mut connection, mut wire, now) = heard();
        for _ in 0..200 {
            let mut other = Duplex::default();
            push_frame(&mut other, kind::DATA, 0, 1, &[0; PIECE]);
            // A frame of a kind nobody knows.
            push_frame(&mut other, 0x7f, 0, 0, &[0; REST]);
            let mut read = BytesMut::with_capacity(READ);
            while let Some(part) = other.up.pop() {
                read.extend_from_slice(&part);
            }
            assert_eq!(read.len(), READ);
            wire.down.push(read);
            connection.receive(now, &mut wire).unwrap();
        }
        let body = &mut connection.exchanges.get_mut(&1).unwrap().body;
        assert_eq!(body.len(), 200 * PIECE);
        let mut kept = 0;
        while let Some(mut chunk) = body.pop() {
            // Only the last piece of a large buffer has this much behind it.
            let is_cut = chunk.try_reclaim(READ / 2);
            kept += if is_cut { READ } else { chunk.capacity() };
        }
        assert!(kept <= 200 * PIECE + READ, "{kept}");
    }

    /// Two answers come in the same reads, one of them is read at once, and no read fills its buffer. The
    /// other one keeps what it holds, and not the reads.
    #[test]
    fn an_answer_that_waits_does_not_keep_what_came_beside_it() {
        const READ: usize = 16 * 1024;
        const PIECE: usize = 5_000;
        const COUNT: usize = 200;
        let (mut connection, mut wire, now) = heard();
        assert_eq!(connection.request(&fields(), false, &mut wire), 3);
        come(&mut wire, kind::HEADERS, flag::END_HEADERS, 3, OK);
        for _ in 0..COUNT {
            let mut other = Duplex::default();
            push_frame(&mut other, kind::DATA, 0, 1, &[0; PIECE]);
            push_frame(&mut other, kind::DATA, 0, 3, &[0; PIECE]);
            let mut read = BytesMut::with_capacity(READ);
            while let Some(part) = other.up.pop() {
                read.extend_from_slice(&part);
            }
            wire.down.push(read);
            connection.receive(now, &mut wire).unwrap();
            let read = &mut connection.exchanges.get_mut(&3).unwrap().body;
            assert_eq!(read.skip(PIECE), PIECE);
        }
        let body = &mut connection.exchanges.get_mut(&1).unwrap().body;
        assert_eq!(body.len(), COUNT * PIECE);
        let mut kept = 0;
        while let Some(mut chunk) = body.pop() {
            // Whoever is alone with a buffer may have the rest of it.
            let is_cut = chunk.try_reclaim(READ / 2);
            kept += if is_cut { READ } else { chunk.capacity() };
        }
        let near = (NEAR / PIECE + 1) * READ;
        assert!(kept <= COUNT * PIECE + near, "{kept}");
    }

    /// Two answers nobody reads leave the third its share of the connection's window.
    #[test]
    fn unread_answers_do_not_stop_the_others() {
        let (mut connection, mut wire, now) = start();
        for id in [3, 5] {
            assert_eq!(connection.request(&fields(), false, &mut wire), id);
        }
        while wire.up.pop().is_some() {}
        for id in [1, 3, 5] {
            come(&mut wire, kind::HEADERS, flag::END_HEADERS, id, OK);
        }
        for id in [1, 3] {
            assert!(!connection.is_clogged());
            for _ in 0..STREAM_WINDOW / MAX_FRAME {
                come(&mut wire, kind::DATA, 0, id, &[0; MAX_FRAME]);
                connection.receive(now, &mut wire).unwrap();
            }
            connection.credit(&mut wire);
        }
        // A new request is better off elsewhere.
        assert!(connection.is_clogged() && wire.up.is_empty());
        // The server sends as much as it may, and the third is read at once.
        let mut window = CONNECTION_WINDOW - 2 * STREAM_WINDOW;
        for _ in 0..2 * CONNECTION_WINDOW / MAX_FRAME {
            assert!(window >= MAX_FRAME, "the server may not send");
            window -= MAX_FRAME;
            come(&mut wire, kind::DATA, 0, 5, &[0; MAX_FRAME]);
            connection.receive(now, &mut wire).unwrap();
            let body = &mut connection.exchange(5).unwrap().body;
            body.skip(body.len());
            connection.credit(&mut wire);
            while let Some(frame) = wire.up.pop() {
                assert_eq!(frame[3], kind::WINDOW_UPDATE);
                if frame[5..FRAME_HEADER] == [0; 4] {
                    window += number(&frame[FRAME_HEADER..]).unwrap() as usize;
                }
            }
        }
        // Once they are read, all is as before.
        for id in [1, 3] {
            let body = &mut connection.exchange(id).unwrap().body;
            body.skip(body.len());
        }
        connection.credit(&mut wire);
        assert!(!connection.is_clogged());
    }

    /// Whatever is left of the window comes back, in frames worth it and never empty.
    #[test]
    fn the_last_of_the_window_comes_back_too() {
        for (rest, wanted) in [
            (0, None),
            (10_000, Some(10_000)),
            (100_000, Some(LEAST_RETURN)),
            (1_000_000, Some(500_000)),
        ] {
            let (mut connection, mut wire, _) = start();
            connection.queued = CONNECTION_WINDOW - rest;
            connection.exchanges.get_mut(&1).unwrap().body = Pipe::new(CONNECTION_WINDOW);
            let body = &mut connection.exchanges.get_mut(&1).unwrap().body;
            body.push(BytesMut::zeroed(CONNECTION_WINDOW - rest));
            connection.exchanges.get_mut(&1).unwrap().queued = CONNECTION_WINDOW - rest;
            let first = (0..=rest).find(|taken| {
                connection.owed = CONNECTION_WINDOW - rest + taken;
                connection.return_window(&mut wire);
                !wire.up.is_empty()
            });
            assert_eq!(first, wanted, "{rest}");
        }
    }

    /// The window updates in the wire: the stream, and how much.
    fn returned(wire: &mut Duplex) -> Vec<(u32, usize)> {
        let mut all = Vec::new();
        while let Some(frame) = wire.up.pop() {
            assert_eq!(frame[3], kind::WINDOW_UPDATE);
            let id = number(&frame[5..FRAME_HEADER]).unwrap();
            all.push((id, number(&frame[FRAME_HEADER..]).unwrap() as usize));
        }
        all
    }

    /// So much of an answer comes at `now`, and all of it is read.
    fn read(connection: &mut Connection, wire: &mut Duplex, now: Instant, mut size: usize) {
        while size > 0 {
            let piece = size.min(MAX_FRAME);
            come(wire, kind::DATA, 0, 1, &vec![0; piece]);
            size -= piece;
            connection.receive(now, wire).unwrap();
        }
        let body = &mut connection.exchange(1).unwrap().body;
        body.skip(body.len());
        connection.credit(wire);
    }

    /// A little goes back with the first read 5 s after the last time, for the stream and the connection each.
    #[test]
    fn a_little_of_the_window_comes_back_after_a_while() {
        let (mut connection, mut wire, start) = heard();
        let at = |millis| start + Duration::from_millis(millis);
        for millis in [0, 1_000, 4_999] {
            read(&mut connection, &mut wire, at(millis), 100);
            assert!(returned(&mut wire).is_empty(), "{millis}");
        }
        // Something else happens, and nothing is read.
        come(&mut wire, kind::DATA, 0, 1, &[]);
        connection.receive(at(5_500), &mut wire).unwrap();
        connection.credit(&mut wire);
        assert!(returned(&mut wire).is_empty());
        read(&mut connection, &mut wire, at(6_000), 100);
        assert_eq!(returned(&mut wire), [(1, 400), (0, 400)]);
        read(&mut connection, &mut wire, at(10_999), 100);
        assert!(returned(&mut wire).is_empty());
        read(&mut connection, &mut wire, at(11_000), 100);
        assert_eq!(returned(&mut wire), [(1, 200), (0, 200)]);
        // The clock of a new stream begins with it, and nobody needs a window for what has ended.
        connection.receive(at(16_000), &mut wire).unwrap();
        assert_eq!(connection.request(&fields(), true, &mut wire), 3);
        while wire.up.pop().is_some() {}
        come(&mut wire, kind::HEADERS, flag::END_HEADERS, 3, OK);
        come(&mut wire, kind::DATA, 0, 3, b"hello");
        come(&mut wire, kind::DATA, flag::END_STREAM, 1, b"bye");
        connection.receive(at(16_001), &mut wire).unwrap();
        for id in [1, 3] {
            let body = &mut connection.exchange(id).unwrap().body;
            body.skip(body.len());
        }
        connection.credit(&mut wire);
        assert_eq!(returned(&mut wire), [(0, 8)]);
    }

    /// Sooner than that, only more than half of a window goes back.
    #[test]
    fn more_than_half_of_a_window_comes_back_at_once() {
        let (mut connection, mut wire, now) = heard();
        let half = STREAM_WINDOW / 2;
        for _ in 0..2 {
            read(&mut connection, &mut wire, now, half);
            assert!(returned(&mut wire).is_empty());
            read(&mut connection, &mut wire, now, 1);
            assert_eq!(returned(&mut wire), [(1, half + 1)]);
        }
        read(
            &mut connection,
            &mut wire,
            now,
            CONNECTION_WINDOW / 2 - 2 * half - 2,
        );
        assert!(returned(&mut wire).is_empty());
        read(&mut connection, &mut wire, now, 1);
        assert_eq!(returned(&mut wire), [(0, CONNECTION_WINDOW / 2 + 1)]);
    }

    /// The windows as they came back before: by halves, whatever the time.
    #[derive(Default)]
    struct Halves(BTreeMap<u32, usize>);

    impl Halves {
        /// So much was read of a stream, and of all together `queued` is unread.
        fn read(&mut self, id: u32, read: usize, queued: usize) -> Vec<(u32, usize)> {
            let rest = CONNECTION_WINDOW - queued;
            let least = (rest / 2).max(rest.min(LEAST_RETURN));
            let mut all = Vec::new();
            for (id, least) in [(id, STREAM_WINDOW / 2), (0, least)] {
                let taken = self.0.entry(id).or_default();
                *taken += read;
                if *taken > 0 && *taken >= least {
                    all.push((id, std::mem::take(taken)));
                }
            }
            all
        }
    }

    /// Steps of 5 ms.
    #[derive(Clone, Copy, Debug)]
    struct Line {
        /// There and back.
        trip: usize,
        /// Bytes it carries in a step.
        rate: usize,
        /// Bytes an application reads in a step.
        reads: usize,
        /// Answers that are read.
        answers: usize,
        /// So much of one more answer came first, and nobody reads it.
        unread: usize,
    }

    /// Opens streams until there are so many, each with the head of its answer.
    fn open(
        connection: &mut Connection,
        wire: &mut Duplex,
        now: Instant,
        count: usize,
    ) -> Vec<u32> {
        let mut ids = vec![1];
        while ids.len() < count {
            let id = connection.request(&fields(), false, wire);
            while wire.up.pop().is_some() {}
            come(wire, kind::HEADERS, flag::END_HEADERS, id, OK);
            connection.receive(now, wire).unwrap();
            ids.push(id);
        }
        ids
    }

    /// Steps until answers of `size` bytes each are read, if the server sends as much as the windows let it.
    fn steps(size: usize, line: Line, mut halves: Option<Halves>) -> usize {
        let (mut connection, mut wire, start) = heard();
        let ids = open(&mut connection, &mut wire, start, line.answers + 1);
        let (idle, ids) = ids.split_last().unwrap();
        let mut windows: BTreeMap<u32, usize> = ids.iter().map(|id| (*id, STREAM_WINDOW)).collect();
        windows.insert(0, CONNECTION_WINDOW - line.unread);
        for at in (0..line.unread).step_by(MAX_FRAME) {
            let piece = vec![0; MAX_FRAME.min(line.unread - at)];
            come(&mut wire, kind::DATA, 0, *idle, &piece);
            connection.receive(start, &mut wire).unwrap();
        }
        let mut left: BTreeMap<u32, usize> = ids.iter().map(|id| (*id, size)).collect();
        let mut unread = left.clone();
        let mut down = std::collections::VecDeque::from(vec![Vec::new(); line.trip / 2]);
        let mut up = std::collections::VecDeque::from(vec![Vec::new(); line.trip.div_ceil(2)]);
        for step in 1.. {
            for (id, more) in up.pop_front().unwrap() {
                *windows.get_mut(&id).unwrap() += more;
            }
            let (mut room, mut sent) = (line.rate, Vec::new());
            // First each its share, then whoever can takes the rest.
            for most in [line.rate / ids.len(), line.rate] {
                for turn in 0..ids.len() {
                    let id = ids[(step + turn) % ids.len()];
                    let piece = room
                        .min(most)
                        .min(left[&id])
                        .min(windows[&0])
                        .min(windows[&id]);
                    for window in [0, id] {
                        *windows.get_mut(&window).unwrap() -= piece;
                    }
                    *left.get_mut(&id).unwrap() -= piece;
                    room -= piece;
                    sent.push((id, piece));
                }
            }
            down.push_back(sent);
            let now = start + Duration::from_millis(5) * step as u32;
            connection.receive(now, &mut wire).unwrap();
            for (id, mut came) in down.pop_front().unwrap() {
                while came > 0 {
                    let piece = came.min(MAX_FRAME);
                    come(&mut wire, kind::DATA, 0, id, &vec![0; piece]);
                    came -= piece;
                    connection.receive(now, &mut wire).unwrap();
                }
            }
            let mut read = Vec::new();
            for id in ids {
                let body = &mut connection.exchange(*id).unwrap().body;
                let count = body.skip(line.reads.min(body.len()));
                *unread.get_mut(id).unwrap() -= count;
                read.push((*id, count));
            }
            connection.credit(&mut wire);
            let given = returned(&mut wire);
            up.push_back(match &mut halves {
                Some(halves) => (read.iter())
                    .flat_map(|(id, count)| halves.read(*id, *count, connection.queued))
                    .collect(),
                None => given,
            });
            if unread.values().all(|left| *left == 0) {
                return step;
            }
        }
        unreachable!()
    }

    /// The windows are the limit on the fast line, the application is when it reads slowly.
    #[test]
    fn a_download_is_as_fast_as_with_windows_by_halves() {
        const FAST: usize = 600_000;
        for (trip, rate, reads, answers, unread) in [
            (30, FAST, usize::MAX, 1, 0),
            (60, FAST, usize::MAX, 1, 0),
            (30, 60_000, usize::MAX, 1, 0),
            (60, 60_000, usize::MAX, 1, 0),
            (30, FAST, 40_000, 1, 0),
            (60, FAST, 40_000, 1, 0),
            (60, FAST, 5_000, 1, 0),
            (60, FAST, usize::MAX, 2, 2_900_000),
            (60, FAST, usize::MAX, 3, 2_900_000),
        ] {
            let line = Line {
                trip,
                rate,
                reads,
                answers,
                unread,
            };
            let before = steps(30_000_000, line, Some(Halves::default()));
            let now = steps(30_000_000, line, None);
            println!("numbers: {line:?}: {now}, by halves {before}");
            assert!(now * 100 <= before * 103, "{line:?}: {now}, {before}");
        }
    }

    /// Ten answers that get a little now and then: each returns its window every 5 s at most, and so does the
    /// connection.
    #[test]
    fn answers_that_say_little_return_their_windows_seldom() {
        let (mut connection, mut wire, start) = heard();
        let ids = open(&mut connection, &mut wire, start, 10);
        let mut last = BTreeMap::new();
        let mut counts = BTreeMap::<u32, usize>::new();
        for step in 1..=600_u32 {
            let now = start + Duration::from_millis(100) * step;
            connection.receive(now, &mut wire).unwrap();
            // From every 0.7 s to every 7 s.
            for (id, _) in
                (ids.iter().zip(1..)).filter(|(_, number)| step.is_multiple_of(7 * number))
            {
                come(&mut wire, kind::DATA, 0, *id, &[0; 100]);
                connection.receive(now, &mut wire).unwrap();
                let body = &mut connection.exchange(*id).unwrap().body;
                body.skip(body.len());
            }
            connection.credit(&mut wire);
            for (id, _) in returned(&mut wire) {
                let before = last.insert(id, now).unwrap_or(start);
                assert!(now - before >= RETURN_AFTER, "{id}: {:?}", now - before);
                *counts.entry(id).or_default() += 1;
            }
        }
        assert_eq!(counts.len(), 11, "{counts:?}");
        assert!(
            counts.values().all(|count| (6..=12).contains(count)),
            "{counts:?}"
        );
    }

    /// What goes out when the application writes at some second: always its data, and a `PING` behind it after
    /// more than 10 s of silence, if none is under way. Time alone sends nothing, and neither does the end.
    #[test]
    fn a_ping_goes_only_behind_data_after_a_long_silence() {
        let (mut connection, mut wire, start) = heard();
        connection.asks_behind = true;
        connection.keep_alive = None;
        let mut kinds =
            |connection: &mut Connection, millis, data: &[u8], is_last, answer: bool| {
                if answer {
                    come(
                        &mut wire,
                        kind::PING,
                        flag::ACK,
                        0,
                        &connection.pings.to_be_bytes(),
                    );
                }
                let now = start + Duration::from_millis(millis);
                connection.receive(now, &mut wire).unwrap();
                if is_last || !data.is_empty() {
                    connection.send(1, data, is_last, &mut wire);
                }
                std::iter::from_fn(|| wire.up.pop())
                    .map(|frame| frame[3])
                    .collect::<Vec<_>>()
            };
        for millis in [0, 1_500, 9_000, 10_000] {
            assert_eq!(
                kinds(&mut connection, millis, b"data", false, false),
                [kind::DATA],
                "{millis}"
            );
        }
        // The data of 10 s is not confirmed all the while.
        for millis in [11_000, 12_000, 13_000] {
            assert!(
                kinds(&mut connection, millis, b"", false, false).is_empty(),
                "{millis}"
            );
        }
        // Nor does it wake anybody for what is due and is not done.
        let is_past = |at: Instant| at <= start + Duration::from_secs(13);
        assert!(!connection.wake_at().is_some_and(is_past));
        let both = [kind::DATA, kind::PING];
        assert_eq!(kinds(&mut connection, 14_000, b"data", false, false), both);
        assert_eq!(
            kinds(&mut connection, 14_100, b"data", false, false),
            [kind::DATA]
        );
        assert_eq!(
            kinds(&mut connection, 14_200, b"data", false, true),
            [kind::DATA]
        );
        for millis in (15_000..90_000).step_by(1_000) {
            assert!(
                kinds(&mut connection, millis, b"", false, false).is_empty(),
                "{millis}"
            );
        }
        assert_eq!(kinds(&mut connection, 90_000, b"data", false, false), both);
        assert!(kinds(&mut connection, 91_000, b"", false, true).is_empty());
        assert_eq!(
            kinds(&mut connection, 120_000, b"", true, false),
            [kind::DATA]
        );
    }

    /// The application says that the process slept, or that the network changed and nobody uses the connection.
    /// Nothing goes out until somebody sends something, and then a `PING` behind it, however short the silence
    /// was.
    #[test]
    fn a_hint_of_the_application_sends_nothing_by_itself() {
        let kinds = |wire: &mut Duplex| {
            let frames = std::iter::from_fn(|| wire.up.pop());
            frames.map(|frame| frame[3]).collect::<Vec<_>>()
        };
        let millis = Duration::from_millis;
        for (has_changed, is_request) in [(false, false), (false, true), (true, false)] {
            let (mut connection, mut wire, start) = heard();
            connection.asks_behind = true;
            connection.keep_alive = None;
            connection.receive(start, &mut wire).unwrap();
            assert!(!connection.is_quiet());
            if has_changed {
                connection.running = 0;
            }
            connection.question(has_changed);
            for at in [100, 200, 300] {
                connection.receive(start + millis(at), &mut wire).unwrap();
                assert!(wire.up.is_empty());
            }
            connection.running = 1;
            assert!(connection.is_quiet());
            assert_eq!(connection.is_doubtful(), has_changed);
            if is_request {
                connection.try_request(&[], true, false, &mut wire);
                assert_eq!(kinds(&mut wire), [kind::HEADERS, kind::PING]);
            } else {
                connection.send(1, b"data", false, &mut wire);
                assert_eq!(kinds(&mut wire), [kind::DATA, kind::PING]);
            }
            let number = connection.pings.to_be_bytes();
            come(&mut wire, kind::PING, flag::ACK, 0, &number);
            connection.receive(start + millis(400), &mut wire).unwrap();
            assert!(!connection.is_doubtful() && !connection.is_quiet());
            connection.send(1, b"data", false, &mut wire);
            assert_eq!(kinds(&mut wire), [kind::DATA]);
        }
    }

    /// The network has changed under an application that only waits. After how many seconds without a word it
    /// gets its error.
    #[test]
    fn who_waits_after_a_change_of_network_learns_it() {
        for (keep_alive, expected) in [(None, Some(16)), (Some(45), Some(16))] {
            let (mut connection, mut wire, start) = heard();
            connection.asks_behind = true;
            connection.keep_alive = keep_alive.map(Duration::from_secs);
            connection.silence = Duration::from_secs(30);
            connection.receive(start, &mut wire).unwrap();
            connection.question(true);
            connection
                .receive(start + Duration::from_secs(1), &mut wire)
                .unwrap();
            let pings = std::iter::from_fn(|| wire.up.pop()).filter(|frame| frame[3] == kind::PING);
            assert_eq!(pings.count(), 1);
            let ended = (2..=200).find(|second| {
                let now = start + Duration::from_secs(*second);
                connection.receive(now, &mut wire).is_err()
            });
            assert_eq!(ended, expected, "{keep_alive:?}");
        }
    }

    /// `GET`s go out and are cancelled at these milliseconds, and the server says nothing. When the connection is
    /// given up. A question has 15 s here.
    fn given_up_at(gets: &[(u64, Option<u64>)]) -> Option<u64> {
        let (mut connection, mut wire, start) = heard();
        connection.asks_behind = true;
        connection.keep_alive = None;
        connection.silence = PING_TIMEOUT;
        connection.trust_answers(true);
        let mut ids = vec![0; gets.len()];
        (0..60_000).step_by(10).find(|at| {
            let now = start + Duration::from_millis(*at);
            if connection.receive(now, &mut wire).is_err() {
                return true;
            }
            for (id, (sent, cancelled)) in ids.iter_mut().zip(gets) {
                if sent == at {
                    *id = connection.try_request(&[], true, false, &mut wire);
                }
                if *cancelled == Some(*at) {
                    connection.forget(*id, &mut wire);
                }
            }
            while wire.up.pop().is_some() {}
            false
        })
    }

    /// Whoever cancels the first `GET` takes nothing from the others: each has as long as if it were alone, from
    /// its own beginning. Whether the first was late already or not.
    #[test]
    fn a_cancelled_request_leaves_the_others_their_deadline() {
        assert_eq!(given_up_at(&[(0, None)]), Some(15_000));
        assert_eq!(given_up_at(&[(0, None), (10, Some(20))]), Some(15_000));
        assert_eq!(given_up_at(&[(0, Some(20)), (10, None)]), Some(15_010));
        let late = [(0, Some(8_000)), (5_000, None)];
        assert_eq!(given_up_at(&late), Some(20_000));
        let twice = [(0, Some(8_000)), (5_000, Some(9_000)), (6_000, None)];
        assert_eq!(given_up_at(&twice), Some(21_000));
        // Others that come and go do not put the end off.
        let mut many = vec![(0, Some(20)), (10, None)];
        many.extend((1..15).map(|second| (second * 1_000, Some(second * 1_000 + 500))));
        assert_eq!(given_up_at(&many), Some(15_010));
        // Nobody waits any more.
        assert_eq!(given_up_at(&[(0, Some(20)), (10, Some(30))]), None);
    }

    /// The only `GET` is cancelled when its answer is late already: a `PING` asks instead, also for the next one
    /// that goes out into the same silence.
    #[test]
    fn a_late_request_that_is_cancelled_leaves_a_question() {
        assert_eq!(given_up_at(&[(0, Some(8_000))]), Some(23_000));
        // Late is after 300 ms here: no round trip was measured.
        assert_eq!(given_up_at(&[(0, Some(400)), (500, None)]), Some(15_400));
        // Sooner nothing is asked, and the next has a time of its own.
        assert_eq!(given_up_at(&[(0, Some(100)), (200, None)]), Some(15_200));
    }

    /// While the system takes more of a large upload the line is slow, not dead, for the second `GET` as well as for
    /// the first, which is cancelled later than the second would have had time.
    #[test]
    fn a_slow_upload_gives_time_to_all_requests() {
        let (mut connection, mut wire, start) = heard();
        connection.asks_behind = true;
        connection.keep_alive = None;
        connection.silence = PING_TIMEOUT;
        connection.trust_answers(true);
        connection.receive(start, &mut wire).unwrap();
        let first = connection.try_request(&[], true, false, &mut wire);
        connection.try_request(&[], true, false, &mut wire);
        wire.up.push_slice(&[0; 50_000]);
        let at = |millis| start + Duration::from_millis(millis);
        for half in 1..=40 {
            connection.unsent = wire.up.len();
            wire.up.skip(1_000);
            connection.receive(at(half * 500), &mut wire).unwrap();
        }
        connection.forget(first, &mut wire);
        connection.unsent = wire.up.len();
        connection.receive(at(20_010), &mut wire).unwrap();
        connection.receive(at(34_990), &mut wire).unwrap();
        assert!(connection.receive(at(35_000), &mut wire).is_err());
    }

    /// Any word of the server ends the deadline of all that went out before it, also of a `GET` that got it when
    /// another was cancelled. Nor does it come back when a later one is.
    #[test]
    fn a_request_from_before_the_last_word_is_no_question() {
        for is_passed_on in [false, true] {
            let (mut connection, mut wire, start) = heard();
            connection.asks_behind = true;
            connection.keep_alive = None;
            connection.trust_answers(true);
            let at = |millis| start + Duration::from_millis(millis);
            connection.receive(at(0), &mut wire).unwrap();
            let first = connection.try_request(&[], true, false, &mut wire);
            connection.try_request(&[], true, false, &mut wire);
            if is_passed_on {
                connection.forget(first, &mut wire);
            }
            come(&mut wire, kind::PING, 0, 0, &[1; 8]);
            connection.receive(at(10), &mut wire).unwrap();
            let third = connection.try_request(&[], true, false, &mut wire);
            connection.receive(at(20), &mut wire).unwrap();
            connection.forget(third, &mut wire);
            for second in 1..200 {
                connection.receive(at(second * 1_000), &mut wire).unwrap();
            }
        }
    }

    /// The process slept with a `PING` under way: the answer has time again.
    #[test]
    fn a_question_from_before_the_sleep_is_not_overdue() {
        for has_changed in [false, true] {
            let (mut connection, mut wire, start) = heard();
            connection.asks_behind = true;
            connection.keep_alive = None;
            let at = |second| start + Duration::from_secs(second);
            connection.receive(at(11), &mut wire).unwrap();
            connection.send(1, b"data", false, &mut wire);
            while wire.up.pop().is_some() {}
            if has_changed {
                connection.running = 0;
            }
            connection.question(has_changed);
            connection.receive(at(300), &mut wire).unwrap();
            connection.receive(at(314), &mut wire).unwrap();
            assert!(wire.up.is_empty());
            assert!(connection.receive(at(315), &mut wire).is_err());
        }
    }

    /// An upload fills its window: one `PING` after 10 s, and another only when it has moved on. A server that
    /// answers and gives no window keeps the connection, one that is silent does not.
    #[test]
    fn an_upload_without_window_asks_once() {
        for is_alive in [true, false] {
            let (mut connection, mut wire, start) = heard();
            connection.asks_behind = true;
            connection.keep_alive = None;
            connection.receive(start, &mut wire).unwrap();
            let window = connection.exchange(1).unwrap().window as usize;
            for piece in vec![0; window].chunks(MAX_FRAME) {
                connection.send(1, piece, false, &mut wire);
            }
            let mut asked = Vec::new();
            let mut ended = None;
            for second in 1..=200 {
                if is_alive && second == 100 {
                    come(&mut wire, kind::WINDOW_UPDATE, 0, 1, &8_u32.to_be_bytes());
                }
                let now = start + Duration::from_secs(second);
                if connection.receive(now, &mut wire).is_err() {
                    ended = Some(second);
                    break;
                }
                if is_alive && second == 100 {
                    connection.send(1, &[0; 8], false, &mut wire);
                }
                while let Some(frame) = wire.up.pop() {
                    if frame[3] == kind::PING && frame[4] & flag::ACK == 0 {
                        asked.push(second);
                        if is_alive {
                            let number = frame[FRAME_HEADER..].to_vec();
                            come(&mut wire, kind::PING, flag::ACK, 0, &number);
                        }
                    }
                }
            }
            if is_alive {
                assert_eq!((asked, ended), (vec![10, 110], None));
            } else {
                assert_eq!(asked, [10]);
                assert!(ended.is_some_and(|at| (25..=90).contains(&at)), "{ended:?}");
            }
        }
    }

    /// A request without a body gets no word for minutes. That ends the connection only if the server is known
    /// to begin its responses at once.
    #[test]
    fn an_unanswered_request_ends_the_connection_of_a_server_that_answers_early() {
        for (is_early, keep_alive) in [(false, None), (true, None), (true, Some(45))] {
            let (mut connection, mut wire, start) = heard();
            connection.asks_behind = true;
            connection.keep_alive = keep_alive.map(Duration::from_secs);
            connection.silence = Duration::from_secs(30);
            connection.trust_answers(is_early);
            connection.receive(start, &mut wire).unwrap();
            connection.try_request(&[], true, false, &mut wire);
            while wire.up.pop().is_some() {}
            let ended = (1..=200).find(|second| {
                let now = start + Duration::from_secs(*second);
                connection.receive(now, &mut wire).is_err()
            });
            let expected = match (is_early, keep_alive) {
                (true, None) => Some(30),
                (true, Some(_)) => Some(60),
                _ => None,
            };
            assert_eq!(ended, expected, "{is_early}, {keep_alive:?}");
            assert_eq!(wire.up.is_empty(), keep_alive.is_none());
        }
    }

    /// A connection whose server spoke, with one request on it.
    fn heard() -> (Connection, Duplex, Instant) {
        let (mut connection, mut wire, now) = start();
        come(&mut wire, kind::HEADERS, flag::END_HEADERS, 1, OK);
        connection.receive(now, &mut wire).unwrap();
        (connection, wire, now)
    }

    /// The `PING`s among the frames in the wire, and whether one of them was the last frame.
    fn probes(wire: &mut Duplex) -> (Vec<BytesMut>, bool) {
        let (mut pings, mut is_last) = (Vec::new(), false);
        while let Some(part) = wire.up.pop() {
            is_last = part[3] == kind::PING && part[4] == 0;
            if is_last {
                pings.push(BytesMut::from(&part[FRAME_HEADER..]));
            }
        }
        (pings, is_last)
    }

    /// The window is closed, so nothing but the question goes out, and it goes behind all the data. A closed
    /// window counts from the answer, however long that takes behind a download of somebody else.
    #[test]
    fn a_closed_window_is_the_servers_will_once_it_has_everything() {
        let (mut connection, mut wire, now) = heard();
        connection.send(1, &[7; 65_535], false, &mut wire);
        assert_eq!(connection.reach(1, &mut wire), Reach::Underway);
        let (pings, is_last) = probes(&mut wire);
        assert!(pings.len() == 1 && is_last);
        for second in 1..=60 {
            come(&mut wire, kind::DATA, 0, 1, b"more");
            let now = now + Duration::from_secs(second);
            connection.receive(now, &mut wire).unwrap();
            assert_eq!(connection.reach(1, &mut wire), Reach::Underway);
        }
        assert!(probes(&mut wire).0.is_empty(), "one is enough");
        let later = now + Duration::from_secs(61);
        come(&mut wire, kind::PING, flag::ACK, 0, &pings[0]);
        connection.receive(later, &mut wire).unwrap();
        assert_eq!(connection.reach(1, &mut wire), Reach::There(later));
        assert!(probes(&mut wire).0.is_empty());
    }

    /// The server gave some room before its answer, and that is full again: what fills it now it may not
    /// have seen.
    #[test]
    fn a_window_that_filled_again_is_asked_about_again() {
        let (mut connection, mut wire, now) = heard();
        connection.counts_pings = false;
        connection.exchanges.get_mut(&1).unwrap().window = 1_000_000;
        connection.send(1, &[7; 65_535], false, &mut wire);
        assert_eq!(connection.reach(1, &mut wire), Reach::Underway);
        let (pings, _) = probes(&mut wire);
        come(
            &mut wire,
            kind::WINDOW_UPDATE,
            0,
            0,
            &30_000_u32.to_be_bytes(),
        );
        come(&mut wire, kind::PING, flag::ACK, 0, &pings[0]);
        connection.receive(now, &mut wire).unwrap();
        assert_eq!(connection.reach(1, &mut wire), Reach::Unknown, "it is open");
        connection.send(1, &[7; 30_000], false, &mut wire);
        assert_eq!(connection.reach(1, &mut wire), Reach::Underway);
        assert!(probes(&mut wire).0.is_empty(), "too early");
        connection.receive(now + PROBE_PAUSE, &mut wire).unwrap();
        assert_eq!(connection.reach(1, &mut wire), Reach::Underway);
        assert_eq!(probes(&mut wire).0.len(), 1);
    }

    /// Without an answer it is not the connection's life that is in question, and the wait ends.
    #[test]
    fn a_probe_without_an_answer_changes_nothing_for_the_connection() {
        let (mut connection, mut wire, now) = heard();
        connection.send(1, &[7; 65_535], false, &mut wire);
        let wakes_at = connection.wake_at();
        assert_eq!(connection.reach(1, &mut wire), Reach::Underway);
        assert_eq!(connection.wake_at(), wakes_at);
        assert!(connection.is_calm() && !connection.is_doubtful());
        // Somebody else is served all the time.
        for second in 1..85 {
            come(&mut wire, kind::DATA, 0, 1, b"more");
            let now = now + Duration::from_secs(second);
            connection.receive(now, &mut wire).unwrap();
            assert_eq!(connection.reach(1, &mut wire), Reach::Underway);
        }
        come(&mut wire, kind::DATA, 0, 1, b"more");
        connection.receive(now + PROBE_TIMEOUT, &mut wire).unwrap();
        assert_eq!(connection.reach(1, &mut wire), Reach::Unknown);
        // Later uploads do not ask it again, until it answers after all.
        probes(&mut wire);
        let later = now + PROBE_TIMEOUT * 2;
        come(&mut wire, kind::DATA, 0, 1, b"more");
        connection.receive(later, &mut wire).unwrap();
        let id = connection.request(&fields(), false, &mut wire);
        // With the request goes a question about the connection's life, and that changes nothing.
        assert!(connection.question.is_some());
        assert_eq!(connection.reach(id, &mut wire), Reach::Unknown);
        assert_eq!(connection.probe.as_ref().map(|one| one.ping), Some(1));
        assert_eq!(probes(&mut wire).0.len(), 1);
        come(&mut wire, kind::PING, flag::ACK, 0, &1_u64.to_be_bytes());
        connection.receive(later, &mut wire).unwrap();
        assert_eq!(connection.reach(id, &mut wire), Reach::There(later));
    }

    /// How many `PING`s a server gets that answers each of them and says nothing else for two minutes, with
    /// new requests that look for a connection all the time.
    #[test]
    fn a_probe_adds_one_ping_to_a_silence_at_most() {
        for counts_pings in [false, true] {
            let count = [false, true].map(|is_asked| {
                let (mut connection, mut wire, now) = heard();
                connection.counts_pings = counts_pings;
                connection.send(1, &[7; 65_535], false, &mut wire);
                let mut count = 0;
                for second in 0..120 {
                    let now = now + Duration::from_secs(second);
                    connection.receive(now, &mut wire).unwrap();
                    if is_asked {
                        connection.reach(1, &mut wire);
                    }
                    connection.check(&mut wire);
                    for ping in probes(&mut wire).0 {
                        count += 1;
                        come(&mut wire, kind::PING, flag::ACK, 0, &ping);
                    }
                    connection.receive(now, &mut wire).unwrap();
                }
                count
            });
            println!(
                "a server that counts PINGs: {counts_pings}, PINGs in a silence without and with the question about the window: {count:?}"
            );
            assert!(count[1] <= count[0] + 1);
        }
    }

    /// The server answered our question about the window, and then the line dies. Whoever comes next finds that
    /// out as soon as without that question: it takes only one of two.
    #[test]
    fn a_probe_leaves_a_question_for_a_line_that_dies() {
        for counts_pings in [true, false] {
            // The others get a second question once the window has opened and closed again.
            let rounds = if counts_pings { 1 } else { 2 };
            let found = [false, true].map(|is_asked| {
                let (mut connection, mut wire, now) = heard();
                connection.counts_pings = counts_pings;
                connection.exchanges.get_mut(&1).unwrap().window = 1_000_000;
                let mut begun = now;
                for round in 0..rounds {
                    begun = now + PROBE_PAUSE * round;
                    // The first round trip, known in both cases: how soon a silence is doubtful depends on it.
                    come(&mut wire, kind::SETTINGS, flag::ACK, 0, b"");
                    if round > 0 {
                        let more = 30_000_u32.to_be_bytes();
                        come(&mut wire, kind::WINDOW_UPDATE, 0, 0, &more);
                    }
                    connection.receive(begun, &mut wire).unwrap();
                    let size = if round > 0 { 30_000 } else { 65_535 };
                    connection.send(1, &vec![7; size], false, &mut wire);
                    if is_asked {
                        assert_eq!(connection.reach(1, &mut wire), Reach::Underway);
                        let (pings, _) = probes(&mut wire);
                        come(&mut wire, kind::PING, flag::ACK, 0, &pings[0]);
                        connection.receive(begun, &mut wire).unwrap();
                        assert_eq!(connection.reach(1, &mut wire), Reach::There(begun));
                    }
                }
                probes(&mut wire);
                let (mut doubted_at, mut asked) = (None, 0);
                for millis in (0..120_000).step_by(100) {
                    let time = Duration::from_millis(millis);
                    if connection.receive(begun + time, &mut wire).is_err() {
                        return (doubted_at, time, asked);
                    }
                    // A new request looks for a connection.
                    if millis >= 5_000 && connection.check(&mut wire) == Health::Doubtful {
                        doubted_at.get_or_insert(time);
                    }
                    asked += probes(&mut wire).0.len();
                }
                panic!("never found out, {asked} questions");
            });
            println!(
                "a server that counts PINGs: {counts_pings}, a dead line without and with the question about the window: {found:?}"
            );
            assert_eq!((found[0].0, found[0].2), (found[1].0, found[1].2));
            // Sooner at most: the answer to that question says that there is no queue in front of the next one.
            assert!(found[1].1 <= found[0].1);
            assert!(found[1].0.is_some() && found[1].1 <= Duration::from_secs(90));
        }
    }

    /// The server lets nothing more of the first request in. Another one fills the connection's window again
    /// and again, and is asked about its life: the first has nothing to do with that.
    #[test]
    fn a_closed_request_does_not_wait_for_the_data_of_others() {
        let (mut connection, mut wire, now) = heard();
        connection.exchanges.get_mut(&1).unwrap().window = 10_000;
        connection.send(1, &[7; 10_000], false, &mut wire);
        let other = connection.request(&fields(), false, &mut wire);
        connection.exchanges.get_mut(&other).unwrap().window = 1_000_000;
        connection.send(other, &[7; 55_535], false, &mut wire);
        assert_eq!(connection.reach(1, &mut wire), Reach::Underway);
        for ping in probes(&mut wire).0 {
            come(&mut wire, kind::PING, flag::ACK, 0, &ping);
        }
        let known_at = now + Duration::from_secs(1);
        connection.receive(known_at, &mut wire).unwrap();
        assert_eq!(connection.reach(1, &mut wire), Reach::There(known_at));
        for second in 2..20 {
            let now = now + Duration::from_secs(second);
            let more = 30_000_u32.to_be_bytes();
            come(&mut wire, kind::WINDOW_UPDATE, 0, 0, &more);
            connection.receive(now, &mut wire).unwrap();
            connection.send(other, &[7; 30_000], false, &mut wire);
            assert_eq!(connection.reach(1, &mut wire), Reach::There(known_at));
            connection.question(false);
            connection.receive(now, &mut wire).unwrap();
            for ping in probes(&mut wire).0 {
                come(&mut wire, kind::PING, flag::ACK, 0, &ping);
            }
            connection.receive(now, &mut wire).unwrap();
            assert_eq!(connection.reach(1, &mut wire), Reach::There(known_at));
        }
    }

    /// The server would take more of the first request, but others fill the connection's window again and again.
    /// Its application does not wait for them for ever, whether they ask something or not.
    #[test]
    fn others_put_off_an_end_only_for_so_long() {
        for is_asked in [false, true] {
            let (mut connection, mut wire, now) = heard();
            connection.exchanges.get_mut(&1).unwrap().window = 1_000_000;
            connection.send(1, &[7; 10_000], false, &mut wire);
            let other = connection.request(&fields(), false, &mut wire);
            connection.exchanges.get_mut(&other).unwrap().window = 100_000_000;
            connection.send(other, &[7; 55_535], false, &mut wire);
            let start = now;
            let mut waited = 0;
            for second in 0..300 {
                let now = start + Duration::from_secs(second);
                connection.receive(now, &mut wire).unwrap();
                let reach = connection.reach(1, &mut wire);
                if second < 85 {
                    waited += u32::from(reach != Reach::Unknown);
                } else {
                    let is_settled = match reach {
                        Reach::There(at) => at <= start + PROBE_TIMEOUT,
                        Reach::Unknown => true,
                        Reach::Underway => false,
                    };
                    assert!(is_settled, "{is_asked}, after {second} s: {reach:?}");
                }
                if is_asked && connection.question.is_none() {
                    connection.question(false);
                    connection.receive(now, &mut wire).unwrap();
                }
                for ping in probes(&mut wire).0 {
                    come(&mut wire, kind::PING, flag::ACK, 0, &ping);
                }
                let more = 30_000_u32.to_be_bytes();
                come(&mut wire, kind::WINDOW_UPDATE, 0, 0, &more);
                connection.receive(now, &mut wire).unwrap();
                connection.send(other, &[7; 30_000], false, &mut wire);
            }
            assert_eq!(waited, 85, "{is_asked}");
        }
    }

    /// The connection's window opens by a little again and again, and a few bytes of that are ours. Each time the
    /// time begins anew, and once it stays closed the wait ends.
    #[test]
    fn a_window_that_opens_by_drops_is_not_waited_for_after_the_last() {
        const LAST: u64 = 50;
        for says_more in [false, true] {
            let (mut connection, mut wire, now) = heard();
            connection.exchanges.get_mut(&1).unwrap().window = 1_000_000;
            connection.send(1, &[7; 10_000], false, &mut wire);
            let other = connection.request(&fields(), false, &mut wire);
            connection.exchanges.get_mut(&other).unwrap().window = 1_000_000;
            connection.send(other, &[7; 55_535], false, &mut wire);
            // Or the data for it would break it.
            come(&mut wire, kind::HEADERS, flag::END_HEADERS, other, OK);
            let last = now + Duration::from_secs(LAST);
            let mut settled = None;
            for second in 0..300 {
                let now = now + Duration::from_secs(second);
                for ping in probes(&mut wire).0 {
                    come(&mut wire, kind::PING, flag::ACK, 0, &ping);
                }
                let is_open = second > 0 && second <= LAST && second % 10 == 0;
                if is_open {
                    let more = 1_000_u32.to_be_bytes();
                    come(&mut wire, kind::WINDOW_UPDATE, 0, 0, &more);
                }
                if says_more {
                    come(&mut wire, kind::DATA, 0, other, b"more");
                }
                connection.receive(now, &mut wire).unwrap();
                if is_open {
                    connection.send(1, &[7; 10], false, &mut wire);
                    connection.send(other, &[7; 990], false, &mut wire);
                }
                assert!(connection.exchanges[&other].broken.is_none());
                assert!(connection.window <= 0, "{says_more}, after {second} s");
                let reach = connection.reach(1, &mut wire);
                if second <= LAST {
                    assert_ne!(reach, Reach::Unknown, "{says_more}, after {second} s");
                } else if reach != Reach::Underway {
                    let (_, first) = *settled.get_or_insert((second, reach));
                    assert_eq!(reach, first, "{says_more}, after {second} s");
                }
            }
            println!("says more: {says_more}, the last drop after {LAST} s, settled: {settled:?}");
            let (second, reach) = settled.expect("an end of the wait");
            if says_more {
                // Asked behind the last drop, and answered.
                assert_eq!(second, LAST + 1);
                assert_eq!(reach, Reach::There(last + Duration::from_secs(1)));
            } else {
                assert!(second <= LAST + 85, "{second}");
            }
        }
    }

    /// A slow server takes a little of the rest now and then. As long as it does, the time begins anew.
    #[test]
    fn an_upload_that_goes_on_is_waited_for() {
        // Without more headers or data there are soon no questions left.
        for (counts_pings, says_more) in [(false, true), (false, false), (true, false)] {
            let (mut connection, mut wire, now) = heard();
            connection.counts_pings = counts_pings;
            connection.exchanges.get_mut(&1).unwrap().window = 1_000;
            for second in (0..300).step_by(20) {
                let now = now + Duration::from_secs(second);
                for ping in probes(&mut wire).0 {
                    come(&mut wire, kind::PING, flag::ACK, 0, &ping);
                }
                if second > 0 {
                    let more = 1_000_u32.to_be_bytes();
                    come(&mut wire, kind::WINDOW_UPDATE, 0, 1, &more);
                    if says_more {
                        come(&mut wire, kind::DATA, 0, 1, b"more");
                    }
                }
                connection.receive(now, &mut wire).unwrap();
                connection.send(1, &[7; 1_000], false, &mut wire);
                let reach = connection.reach(1, &mut wire);
                assert_eq!(reach, Reach::Underway, "after {second} s");
            }
        }
    }

    /// The answer comes after all that time, so nobody waits any longer for the server's word.
    #[test]
    fn a_late_answer_does_not_put_off_the_end() {
        let (mut connection, mut wire, now) = heard();
        connection.exchanges.get_mut(&1).unwrap().window = 1_000;
        connection.send(1, &[7; 1_000], false, &mut wire);
        assert_eq!(connection.reach(1, &mut wire), Reach::Underway);
        let ping = probes(&mut wire).0.remove(0);
        for second in 1..=88 {
            // The server is alive.
            come(&mut wire, kind::DATA, 0, 1, b"more");
            let now = now + Duration::from_secs(second);
            connection.receive(now, &mut wire).unwrap();
            let is_over = connection.reach(1, &mut wire) == Reach::Unknown;
            assert_eq!(is_over, second >= 85, "after {second} s");
        }
        come(&mut wire, kind::PING, flag::ACK, 0, &ping);
        let late = now + Duration::from_secs(88);
        connection.receive(late, &mut wire).unwrap();
        let reach = connection.reach(1, &mut wire);
        assert_eq!(reach, Reach::There(now + PROBE_TIMEOUT));
    }

    /// The answer to a question about a window says as much about the data of others as one to any other
    /// `PING`. So nobody asks for them again, and there is one left when a new request finds the line dead.
    #[test]
    fn a_probe_spares_the_question_for_the_data_of_others() {
        let found = [false, true].map(|is_asked| {
            let (mut connection, mut wire, now) = heard();
            connection.counts_pings = true;
            come(&mut wire, kind::SETTINGS, flag::ACK, 0, b"");
            connection.receive(now, &mut wire).unwrap();
            let other = connection.request(&fields(), false, &mut wire);
            come(&mut wire, kind::HEADERS, flag::END_HEADERS, other, OK);
            for ping in probes(&mut wire).0 {
                come(&mut wire, kind::PING, flag::ACK, 0, &ping);
            }
            connection.receive(now, &mut wire).unwrap();
            // The answers' headers have come, and from now on there is only an answer to each `PING`.
            connection.asks = 0;
            connection.send(other, &[7; 1_000], false, &mut wire);
            connection.exchanges.get_mut(&1).unwrap().window = 1_000;
            connection.send(1, &[7; 1_000], false, &mut wire);
            let mut asked = 0;
            for millis in (0..400_000).step_by(100) {
                let time = Duration::from_millis(millis);
                if connection.receive(now + time, &mut wire).is_err() {
                    return (time, asked);
                }
                if is_asked && millis == 0 {
                    assert_eq!(connection.reach(1, &mut wire), Reach::Underway);
                }
                if millis == 15_000 {
                    connection.request(&fields(), false, &mut wire);
                }
                for ping in probes(&mut wire).0 {
                    asked += 1;
                    // Then the line dies.
                    if millis < 12_000 {
                        come(&mut wire, kind::PING, flag::ACK, 0, &ping);
                    }
                }
            }
            panic!("never found out, {asked} questions");
        });
        println!("a dead line without and with the question about the window, PINGs: {found:?}");
        assert!(
            found[1].0 <= found[0].0 + Duration::from_secs(1),
            "{found:?}"
        );
    }

    /// Somebody else's question is answered late, and only then there is one for this request. Together that is
    /// no longer than for one question.
    #[test]
    fn two_questions_take_no_longer_than_one() {
        let (mut connection, mut wire, now) = heard();
        connection.exchanges.get_mut(&1).unwrap().window = 100;
        connection.send(1, &[7; 100], false, &mut wire);
        assert_eq!(connection.reach(1, &mut wire), Reach::Underway);
        let first = probes(&mut wire).0;
        let mut turn = |second, answer: Option<&[u8]>| {
            come(&mut wire, kind::DATA, 0, 1, b"more");
            if let Some(answer) = answer {
                come(&mut wire, kind::PING, flag::ACK, 0, answer);
            }
            let now = now + Duration::from_secs(second);
            connection.receive(now, &mut wire).unwrap();
            if second == 10 {
                let id = connection.request(&fields(), false, &mut wire);
                connection.exchanges.get_mut(&id).unwrap().window = 100;
                connection.send(id, &[7; 100], false, &mut wire);
            }
            connection.reach(3, &mut wire)
        };
        assert_eq!(turn(10, None), Reach::Underway);
        assert_eq!(turn(80, Some(&first[0][..])), Reach::Underway);
        assert_eq!(turn(94, None), Reach::Underway);
        assert_eq!(turn(95, None), Reach::Unknown);
    }

    /// Many short uploads whose rest the server does not take. There are no more questions about a window than
    /// uploads. A question about the connection's life goes with every new request, as before: together no
    /// more than a server that counts `PING`s bears without headers or data of its own between them.
    #[test]
    fn no_more_probes_than_uploads() {
        for says_more in [false, true] {
            let (mut connection, mut wire, now) = heard();
            let (mut count, mut all, mut since) = (0, 0, 0);
            for number in 0..50_u64 {
                let now = now + Duration::from_secs(5 * number);
                let id = connection.request(&fields(), false, &mut wire);
                connection.exchanges.get_mut(&id).unwrap().window = 100;
                connection.send(id, &[7; 100], false, &mut wire);
                if says_more {
                    let last = flag::END_HEADERS | flag::END_STREAM;
                    come(&mut wire, kind::HEADERS, last, id, OK);
                } else {
                    // Any word, but none that a server counts from.
                    come(&mut wire, kind::SETTINGS, flag::ACK, 0, b"");
                }
                // Those went out before the answer.
                let (mut pings, _) = probes(&mut wire);
                since += pings.len();
                assert!(since <= MAX_ASKS as usize, "{since} without a word");
                if says_more {
                    since = 0;
                }
                connection.receive(now, &mut wire).unwrap();
                for _ in 0..3 {
                    connection.reach(id, &mut wire);
                }
                count += usize::from(connection.probe.is_some());
                let more = probes(&mut wire).0;
                since += more.len();
                assert!(since <= MAX_ASKS as usize, "{since} without a word");
                pings.extend(more);
                for ping in pings {
                    all += 1;
                    come(&mut wire, kind::PING, flag::ACK, 0, &ping);
                }
                connection.receive(now, &mut wire).unwrap();
                connection.forget(id, &mut wire);
            }
            println!(
                "the server answers: {says_more}, 50 uploads, {count} questions about a window, {all} PINGs"
            );
            // Without a word of the server there is none left for them.
            assert_eq!(count, if says_more { 50 } else { 0 });
        }
    }

    /// After the longest patience and the time that what was sent before the question takes on a slow line. Any
    /// word of the server begins that anew, and the answer ends it.
    #[test]
    fn a_silent_connection_is_overdue_after_its_queue() {
        for (behind, queue) in [(0, 0), (FEW + 2 * SLOW_RATE, 2)] {
            let (mut connection, mut wire, now) = heard();
            connection.uploads.sent += behind;
            let asked = now + QUIET_AFTER;
            connection.receive(asked, &mut wire).unwrap();
            assert_eq!(connection.check(&mut wire), Health::Asked);
            let ping = wire.up.pop().unwrap();
            let patience = REPLACEMENT_PATIENCE + Duration::from_secs(queue);
            let end = asked + patience;
            for at in [asked, end] {
                connection.receive(at, &mut wire).unwrap();
                assert_eq!(connection.overdue_at(), Some(end), "{behind} bytes");
            }
            come(&mut wire, kind::SETTINGS, flag::ACK, 0, b"");
            connection.receive(end, &mut wire).unwrap();
            assert_eq!(
                connection.overdue_at(),
                Some(end + patience),
                "{behind} bytes"
            );
            come(&mut wire, kind::PING, flag::ACK, 0, &ping[FRAME_HEADER..]);
            connection.receive(end, &mut wire).unwrap();
            assert_eq!(connection.overdue_at(), None, "{behind} bytes");
        }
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
        assert_eq!(connection.wake_at(), Some(later + PING_TIMEOUT));
        // It may still come back.
        come(&mut wire, kind::PING, flag::ACK, 0, &ping[FRAME_HEADER..]);
        connection.receive(later + PATIENCE, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Good);

        let (mut connection, mut wire, now) = heard();
        let later = now + QUIET_AFTER;
        connection.receive(later, &mut wire).unwrap();
        connection.check(&mut wire);
        let error = connection.receive(later + PING_TIMEOUT, &mut wire);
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
        let end = later + PING_TIMEOUT;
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
    fn given_up_after(silence: Duration, news: &[u64]) -> u64 {
        let (mut connection, mut wire, now) = heard();
        connection.silence = silence;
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
    fn an_application_that_waits_for_ever_waits_for_a_day() {
        let (mut connection, mut wire, now) = heard();
        connection.silence = Duration::MAX;
        connection.receive(now + QUIET_AFTER, &mut wire).unwrap();
        assert_eq!(connection.check(&mut wire), Health::Asked);
        let end = now + MOST_SILENCE;
        assert!(connection.receive(end - LEAST_MARGIN, &mut wire).is_ok());
        assert!(connection.receive(end, &mut wire).is_err());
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
        let usual = crate::client::Limits::default().silence;
        let minute = Duration::from_secs(60);
        // Nobody hears anything.
        assert_eq!(given_up_after(usual, &[]), 30 - QUIET_AFTER.as_secs());
        assert_eq!(given_up_after(minute, &[]), 60 - QUIET_AFTER.as_secs());
        for silence in [usual, minute] {
            // The others work all the time: only this one is dead.
            let always: Vec<u64> = (1..200).collect();
            assert_eq!(given_up_after(silence, &always), 15);
            // The others have little to do. Their pauses do not keep the dead one.
            let seldom: Vec<u64> = (1..40).map(|number| number * 5).collect();
            assert_eq!(given_up_after(silence, &seldom), 15);
        }
        // The network was away and is back. TCP may need as long again.
        for (silence, back) in [
            (usual, 8),
            (usual, 14),
            (usual, 24),
            (minute, 30),
            (minute, 50),
        ] {
            let later: Vec<u64> = (back..200).collect();
            assert_eq!(given_up_after(silence, &later), back * 2);
        }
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

    /// A line was fast and is slow now: what counts is what it did lately.
    #[test]
    fn a_line_that_turned_slow_is_measured_anew() {
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        let run = |arrivals: &[(u64, u64)]| {
            let mut uploads = Uploads::default();
            for second in 0..6 {
                uploads.send(after(second), 1_000_000);
                uploads.arrive(after(second), second * 1_000_000);
            }
            for (second, count) in arrivals {
                uploads.arrive(after(*second), *count);
            }
            uploads.delay(after(30), 6_000_000, Duration::from_secs(30))
        };
        // Not a word since: it may be the server that is gone.
        assert!(run(&[]) < Duration::from_secs(2));
        // As measured at 12 KB/s: silence, a little, silence.
        assert_eq!(run(&[(27, 5_005_000)]), Duration::from_secs(60));
        let lumps = [(27, 5_005_000), (28, 5_130_000), (30, 5_270_000)];
        assert!(run(&lumps) > Duration::from_secs(50));
        // One pause, and it is as fast as before.
        assert!(run(&[(12, 5_100_000), (13, 5_900_000)]) < Duration::from_secs(1));
        // Slow for minutes, then fast: that is known within seconds.
        let mut uploads = Uploads::default();
        uploads.send(start, 100_000_000);
        for lump in 1..=6 {
            uploads.arrive(after(lump * 50), lump * 600_000);
        }
        let left = |uploads: &Uploads, second| {
            uploads.delay(after(second), uploads.arrived + 1_000_000, Duration::ZERO)
        };
        assert!(left(&uploads, 300) > Duration::from_secs(80));
        for second in 1..=21 {
            uploads.arrive(after(300 + second), 3_600_000 + second * 1_000_000);
            let most = [(10, 7), (15, 6), (20, 4), (21, 2)];
            let most = most
                .into_iter()
                .find(|(until, _)| second <= *until)
                .unwrap();
            if second >= 10 {
                let left = left(&uploads, 300 + second);
                assert!(left < Duration::from_secs(most.1), "{second}: {left:?}");
            }
        }
        // The application had nothing to send, and a little of it was not confirmed.
        let mut uploads = Uploads::default();
        uploads.send(start, 20_000);
        uploads.arrive(start + Duration::from_millis(100), 10_000);
        uploads.send(after(60), 1_000_000);
        uploads.arrive(after(61), 510_000);
        assert!(uploads.delay(after(61), 1_020_000, Duration::ZERO) < Duration::from_secs(2));
    }

    /// That a line was slow is forgotten.
    #[test]
    fn a_line_is_not_slow_for_ever() {
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        let slow = || {
            let mut uploads = Uploads::default();
            uploads.send(start, 1_000_000);
            for second in 1..=84 {
                uploads.arrive(after(second), second * 12_000);
            }
            assert_eq!(uploads.arrived, uploads.sent);
            uploads
        };
        let silence = Duration::from_secs(30);
        for (rest, expected) in [(6, 60), (600, MOST_QUEUE.as_secs())] {
            let mut uploads = slow();
            uploads.send(after(84 + rest), 1_000_000);
            let delay = uploads.delay(after(94 + rest), 2_000_000, silence);
            assert_eq!(delay, Duration::from_secs(expected), "after {rest} s");
        }
        // As long as the queue takes, and nothing where nobody has measured lately.
        let mut uploads = slow();
        uploads.send(after(90), 492_000);
        let queue = uploads.measured(after(100), 1_492_000).unwrap();
        assert!((35..=41).contains(&queue.as_secs()), "{queue:?}");
        assert_eq!(uploads.measured(after(700), 1_492_000), None);
        // A little that arrives at once shows it, too.
        let mut uploads = slow();
        uploads.send(after(90), 5_000);
        uploads.arrive(after(90) + Duration::from_millis(50), 1_005_000);
        uploads.send(after(91), 1_000_000);
        let delay = uploads.delay(after(101), 2_005_000, silence);
        assert!(delay < Duration::from_secs(11), "{delay:?}");
    }

    /// A living line may be silent for a minute between two lumps. A server that is gone while the line
    /// was fast is still given up after 30 s.
    #[test]
    fn a_line_measured_as_slow_has_more_time() {
        // `is_beside`: another connection hears the server all the time after the last word here.
        let given_up = |silence: Duration, word: Option<u64>, is_beside: bool| {
            let (mut connection, mut wire, now) = heard();
            connection.keep_alive = None;
            connection.silence = silence;
            connection.window = 1 << 30;
            connection.exchanges.get_mut(&1).unwrap().window = 1 << 30;
            connection.top_window = 1 << 30;
            let took = |wire: &mut Duplex, bytes: u32| {
                come(wire, kind::WINDOW_UPDATE, 0, 0, &bytes.to_be_bytes());
            };
            for second in 1..=5 {
                connection.send(1, &[0; 1_000_000], false, &mut wire);
                wire.up.skip(usize::MAX);
                took(&mut wire, 800_000);
                let time = now + Duration::from_secs(second);
                connection.receive(time, &mut wire).unwrap();
            }
            let heard_at = word.map_or(5, |second| 5 + second);
            let end = (6..300).find(|second| {
                if Some(*second) == word.map(|second| 5 + second) {
                    took(&mut wire, 5_000);
                }
                wire.up.skip(usize::MAX);
                let time = now + Duration::from_secs(*second);
                let is_over = connection.receive(time, &mut wire).is_err();
                if is_beside && *second > heard_at {
                    connection.heard_elsewhere();
                }
                is_over
            });
            end.unwrap() - heard_at
        };
        let given_up_after = |silence, word| given_up(silence, word, false);
        let usual = crate::client::Limits::default().silence;
        assert!((30..=32).contains(&given_up_after(usual, None)));
        assert_eq!(given_up_after(usual, Some(27)), MOST_SLOW.as_secs());
        for silence in [0, 20, 30, 45] {
            let end = given_up_after(Duration::from_secs(silence), Some(20));
            assert_eq!(end, MOST_SLOW.as_secs(), "{silence} s");
        }
        // The network works for others, but here the answer waits behind the upload.
        assert_eq!(given_up(usual, Some(27), true), MOST_SLOW.as_secs());
        // If the line was fast, nothing but a dead connection explains the silence.
        assert!((25..=27).contains(&given_up(usual, None, true)));
        // Whoever waits long anyway gets no more than before.
        let end = given_up_after(Duration::from_secs(60), Some(20));
        assert_eq!(end, 60 + MOST_QUEUE.as_secs());
    }

    /// An upload, a word of the server at `word_at`, a question a second later, and then silence.
    struct Silence {
        is_suspect: bool,
        sent: usize,
        word_at: u64,
        arrived: u32,
        /// The application goes on writing so much a second.
        writes: usize,
        /// The rest arrives then, without the answer.
        rest_at: Option<u64>,
        /// So long after that word another connection hears the server for the first time.
        heard_after: u64,
    }

    /// 12 KB/s would be fast against this one.
    const SLOW: Silence = Silence {
        is_suspect: false,
        sent: 1_000_000,
        word_at: 8,
        arrived: 5_000,
        writes: 0,
        rest_at: None,
        heard_after: 1,
    };

    impl Silence {
        /// So many seconds after the server's last word the connection is given up.
        fn lasts(&self) -> u64 {
            let (mut connection, mut wire, now) = heard();
            connection.keep_alive = None;
            connection.silence = crate::client::Limits::default().silence;
            connection.window = 1 << 30;
            connection.exchanges.get_mut(&1).unwrap().window = 1 << 30;
            connection.top_window = 1 << 30;
            connection.send(1, &vec![0; self.sent], false, &mut wire);
            let after = |second| now + Duration::from_secs(second);
            let took = |wire: &mut Duplex, bytes: u32| {
                come(wire, kind::WINDOW_UPDATE, 0, 0, &bytes.to_be_bytes());
            };
            took(&mut wire, self.arrived);
            connection.receive(after(self.word_at), &mut wire).unwrap();
            connection.question(self.is_suspect);
            let end = (self.word_at + 1..300).find(|second| {
                wire.up.skip(usize::MAX);
                if self.rest_at == Some(*second) {
                    took(&mut wire, self.sent as u32 - self.arrived);
                }
                let is_over = connection.receive(after(*second), &mut wire).is_err();
                connection.send(1, &vec![0; self.writes], false, &mut wire);
                if *second >= self.word_at + self.heard_after {
                    connection.heard_elsewhere();
                }
                is_over
            });
            end.unwrap() - self.rest_at.unwrap_or(self.word_at)
        }
    }

    /// The queue counts only while it is there, and not at all on a network the device has left.
    #[test]
    fn a_slow_line_has_no_more_time_than_its_queue_takes() {
        assert_eq!(SLOW.lasts(), MOST_SLOW.as_secs());
        // The question went out a second after the last word.
        let is_suspect = true;
        for writes in [0, 100_000] {
            let left = Silence {
                is_suspect,
                writes,
                ..SLOW
            };
            assert_eq!(left.lasts(), 1 + PING_TIMEOUT.as_secs());
        }
        // The upload has arrived, the answer behind it has not: nothing is left to wait for.
        let rest_at = Some(20);
        let arrived = Silence { rest_at, ..SLOW };
        assert_eq!(arrived.lasts(), PING_TIMEOUT.as_secs());
    }

    /// An application that writes on does not keep a dead connection, and not longer than if nobody heard the
    /// server.
    #[test]
    fn what_is_sent_into_the_silence_does_not_count() {
        let sent = 20_000;
        let quiet = Silence { sent, ..SLOW };
        assert_eq!(quiet.lasts(), 37);
        let writes = 100_000;
        let busy = Silence {
            sent,
            writes,
            ..SLOW
        };
        assert_eq!(busy.lasts(), 37);
        let heard_after = 1_000;
        let alone = Silence {
            heard_after,
            ..busy
        };
        assert_eq!(alone.lasts(), 51);
    }

    /// The same if the line has become slow since: its first silence looks like that of a dead server.
    #[test]
    fn what_is_sent_after_the_question_does_not_count_on_a_fast_line() {
        for writes in [0, 1_000_000] {
            let fast = Silence {
                word_at: 1,
                arrived: 800_000,
                writes,
                ..SLOW
            };
            // One second to the question, and a quarter of one for what was before it.
            assert_eq!(fast.lasts(), 1 + PING_TIMEOUT.as_secs() + 1);
        }
    }

    /// The queue alone never makes it longer than that. Where the others heard nothing for long either, the
    /// network was away, and the connection has as long again, on any line.
    #[test]
    fn a_slow_line_is_silent_for_so_long_at_most() {
        let most = MOST_SLOW.as_secs();
        for (heard_after, expected) in [(1, most), (20, most), (45, most), (80, 80 + 79)] {
            let silence = Silence {
                writes: 100_000,
                heard_after,
                ..SLOW
            };
            assert_eq!(silence.lasts(), expected, "{heard_after}");
        }
    }

    /// An application and a server that say something every second until the server is gone.
    #[derive(Clone, Copy)]
    struct Talk {
        /// Bytes in the first second, and in every other one, also after the end.
        first: usize,
        writes: usize,
        /// So many more as soon as the last word is there: it made room for them.
        last: usize,
        /// The server gives back as many from this second on.
        takes_from: u64,
        /// A `PING` goes out then. The answer takes a second, if there is one.
        asked_at: u64,
        is_answered: bool,
        /// Its last word.
        gone_at: u64,
    }

    impl Talk {
        /// So many seconds after the last word the connection is given up. `is_beside`: another one hears the
        /// server all the time.
        fn lasts(self, is_beside: bool) -> u64 {
            let (mut connection, mut wire, now) = heard();
            connection.keep_alive = None;
            connection.silence = crate::client::Limits::default().silence;
            connection.window = 1 << 30;
            connection.exchanges.get_mut(&1).unwrap().window = 1 << 30;
            connection.top_window = 1 << 30;
            // Nothing is open from the beginning.
            let response = |connection: &Connection, wire: &mut Duplex| {
                let number = connection.pings.to_be_bytes();
                come(wire, kind::PING, flag::ACK, 0, &number);
                // Whoever asked got a response, too, and more questions are allowed.
                come(wire, kind::DATA, 0, 1, b"response");
            };
            response(&connection, &mut wire);
            connection.receive(now, &mut wire).unwrap();
            assert!(connection.question.is_none());
            let end = (1..400).find(|second| {
                wire.up.skip(usize::MAX);
                if *second < self.takes_from {
                    come(&mut wire, kind::DATA, 0, 1, b"hello");
                }
                if (self.takes_from..=self.gone_at).contains(second) {
                    let bytes = (self.writes as u32).to_be_bytes();
                    come(&mut wire, kind::WINDOW_UPDATE, 0, 0, &bytes);
                }
                if self.is_answered && *second == self.asked_at + 1 {
                    response(&connection, &mut wire);
                }
                if *second == self.asked_at {
                    connection.question(false);
                }
                let time = now + Duration::from_secs(*second);
                let is_over = connection.receive(time, &mut wire).is_err();
                let bytes = if *second == 1 {
                    self.first
                } else {
                    self.writes
                };
                connection.send(1, &vec![0; bytes], false, &mut wire);
                if *second == self.gone_at {
                    connection.send(1, &vec![0; self.last], false, &mut wire);
                }
                if is_beside {
                    connection.heard_elsewhere();
                }
                is_over
            });
            end.unwrap() - self.gone_at
        }
    }

    /// What arrives is as slow as the application, not as the line: hardly anything is on its way, and a dead
    /// connection beside a living one is not kept for what is written into it.
    #[test]
    fn an_application_that_writes_little_is_no_slow_line() {
        // Whatever is written into the silence brings the question a second after the last word. Or one is
        // from before it.
        for (asked_at, expected) in [(300, 16), (60, 15)] {
            let talk = Talk {
                first: 1_000,
                writes: 1_000,
                last: 0,
                takes_from: 3,
                asked_at,
                is_answered: false,
                gone_at: 60,
            };
            assert_eq!(talk.lasts(true), expected);
            assert_eq!(talk.lasts(false), 30);
        }
    }

    /// The same if the question goes out only 10 s after the last word. But what the line could not have
    /// carried since it was written is a queue. While nothing was written the line carried nothing.
    #[test]
    fn what_is_written_before_the_question_counts_as_far_as_it_waits() {
        let now = Instant::now();
        let after = |seconds| now + Duration::from_secs(seconds);
        let more = |writes: &[(u64, u64)]| {
            let mut uploads = Uploads {
                lately: Some((now, 1_000)),
                ..Uploads::default()
            };
            uploads.hear(now);
            for (second, bytes) in writes {
                uploads.send(after(*second), *bytes);
            }
            let queued = uploads.queued(after(10), uploads.sent);
            uploads.measured(after(10), queued).unwrap().as_secs()
        };
        let evenly: Vec<_> = (1..=10).map(|second| (second, 1_000)).collect();
        assert_eq!(more(&evenly), 0);
        assert_eq!((more(&[(1, 40_000)]), more(&[(9, 40_000)])), (27, 35));
    }

    /// Every write is carried for as long as it is ago, also if that is less than a millisecond.
    #[test]
    fn many_small_writes_are_carried_like_a_few_large_ones() {
        let now = Instant::now();
        let after = |micros| now + Duration::from_micros(micros);
        let mut uploads = Uploads {
            lately: Some((now, 1_000_000)),
            ..Uploads::default()
        };
        uploads.hear(now);
        // Two seconds of the line are left, and then comes as much as it carries.
        uploads.send(after(1_000_000), 3_000_000);
        for write in 1..90_000 {
            uploads.send(after(1_000_000 + write * 100), 100);
        }
        let asked = after(10_000_000);
        let queued = uploads.queued(asked, uploads.sent);
        let more = uploads.measured(asked, queued).unwrap();
        assert_eq!(more, Duration::from_millis(1_997));
    }

    /// Whoever writes once a second what the line carries in one has no queue.
    #[test]
    fn a_second_of_the_line_is_no_queue() {
        let now = Instant::now();
        let after = |seconds| now + Duration::from_secs(seconds);
        let mut uploads = Uploads {
            lately: Some((now, 12_000)),
            ..Uploads::default()
        };
        uploads.hear(now);
        for second in 1..=10 {
            uploads.send(after(second), 12_000);
        }
        let queued = uploads.queued(after(10), uploads.sent);
        assert_eq!(uploads.measured(after(10), queued), Some(Duration::ZERO));
    }

    /// The application rests for 40 s and then writes for 50 s of the line. No `PING` is left, so the keepalive
    /// asks 5 s later. The answer is there 90 s after the last word at the earliest.
    #[test]
    fn a_burst_after_a_rest_has_the_time_of_its_queue() {
        let lasts = |is_beside: bool| {
            let (mut connection, mut wire, now) = heard();
            connection.keep_alive = Some(Duration::from_secs(45));
            connection.silence = crate::client::Limits::default().silence;
            connection.window = 1 << 30;
            connection.exchanges.get_mut(&1).unwrap().window = 1 << 30;
            connection.top_window = 1 << 30;
            let number = connection.pings.to_be_bytes();
            come(&mut wire, kind::PING, flag::ACK, 0, &number);
            connection.receive(now, &mut wire).unwrap();
            connection.asks = MAX_ASKS;
            let gone_at = 62;
            let end = (1..400).find(|second| {
                wire.up.skip(usize::MAX);
                if (3..=gone_at).contains(second) {
                    let bytes = 12_000_u32.to_be_bytes();
                    come(&mut wire, kind::WINDOW_UPDATE, 0, 0, &bytes);
                }
                let time = now + Duration::from_secs(*second);
                let is_over = connection.receive(time, &mut wire).is_err();
                let bytes = match *second {
                    1..=60 => 12_000,
                    102 => 600_000,
                    _ => 0,
                };
                if bytes > 0 {
                    connection.send(1, &vec![0; bytes], false, &mut wire);
                }
                if is_beside {
                    connection.heard_elsewhere();
                }
                is_over
            });
            end.unwrap() - gone_at
        };
        assert_eq!(lasts(false), 104);
        // Not longer than any silence may last.
        assert_eq!(lasts(true), MOST_SLOW.as_secs());
    }

    /// On a network the device has left there are 15 s after the question, whatever is sent then.
    #[test]
    fn what_is_sent_after_a_change_of_network_gives_no_time() {
        let (mut connection, mut wire, now) = heard();
        let after = |millis| now + Duration::from_millis(millis);
        connection.question(true);
        connection.receive(after(300), &mut wire).unwrap();
        let deadline = Some(after(300) + PING_TIMEOUT);
        assert_eq!(connection.deadline(), deadline);
        connection.receive(after(500), &mut wire).unwrap();
        connection.send(1, &[0; 10_000], false, &mut wire);
        assert_eq!(connection.deadline(), deadline, "sent at once");
    }

    /// A target that reads slowly gives the window back as slowly as a slow line does. The answer to a `PING`
    /// tells them apart. Without one it is taken for a slow line.
    #[test]
    fn a_target_that_reads_slowly_is_told_by_an_answer() {
        let talk = Talk {
            first: 1_000_000,
            writes: 1_000,
            last: 0,
            takes_from: 2,
            asked_at: 30,
            is_answered: true,
            gone_at: 60,
        };
        assert!((16..=17).contains(&talk.lasts(true)));
        assert!((30..=32).contains(&talk.lasts(false)));
        let asked_at = 300;
        let unknown = Talk { asked_at, ..talk };
        assert_eq!(unknown.lasts(true), MOST_SLOW.as_secs());
        assert_eq!(unknown.lasts(false), MOST_SLOW.as_secs());
    }

    /// The question is from long ago and nearly all before it has arrived. What was sent since keeps the answer
    /// back as well: what is lost goes out again behind it.
    #[test]
    fn an_old_question_has_the_time_of_the_whole_queue() {
        let talk = Talk {
            first: 1_000_000,
            writes: 12_000,
            last: 0,
            takes_from: 2,
            asked_at: 2,
            is_answered: false,
            gone_at: 80,
        };
        assert_eq!(talk.lasts(true), MOST_SLOW.as_secs());
        assert_eq!(talk.lasts(false), MOST_SLOW.as_secs());
    }

    /// Servers give a large part of the window back at once. The time for what is sent then counts from the same
    /// word, also if the question is older.
    #[test]
    fn what_the_last_word_made_room_for_has_its_time() {
        let talk = Talk {
            first: 12_000,
            writes: 12_000,
            last: 512_000,
            takes_from: 3,
            asked_at: 2,
            is_answered: false,
            gone_at: 60,
        };
        // Two seconds of the line were on their way before, and 43 s are since.
        assert_eq!(talk.lasts(true), 60);
        assert_eq!(talk.lasts(false), 75);
        // Hardly anything more than usual without them.
        let talk = Talk { last: 0, ..talk };
        assert!((15..=17).contains(&talk.lasts(true)));
        assert!((30..=32).contains(&talk.lasts(false)));
    }

    /// The keepalive may ask when the last word is longer ago than any silence is allowed to last. The answer
    /// gets its time all the same, though another connection hears the server all along.
    #[test]
    fn a_question_after_a_long_silence_has_the_time_of_any() {
        for asked in [80, 330] {
            let (mut connection, mut wire, now) = heard();
            connection.keep_alive = Some(Duration::from_secs(asked));
            connection.silence = crate::client::Limits::default().silence;
            let end = (1..600).find(|second| {
                wire.up.skip(usize::MAX);
                let time = now + Duration::from_secs(*second);
                let is_over = connection.receive(time, &mut wire).is_err();
                connection.heard_elsewhere();
                is_over
            });
            assert_eq!(end, Some(asked + PING_TIMEOUT.as_secs()));
        }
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

    /// Requests that wait for another connection leave one of the two `PING`s to a request of its own.
    #[test]
    fn an_unused_connection_keeps_a_question_for_itself() {
        let (mut connection, mut wire, mut now) = heard();
        connection.forget(1, &mut wire);
        wire.up.skip(usize::MAX);
        // How many `PING`s went out; every one is answered.
        let answer = |connection: &mut Connection, wire: &mut Duplex, now| {
            let mut pings = 0;
            while let Some(sent) = wire.up.pop() {
                assert_eq!(sent[3], kind::PING);
                pings += 1;
                come(wire, kind::PING, flag::ACK, 0, &sent[FRAME_HEADER..]);
            }
            connection.receive(now, wire).unwrap();
            pings
        };
        let mut pings = 0;
        for _ in 0..5 {
            now += QUIET_AFTER * 2;
            connection.receive(now, &mut wire).unwrap();
            connection.ask_beside(&mut wire);
            pings += answer(&mut connection, &mut wire, now);
        }
        assert_eq!(pings, 1);

        now += FORGOTTEN_AFTER;
        connection.receive(now, &mut wire).unwrap();
        assert!(!connection.is_unsure());
        assert_eq!(connection.check(&mut wire), Health::Asked);
        assert_eq!(answer(&mut connection, &mut wire, now), 1);
        assert_eq!(connection.check(&mut wire), Health::Good);

        // The request went elsewhere, and there is no third question.
        for (silence, is_unsure) in [
            (FORGOTTEN_AFTER - QUIET_AFTER, false),
            (FORGOTTEN_AFTER, true),
        ] {
            connection.receive(now + silence, &mut wire).unwrap();
            connection.ask_beside(&mut wire);
            assert_eq!(connection.check(&mut wire), Health::Good);
            assert!(wire.up.is_empty());
            assert_eq!(connection.is_unsure(), is_unsure);
        }
    }

    /// How soon an upload finds out that nobody is there, in seconds after the last word. `asked`: so
    /// many `PING`s went out before.
    fn upload_given_up_after(asked: u32, is_stuck: bool) -> Option<u64> {
        let (mut connection, mut wire, now) = heard();
        // As over gRPC, where nobody asks for minutes.
        connection.keep_alive = Some(Duration::from_secs(330));
        connection.silence = crate::client::Limits::default().silence;
        connection.asks = asked;
        // So little that it needs no time of its own.
        connection.send(1, &[0; 2_000], false, &mut wire);
        if !is_stuck {
            wire.up.skip(usize::MAX);
        }
        connection.unsent = wire.up.len();
        (1..200).find(|second| {
            let time = now + Duration::from_secs(*second);
            connection.receive(time, &mut wire).is_err()
        })
    }

    #[test]
    fn an_upload_that_fell_silent_is_given_up() {
        assert_eq!(upload_given_up_after(0, false), Some(30));
        assert_eq!(upload_given_up_after(0, true), Some(30));
        // A gRPC server hangs up on one `PING` more. The data that does not leave says it as well.
        assert_eq!(upload_given_up_after(MAX_ASKS, true), Some(30));
        assert_eq!(upload_given_up_after(MAX_ASKS, false), None);
    }

    /// What the line did before.
    const FAST: u64 = 100_000_000;

    /// An upload whose last word from the server was at 0 s. The system takes a part of what waits at
    /// these seconds. When it is given up.
    fn stuck_given_up_after(asked: u32, takes: &[u64]) -> Option<u64> {
        given_up_on_line(20, FAST, asked, takes)
    }

    fn given_up_on_line(silence: u64, rate: u64, asked: u32, takes: &[u64]) -> Option<u64> {
        let (mut connection, mut wire, now) = heard();
        connection.silence = Duration::from_secs(silence);
        connection.keep_alive = Some(Duration::from_secs(330));
        connection.asks = asked;
        connection.window = 1 << 20;
        connection.exchanges.get_mut(&1).unwrap().window = 1 << 20;
        connection.uploads.rate = Some(rate);
        connection.send(1, &[0; 500_000], false, &mut wire);
        connection.credit(&mut wire);
        (1..300).find(|second| {
            let time = now + Duration::from_secs(*second);
            let mut is_over = false;
            if takes.contains(second) {
                // In several steps, as the driver does it.
                for step in 0..4 {
                    wire.up.skip(300);
                    let time = time + Duration::from_millis(step);
                    is_over |= connection.receive(time, &mut wire).is_err();
                    connection.credit(&mut wire);
                }
            }
            is_over || connection.receive(time, &mut wire).is_err()
        })
    }

    #[test]
    fn room_that_the_system_had_is_no_sign_of_life() {
        for asked in [0, MAX_ASKS] {
            let usual = stuck_given_up_after(asked, &[]);
            assert!(usual.is_some_and(|second| second <= 30), "{usual:?}");
            for second in [2, 9, 12] {
                assert_eq!(stuck_given_up_after(asked, &[second]), usual, "{second}");
            }
            // Just before the end, or when it is over: the line has two more seconds to take again.
            let usual = usual.unwrap();
            for (second, end) in [(usual - 1, usual + 1), (usual, usual + 2)] {
                let found = stuck_given_up_after(asked, &[second]);
                assert_eq!(found, Some(end), "{second}, {asked} asked");
            }
        }
    }

    /// The server is gone, and every 1.9 s the system takes the little that the application has written. That puts
    /// the end off once.
    #[test]
    fn a_dead_line_is_reprieved_once() {
        let given_up_after = |takes: bool| {
            let (mut connection, mut wire, now) = heard();
            connection.silence = Duration::from_secs(20);
            connection.keep_alive = Some(Duration::from_secs(330));
            connection.window = 1 << 20;
            connection.exchanges.get_mut(&1).unwrap().window = 1 << 20;
            connection.uploads.rate = Some(FAST);
            (1..100_u32).find(|turn| {
                connection.send(1, &[0; 100], false, &mut wire);
                connection.credit(&mut wire);
                if takes {
                    wire.up.skip(usize::MAX);
                }
                let time = now + Duration::from_millis(1_900) * *turn;
                connection.receive(time, &mut wire).is_err()
            })
        };
        let usual = given_up_after(false).unwrap();
        let reprieved = given_up_after(true).unwrap();
        assert!(
            (usual + 1..=usual + 2).contains(&reprieved),
            "{usual} and {reprieved} times 1.9 s"
        );
    }

    #[test]
    fn a_line_of_the_old_network_is_not_reprieved() {
        let (mut connection, mut wire, now) = heard();
        connection.send(1, &[0; 2_000], false, &mut wire);
        connection.question(true);
        connection.receive(now, &mut wire).unwrap();
        connection.credit(&mut wire);
        wire.up.skip(100);
        let end = now + PING_TIMEOUT;
        assert!(connection.receive(end - LEAST_MARGIN, &mut wire).is_ok());
        assert!(connection.receive(end, &mut wire).is_err());
    }

    /// Nothing but the room it makes tells that the line is alive: the answers stand behind the queue.
    #[test]
    fn a_slow_line_that_takes_again_and_again_is_alive() {
        for asked in [0, MAX_ASKS] {
            for apart in [1, 3, 11] {
                let takes: Vec<u64> = (1..300).filter(|second| second % apart == 0).collect();
                let end = stuck_given_up_after(asked, &takes);
                assert_eq!(end, None, "every {apart} s, {asked} asked");
                // It dies after a minute.
                let takes: Vec<u64> = takes.into_iter().filter(|second| *second < 60).collect();
                let end = stuck_given_up_after(asked, &takes).unwrap();
                assert!(
                    (60..100).contains(&end),
                    "every {apart} s, {asked} asked: {end}"
                );
            }
        }
    }

    /// A line that was fast and suddenly is so slow that the second time comes too late looks dead. One
    /// that was known to be slow has the time its queue needs.
    #[test]
    fn how_seldom_a_living_line_may_take() {
        let lives = |silence, rate, apart: u64| {
            let takes: Vec<u64> = (1..300).filter(|second| second % apart == 0).collect();
            given_up_on_line(silence, rate, 0, &takes).is_none()
        };
        for (silence, apart, expected) in [
            (20, 12, true),
            (20, 14, false),
            (20, 15, false),
            (20, 19, false),
            (30, 14, true),
            (30, 16, false),
            (30, 19, false),
        ] {
            let found = lives(silence, FAST, apart);
            assert_eq!(found, expected, "{silence} s, every {apart} s");
        }
        for silence in [20, 30] {
            for apart in [14, 15, 19] {
                let found = lives(silence, SLOW_RATE, apart);
                assert!(found, "slow, {silence} s, every {apart} s");
            }
        }
    }

    /// A slow target: the server is alive and has nothing to say.
    #[test]
    fn an_upload_asks_once_about_the_same_data() {
        let (mut connection, mut wire, now) = heard();
        connection.keep_alive = Some(Duration::from_secs(330));
        connection.send(1, &[0; 9_000], false, &mut wire);
        let mut pings = Vec::new();
        for second in 1..300 {
            while let Some(sent) = wire.up.pop() {
                if sent[3] == kind::PING {
                    pings.push(second - 1);
                    come(&mut wire, kind::PING, flag::ACK, 0, &sent[FRAME_HEADER..]);
                }
            }
            connection
                .receive(now + Duration::from_secs(second), &mut wire)
                .unwrap();
        }
        assert_eq!(pings, [UNCONFIRMED_FOR.as_secs()]);
    }

    /// 12 KB/s and a long queue: the answer stands behind it.
    #[test]
    fn a_slow_network_has_time_to_answer() {
        let (mut connection, mut wire, now) = heard();
        connection.keep_alive = None;
        connection.uploads.rate = Some(SLOW_RATE);
        connection.window = 1 << 20;
        connection.exchanges.get_mut(&1).unwrap().window = 1 << 20;
        for _ in 0..30 {
            connection.send(1, &[0; 12_000], false, &mut wire);
            wire.up.skip(usize::MAX);
        }
        // 360 KB take 30 s.
        for second in 1..30 {
            connection
                .receive(now + Duration::from_secs(second), &mut wire)
                .unwrap();
        }
        let ping = wire.up.pop().unwrap();
        come(&mut wire, kind::PING, flag::ACK, 0, &ping[FRAME_HEADER..]);
        connection
            .receive(now + Duration::from_secs(30), &mut wire)
            .unwrap();
        assert!(connection.question.is_none());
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
        assert!(!connection.is_refused(1) && connection.is_refused(3));
    }

    /// Before it closes, a server may name the highest number there is, and the true one later.
    #[test]
    fn the_last_goaway_says_what_was_refused() {
        let (mut connection, mut wire, now) = start();
        assert_eq!(connection.request(&fields(), true, &mut wire), 3);
        let (all, one) = (
            [0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 0],
            [0, 0, 0, 1, 0, 0, 0, 0],
        );
        come(&mut wire, kind::GOAWAY, 0, 0, &all);
        connection.receive(now, &mut wire).unwrap();
        assert!(!connection.is_refused(1) && !connection.is_refused(3));
        come(&mut wire, kind::GOAWAY, 0, 0, &one);
        connection.receive(now, &mut wire).unwrap();
        assert!(!connection.is_refused(1) && connection.is_refused(3));
    }

    /// A server that has begun to answer has done something, whatever it says later.
    #[test]
    fn a_request_with_a_part_of_an_answer_was_not_refused() {
        let reset = (kind::RST_STREAM, 1, REFUSED_STREAM.to_be_bytes().to_vec());
        for (kind, id, payload) in [reset, (kind::GOAWAY, 0, vec![0; 8])] {
            let (mut connection, mut wire, now) = start();
            come(&mut wire, kind::HEADERS, flag::END_HEADERS, 1, OK);
            come(&mut wire, kind, 0, id, &payload);
            connection.receive(now, &mut wire).unwrap();
            assert!(connection.exchange(1).unwrap().broken.is_some());
            assert!(!connection.is_refused(1));
        }
    }

    #[test]
    fn a_goaway_in_the_middle_of_the_work_tells_the_limit() {
        // The last number it names, the code, whether a request is still running.
        for (last, code, is_running, limit) in [
            (1, 0, true, Some(1)),
            (3, 0, true, Some(2)),
            (0x7fff_ffff, 0, true, None),
            (3, 11, true, None),
            (3, 0, false, None),
        ] {
            let (mut connection, mut wire, now) = start();
            assert_eq!(connection.request(&fields(), true, &mut wire), 3);
            if !is_running {
                connection.forget(1, &mut wire);
                connection.forget(3, &mut wire);
            }
            let payload = [u32::to_be_bytes(last), u32::to_be_bytes(code)].concat();
            come(&mut wire, kind::GOAWAY, 0, 0, &payload);
            connection.receive(now, &mut wire).unwrap();
            assert_eq!(connection.took_at_most(), limit, "{last} {code}");
        }
        let (mut connection, mut wire, now) = start();
        assert_eq!(connection.request(&fields(), true, &mut wire), 3);
        assert_eq!(connection.answered(), 0);
        come(&mut wire, kind::HEADERS, flag::END_HEADERS, 3, OK);
        connection.receive(now, &mut wire).unwrap();
        assert_eq!(connection.answered(), 2);
    }

    /// What was reset for another reason is not refused by a `GOAWAY` that comes later.
    #[test]
    fn leaving_does_not_change_why_a_stream_was_reset() {
        let (mut connection, mut wire, now) = start();
        assert_eq!(connection.request(&fields(), true, &mut wire), 3);
        come(&mut wire, kind::RST_STREAM, 0, 3, &CANCEL.to_be_bytes());
        come(&mut wire, kind::GOAWAY, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]);
        connection.receive(now, &mut wire).unwrap();
        assert!(connection.exchange(3).unwrap().broken.is_some());
        assert!(!connection.is_refused(3));
    }

    #[test]
    fn only_a_refused_stream_was_not_touched() {
        for code in 0..14_u32 {
            let (mut connection, mut wire, now) = start();
            come(&mut wire, kind::RST_STREAM, 0, 1, &code.to_be_bytes());
            connection.receive(now, &mut wire).unwrap();
            assert!(connection.exchange(1).unwrap().broken.is_some());
            assert_eq!(connection.is_refused(1), code == REFUSED_STREAM);
        }
    }

    #[test]
    fn nonsense_is_an_error_and_not_a_panic() {
        let whole = flag::END_HEADERS;
        let bad: [(u8, u8, u32, &[u8]); 12] = [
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
