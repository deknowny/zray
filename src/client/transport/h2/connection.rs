//! One HTTP/2 connection (RFC 9113), the client's side.
//!
//! Its first bytes and its flow control windows are Chrome's: the TLS below introduces itself
//! as that browser, and a CDN in the middle sees both.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use zray_machine::{DialError, Duplex, Pipe, Reason, Stage};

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
const STALE_AFTER: Duration = Duration::from_secs(10);
/// How long the answer to that may take. Then the request goes to another connection.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// How long the answer to a keep-alive `PING` may take.
const PING_TIMEOUT: Duration = Duration::from_secs(15);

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

#[derive(Debug)]
struct Ping {
    deadline: Instant,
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
    ping: Option<Ping>,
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
            ping: None,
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

    /// Asks a connection that was silent for long whether it is alive. `true`: it is, as far
    /// as anybody can tell; `false`: wait for its answer or for its failure.
    pub(crate) fn check(&mut self, now: Instant, wire: &mut Duplex) -> bool {
        if now.saturating_duration_since(self.last_heard) < STALE_AFTER {
            return true;
        }
        let deadline = now + PROBE_TIMEOUT;
        match &mut self.ping {
            Some(ping) => ping.deadline = ping.deadline.min(deadline),
            None => self.send_ping(deadline, wire),
        }
        false
    }

    fn send_ping(&mut self, deadline: Instant, wire: &mut Duplex) {
        push_frame(wire, kind::PING, 0, 0, &[0; 8]);
        self.ping = Some(Ping { deadline });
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
        one.window -= data.len() as i64;
        self.window -= data.len() as i64;
        one.is_sent = is_last;
        let flags = if is_last { flag::END_STREAM } else { 0 };
        push_frame(wire, kind::DATA, flags, id, data);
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
        // A connection may freeze in the middle of a frame: what already lay here is no news.
        if wire.down.len() > self.unread {
            self.last_heard = now;
            // The answer may stand behind a lot of data on a slow network.
            if let Some(ping) = &mut self.ping {
                ping.deadline = ping.deadline.max(now + PING_TIMEOUT);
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
        if let Some(ping) = &self.ping {
            if now >= ping.deadline {
                return Err(DialError::new(
                    Stage::Transport,
                    Reason::Timeout,
                    "no answer to an HTTP/2 ping",
                ));
            }
        } else if self.keep_alive_at().is_some_and(|at| now >= at) {
            self.send_ping(now + PING_TIMEOUT, wire);
        }
        Ok(())
    }

    fn keep_alive_at(&self) -> Option<Instant> {
        // An idle connection may die in peace: `check` finds out when it is needed.
        let is_used = self.exchanges.values().any(|one| !one.is_over());
        self.keep_alive
            .filter(|_| is_used)
            .map(|period| self.last_heard + period)
    }

    pub(crate) fn wake_at(&self) -> Option<Instant> {
        match &self.ping {
            Some(ping) => Some(ping.deadline),
            None => self.keep_alive_at(),
        }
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
                    self.ping = None;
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

    #[test]
    fn a_silent_connection_is_asked_and_given_up() {
        let (mut connection, mut wire, now) = start();
        assert!(connection.check(now, &mut wire));
        let later = now + STALE_AFTER;
        assert!(!connection.check(later, &mut wire));
        assert!(!connection.check(later, &mut wire));
        assert_eq!(wire.up.pop().unwrap()[3], kind::PING);
        assert!(wire.up.is_empty());
        assert_eq!(connection.wake_at(), Some(later + PROBE_TIMEOUT));
        let error = connection
            .receive(later + PROBE_TIMEOUT, &mut wire)
            .unwrap_err();
        assert_eq!(error.reason, Reason::Timeout);

        let (mut connection, mut wire, now) = start();
        let later = now + STALE_AFTER;
        connection.check(later, &mut wire);
        come(&mut wire, kind::PING, flag::ACK, 0, &[0; 8]);
        connection.receive(later, &mut wire).unwrap();
        assert!(connection.check(later, &mut wire));
    }

    #[test]
    fn a_freeze_inside_a_frame_is_silence() {
        let (mut connection, mut wire, now) = start();
        // The head of a PING frame, and never the rest.
        wire.down.push_slice(&[0, 0, 8, kind::PING, 0]);
        connection.receive(now, &mut wire).unwrap();
        let later = now + STALE_AFTER;
        connection.receive(later, &mut wire).unwrap();
        assert!(!connection.check(later, &mut wire));
        let end = later + PROBE_TIMEOUT;
        assert!(connection.receive(end, &mut wire).is_err());
    }

    #[test]
    fn data_that_comes_is_as_good_as_the_answer() {
        let (mut connection, mut wire, now) = start();
        let later = now + STALE_AFTER;
        assert!(!connection.check(later, &mut wire));
        come(&mut wire, kind::PING, 0, 0, &[1; 8]);
        connection.receive(later, &mut wire).unwrap();
        assert!(connection.check(later, &mut wire));
        connection
            .receive(later + PROBE_TIMEOUT, &mut wire)
            .unwrap();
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
