//! Vision, the VLESS flow that hides TLS inside TLS (client side; format: `docs/vision.md`).
//!
//! Each direction starts with padded blocks, so the lengths of the first outer records do not
//! show the inner handshake. The end differs by what the application speaks:
//!
//! - TLS 1.3: once its own `17 03 03` records flow, they continue below the outer TLS. An
//!   observer sees more records of the same kind, and nothing is encrypted twice.
//! - TLS 1.2: the blocks end with the handshake, at the first application record.
//! - anything else: the blocks end after [`PLAIN_BLOCKS`].
//!
//! The server decides for its own direction; the client follows either command at any time.
//!
//! Block lengths. What matters is that data and padding together say nothing about the data. So a
//! block's total is drawn first, evenly from [`TOTALS`], and the data only raises the lower end
//! when it is longer than that. The messages of a handshake, 50 bytes to 3 KiB, then share one
//! range: a Finished, a post-quantum ClientHello and an empty block can all come out the same.
//! Longer data is part of a transfer and goes as it is.
//!
//! The price has a ceiling, [`PADDING_BUDGET`] per connection, whatever the number of blocks: a
//! handshake takes about half of it, a transfer hardly notices it, and an application that writes
//! byte by byte stops paying after the first few writes.

use std::fmt;
use std::ops::RangeInclusive;
use std::time::Instant;

use bytes::BytesMut;
use zray_browser_tls::codec::Reader;
use zray_machine::{DialError, Duplex, Env, Layer, Pipe, Reason, Stage};

use crate::client::head::HEAD_DELAY;

/// Longest block, with the user id.
const MAX_BLOCK: usize = 8192;
const USER_LEN: usize = 16;
/// Command, data length, padding length.
const BLOCK_HEADER: usize = 5;
/// Data and padding of a block that hides its length. The lower end is above the small messages of
/// a handshake, the upper one above a ClientHello with ML-KEM and most certificate chains. Three
/// such blocks, as many as a client's handshake has, fit into the first flight of a TCP
/// connection (ten segments), so they cost bytes but no round trip.
const TOTALS: RangeInclusive<usize> = 1024..=4096;
/// No more padding once this much was sent: what one full TLS record holds.
const PADDING_BUDGET: usize = 16 * 1024;
/// Most data in one block.
const MAX_DATA: usize = MAX_BLOCK - USER_LEN - BLOCK_HEADER;
/// Blocks of a connection that is not TLS. There is no handshake to hide, only the first
/// exchange; every length is random, so the fixed count shows nothing.
const PLAIN_BLOCKS: usize = 4;
/// Data after which masking ends even if the inner handshake never became clear. Client
/// certificates and early data fit well within it.
const MASK_LIMIT: usize = 64 * 1024;
/// Longest ServerHello kept. With an ML-KEM-1024 share it is under 2 KiB; a longer one counts
/// as "not TLS 1.3".
const MAX_SERVER_HELLO: usize = 4096;

/// What a block says about the bytes after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    Continue = 0,
    End = 1,
    Direct = 2,
}

impl Command {
    const fn parse(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Continue),
            1 => Some(Self::End),
            2 => Some(Self::Direct),
            _ => None,
        }
    }
}

/// Where the reader is in the server's bytes.
#[derive(Clone, Copy, Debug)]
enum Reading {
    /// The response header: version, addons length, addons left.
    Version,
    AddonsLength,
    Addons(usize),
    /// This many bytes matched the user id so far.
    Identity(usize),
    /// They were not the user id after all: the application gets them back.
    Replay(usize),
    Header {
        bytes: [u8; BLOCK_HEADER],
        filled: usize,
    },
    /// What is left of a block.
    Block {
        command: Command,
        data: usize,
        padding: usize,
    },
    /// The last block said "direct"; what came with it still belongs to the outer TLS.
    BeforeDirect,
    /// No more blocks.
    Plain,
}

impl Reading {
    const NEXT_BLOCK: Self = Self::Header {
        bytes: [0; BLOCK_HEADER],
        filled: 0,
    };
}

/// A VLESS connection with the Vision flow, from the request header on.
///
/// The layer below must be TLS 1.3 that honours [`Pipe::go_direct`].
pub struct Vision {
    user: [u8; USER_LEN],
    /// The request header, until the first block joins it.
    head: Option<Vec<u8>>,
    /// When the header of a silent application goes alone; set by the first `advance`.
    deadline: Option<Instant>,

    /// Writes still go in blocks.
    masking: bool,
    /// Blocks sent and the application bytes in them.
    blocks: usize,
    masked: usize,
    /// Padding sent.
    padded: usize,
    request: ClientRecords,
    answer: ServerRecords,

    reading: Reading,
    /// An end now is an error: the target was to answer, and nothing has come from it yet.
    needs_data: bool,
}

impl fmt::Debug for Vision {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Vision")
            .field("head_sent", &self.head.is_none())
            .field("masking", &self.masking)
            .field("unmasking", &!matches!(self.reading, Reading::Plain))
            .finish_non_exhaustive()
    }
}

impl Vision {
    /// `head` is the whole VLESS request header; it leaves with the first block. With `needs_data`
    /// an answer without a byte of data is an error: a server ends in order also when it could not
    /// reach the target.
    #[must_use]
    pub fn new(user: [u8; 16], head: Vec<u8>, needs_data: bool) -> Self {
        Self {
            user,
            head: Some(head),
            deadline: None,
            masking: true,
            blocks: 0,
            masked: 0,
            padded: 0,
            request: ClientRecords::default(),
            answer: ServerRecords::default(),
            reading: Reading::Version,
            needs_data,
        }
    }

    /// Chooses the command for a block and how much of `data` goes into it: all, unless the
    /// block is the last before "direct".
    fn plan(&mut self, data: &[u8]) -> (Command, usize) {
        let seen = self.request.scan(data);
        let answer = self.answer.inner;
        let last = if self.request.inner == Inner::NotTls || answer == Inner::NotTls {
            self.blocks + 1 >= PLAIN_BLOCKS
        } else if answer == Inner::Tls13
            && let Some(boundary) = seen.boundary
        {
            return (Command::Direct, boundary);
        } else {
            // In TLS 1.2 the first application record means that the handshake is over.
            (answer == Inner::Tls && seen.application) || self.masked + data.len() >= MASK_LIMIT
        };
        let command = if last {
            Command::End
        } else {
            Command::Continue
        };
        (command, data.len())
    }

    /// Sends one block, with the request header if it has not left yet, as one chunk.
    fn send_block(&mut self, env: &mut Env<'_>, command: Command, data: &[u8], wire: &mut Pipe) {
        let padding = padding(env, data.len(), self.padded);
        let head = self.head.take();
        let head_len = head.as_ref().map_or(0, |head| head.len() + USER_LEN);
        let mut block = BytesMut::with_capacity(head_len + BLOCK_HEADER + data.len() + padding);
        if let Some(head) = head {
            block.extend_from_slice(&head);
            block.extend_from_slice(&self.user);
        }
        // Both lengths fit: a block is at most `MAX_BLOCK`.
        block.extend_from_slice(&[command as u8]);
        block.extend_from_slice(&(data.len() as u16).to_be_bytes());
        block.extend_from_slice(&(padding as u16).to_be_bytes());
        block.extend_from_slice(data);
        // Zeros will do: the outer TLS encrypts them.
        block.resize(block.len() + padding, 0);
        wire.push(block);
        self.blocks += 1;
        self.masked += data.len();
        self.padded += padding;
        if command != Command::Continue {
            self.masking = false;
            self.answer = ServerRecords::default();
        }
        if command == Command::Direct {
            wire.go_direct();
        }
    }

    fn advance_up(&mut self, env: &mut Env<'_>, app: &mut Pipe, wire: &mut Pipe) {
        while self.masking && wire.room() > 0 {
            if let Some(mut chunk) = app.pop_up_to(MAX_DATA) {
                let (command, taken) = self.plan(&chunk);
                let rest = chunk.split_off(taken);
                self.send_block(env, command, &chunk, wire);
                // Only "direct" leaves a rest, and it is the first of the direct bytes.
                wire.push(rest);
                continue;
            }
            let ended = app.is_ended();
            let overdue = self.deadline.is_some_and(|deadline| env.now >= deadline);
            if self.head.is_none() || !(ended || overdue) {
                break;
            }
            let command = if ended {
                Command::End
            } else {
                self.plan(&[]).0
            };
            self.send_block(env, command, &[], wire);
        }
        // While masking, only the end may pass, and only behind the header.
        if !self.masking || (self.head.is_none() && app.is_finished()) {
            app.forward(wire);
        }
    }

    /// Takes the protocol off the server's bytes. Everything in `wire` is consumed as far as
    /// `app` has room: with one chunk at a time, a leftover would keep the next one out.
    fn advance_down(&mut self, wire: &mut Pipe, app: &mut Pipe) -> Result<(), DialError> {
        loop {
            match self.reading {
                Reading::Version => {
                    let Some(version) = next_byte(wire) else {
                        break;
                    };
                    if version != 0 {
                        return Err(protocol_error("the answer is not VLESS"));
                    }
                    self.reading = Reading::AddonsLength;
                }
                Reading::AddonsLength => {
                    let Some(length) = next_byte(wire) else {
                        break;
                    };
                    self.reading = Reading::Addons(usize::from(length));
                }
                Reading::Addons(0) => self.reading = Reading::Identity(0),
                Reading::Addons(left) => {
                    let skipped = wire.skip(left);
                    if skipped == 0 {
                        break;
                    }
                    self.reading = Reading::Addons(left - skipped);
                }
                Reading::Identity(USER_LEN) => self.reading = Reading::NEXT_BLOCK,
                Reading::Identity(matched) => {
                    // A byte that does not match stays in the pipe.
                    match wire.peek(1).map(|bytes| bytes[0]) {
                        Some(byte) if byte == self.user[matched] => {
                            wire.skip(1);
                            self.reading = Reading::Identity(matched + 1);
                        }
                        Some(_) => self.reading = Reading::Replay(matched),
                        None if matched > 0 && wire.is_finished() => {
                            self.reading = Reading::Replay(matched);
                        }
                        None => break,
                    }
                }
                Reading::Replay(matched) => {
                    if app.room() == 0 {
                        return Ok(());
                    }
                    let start = BytesMut::from(&self.user[..matched]);
                    self.deliver(start, app);
                    self.end_blocks(wire);
                }
                Reading::Header { mut bytes, filled } => {
                    let Some(byte) = next_byte(wire) else {
                        break;
                    };
                    bytes[filled] = byte;
                    let Some(command) = Command::parse(bytes[0]) else {
                        return Err(protocol_error("unknown vision command"));
                    };
                    self.reading = if filled + 1 == BLOCK_HEADER {
                        Reading::Block {
                            command,
                            data: usize::from(u16::from_be_bytes([bytes[1], bytes[2]])),
                            padding: usize::from(u16::from_be_bytes([bytes[3], bytes[4]])),
                        }
                    } else {
                        Reading::Header {
                            bytes,
                            filled: filled + 1,
                        }
                    };
                }
                Reading::Block {
                    command,
                    data: 0,
                    padding: 0,
                } => match command {
                    Command::Continue => self.reading = Reading::NEXT_BLOCK,
                    Command::End => self.end_blocks(wire),
                    Command::Direct => self.reading = Reading::BeforeDirect,
                },
                Reading::Block {
                    command,
                    data: 0,
                    padding,
                } => {
                    let skipped = wire.skip(padding);
                    if skipped == 0 {
                        break;
                    }
                    self.reading = Reading::Block {
                        command,
                        data: 0,
                        padding: padding - skipped,
                    };
                }
                Reading::Block {
                    command,
                    data,
                    padding,
                } => {
                    if app.room() == 0 {
                        return Ok(());
                    }
                    let Some(piece) = wire.pop_up_to(data) else {
                        break;
                    };
                    self.reading = Reading::Block {
                        command,
                        data: data - piece.len(),
                        padding,
                    };
                    self.deliver(piece, app);
                }
                Reading::BeforeDirect => {
                    // The switch needs an empty pipe: until then it has no room, so TLS cannot
                    // open the bytes after this chunk as a record.
                    if wire.is_empty() {
                        wire.go_direct();
                        self.end_blocks(wire);
                        continue;
                    }
                    if app.room() == 0 {
                        return Ok(());
                    }
                    if let Some(piece) = wire.pop() {
                        self.deliver(piece, app);
                    }
                }
                Reading::Plain => {
                    // The ServerHello may come after the blocks, or without any.
                    while self.masking && self.answer.inner == Inner::Unknown && app.room() > 0 {
                        let Some(piece) = wire.pop() else {
                            break;
                        };
                        self.deliver(piece, app);
                    }
                    self.needs_data &= wire.is_empty();
                    if wire.is_finished() {
                        self.check_data()?;
                    }
                    wire.forward(app);
                    return Ok(());
                }
            }
        }
        if !wire.is_finished() {
            return Ok(());
        }
        match self.reading {
            Reading::Version | Reading::AddonsLength | Reading::Addons(_) => Err(DialError::new(
                Stage::Proxy,
                Reason::Closed,
                "closed without an answer: unknown user, unreachable target, or a target that said nothing",
            )),
            Reading::Block { .. } | Reading::Header { filled: 1.., .. } => Err(DialError::new(
                Stage::Proxy,
                Reason::Closed,
                "closed inside a vision block",
            )),
            _ => {
                self.check_data()?;
                app.finish();
                Ok(())
            }
        }
    }

    /// Whether the connection may end here.
    fn check_data(&self) -> Result<(), DialError> {
        if !self.needs_data || self.user.len() == USER_LEN {
            return Ok(());
        }
        Err(DialError::new(
            Stage::Proxy,
            Reason::Closed,
            "closed after an empty answer: unreachable target, or a target that said nothing",
        ))
    }

    fn end_blocks(&mut self, wire: &mut Pipe) {
        self.reading = Reading::Plain;
        wire.set_one_at_a_time(false);
    }

    /// Hands plaintext to the application, looking for the ServerHello on the way.
    fn deliver(&mut self, piece: BytesMut, app: &mut Pipe) {
        if self.masking {
            self.answer.scan(&piece);
        }
        self.needs_data &= piece.is_empty();
        app.push(piece);
    }
}

impl Layer for Vision {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        if self.deadline.is_none() {
            self.deadline = Some(env.now + HEAD_DELAY);
            // Any chunk may end with the command "direct", after which TLS must open no more.
            wire.down.set_one_at_a_time(true);
        }
        self.advance_down(&mut wire.down, &mut app.down)?;
        self.advance_up(env, &mut app.up, &mut wire.up);
        Ok(())
    }

    fn wake_at(&self) -> Option<Instant> {
        // Without a header left there is nothing to wait for.
        self.head.as_ref().and(self.deadline)
    }
}

/// Padding for a block with `data` bytes, when `padded` bytes of padding were sent before it.
fn padding(env: &mut Env<'_>, data: usize, padded: usize) -> usize {
    if data > *TOTALS.end() || padded >= PADDING_BUDGET {
        return 0;
    }
    let lowest = data.max(*TOTALS.start());
    env.range(lowest as u32, *TOTALS.end() as u32) as usize - data
}

fn next_byte(pipe: &mut Pipe) -> Option<u8> {
    let byte = pipe.peek(1)?[0];
    pipe.skip(1);
    Some(byte)
}

fn protocol_error(detail: &str) -> DialError {
    DialError::new(Stage::Proxy, Reason::Protocol, detail)
}

const RECORD_HEADER: usize = 5;
/// Longest record body (TLS 1.2; TLS 1.3 allows less).
const MAX_RECORD: usize = 16 * 1024 + 2048;
const CHANGE_CIPHER_SPEC: u8 = 20;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
/// The last content type (heartbeat).
const LAST_CONTENT_TYPE: u8 = 24;
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const HANDSHAKE_HEADER: usize = 4;
const SUPPORTED_VERSIONS: u16 = 0x002b;
const TLS13: [u8; 2] = [3, 4];
/// The random that makes a ServerHello a HelloRetryRequest (RFC 8446 §4.1.3).
const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// What one direction of the inner connection turned out to be.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Inner {
    #[default]
    Unknown,
    NotTls,
    /// A ClientHello; in the answer, TLS that may not go direct.
    Tls,
    /// Only in the answer: TLS 1.3 with an ordinary cipher.
    Tls13,
}

/// The bytes are not TLS records.
#[derive(Clone, Copy, Debug)]
struct NotRecords;

/// Splits a byte stream into TLS records without keeping their bodies.
#[derive(Debug, Default)]
struct Records {
    header: [u8; RECORD_HEADER],
    filled: usize,
    /// Body bytes still to come.
    left: usize,
}

impl Records {
    /// Takes the next piece of a record body off `data`; `None` when `data` has run out. An
    /// empty record gives one empty piece.
    fn next<'a>(&mut self, data: &mut &'a [u8]) -> Result<Option<&'a [u8]>, NotRecords> {
        let mut rest: &'a [u8] = data;
        if self.at_end() {
            self.filled = 0;
        }
        while self.filled < RECORD_HEADER {
            let Some((&byte, after)) = rest.split_first() else {
                *data = rest;
                return Ok(None);
            };
            let fits = match self.filled {
                0 => (CHANGE_CIPHER_SPEC..=LAST_CONTENT_TYPE).contains(&byte),
                1 => byte == 3,
                _ => true,
            };
            if !fits {
                return Err(NotRecords);
            }
            self.header[self.filled] = byte;
            self.filled += 1;
            rest = after;
            if self.filled == RECORD_HEADER {
                self.left = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                if self.left > MAX_RECORD {
                    return Err(NotRecords);
                }
                if self.left == 0 {
                    *data = rest;
                    return Ok(Some(&[]));
                }
            }
        }
        if rest.is_empty() {
            *data = rest;
            return Ok(None);
        }
        let (piece, after) = rest.split_at(self.left.min(rest.len()));
        self.left -= piece.len();
        *data = after;
        Ok(Some(piece))
    }

    const fn content_type(&self) -> u8 {
        self.header[0]
    }

    /// Whether the last piece finished its record.
    const fn at_end(&self) -> bool {
        self.filled == RECORD_HEADER && self.left == 0
    }
}

/// What [`ClientRecords::scan`] saw in one piece of data.
#[derive(Clone, Copy, Debug, Default)]
struct Seen {
    /// Some of an application data record.
    application: bool,
    /// Where the last whole `17 03 03` record ends.
    boundary: Option<usize>,
}

/// The application's direction: is it TLS, and where do its records end.
#[derive(Debug, Default)]
struct ClientRecords {
    records: Records,
    inner: Inner,
}

impl ClientRecords {
    fn scan(&mut self, data: &[u8]) -> Seen {
        let mut seen = Seen::default();
        let mut rest = data;
        while self.inner != Inner::NotTls {
            let body = match self.records.next(&mut rest) {
                Ok(Some(body)) => body,
                Ok(None) => break,
                Err(NotRecords) => {
                    self.inner = Inner::NotTls;
                    break;
                }
            };
            let content_type = self.records.content_type();
            if self.inner == Inner::Unknown {
                let hello = content_type == HANDSHAKE && body.first() == Some(&CLIENT_HELLO);
                self.inner = if hello { Inner::Tls } else { Inner::NotTls };
            }
            if content_type == APPLICATION_DATA {
                seen.application = true;
                // The version is checked too: outside, these bytes must pass for TLS 1.3.
                if self.records.at_end() && self.records.header[1..3] == [3, 3] {
                    seen.boundary = Some(data.len() - rest.len());
                }
            }
        }
        seen
    }
}

/// The answer's direction, up to its ServerHello.
#[derive(Debug, Default)]
struct ServerRecords {
    records: Records,
    inner: Inner,
    /// The handshake message so far, at most [`MAX_SERVER_HELLO`] bytes.
    message: Vec<u8>,
}

impl ServerRecords {
    fn scan(&mut self, data: &[u8]) {
        if self.inner != Inner::Unknown {
            return;
        }
        let mut rest = data;
        while self.inner == Inner::Unknown {
            match self.records.next(&mut rest) {
                Ok(Some(body)) => match self.records.content_type() {
                    HANDSHAKE => self.handshake(body),
                    // Sent for middleboxes after a HelloRetryRequest.
                    CHANGE_CIPHER_SPEC => {}
                    // An alert, or no handshake at all.
                    _ => self.inner = Inner::NotTls,
                },
                Ok(None) => return,
                Err(NotRecords) => self.inner = Inner::NotTls,
            }
        }
        self.message = Vec::new();
    }

    /// Collects the message across records; its length is checked before its body is kept.
    fn handshake(&mut self, mut body: &[u8]) {
        while self.inner == Inner::Unknown && !body.is_empty() {
            let wanted = self.wanted();
            let (piece, after) = body.split_at((wanted - self.message.len()).min(body.len()));
            self.message.extend_from_slice(piece);
            body = after;
            if self.message.len() < HANDSHAKE_HEADER {
                return;
            }
            if self.message[0] != SERVER_HELLO || self.wanted() > MAX_SERVER_HELLO {
                self.inner = Inner::Tls;
            } else if self.message.len() == self.wanted() {
                self.inner = server_hello(&self.message[HANDSHAKE_HEADER..]).unwrap_or(Inner::Tls);
                self.message.clear();
            }
        }
    }

    /// Length of the message, or of its header while that is incomplete.
    fn wanted(&self) -> usize {
        match self.message[..] {
            [_, high, middle, low, ..] => {
                HANDSHAKE_HEADER
                    + ((usize::from(high) << 16) | (usize::from(middle) << 8) | usize::from(low))
            }
            _ => HANDSHAKE_HEADER,
        }
    }
}

/// What a ServerHello chose. `Unknown` for a HelloRetryRequest: the client answers that with a
/// second ClientHello, which must not show outside, so only the real ServerHello counts.
fn server_hello(body: &[u8]) -> Result<Inner, zray_browser_tls::Error> {
    let mut hello = Reader::new(body);
    let _legacy_version = hello.u16()?;
    let random = hello.take(32)?;
    let _session_id = hello.block8()?;
    let cipher = hello.u16()?;
    let _compression = hello.u8()?;
    if random == RETRY_RANDOM {
        return Ok(Inner::Unknown);
    }
    let mut extensions = Reader::new(hello.block16()?);
    let mut tls13 = false;
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let value = extensions.block16()?;
        tls13 |= kind == SUPPORTED_VERSIONS && value == TLS13;
    }
    Ok(if tls13 && (0x1301..=0x1303).contains(&cipher) {
        Inner::Tls13
    } else {
        Inner::Tls
    })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::time::Duration;

    use zray_browser_tls::codec::{handshake_message, push_block8, push_block16, push_u16};
    use zray_machine::{Random, SeededRandom};

    use super::*;

    const USER: [u8; 16] = *b"0123456789abcdef";
    const HEAD: &[u8] = b"request";

    /// The machine between an application and a TLS layer played by the test.
    struct Run {
        vision: Vision,
        app: Duplex,
        wire: Duplex,
        random: SeededRandom,
        now: Instant,
        /// The server's records still to come; `true`: below TLS.
        incoming: VecDeque<(bool, Vec<u8>)>,
        /// The server hangs up after them.
        closing: bool,
        received: Vec<u8>,
        /// What went through TLS, chunk by chunk, and what went around it.
        records: Vec<usize>,
        sealed: Vec<u8>,
        raw: Vec<u8>,
    }

    impl Run {
        fn new() -> Self {
            Self::with_capacity(64 * 1024)
        }

        fn with_capacity(capacity: usize) -> Self {
            Self {
                vision: Vision::new(USER, HEAD.to_vec(), true),
                app: Duplex::new(capacity),
                wire: Duplex::new(capacity),
                random: SeededRandom(1),
                now: Instant::now(),
                incoming: VecDeque::new(),
                closing: false,
                received: Vec::new(),
                records: Vec::new(),
                sealed: Vec::new(),
                raw: Vec::new(),
            }
        }

        fn advance(&mut self) -> Result<(), DialError> {
            let mut env = Env {
                now: self.now,
                unix_time: Duration::ZERO,
                random: &mut self.random,
            };
            self.vision.advance(&mut env, &mut self.app, &mut self.wire)
        }

        /// One round of the TLS layer: takes everything, opens at most one record.
        fn tls(&mut self) {
            while !self.wire.up.is_empty() {
                let direct = self.wire.up.is_direct();
                let chunk = self.wire.up.pop().unwrap();
                if direct {
                    self.raw.extend_from_slice(&chunk);
                } else {
                    self.records.push(chunk.len());
                    self.sealed.extend_from_slice(&chunk);
                }
            }
            if self.wire.down.room() == 0 {
                return;
            }
            if let Some((raw, piece)) = self.incoming.pop_front() {
                assert_eq!(raw, self.wire.down.is_direct(), "opened by the wrong layer");
                self.wire.down.push_slice(&piece);
            } else if self.closing {
                self.wire.down.finish();
            }
        }

        /// Runs until nothing moves.
        fn settle(&mut self) -> Result<(), DialError> {
            loop {
                let before = self.app.version() + self.wire.version();
                self.advance()?;
                self.tls();
                while let Some(chunk) = self.app.down.pop() {
                    self.received.extend_from_slice(&chunk);
                }
                if self.app.version() + self.wire.version() == before {
                    return Ok(());
                }
            }
        }

        fn write(&mut self, data: &[u8]) {
            self.app.up.push_slice(data);
            self.settle().unwrap();
        }

        /// Queues the server's bytes in records of at most `piece` bytes.
        fn serve(&mut self, raw: bool, bytes: &[u8], piece: usize) {
            for piece in bytes.chunks(piece) {
                self.incoming.push_back((raw, piece.to_vec()));
            }
        }

        /// What the server makes of the client's bytes.
        fn sent(&self) -> Sent {
            let mut input = Reader::new(&self.sealed);
            assert_eq!(input.take(HEAD.len()).unwrap(), HEAD);
            assert_eq!(input.take(16).unwrap(), USER);
            let mut out = Sent {
                blocks: Vec::new(),
                lengths: Vec::new(),
                rest: Vec::new(),
            };
            while !input.is_empty() {
                let command = input.u8().unwrap();
                let data = usize::from(input.u16().unwrap());
                let padding = usize::from(input.u16().unwrap());
                let content = input.take(data).unwrap().to_vec();
                input.take(padding).unwrap();
                out.blocks.push((command, content));
                out.lengths.push(data + padding);
                assert!(USER_LEN + BLOCK_HEADER + data + padding <= MAX_BLOCK);
                if command != 0 {
                    break;
                }
            }
            out.rest = input.rest().to_vec();
            out
        }
    }

    struct Sent {
        blocks: Vec<(u8, Vec<u8>)>,
        /// Data and padding together.
        lengths: Vec<usize>,
        /// Sent through TLS after the last block.
        rest: Vec<u8>,
    }

    fn block(command: u8, data: &[u8], padding: usize) -> Vec<u8> {
        let mut out = vec![command];
        push_u16(&mut out, data.len() as u16);
        push_u16(&mut out, padding as u16);
        out.extend_from_slice(data);
        out.resize(out.len() + padding, 0xaa);
        out
    }

    /// The response header (with addons), the user id and `rest`.
    fn answer(rest: &[u8]) -> Vec<u8> {
        let mut out = vec![0, 2, 9, 9];
        out.extend_from_slice(&USER);
        out.extend_from_slice(rest);
        out
    }

    fn record(content_type: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![content_type, 3, 3];
        push_block16(&mut out, body);
        out
    }

    fn client_hello() -> Vec<u8> {
        record(HANDSHAKE, &handshake_message(CLIENT_HELLO, &[7; 500]))
    }

    fn server_hello_message(random: [u8; 32], cipher: u16, tls13: bool, share: usize) -> Vec<u8> {
        let mut extensions = Vec::new();
        push_u16(&mut extensions, 0x0033);
        push_block16(&mut extensions, &vec![5; share]);
        if tls13 {
            push_u16(&mut extensions, SUPPORTED_VERSIONS);
            push_block16(&mut extensions, &TLS13);
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&random);
        push_block8(&mut body, &[6; 32]);
        push_u16(&mut body, cipher);
        body.push(0);
        push_block16(&mut body, &extensions);
        handshake_message(SERVER_HELLO, &body)
    }

    fn tls13_hello() -> Vec<u8> {
        record(HANDSHAKE, &server_hello_message([1; 32], 0x1301, true, 36))
    }

    #[test]
    fn blocks_arrive_in_any_pieces() {
        let mut bytes = answer(&block(0, b"hello", 7));
        bytes.extend(block(0, b"", 3));
        bytes.extend(block(0, b"", 0));
        bytes.extend(block(1, b" world", 0));
        bytes.extend(b", plain");
        for capacity in [1, 64 * 1024] {
            for piece in [1, 2, 3, 7, usize::MAX] {
                let mut run = Run::with_capacity(capacity);
                run.serve(false, &bytes, piece);
                run.closing = true;
                run.settle().unwrap();
                assert_eq!(run.received, b"hello world, plain");
                assert!(run.app.down.is_finished());
            }
        }
    }

    #[test]
    fn an_answer_without_blocks_is_passed_on() {
        for body in [&b"plain"[..], b"0123456 almost the user", b"0123"] {
            for piece in [1, usize::MAX] {
                let mut run = Run::new();
                run.serve(false, &[0, 0], piece);
                run.serve(false, body, piece);
                run.closing = true;
                run.settle().unwrap();
                assert_eq!(run.received, body);
                assert!(run.app.down.is_finished());
            }
        }
    }

    #[test]
    fn an_answer_without_data_is_an_error_unless_allowed() {
        let mut ended = answer(&block(0, b"", 9));
        ended.extend(block(1, b"", 0));
        let answers = [
            vec![0, 0],
            answer(b""),
            answer(&block(0, b"", 9)),
            ended,
            answer(&block(2, b"", 5)),
        ];
        for bytes in answers {
            for piece in [1, usize::MAX] {
                for needs_data in [true, false] {
                    let mut run = Run::new();
                    run.vision.needs_data = needs_data;
                    run.serve(false, &bytes, piece);
                    run.closing = true;
                    let end = run.settle();
                    assert!(run.received.is_empty());
                    assert_eq!(run.app.down.is_finished(), !needs_data, "{bytes:?}");
                    assert_eq!(
                        end.err().map(|error| error.reason),
                        needs_data.then_some(Reason::Closed),
                        "{bytes:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn bad_answers_are_errors() {
        let failure = |bytes: &[u8]| {
            let mut run = Run::new();
            run.serve(false, bytes, usize::MAX);
            run.closing = true;
            let error = run.settle().unwrap_err();
            assert_eq!(error.stage, Stage::Proxy);
            error.reason
        };
        assert_eq!(failure(&[1, 0]), Reason::Protocol);
        for cut in [&[][..], &[0], &[0, 3, 1]] {
            assert_eq!(failure(cut), Reason::Closed);
        }
        assert_eq!(failure(&answer(&block(3, b"bad", 0))), Reason::Protocol);
        let whole = answer(&block(0, b"good", 2));
        assert_eq!(failure(&whole[..whole.len() - 1]), Reason::Closed);
        assert_eq!(failure(&whole[..whole.len() - 8]), Reason::Closed);
    }

    #[test]
    fn tls13_goes_direct_in_both_directions() {
        for piece in [1, 100, usize::MAX] {
            let mut run = Run::new();
            let hello = client_hello();
            run.write(&hello);
            assert_eq!(run.records.len(), 1, "header and first block together");

            let reply = tls13_hello();
            run.serve(false, &answer(&block(0, &reply, 50)), piece);
            run.settle().unwrap();
            assert_eq!(run.received, reply);

            // The block ends with the last whole record; the unfinished one is already direct.
            let mut flight = record(CHANGE_CIPHER_SPEC, &[1]);
            flight.extend(record(APPLICATION_DATA, &[2; 53]));
            let masked = flight.len();
            let request = record(APPLICATION_DATA, &[3; 100]);
            flight.extend_from_slice(&request[..40]);
            run.write(&flight);
            run.write(&request[40..]);
            let sent = run.sent();
            assert_eq!(sent.blocks, [(0, hello), (2, flight[..masked].to_vec())]);
            assert!(sent.rest.is_empty());
            assert_eq!(run.raw, request);

            run.received.clear();
            run.serve(false, &block(2, b"last", 30), piece);
            run.serve(true, b"below", piece);
            run.closing = true;
            run.settle().unwrap();
            assert_eq!(run.received, b"lastbelow");
            assert!(run.app.down.is_finished());

            run.app.up.finish();
            run.settle().unwrap();
            assert!(run.wire.up.is_finished());
        }
    }

    /// Bytes behind the last block in its own record are not direct yet, however slowly the
    /// application takes them.
    #[test]
    fn the_switch_down_waits_for_the_rest_of_the_record() {
        let mut run = Run::with_capacity(1);
        let mut bytes = answer(&block(2, b"last", 30));
        bytes.extend(b" rest ");
        run.serve(false, &bytes, usize::MAX);
        run.serve(true, b"below", 2);
        run.settle().unwrap();
        assert_eq!(run.received, b"last rest below");
        assert!(run.incoming.is_empty());
    }

    #[test]
    fn a_long_record_goes_direct_at_its_end() {
        let mut run = Run::new();
        run.write(&client_hello());
        run.serve(false, &answer(&block(0, &tls13_hello(), 0)), usize::MAX);
        run.settle().unwrap();
        let long = record(APPLICATION_DATA, &[8; 16_000]);
        run.write(&long);
        run.write(b"direct");
        let blocks = run.sent().blocks;
        let commands: Vec<u8> = blocks.iter().map(|(command, _)| *command).collect();
        assert_eq!(commands, [0, 0, 2]);
        let data: Vec<u8> = blocks[1..]
            .iter()
            .flat_map(|(_, data)| data.clone())
            .collect();
        assert_eq!(data, long);
        assert_eq!(run.raw, b"direct");
    }

    #[test]
    fn tls12_ends_with_the_handshake() {
        let mut run = Run::new();
        run.write(&client_hello());
        let reply = record(HANDSHAKE, &server_hello_message([1; 32], 0xc02f, false, 1));
        run.serve(false, &answer(&block(0, &reply, 9)), usize::MAX);
        run.settle().unwrap();
        let mut finished = record(HANDSHAKE, &[16; 70]);
        finished.extend(record(CHANGE_CIPHER_SPEC, &[1]));
        finished.extend(record(HANDSHAKE, &[9; 40]));
        run.write(&finished);
        let data = record(APPLICATION_DATA, &[3; 90]);
        run.write(&data);
        run.write(&data);
        let sent = run.sent();
        assert_eq!(
            sent.blocks,
            [(0, client_hello()), (0, finished), (1, data.clone())]
        );
        assert_eq!(sent.rest, data);
        assert!(run.raw.is_empty());
        // Nothing gives the handshake's lengths away.
        for length in sent.lengths {
            assert!(TOTALS.contains(&length));
        }
    }

    /// An empty block, a Finished and a ClientHello are drawn from the same range, and the longest
    /// message that is hidden at all still fits into it.
    #[test]
    fn totals_do_not_show_the_data() {
        let mut random = SeededRandom(7);
        let mut env = Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut random,
        };
        for data in [0, 80, 522, 1024, 1547, 4096] {
            let totals: Vec<usize> = (0..2000)
                .map(|_| data + padding(&mut env, data, 0))
                .collect();
            let lowest = data.max(*TOTALS.start());
            let width = TOTALS.end() - lowest;
            let (least, most) = (totals.iter().min().unwrap(), totals.iter().max().unwrap());
            assert!(*least >= lowest && *least <= lowest + width / 20, "{data}");
            assert!(
                *most <= *TOTALS.end() && *most >= TOTALS.end() - width / 20,
                "{data}"
            );
        }
        assert_eq!(padding(&mut env, 4097, 0), 0);
        assert_eq!(padding(&mut env, 80, PADDING_BUDGET), 0);
    }

    #[test]
    fn small_writes_and_transfers_stop_paying() {
        for write in [1, 5000] {
            let mut run = Run::new();
            run.write(&client_hello());
            for _ in 0..12 {
                run.write(&record(APPLICATION_DATA, &vec![1; write]));
            }
            let sent = run.sent();
            let data: usize = sent.blocks.iter().map(|(_, data)| data.len()).sum();
            let padding = sent.lengths.iter().sum::<usize>() - data;
            assert!(
                padding < PADDING_BUDGET + TOTALS.end(),
                "{write}: {padding}"
            );
            let last = sent.blocks.len() - 1;
            assert_eq!(sent.lengths[last], sent.blocks[last].1.len(), "{write}");
        }
    }

    #[test]
    fn other_protocols_end_after_a_few_blocks() {
        let mut run = Run::new();
        for _ in 0..PLAIN_BLOCKS + 2 {
            run.write(b"GET /");
        }
        let sent = run.sent();
        assert_eq!(sent.blocks.len(), PLAIN_BLOCKS);
        assert_eq!(sent.blocks[PLAIN_BLOCKS - 1].0, 1);
        assert_eq!(sent.rest, b"GET /GET /");
        assert!(run.raw.is_empty());
    }

    #[test]
    fn an_undecided_connection_stops_masking() {
        let mut run = Run::new();
        run.write(&client_hello());
        for _ in 0..5 {
            run.write(&record(APPLICATION_DATA, &[1; 16_000]));
        }
        assert_eq!(run.sent().blocks.last().unwrap().0, 1);
        assert!(run.raw.is_empty());
    }

    /// The server speaks first (SMTP, SSH).
    #[test]
    fn a_silent_client_sends_an_empty_block() {
        let mut run = Run::new();
        let start = run.now;
        run.settle().unwrap();
        assert_eq!(run.vision.wake_at(), Some(start + HEAD_DELAY));
        run.now = start + HEAD_DELAY / 2;
        run.settle().unwrap();
        assert!(run.sealed.is_empty());
        run.now = start + HEAD_DELAY;
        run.settle().unwrap();
        assert_eq!(run.records.len(), 1);
        assert_eq!(run.vision.wake_at(), None);
        assert!(TOTALS.contains(&run.sent().lengths[0]));

        run.serve(false, &answer(&block(0, b"hello", 4)), usize::MAX);
        run.settle().unwrap();
        assert_eq!(run.received, b"hello");
        run.write(b"after");
        assert_eq!(run.sent().blocks, [(0, Vec::new()), (0, b"after".to_vec())]);
    }

    #[test]
    fn blocks_wait_for_room() {
        let mut run = Run::with_capacity(1);
        run.app.up.push_slice(b"one");
        run.app.up.push_slice(b"two");
        run.advance().unwrap();
        run.advance().unwrap();
        assert_eq!(
            run.app.up.len(),
            3,
            "the second write is still the application's"
        );
        run.settle().unwrap();
        assert_eq!(
            run.sent().blocks,
            [(0, b"one".to_vec()), (0, b"two".to_vec())]
        );
    }

    #[test]
    fn a_half_close_sends_the_header_first() {
        let mut run = Run::new();
        run.app.up.finish();
        run.settle().unwrap();
        assert_eq!(run.sent().blocks, [(1, Vec::new())]);
        assert!(run.wire.up.is_finished());
        run.serve(false, &answer(&block(1, b"still open", 1)), usize::MAX);
        run.settle().unwrap();
        assert_eq!(run.received, b"still open");
        assert!(!run.app.down.is_ended());
    }

    #[test]
    fn a_half_close_while_masking_follows_the_data() {
        let mut run = Run::new();
        run.app.up.push_slice(b"bye");
        run.app.up.finish();
        run.settle().unwrap();
        assert_eq!(run.sent().blocks, [(0, b"bye".to_vec())]);
        assert!(run.wire.up.is_finished());
    }

    fn classify(bytes: &[u8], piece: usize) -> Inner {
        let mut records = ServerRecords::default();
        for piece in bytes.chunks(piece) {
            records.scan(piece);
            assert!(records.message.len() <= MAX_SERVER_HELLO);
        }
        records.inner
    }

    #[test]
    fn server_hellos_are_recognised_in_any_pieces() {
        let message = server_hello_message([1; 32], 0x1303, true, 1120);
        // The message itself split across records.
        let mut split = Vec::new();
        for part in message.chunks(100) {
            split.extend(record(HANDSHAKE, part));
        }
        let mut retried = record(
            HANDSHAKE,
            &server_hello_message(RETRY_RANDOM, 0x1301, true, 2),
        );
        let retry_only = retried.clone();
        retried.extend(record(CHANGE_CIPHER_SPEC, &[1]));
        retried.extend(tls13_hello());
        let other_cipher = record(HANDSHAKE, &server_hello_message([1; 32], 0x1304, true, 2));
        let tls12 = record(HANDSHAKE, &server_hello_message([1; 32], 0xc02f, false, 2));
        let huge = record(
            HANDSHAKE,
            &server_hello_message([1; 32], 0x1301, true, 5000),
        );
        for piece in [1, 2, 5, 64, usize::MAX] {
            assert_eq!(classify(&record(HANDSHAKE, &message), piece), Inner::Tls13);
            assert_eq!(classify(&split, piece), Inner::Tls13);
            assert_eq!(classify(&retried, piece), Inner::Tls13);
            assert_eq!(classify(&retry_only, piece), Inner::Unknown);
            assert_eq!(classify(&other_cipher, piece), Inner::Tls);
            assert_eq!(classify(&tls12, piece), Inner::Tls);
            assert_eq!(classify(&huge, piece), Inner::Tls);
            assert_eq!(classify(&record(21, &[2, 40]), piece), Inner::NotTls);
            assert_eq!(classify(b"HTTP/1.1 200 OK", piece), Inner::NotTls);
        }
    }

    #[test]
    fn client_records_are_followed_in_any_pieces() {
        let mut bytes = client_hello();
        bytes.extend(record(CHANGE_CIPHER_SPEC, &[1]));
        bytes.extend(record(APPLICATION_DATA, &[2; 53]));
        let end = bytes.len();
        bytes.extend_from_slice(&record(APPLICATION_DATA, &[2; 53])[..20]);
        for piece in [1, 3, 64, usize::MAX] {
            let mut records = ClientRecords::default();
            let mut boundaries = Vec::new();
            let mut offset = 0;
            for piece in bytes.chunks(piece) {
                boundaries.extend(records.scan(piece).boundary.map(|at| offset + at));
                offset += piece.len();
            }
            assert_eq!(records.inner, Inner::Tls);
            assert_eq!(boundaries, [end]);
        }
    }

    /// The same garbage on every run.
    struct Garbage(SeededRandom);

    impl Garbage {
        fn byte(&mut self) -> u8 {
            self.bytes(1)[0]
        }

        fn below(&mut self, limit: usize) -> usize {
            let mut value = [0; 4];
            self.0.fill(&mut value);
            u32::from_le_bytes(value) as usize % limit
        }

        fn bytes(&mut self, len: usize) -> Vec<u8> {
            let mut out = vec![0; len];
            self.0.fill(&mut out);
            out
        }
    }

    #[test]
    fn garbage_never_panics() {
        let mut garbage = Garbage(SeededRandom(7));
        for round in 0..4000 {
            let length = garbage.below(400);
            let noise = garbage.bytes(length);
            let bytes = match round % 4 {
                0 => noise,
                1 => answer(&noise),
                2 => {
                    // Commands 0 and 3 only: after "direct" the test's TLS would object.
                    let mut rest = Vec::new();
                    for piece in noise.chunks(20) {
                        let command = if piece[0] < 16 { 3 } else { 0 };
                        rest.extend(block(command, piece, usize::from(piece[0] % 32)));
                    }
                    answer(&rest)
                }
                _ => {
                    let mut hello = tls13_hello();
                    let at = garbage.below(hello.len());
                    hello[at] = garbage.byte();
                    answer(&block(1, &hello, 3))
                }
            };
            // As one record: a random "direct" then has nothing sealed behind it.
            let piece = if round % 4 >= 2 {
                1 + garbage.below(50)
            } else {
                usize::MAX
            };
            let mut run = Run::new();
            run.serve(false, &bytes, piece);
            run.closing = true;
            // Errors are fine; panics and endless loops are not.
            let _ = run.settle();

            let mut client = ClientRecords::default();
            let mut hello = client_hello();
            hello.extend_from_slice(&bytes);
            let at = garbage.below(hello.len());
            hello[at] = garbage.byte();
            for piece in hello.chunks(1 + garbage.below(50)) {
                client.scan(piece);
            }
        }
    }
}
