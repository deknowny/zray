//! VMess with an AEAD header, the client side.
//!
//! The user's key is `MD5(uuid + a fixed string)`. Every secret below comes out of a chain of
//! nested HMAC-SHA256, [`derive`], labelled with what it is for. Numbers are big-endian.
//!
//! ```text
//! request:   ticket (16) | sealed(length (2)) | nonce (8) | sealed(header) | chunks
//! ticket:    AES-128(time (8) | random (4) | CRC-32 of both), good for two minutes, once
//! header:    version 1 | iv (16) | key (16) | mark | options | padding (4 bits) cipher (4 bits)
//!            | 0 | command | [port (2) | address] | padding | FNV-1a of all before (4)
//! answer:    sealed(length (2)) | sealed(mark | options | command | n | n bytes) | chunks
//! chunk:     length (2), masked | sealed(payload) | padding
//! ```
//!
//! The answer's key and iv are the SHA-256 of the request's. The masks and the padding's lengths
//! are SHAKE128 of the direction's iv. A chunk without payload ends its direction.
//!
//! A server that does not know the user, or already saw the ticket, stays silent or hangs up.

use std::collections::VecDeque;
use std::time::Instant;

use bytes::BytesMut;
use rock::aead::{aes_gcm, chacha20poly1305};
use rock::aes::Aes128;
use rock::hmac;
use rock::md5::md5;
use rock::sha2::{Sha256, sha256};
use rock::sha3::Shake128;
use zray_machine::{DialError, Duplex, Env, Layer, Pipe, Reason, Stage, Target};

use super::sealed::{Aead, Collector, NONCE_LEN, TAG_LEN, within};
use super::vless::{mux, put_target};
use super::{ProxyProtocol, Udp};
use crate::client::head::Head;
use crate::client::settings::{VmessCipher, VmessSettings};

/// Joined to the user's UUID to make the key.
const USER_KEY_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

const COMMAND_TCP: u8 = 1;
const COMMAND_MUX: u8 = 3;

// Options, as bits.
const CHUNKED: u8 = 1;
const MASKED: u8 = 4;
const PADDED: u8 = 8;

/// Padding of a chunk is shorter than this.
const PADDING_LIMIT: usize = 64;

/// A longer payload is cut into chunks of this size: with any padding they stay within
/// [`MAX_SEALED`].
const MAX_CHUNK: usize = 16 * 1024 - TAG_LEN - PADDING_LIMIT;
/// The longest chunk, with its tag and padding.
const MAX_SEALED: usize = 16 * 1024 - 1;
/// The length before a chunk.
const LENGTH_LEN: usize = 2;
/// The most that ends a direction: a chunk without a payload.
pub(crate) const MAX_END: usize = LENGTH_LEN + TAG_LEN + PADDING_LIMIT - 1;

pub(super) fn protocol(settings: &VmessSettings) -> Result<Box<dyn ProxyProtocol>, DialError> {
    let body = match settings.cipher {
        VmessCipher::Auto if Aes128::new(&[0; 16]).is_hardware_accelerated() => Body::Aes128Gcm,
        VmessCipher::Auto | VmessCipher::Chacha20Poly1305 => Body::Chacha20Poly1305,
        VmessCipher::Aes128Gcm => Body::Aes128Gcm,
        VmessCipher::None => Body::Plain,
        VmessCipher::Zero => Body::Raw,
    };
    Ok(Box::new(Vmess {
        user_key: md5(&[settings.user.as_bytes(), USER_KEY_SUFFIX].concat()),
        body,
    }))
}

/// How the body travels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Body {
    Aes128Gcm,
    Chacha20Poly1305,
    /// Chunks without encryption.
    Plain,
    /// No chunks either: the connection's end is the only end.
    Raw,
}

impl Body {
    /// The number in the header.
    const fn number(self) -> u8 {
        match self {
            Self::Aes128Gcm => 3,
            Self::Chacha20Poly1305 => 4,
            Self::Plain | Self::Raw => 5,
        }
    }

    const fn options(self) -> u8 {
        match self {
            Self::Raw => 0,
            // Padding hides lengths behind a cipher. Here it would hide nothing, and a server
            // may leave the last chunk's unread, which resets the connection.
            Self::Plain => CHUNKED | MASKED,
            Self::Aes128Gcm | Self::Chacha20Poly1305 => CHUNKED | MASKED | PADDED,
        }
    }

    /// The key of one direction; `None`: nothing is sealed.
    fn key(self, key: &[u8; 16]) -> Option<Aead> {
        match self {
            Self::Aes128Gcm => Some(Aead::Aes128Gcm(aes_gcm::Aes128Gcm::new(key))),
            Self::Chacha20Poly1305 => {
                let mut long = [0; 32];
                let half = md5(key);
                long[..16].copy_from_slice(&half);
                long[16..].copy_from_slice(&md5(&half));
                Some(Aead::Chacha20Poly1305(chacha20poly1305::Key::new(long)))
            }
            Self::Plain | Self::Raw => None,
        }
    }
}

struct Vmess {
    user_key: [u8; 16],
    body: Body,
}

impl std::fmt::Debug for Vmess {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Vmess")
            .field("body", &self.body)
            .finish_non_exhaustive()
    }
}

impl Vmess {
    fn open(&self, command: u8, target: Option<&Target>) -> Result<Box<dyn Layer>, DialError> {
        let mut destination = Vec::new();
        if let Some(target) = target {
            put_target(&mut destination, target)?;
        }
        Ok(Box::new(Connection {
            user_key: self.user_key,
            body: self.body,
            command,
            destination,
            head: Head::new(Vec::new()),
            first: Pipe::default(),
            open: None,
        }))
    }
}

impl ProxyProtocol for Vmess {
    fn tcp(&self, target: &Target) -> Result<Box<dyn Layer>, DialError> {
        self.open(COMMAND_TCP, Some(target))
    }

    fn udp(&self, first: &Target, resume: [u8; 8]) -> Result<Udp, DialError> {
        // A target that cannot be written is reported here, where the caller still listens.
        put_target(&mut Vec::new(), first)?;
        Ok(mux(self.open(COMMAND_MUX, None)?, resume, false))
    }
}

/// HMAC-SHA256 nested once per label: the hash inside each HMAC is the HMAC before it, the
/// innermost one keyed with the protocol's name.
fn derive(secret: &[u8], labels: &[&[u8]]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let Some((label, inner)) = labels.split_last() else {
        let key = hmac::Key::<Sha256>::new(b"VMess AEAD KDF");
        let mut out = [0; 32];
        out.copy_from_slice(hmac::sign(&key, secret).as_bytes());
        return out;
    };
    let padded = |pad: u8, data: &[u8]| {
        let mut out = vec![pad; BLOCK];
        // Every label is shorter than a block.
        for (byte, label) in out.iter_mut().zip(*label) {
            *byte ^= label;
        }
        out.extend_from_slice(data);
        out
    };
    let first = derive(&padded(0x36, secret), inner);
    derive(&padded(0x5c, &first), inner)
}

/// The first bytes of [`derive`].
fn derive_part<const N: usize>(secret: &[u8], labels: &[&[u8]]) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&derive(secret, labels)[..N]);
    out
}

/// Labels of a header part: its key's and its nonce's.
type Labels = [&'static [u8]; 2];
const REQUEST_LENGTH: Labels = [
    b"VMess Header AEAD Key_Length",
    b"VMess Header AEAD Nonce_Length",
];
const REQUEST_HEADER: Labels = [b"VMess Header AEAD Key", b"VMess Header AEAD Nonce"];
const ANSWER_LENGTH: Labels = [b"AEAD Resp Header Len Key", b"AEAD Resp Header Len IV"];
const ANSWER_HEADER: Labels = [b"AEAD Resp Header Key", b"AEAD Resp Header IV"];
const TICKET: &[u8] = b"AES Auth ID Encryption";

/// The one-time key and nonce of a header part.
fn part_key(
    key: &[u8; 16],
    iv: &[u8; 16],
    [for_key, for_nonce]: Labels,
    context: &[&[u8]],
) -> (Aead, [u8; NONCE_LEN]) {
    let key = derive_part(key, &[&[for_key], context].concat());
    let nonce = derive_part(iv, &[&[for_nonce], context].concat());
    (Aead::Aes128Gcm(aes_gcm::Aes128Gcm::new(&key)), nonce)
}

/// CRC-32 as in Ethernet and zip.
fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 * (crc & 1))
        })
    })
}

/// FNV-1a, 32 bits.
fn fnv1a(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5, |hash, &byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    })
}

/// The masks of the lengths and the lengths of the padding of one direction.
struct Shape {
    stream: Shake128,
    is_padded: bool,
    /// Those of the next chunks, as far as somebody looked.
    ahead: VecDeque<(usize, u16)>,
}

impl Shape {
    fn new(iv: &[u8; 16], is_padded: bool) -> Self {
        let mut stream = Shake128::new();
        stream.absorb(iv);
        Self {
            stream,
            is_padded,
            ahead: VecDeque::new(),
        }
    }

    /// The padding's length and the length's mask of the next chunk.
    fn next(&mut self) -> (usize, u16) {
        self.ahead.pop_front().unwrap_or_else(|| self.draw())
    }

    /// Makes [`Self::padding_after`] know the chunk behind the next `chunks`.
    fn look(&mut self, chunks: usize) {
        while self.ahead.len() <= chunks {
            let drawn = self.draw();
            self.ahead.push_back(drawn);
        }
    }

    /// The padding of the chunk behind the next `chunks`; at most, if nobody looked so far.
    fn padding_after(&self, chunks: usize) -> usize {
        let most = if self.is_padded { PADDING_LIMIT - 1 } else { 0 };
        self.ahead.get(chunks).map_or(most, |(padding, _)| *padding)
    }

    fn draw(&mut self) -> (usize, u16) {
        let mut number = || {
            let mut bytes = [0; 2];
            self.stream.squeeze(&mut bytes);
            u16::from_be_bytes(bytes)
        };
        let padding = if self.is_padded {
            usize::from(number()) % PADDING_LIMIT
        } else {
            0
        };
        (padding, number())
    }
}

/// One direction of the body.
struct Direction {
    /// `None`: nothing is sealed.
    key: Option<Aead>,
    iv: [u8; 16],
    /// Wraps, as the protocol has it.
    chunks: u16,
    shape: Shape,
}

impl Direction {
    fn new(body: Body, key: &[u8; 16], iv: [u8; 16]) -> Self {
        Self {
            key: body.key(key),
            iv,
            chunks: 0,
            shape: Shape::new(&iv, body.options() & PADDED != 0),
        }
    }

    fn nonce(&mut self) -> [u8; NONCE_LEN] {
        let mut nonce = [0; NONCE_LEN];
        nonce.copy_from_slice(&self.iv[..NONCE_LEN]);
        nonce[..2].copy_from_slice(&self.chunks.to_be_bytes());
        self.chunks = self.chunks.wrapping_add(1);
        nonce
    }

    const fn tag(&self) -> usize {
        if self.key.is_some() { TAG_LEN } else { 0 }
    }

    /// The payload that the chunk behind the next `chunks` holds if it is `below` long with
    /// everything around.
    fn payload(&self, below: usize, chunks: usize) -> usize {
        let around = self.tag() + self.shape.padding_after(chunks);
        within(below.saturating_sub(LENGTH_LEN).min(MAX_SEALED), around)
    }

    /// Appends a chunk; without a payload it ends the direction.
    fn seal(&mut self, env: &mut Env<'_>, payload: &[u8], out: &mut BytesMut) {
        let (padding, mask) = self.shape.next();
        let tag = self.tag();
        let length = (payload.len() + tag + padding) as u16 ^ mask;
        out.extend_from_slice(&length.to_be_bytes());
        let start = out.len();
        out.extend_from_slice(payload);
        let nonce = self.nonce();
        if let Some(key) = &self.key {
            key.seal(&nonce, &[], out, start);
        }
        let end = out.len();
        out.resize(end + padding, 0);
        env.random.fill(&mut out[end..]);
    }

    /// Opens a chunk whose padding is already cut off.
    fn open(&mut self, chunk: &mut BytesMut) -> Result<(), DialError> {
        let nonce = self.nonce();
        let Some(key) = &self.key else {
            return Ok(());
        };
        key.open(&nonce, &[], chunk)
            .map_err(|_| broken("a damaged chunk"))
    }
}

fn broken(detail: &str) -> DialError {
    DialError::new(Stage::Proxy, Reason::Protocol, detail)
}

struct Connection {
    user_key: [u8; 16],
    body: Body,
    command: u8,
    /// The target as the header has it; empty for Mux.
    destination: Vec<u8>,
    /// Empty: the header is made when it leaves, its ticket carries the time.
    head: Head,
    /// The payload that leaves with the header.
    first: Pipe,
    open: Option<Open>,
}

/// After the request left.
struct Open {
    up: Direction,
    down: Direction,
    answer_key: [u8; 16],
    mark: u8,
    next: Next,
    collector: Collector,
    /// Chunks the application wrote and nobody sealed: the next write comes behind them.
    waiting: usize,
}

/// What the wire holds next.
#[derive(Clone, Copy, Debug)]
enum Next {
    AnswerLength,
    AnswerHeader(usize),
    Length,
    Chunk {
        length: usize,
        padding: usize,
    },
    /// The rest as it is.
    Raw,
    Nothing,
}

impl Connection {
    /// The request's header and the state it starts.
    fn request(&self, env: &mut Env<'_>, out: &mut BytesMut) -> Open {
        let (iv, key): ([u8; 16], [u8; 16]) = (env.bytes(), env.bytes());
        let [mark, padding] = env.bytes();
        let padding = usize::from(padding % 16);

        let mut header = vec![1];
        header.extend_from_slice(&iv);
        header.extend_from_slice(&key);
        header.extend_from_slice(&[mark, self.body.options()]);
        header.push((padding as u8) << 4 | self.body.number());
        header.extend_from_slice(&[0, self.command]);
        header.extend_from_slice(&self.destination);
        let random: [u8; 16] = env.bytes();
        header.extend_from_slice(&random[..padding]);
        let check = fnv1a(&header);
        header.extend_from_slice(&check.to_be_bytes());

        let mut ticket = [0; 16];
        ticket[..8].copy_from_slice(&env.unix_time.as_secs().to_be_bytes());
        env.random.fill(&mut ticket[8..12]);
        let check = crc32(&ticket[..12]);
        ticket[12..].copy_from_slice(&check.to_be_bytes());
        Aes128::new(&derive_part(&self.user_key, &[TICKET])).encrypt_block(&mut ticket);

        let nonce: [u8; 8] = env.bytes();
        let seal = |labels, part: &[u8]| {
            let context: [&[u8]; 2] = [&ticket, &nonce];
            let (key, iv) = part_key(&self.user_key, &self.user_key, labels, &context);
            let mut sealed = BytesMut::from(part);
            key.seal(&iv, &ticket, &mut sealed, 0);
            sealed
        };
        let length = seal(REQUEST_LENGTH, &(header.len() as u16).to_be_bytes());
        let header = seal(REQUEST_HEADER, &header);
        for part in [&ticket[..], &length, &nonce, &header] {
            out.extend_from_slice(part);
        }

        let half = |of: &[u8; 16]| {
            let mut out = [0; 16];
            out.copy_from_slice(&sha256(of)[..16]);
            out
        };
        let answer_key = half(&key);
        Open {
            up: Direction::new(self.body, &key, iv),
            down: Direction::new(self.body, &answer_key, half(&iv)),
            answer_key,
            mark,
            next: Next::AnswerLength,
            collector: Collector::default(),
            waiting: 0,
        }
    }

    fn send(&mut self, env: &mut Env<'_>, app: &mut Pipe, wire: &mut Pipe) {
        if wire.is_ended() {
            return;
        }
        if self.open.is_none() {
            if !self.head.send(env, app, &mut self.first) {
                return;
            }
            let mut out = BytesMut::new();
            let mut open = self.request(env, &mut out);
            if let Some(first) = self.first.pop() {
                open.put(self.body, env, first, &mut out);
            }
            wire.push(out);
            self.open = Some(open);
        }
        let Some(open) = &mut self.open else {
            return;
        };
        while wire.room() > 0
            && let Some(data) = app.pop()
        {
            let mut out = BytesMut::new();
            open.put(self.body, env, data, &mut out);
            wire.push(out);
        }
        open.waiting = app.chunks();
        open.up.shape.look(open.waiting);
        if app.is_finished() {
            if self.body != Body::Raw {
                let mut out = BytesMut::new();
                open.up.seal(env, &[], &mut out);
                wire.push(out);
            }
            wire.finish();
        }
    }
}

impl Open {
    fn put(&mut self, body: Body, env: &mut Env<'_>, data: BytesMut, out: &mut BytesMut) {
        if body == Body::Raw {
            if out.is_empty() {
                *out = data;
            } else {
                out.extend_from_slice(&data);
            }
            return;
        }
        // At once: a buffer may be copied whenever it grows.
        let around = LENGTH_LEN + TAG_LEN + PADDING_LIMIT;
        out.reserve(data.len() + data.len().div_ceil(MAX_CHUNK) * around);
        let mut rest = &data[..];
        while !rest.is_empty() {
            self.up.shape.look(0);
            let count = if rest.len() <= self.up.payload(usize::MAX, 0) {
                rest.len()
            } else {
                MAX_CHUNK
            };
            let (payload, after) = rest.split_at(count);
            self.up.seal(env, payload, out);
            rest = after;
        }
    }

    fn receive(&mut self, body: Body, app: &mut Pipe, wire: &mut Pipe) -> Result<(), DialError> {
        while app.room() > 0 {
            let count = match self.next {
                Next::AnswerLength => 2 + TAG_LEN,
                Next::AnswerHeader(length) => length + TAG_LEN,
                Next::Length => 2,
                Next::Chunk { length, .. } => length,
                Next::Raw => {
                    wire.forward(app);
                    return Ok(());
                }
                Next::Nothing => return Ok(()),
            };
            let Some(mut unit) = self.collector.take(wire, count) else {
                if wire.is_ended() {
                    return self.ended(app);
                }
                return Ok(());
            };
            self.next = match self.next {
                Next::AnswerLength => {
                    self.open_answer(ANSWER_LENGTH, &mut unit)?;
                    Next::AnswerHeader(u16::from_be_bytes([unit[0], unit[1]]).into())
                }
                Next::AnswerHeader(_) => {
                    self.open_answer(ANSWER_HEADER, &mut unit)?;
                    if unit.first() != Some(&self.mark) {
                        return Err(broken("the answer belongs to another request"));
                    }
                    // Options and commands of the answer ask for nothing we would do.
                    if body == Body::Raw {
                        Next::Raw
                    } else {
                        Next::Length
                    }
                }
                Next::Length => {
                    let (padding, mask) = self.down.shape.next();
                    let length = usize::from(u16::from_be_bytes([unit[0], unit[1]]) ^ mask);
                    if length < padding {
                        return Err(broken("a chunk shorter than its padding"));
                    }
                    Next::Chunk { length, padding }
                }
                Next::Chunk { length, padding } => {
                    unit.truncate(length - padding);
                    self.down.open(&mut unit)?;
                    if unit.is_empty() {
                        app.finish();
                        Next::Nothing
                    } else {
                        app.push(unit);
                        Next::Length
                    }
                }
                done @ (Next::Raw | Next::Nothing) => done,
            };
        }
        Ok(())
    }

    fn open_answer(&self, labels: Labels, unit: &mut BytesMut) -> Result<(), DialError> {
        let (key, nonce) = part_key(&self.answer_key, &self.down.iv, labels, &[]);
        key.open(&nonce, &[], unit)
            .map_err(|_| broken("the answer is not VMess"))
    }

    /// The connection ended without the ending chunk; servers do so, and between two chunks
    /// nothing is lost.
    fn ended(&self, app: &mut Pipe) -> Result<(), DialError> {
        let detail = match self.next {
            Next::Length if self.collector.is_empty() => {
                app.finish();
                return Ok(());
            }
            Next::AnswerLength if self.collector.is_empty() => {
                "closed without an answer: unknown user, a wrong clock here, or unreachable target"
            }
            _ => "cut off inside a chunk",
        };
        Err(DialError::new(Stage::Proxy, Reason::Closed, detail))
    }
}

impl Layer for Connection {
    fn max_piece(&self, below: usize) -> usize {
        if below == usize::MAX || self.body == Body::Raw {
            return below;
        }
        match &self.open {
            Some(open) => open.up.payload(below, open.waiting),
            // Nothing is drawn yet: room for the longest padding.
            None => within(below, LENGTH_LEN + TAG_LEN + PADDING_LIMIT - 1).min(MAX_CHUNK),
        }
    }

    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        self.send(env, &mut app.up, &mut wire.up);
        if app.down.is_ended() {
            return Ok(());
        }
        if let Some(open) = &mut self.open {
            open.receive(self.body, &mut app.down, &mut wire.down)
        } else if wire.down.is_ended() {
            Err(DialError::new(
                Stage::Proxy,
                Reason::Closed,
                "closed before the request",
            ))
        } else {
            Ok(())
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        self.head.wake_at()
    }
}

#[cfg(test)]
mod tests;
