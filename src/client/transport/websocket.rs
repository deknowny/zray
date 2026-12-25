//! WebSocket (`ws`, RFC 6455).
//!
//! There is no half-close in WebSocket: `Close` ends both directions, and a CDN on the way
//! treats a half-closed connection as a closed one. So the application's end is not passed on,
//! or the rest of the answer would be lost with it.
//!
//! The request offers compression, as Chrome's does, and a server may take the offer (RFC 7692).
//! Then what comes is unpacked, and our frames are marked as compressed but hold the bytes as they
//! are: they are encrypted already, and Chrome's frames with such bytes have the same size.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::{BufMut, BytesMut};
use zray_machine::{DialError, Duplex, Env, Layer, Reason, Stage};

use super::deflate::{Inflater, stored};
use super::h1::{BAD_REQUEST, OtherWay};
use super::{Plan, browser, h1, whole_piece};
use crate::client::protocol::last_words;
use crate::client::security::Alpn;
use crate::client::settings::{StreamServer, WebSocketSettings};

/// A frame of ours with its header (2, the length 2, the mask 4) fills one TLS record.
const MAX_PAYLOAD: usize = 16_384 - 8;
/// What stands around a message in a frame that may be compressed.
const STORED: usize = 6;
/// More does not fit into the headers servers accept.
const MAX_EARLY_DATA: usize = 8192;

/// The first of the flags for extensions: a message is compressed.
const SQUEEZED: u8 = 0x40;

mod opcode {
    pub const CONTINUATION: u8 = 0;
    pub const TEXT: u8 = 1;
    pub const BINARY: u8 = 2;
    pub const CLOSE: u8 = 8;
    pub const PING: u8 = 9;
    pub const PONG: u8 = 10;
}

pub(super) fn plan(settings: &WebSocketSettings, server: &StreamServer) -> Result<Plan, DialError> {
    h1::check("host", &settings.host)?;
    h1::check("path", &settings.path)?;
    let scheme = browser::scheme(server);
    let settings = settings.clone();
    let last_words = last_words(&server.protocol);
    let plainly = OtherWay::default();
    Ok(Plan::Layer {
        alpn: Alpn::Only(&["http/1.1"]),
        repeat_on: BAD_REQUEST,
        new: Box::new(move || {
            Box::new(WebSocket {
                last_words,
                ..WebSocket::new(scheme, settings.clone(), plainly.clone())
            })
        }),
    })
}

struct WebSocket {
    scheme: &'static str,
    settings: WebSocketSettings,
    state: State,
    incoming: Incoming,
    has_close: bool,
    /// The same, or it has hung up between frames: nothing goes out any more.
    is_closed: bool,
    /// See [`last_words`].
    last_words: usize,
    /// More than that waited here then, or came later.
    has_lost: bool,
    /// Taken by connections that do not offer compression, because the server could not do it.
    plainly: OtherWay,
    /// Decided with the request.
    is_offered: bool,
    /// The server took the offer.
    inflater: Option<Inflater>,
    /// The message that comes now is compressed.
    is_squeezed: bool,
    /// Some data came.
    is_answered: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    New,
    /// The request is sent; the answer must prove it knows the key.
    Waiting {
        accept: String,
    },
    Open,
}

/// Where the reader is.
#[derive(Clone, Copy, Debug)]
enum Incoming {
    Header,
    Data { left: u64, is_final: bool },
}

impl WebSocket {
    /// The most of the application's bytes in one frame.
    fn max_payload(&self) -> usize {
        MAX_PAYLOAD - if self.inflater.is_some() { STORED } else { 0 }
    }

    const fn new(scheme: &'static str, settings: WebSocketSettings, plainly: OtherWay) -> Self {
        Self {
            scheme,
            settings,
            state: State::New,
            incoming: Incoming::Header,
            has_close: false,
            is_closed: false,
            last_words: 0,
            has_lost: false,
            plainly,
            is_offered: false,
            inflater: None,
            is_squeezed: false,
            is_answered: false,
        }
    }

    /// The request, with the first bytes in it if they fit and the server is known to look
    /// for them there.
    fn begin(&mut self, env: &mut Env<'_>, app: &mut Duplex, wire: &mut Duplex) {
        let limit = self.settings.early_data.min(MAX_EARLY_DATA);
        let mut early = String::new();
        if limit > 0 {
            if app.up.is_empty() && !app.up.is_ended() {
                return;
            }
            if app.up.len() <= limit
                && let Some(first) = app.up.take(app.up.len())
            {
                early = URL_SAFE_NO_PAD.encode(&first);
            }
        }
        let key = STANDARD.encode(env.bytes::<16>());
        let WebSocketSettings { host, path, .. } = &self.settings;
        self.is_offered = !self.plainly.is_taken(env.now);
        let request = h1::upgrade(self.scheme, host, path, &key, self.is_offered, &early);
        wire.up.push_slice(request.as_bytes());
        self.state = State::Waiting {
            accept: accept(&key),
        };
    }

    fn read(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        while app.down.room() > 0 {
            if let Incoming::Data { left, is_final } = &mut self.incoming {
                let inflater = self.inflater.as_mut().filter(|_| self.is_squeezed);
                if let Some(inflater) = inflater {
                    if let Some(part) = inflater.pull(app.down.room())? {
                        app.down.push_slice(part);
                    } else if *left > 0 {
                        let most = usize::try_from(*left).unwrap_or(usize::MAX);
                        let Some(data) = wire.down.pop_up_to(most) else {
                            break;
                        };
                        *left -= data.len() as u64;
                        inflater.feed(data);
                    } else if !*is_final {
                        self.incoming = Incoming::Header;
                    } else if !inflater.end() {
                        self.is_squeezed = false;
                        self.incoming = Incoming::Header;
                    }
                    continue;
                }
                if *left == 0 {
                    self.incoming = Incoming::Header;
                    continue;
                }
                let most = usize::try_from(*left).unwrap_or(usize::MAX);
                let Some(data) = wire.down.pop_up_to(most) else {
                    break;
                };
                *left -= data.len() as u64;
                app.down.push(data);
                continue;
            }
            let Some(&[first, second]) = wire.down.peek(2) else {
                break;
            };
            let (kind, is_final) = (first & 0x0f, first & 0x80 != 0);
            let begins = matches!(kind, opcode::TEXT | opcode::BINARY);
            let is_squeezed = first & 0x70 == SQUEEZED && begins && self.inflater.is_some();
            if (first & 0x70 != 0 && !is_squeezed) || second & 0x80 != 0 {
                return Err(protocol("a frame with flags nobody agreed on"));
            }
            let short = u64::from(second);
            let head = match short {
                126 => 4,
                127 => 10,
                _ => 2,
            };
            let Some(header) = wire.down.peek(head) else {
                break;
            };
            let length = match head {
                2 => short,
                _ => header[2..]
                    .iter()
                    .fold(0, |length, byte| length << 8 | u64::from(*byte)),
            };
            if begins || kind == opcode::CONTINUATION {
                if begins && self.is_squeezed {
                    return Err(protocol("a message inside a compressed one"));
                }
                self.is_squeezed |= is_squeezed;
                self.is_answered = true;
                wire.down.skip(head);
                self.incoming = Incoming::Data {
                    left: length,
                    is_final,
                };
                continue;
            }
            if !is_final || length > 125 {
                return Err(protocol("a malformed control frame"));
            }
            let Some(control) = wire.down.take(head + length as usize) else {
                break;
            };
            match kind {
                // Nobody has to answer faster than the server reads.
                opcode::PING if wire.up.room() > 0 => {
                    wire.up.push(frame(env, opcode::PONG, &[&control[head..]]));
                }
                opcode::PING | opcode::PONG => {}
                opcode::CLOSE => {
                    wire.up.push(frame(env, opcode::CLOSE, &[&control[head..]]));
                    wire.up.finish();
                    app.down.finish();
                    self.has_close = true;
                    return Ok(());
                }
                _ => return Err(protocol("an unknown kind of frame")),
            }
        }
        if wire.down.is_ended() && app.down.room() > 0 {
            // Servers often just hang up; between frames nothing is lost by that.
            if !wire.down.is_empty() || !matches!(self.incoming, Incoming::Header) {
                return Err(DialError::new(
                    Stage::Transport,
                    Reason::Closed,
                    "the connection ended inside a WebSocket frame",
                ));
            }
            app.down.finish();
        }
        Ok(())
    }

    /// Whether this may have failed only because of the offer.
    fn may_blame_offer(&self, error: &DialError) -> bool {
        match error.reason {
            Reason::HttpStatus(status) => BAD_REQUEST.contains(&status),
            Reason::Protocol => true,
            Reason::Closed => self.state != State::Open,
            _ => false,
        }
    }

    fn step(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        if self.state == State::New {
            self.begin(env, app, wire);
        }
        if let State::Waiting { accept } = &self.state
            && let Some(head) = h1::take_head(&mut wire.down)?
        {
            if head.status != 101 {
                return Err(h1::refused(head.status));
            }
            if head.value("sec-websocket-accept") != Some(accept) {
                return Err(protocol(
                    "the server did not understand the WebSocket request",
                ));
            }
            if self.is_offered && takes_offer(&head)? {
                self.inflater = Some(Inflater::new());
            }
            self.state = State::Open;
        }
        if self.state != State::Open {
            return Ok(());
        }
        if !self.has_close && !app.down.is_ended() {
            self.read(env, app, wire)?;
        }
        if self.has_close || app.down.is_ended() {
            if self.inflater.is_some() && !self.is_answered {
                // It took the offer and hung up on our first frames.
                self.plainly.take(env.now);
            }
            self.is_closed = true;
            let left = app.up.skip(app.up.len());
            wire.down.skip(wire.down.len());
            wire.up.finish();
            // Once the application has ended, so little may be all the protocol's own: VMess says that
            // the direction is over. Whose it is nobody can tell here.
            self.has_lost |= left > 0 && !(app.up.is_ended() && left <= self.last_words);
            return Ok(());
        }
        while wire.up.room() > 0 {
            let Some(data) = whole_piece(&mut app.up, self.max_payload()) else {
                break;
            };
            wire.up.push(if self.inflater.is_some() {
                // `MAX_PAYLOAD` is less than a block can hold.
                let (before, after) = stored(data.len() as u16);
                frame(env, SQUEEZED | opcode::BINARY, &[&before, &data, &after])
            } else {
                frame(env, opcode::BINARY, &[&data])
            });
        }
        Ok(())
    }
}

impl Layer for WebSocket {
    fn max_piece(&self, _below: usize) -> usize {
        self.max_payload()
    }

    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        let result = self.step(env, app, wire);
        if let Err(error) = &result {
            if self.is_offered {
                if self.may_blame_offer(error) {
                    self.plainly.take(env.now);
                }
            } else if self.state != State::Open {
                // It was not the offer.
                self.plainly.leave();
            }
        }
        result
    }

    fn is_closed(&self) -> bool {
        self.is_closed
    }

    fn has_lost(&self) -> bool {
        self.has_lost
    }

    fn is_open(&self) -> bool {
        // With early data the request itself waits for the first bytes.
        self.settings.early_data > 0 || self.state == State::Open
    }
}

/// What a server that knows WebSocket answers to a key.
fn accept(key: &str) -> String {
    let text = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    STANDARD.encode(rock::sha1::digest(text.as_bytes()))
}

/// Whether the server compresses, by its answer to our offer (RFC 7692, section 7.1).
fn takes_offer(head: &h1::Head) -> Result<bool, DialError> {
    let mut answers = head
        .fields
        .iter()
        .filter(|(name, _)| name == "sec-websocket-extensions");
    let Some((_, answer)) = answers.next() else {
        return Ok(false);
    };
    let refuse = || protocol("the server agreed to something we did not offer");
    let mut parts = answer.split(';').map(str::trim);
    let name = parts.next().unwrap_or_default();
    if answers.next().is_some() || !name.eq_ignore_ascii_case("permessage-deflate") {
        return Err(refuse());
    }
    let mut seen = Vec::new();
    for part in parts {
        let (name, value) = part
            .split_once('=')
            .map_or((part, None), |(name, value)| (name.trim(), Some(value)));
        let name = name.to_ascii_lowercase();
        let is_good = match name.as_str() {
            "server_no_context_takeover" | "client_no_context_takeover" => value.is_none(),
            // Whatever the size: ours is the largest, and what we send refers to nothing before it.
            "server_max_window_bits" | "client_max_window_bits" => value
                .and_then(|value| value.trim().trim_matches('"').parse().ok())
                .is_some_and(|bits: u8| (8..=15).contains(&bits)),
            _ => false,
        };
        if !is_good || seen.contains(&name) {
            return Err(refuse());
        }
        seen.push(name);
    }
    Ok(true)
}

/// One whole frame, masked as a client's must be.
fn frame(env: &mut Env<'_>, kind: u8, payload: &[&[u8]]) -> BytesMut {
    let mask: [u8; 4] = env.bytes();
    let size = payload.iter().map(|part| part.len()).sum();
    let mut out = BytesMut::with_capacity(size + 14);
    out.put_u8(0x80 | kind);
    match size {
        length @ 0..=125 => out.put_u8(0x80 | length as u8),
        length @ 126..=0xffff => {
            out.put_u8(0x80 | 126);
            out.put_u16(length as u16);
        }
        length => {
            out.put_u8(0x80 | 127);
            out.put_u64(length as u64);
        }
    }
    out.put_slice(&mask);
    let start = out.len();
    for part in payload {
        out.put_slice(part);
    }
    for block in out[start..].chunks_mut(4) {
        for (byte, key) in block.iter_mut().zip(mask) {
            *byte ^= key;
        }
    }
    out
}

fn protocol(detail: &str) -> DialError {
    DialError::new(
        Stage::Transport,
        Reason::Protocol,
        format!("WebSocket: {detail}"),
    )
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    use zray_machine::{Host, SeededRandom, Stack, Target};
    use zray_simnet::hostile::{End, play};

    use super::super::super::driver::{Below, LayerStream};
    use super::super::super::protocol::vmess;
    use super::super::super::settings::{Protocol, Transport, VmessCipher, VmessSettings};
    use super::super::deflate::tests::Deflater;
    use super::*;
    use crate::client::ServerSettings;
    use crate::link::Link;

    fn layer(early_data: usize) -> WebSocket {
        let settings = WebSocketSettings {
            host: "h.test".to_owned(),
            path: "/p".to_owned(),
            early_data,
        };
        WebSocket::new("https", settings, OtherWay::default())
    }

    fn step(layer: &mut WebSocket, app: &mut Duplex, wire: &mut Duplex) -> Result<(), DialError> {
        let env = &mut Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        layer.advance(env, app, wire)
    }

    /// RFC 6455, section 1.3.
    #[test]
    fn the_key_of_the_rfc() {
        assert_eq!(
            accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn early_data_travels_in_the_request_if_it_fits() {
        for (limit, is_early) in [(5, true), (4, false)] {
            let mut layer = layer(limit);
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            step(&mut layer, &mut app, &mut wire).unwrap();
            assert!(wire.up.is_empty() && layer.is_open());
            app.up.push_slice(b"first");
            step(&mut layer, &mut app, &mut wire).unwrap();
            let request = String::from_utf8(wire.up.pop().unwrap().to_vec()).unwrap();
            assert!(request.starts_with("GET /p HTTP/1.1\r\nHost: h.test\r\n"));
            let has = request.contains("\r\nSec-WebSocket-Protocol: Zmlyc3Q\r\n");
            assert_eq!((has, app.up.is_empty()), (is_early, is_early));
        }
    }

    /// The seeded key is always the same, so an answer recorded once fits every run.
    fn answer(frames: &[u8]) -> Vec<u8> {
        answer_with("", frames)
    }

    /// `more`: header lines.
    fn answer_with(more: &str, frames: &[u8]) -> Vec<u8> {
        let key = STANDARD.encode(
            Env {
                now: Instant::now(),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            }
            .bytes::<16>(),
        );
        let mut out = format!(
            "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: {}\r\n{more}\r\n",
            accept(&key)
        )
        .into_bytes();
        out.extend_from_slice(frames);
        out
    }

    /// From the application's write to the frame.
    #[tokio::test]
    async fn a_long_upload_is_full_records() {
        for (more, payload) in [("", 16_376), (AGREED, 16_370)] {
            let (near, mut far) = tokio::io::duplex(1 << 20);
            let mut stream = LayerStream::new(Box::new(layer(0)), near);
            let server = async {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(far.read_u8().await.unwrap());
                }
                let request = String::from_utf8(request).unwrap();
                let key = request
                    .lines()
                    .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
                    .unwrap();
                let answer = format!(
                    "HTTP/1.1 101 Sure\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {}\r\n{more}\r\n",
                    accept(key)
                );
                far.write_all(answer.as_bytes()).await.unwrap();
            };
            let (opened, ()) = tokio::join!(stream.opened(), server);
            opened.unwrap();
            stream.write_all(&vec![7; 128 * 1024]).await.unwrap();
            stream.write_all(b"short").await.unwrap();
            stream.flush().await.unwrap();
            let around = 16_376 - payload;
            let last = 128 * 1024 % payload + around;
            let mut expected = vec![16_376; 128 * 1024 / payload];
            expected.extend([last, 5 + around]);
            for size in expected {
                far.read_u8().await.unwrap();
                let short = usize::from(far.read_u8().await.unwrap() & 0x7f);
                let length = match short {
                    126 => usize::from(far.read_u16().await.unwrap()),
                    _ => short,
                };
                assert_eq!(length, size, "{more}");
                far.read_exact(&mut vec![0; 4 + length]).await.unwrap();
            }
        }
    }

    /// Agrees, says all it has as fast as it is asked, then breaks.
    struct Torn {
        request: Vec<u8>,
        frames: Vec<u8>,
        said: Option<std::io::Cursor<Vec<u8>>>,
    }

    impl AsyncRead for Torn {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let Some(said) = &mut self.said else {
                return Poll::Pending;
            };
            let count = io::Read::read(said, buf.initialize_unfilled())?;
            buf.advance(count);
            Poll::Ready(if count == 0 {
                Err(io::ErrorKind::ConnectionReset.into())
            } else {
                Ok(())
            })
        }
    }

    impl AsyncWrite for Torn {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.said.is_none() {
                self.request.extend_from_slice(data);
                let request = String::from_utf8(self.request.clone()).unwrap();
                if request.ends_with("\r\n\r\n") {
                    let key = request
                        .lines()
                        .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "));
                    let mut said = format!(
                        "HTTP/1.1 101 Sure\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                        accept(key.unwrap())
                    )
                    .into_bytes();
                    said.append(&mut self.frames);
                    self.said = Some(io::Cursor::new(said));
                }
            }
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Torn {}

    /// Passes everything on and may say something of its own at the end, as VMess does.
    struct LastWords(bool);

    impl Layer for LastWords {
        fn advance(
            &mut self,
            _env: &mut Env<'_>,
            app: &mut Duplex,
            wire: &mut Duplex,
        ) -> Result<(), DialError> {
            wire.down.forward(&mut app.down);
            if app.up.is_finished() && std::mem::take(&mut self.0) {
                wire.up.push_slice(&[7; vmess::MAX_END]);
            }
            app.up.forward(&mut wire.up);
            Ok(())
        }
    }

    /// Ends the answer itself after so many bytes, as VMess does.
    struct Short(usize);

    impl Layer for Short {
        fn advance(
            &mut self,
            _env: &mut Env<'_>,
            app: &mut Duplex,
            wire: &mut Duplex,
        ) -> Result<(), DialError> {
            if let Some(part) = wire.down.pop_up_to(self.0) {
                self.0 -= part.len();
                app.down.push(part);
            }
            if self.0 == 0 {
                app.down.finish();
            }
            app.up.forward(&mut wire.up);
            Ok(())
        }
    }

    /// The reader has its end from the protocol, and the `Close` comes later, when nobody reads. What is
    /// written after it is an error. What was written before it is not, whenever the end comes.
    #[tokio::test]
    async fn a_close_that_nobody_has_read_is_noticed_by_a_write() {
        for is_before in [true, false] {
            let (wire, mut server) = tokio::io::duplex(64 * 1024);
            let (closes, waits) = tokio::sync::oneshot::channel();
            let serving = async move {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(server.read_u8().await.unwrap());
                }
                server
                    .write_all(welcome(&request).as_bytes())
                    .await
                    .unwrap();
                server.write_all(b"\x82\x05hello").await.unwrap();
                waits.await.unwrap();
                server.write_all(b"\x88\x02\x03\xe8").await.unwrap();
                std::future::pending::<()>().await;
            };
            let application = async {
                let stack = Stack::new(Short(5), layer(0));
                let mut stream = LayerStream::new(Box::new(stack), wire);
                let mut got = Vec::new();
                stream.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"hello");
                let pause = Duration::from_millis(100);
                if is_before {
                    closes.send(()).unwrap();
                    tokio::time::sleep(pause).await;
                    let written = stream.write_all(&[7; 1_000]).await;
                    let error = written.expect_err("nobody hears of it").to_string();
                    assert!(error.contains("whole upload"), "{error}");
                } else {
                    stream.write_all(&[7; 1_000]).await.unwrap();
                    closes.send(()).unwrap();
                    tokio::time::sleep(pause).await;
                }
                stream.shutdown().await.unwrap();
            };
            tokio::select! {
                () = serving => unreachable!(),
                () = application => {}
            }
        }
    }

    /// A target refuses a long upload: a short answer and the `Close` come at once, and some of the upload
    /// still waits between the layers. The application gets all of the answer, however slowly it reads, and
    /// then the same error as over any other transport.
    #[tokio::test]
    async fn a_refusal_of_an_upload_is_read_to_its_end() {
        const PATIENCE: Duration = Duration::from_secs(10);
        for (size, pause) in [(5, 0), (60_000, 0), (60_000, 2)] {
            let answer: Vec<u8> = (0..=250).cycle().take(size).collect();
            let (wire, mut server) = tokio::io::duplex(4 * 1024);
            let (goes_on, waits) = tokio::sync::oneshot::channel();
            let sent = answer.clone();
            let serving = async move {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(server.read_u8().await.unwrap());
                }
                let head = welcome(&request);
                server.write_all(head.as_bytes()).await.unwrap();
                waits.await.unwrap();
                // VLESS's own answer stands before the target's.
                let length = u16::try_from(sent.len() + 2).unwrap();
                let mut frames = vec![0x82, 126];
                frames.extend(length.to_be_bytes());
                frames.extend([0, 0]);
                frames.extend(sent);
                frames.extend(b"\x88\x02\x03\xe8");
                server.write_all(&frames).await.unwrap();
                // It takes nothing more.
                std::future::pending::<()>().await;
            };
            let application = async {
                let target = Target::new(Host::parse("chat.example"), 443);
                let protocol = crate::client::protocol::protocol(&server_of()).unwrap();
                let stack = Stack::new(protocol.tcp(&target).unwrap(), layer(0));
                let mut stream = LayerStream::new(Box::new(stack), wire);
                let part = [7; 1_000];
                let short = Duration::from_millis(300);
                let mut written = 0;
                while let Ok(count) = tokio::time::timeout(short, stream.write(&part)).await {
                    written += count.unwrap();
                }
                assert!(written > 64 * 1024, "only {written} bytes wait");
                goes_on.send(()).unwrap();
                let mut got = Vec::new();
                let reading = async {
                    let mut part = [0; 1_000];
                    loop {
                        let count = stream.read(&mut part).await.unwrap();
                        if count == 0 {
                            break;
                        }
                        got.extend_from_slice(&part[..count]);
                        tokio::time::sleep(Duration::from_millis(pause)).await;
                    }
                };
                tokio::time::timeout(PATIENCE, reading)
                    .await
                    .expect("an end");
                assert!(got == answer, "{} bytes of {size} came", got.len());
                let ended = tokio::time::timeout(PATIENCE, stream.shutdown()).await;
                let error = ended.expect("an end").unwrap_err().to_string();
                assert!(error.contains("whole upload"), "{error}");
            };
            tokio::select! {
                () = serving => unreachable!(),
                () = application => {}
            }
        }
    }

    fn server_of() -> StreamServer {
        let link = "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@192.0.2.1:443\
                    ?encryption=none&security=tls&sni=front.test&type=ws&path=/p#x";
        let ServerSettings::Stream(server) = Link::parse(link).unwrap().settings else {
            panic!("not a stream server");
        };
        *server
    }

    fn welcome(request: &[u8]) -> String {
        let request = std::str::from_utf8(request).unwrap();
        let key = request
            .lines()
            .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "));
        let accept = accept(key.unwrap());
        format!("HTTP/1.1 101 Sure\r\nSec-WebSocket-Accept: {accept}\r\n\r\n")
    }

    /// The layers that the plan makes know what the protocol above them says at the end.
    #[test]
    fn a_plan_knows_whose_last_words_wait() {
        let vless = server_of();
        let mut vmess = server_of();
        let Protocol::Vless(settings) = &vless.protocol else {
            panic!("not VLESS");
        };
        vmess.protocol = Protocol::Vmess(VmessSettings {
            user: settings.user,
            cipher: VmessCipher::Auto,
        });
        for (server, size, is_loss) in [
            (&vless, 1, true),
            (&vmess, vmess::MAX_END, false),
            (&vmess, vmess::MAX_END + 1, true),
        ] {
            let Transport::WebSocket(settings) = &server.transport else {
                panic!("not a WebSocket");
            };
            let Ok(Plan::Layer { new, .. }) = plan(settings, server) else {
                panic!("not a layer");
            };
            let mut layer = new();
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            let env = &mut Env {
                now: Instant::now(),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            layer.advance(env, &mut app, &mut wire).unwrap();
            let request = wire.up.pop().unwrap();
            wire.down.push_slice(welcome(&request).as_bytes());
            wire.down.push_slice(b"\x88\x02\x03\xe8");
            app.up.push_slice(&vec![7; size]);
            app.up.finish();
            layer.advance(env, &mut app, &mut wire).unwrap();
            assert!(app.down.is_finished() && layer.is_closed());
            assert_eq!(layer.has_lost(), is_loss, "{size}");
        }
    }

    /// What waits here when the server closes is lost.
    #[test]
    fn a_close_before_the_upload_has_left_is_an_error() {
        for (size, last_words, has_ended, is_loss) in [
            (0, 0, false, false),
            (0, 0, true, false),
            (1, 0, false, true),
            (1, 0, true, true),
            (1, vmess::MAX_END, false, true),
            (vmess::MAX_END, vmess::MAX_END, true, false),
            (vmess::MAX_END + 1, vmess::MAX_END, true, true),
        ] {
            let mut layer = layer(0);
            layer.last_words = last_words;
            layer.state = State::Open;
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            app.up.push_slice(&vec![7; size]);
            if has_ended {
                app.up.finish();
            }
            wire.down.push_slice(b"\x82\x05hello\x88\x02\x03\xe8");
            step(&mut layer, &mut app, &mut wire).unwrap();
            assert_eq!(
                layer.has_lost(),
                is_loss,
                "{size}, {last_words}, ended: {has_ended}"
            );
            assert_eq!(app.down.take(5).unwrap(), &b"hello"[..]);
            assert!(app.down.is_finished() && layer.is_closed());
        }
    }

    /// Nothing may follow a `Close` (RFC 6455, 5.5.1), so what the application writes after the server's
    /// is lost, and it has to hear of that, a goodbye of TLS included. The answer is whole all the same. If
    /// it writes nothing more, there is nothing to hear, whatever a protocol in between says at the end.
    #[tokio::test]
    async fn what_is_written_after_a_close_is_an_error() {
        const PATIENCE: Duration = Duration::from_secs(5);
        let mut wrong = Vec::new();
        for (size, has_words) in [0, 19, 40, 1_000, 100_000]
            .into_iter()
            .flat_map(|size| [(size, false), (size, true)])
        {
            let (wire, mut server) = tokio::io::duplex(64 * 1024);
            let serving = async move {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(server.read_u8().await.unwrap());
                }
                let request = String::from_utf8(request).unwrap();
                let key = request
                    .lines()
                    .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "));
                let head = format!(
                    "HTTP/1.1 101 Sure\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                    accept(key.unwrap())
                );
                server.write_all(head.as_bytes()).await.unwrap();
                let frames = b"\x82\x05hello\x88\x02\x03\xe8";
                server.write_all(frames).await.unwrap();
                // Whatever still comes is read, so nothing breaks on the way.
                let mut rest = Vec::new();
                let _ = server.read_to_end(&mut rest).await;
                std::future::pending::<()>().await;
            };
            let application = async {
                let stream = LayerStream::new(Box::new(layer(0)), wire);
                let mut stream = LayerStream::new(Box::new(LastWords(has_words)), stream);
                let mut got = Vec::new();
                let reading = tokio::time::timeout(PATIENCE, stream.read_to_end(&mut got));
                reading.await.expect("an end").unwrap();
                assert_eq!(got, b"hello");
                let data = vec![7; size];
                let wrote = tokio::time::timeout(PATIENCE, stream.write_all(&data)).await;
                let ended = tokio::time::timeout(PATIENCE, stream.shutdown()).await;
                (wrote, ended)
            };
            let (wrote, ended) = tokio::select! {
                () = serving => unreachable!(),
                result = application => result,
            };
            let line = format!(
                "{size} bytes after a close, last words: {has_words}: written {wrote:?}, the end {ended:?}"
            );
            println!("{line}");
            // To wait for ever is no way to tell of it.
            let hangs = wrote.is_err() || ended.is_err();
            let is_told = matches!(wrote, Ok(Err(_)));
            if hangs || is_told != (size > 0) || (size == 0 && !matches!(ended, Ok(Ok(())))) {
                wrong.push(line);
            }
        }
        assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    }

    /// A reset right behind the frames hides none of them, and after a close the end is an
    /// ordinary one.
    #[tokio::test]
    async fn frames_before_a_reset_are_all_read() {
        for (size, is_closed) in [12, 1_000_000]
            .into_iter()
            .flat_map(|size| [(size, false), (size, true)])
        {
            let answer: Vec<u8> = (0..=250).cycle().take(size).collect();
            let mut frames = Vec::new();
            for part in answer.chunks(5_000) {
                frames.extend([0x82, 126]);
                frames.extend(u16::try_from(part.len()).unwrap().to_be_bytes());
                frames.extend_from_slice(part);
            }
            if is_closed {
                frames.extend([0x88, 2, 0x03, 0xe8]);
            }
            let torn = Torn {
                request: Vec::new(),
                frames,
                said: None,
            };
            let mut stream = LayerStream::new(Box::new(layer(0)), torn);
            let mut got = Vec::new();
            let end = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut got));
            let end = end.await.expect("an end");
            assert_eq!((got.len(), end.is_ok()), (size, is_closed), "{end:?}");
            assert!(got == answer, "{size}: other bytes");
        }
    }

    #[test]
    fn frames_there_and_back() {
        let mut layer = layer(0);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        step(&mut layer, &mut app, &mut wire).unwrap();
        assert!(!layer.is_open());
        wire.up.pop();
        let mut frames =
            b"\x82\x03one\x89\x02hi\x02\x7e\x00\x03two\x80\x00\x88\x02\x03\xe8".to_vec();
        frames.extend_from_slice(b"after the end");
        wire.down.push_slice(&answer(&frames));
        app.up.push_slice(b"x");
        step(&mut layer, &mut app, &mut wire).unwrap();
        assert_eq!(app.down.take(6).as_deref(), Some(&b"onetwo"[..]));
        assert!(layer.is_open() && app.down.is_finished());
        let pong = wire.up.pop().unwrap();
        let unmasked: Vec<u8> = pong[6..]
            .iter()
            .zip(&pong[2..6])
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!((&pong[..2], &unmasked[..]), (&[0x8a, 0x82][..], &b"hi"[..]));
        assert_eq!(wire.up.pop().unwrap()[0], 0x88);
        assert!(wire.up.is_finished());
    }

    #[test]
    fn refusals_have_reasons() {
        for (answer, reason) in [
            (
                &b"HTTP/1.1 404 Not Found\r\n\r\n"[..],
                Reason::HttpStatus(404),
            ),
            (b"HTTP/1.1 101 Sure\r\n\r\n", Reason::Protocol),
        ] {
            let mut layer = layer(0);
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            step(&mut layer, &mut app, &mut wire).unwrap();
            wire.down.push_slice(answer);
            let error = step(&mut layer, &mut app, &mut wire).unwrap_err();
            assert_eq!((error.stage, error.reason), (Stage::Transport, reason));
        }
    }

    const AGREED: &str = "Sec-WebSocket-Extensions: permessage-deflate\r\n";

    /// A server's frame: `first` is its first byte.
    fn served(first: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![first, 127];
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// The mask taken off, and the header.
    fn payload(frame: &[u8]) -> Vec<u8> {
        let head = if frame[1] & 0x7f == 126 { 4 } else { 2 };
        let (mask, body) = frame[head..].split_at(4);
        let body = body.iter().zip(mask.iter().cycle());
        body.map(|(byte, key)| byte ^ key).collect()
    }

    /// The order of Chrome 159.0.8154.112 on Linux, seen with a local listener.
    #[test]
    fn the_request_offers_compression() {
        let mut layer = layer(5);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        app.up.push_slice(b"first");
        step(&mut layer, &mut app, &mut wire).unwrap();
        let request = String::from_utf8(wire.up.pop().unwrap().to_vec()).unwrap();
        let names: Vec<_> = request
            .lines()
            .filter_map(|line| line.split_once(':'))
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names,
            [
                "Host",
                "Connection",
                "Pragma",
                "Cache-Control",
                "User-Agent",
                "Upgrade",
                "Origin",
                "Sec-WebSocket-Version",
                "Accept-Encoding",
                "Accept-Language",
                "Sec-WebSocket-Key",
                "Sec-WebSocket-Extensions",
                "Sec-WebSocket-Protocol"
            ]
        );
        assert!(request.contains(
            "\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
        ));
    }

    #[test]
    fn compressed_messages_there_and_back() {
        let text = b"what passes here is mostly encrypted, ".repeat(3_000);
        let mut deflater = Deflater::new();
        let (first, second) = (deflater.message(&text), deflater.message(b"the end"));
        let (left, right) = first.split_at(100);
        let mut frames = served(0x42, left);
        frames.extend_from_slice(b"\x89\x02hi");
        frames.extend(served(0x00, right));
        frames.extend(served(0x80, b""));
        // The server need not compress everything.
        frames.extend_from_slice(b"\x82\x05plain");
        frames.extend(served(0xc2, &second));

        let mut layer = layer(0);
        // Little room for the application, so every message waits half way.
        let (mut app, mut wire) = (Duplex::new(5_000), Duplex::default());
        step(&mut layer, &mut app, &mut wire).unwrap();
        wire.up.pop();
        wire.down.push_slice(&answer_with(AGREED, &frames));
        app.up.push_slice(&text[..3_000]);
        let mut got = Vec::new();
        loop {
            step(&mut layer, &mut app, &mut wire).unwrap();
            assert!(app.down.len() <= 5_000);
            let Some(part) = app.down.pop() else {
                break;
            };
            got.extend_from_slice(&part);
        }
        assert!(got == [&text[..], b"plainthe end"].concat());

        let sent: Vec<_> = std::iter::from_fn(|| wire.up.pop()).collect();
        let pong = sent.iter().find(|frame| frame[0] == 0x8a).unwrap();
        assert_eq!(payload(pong), b"hi");
        let data = sent.iter().find(|frame| frame[0] == 0xc2).unwrap();
        // As much as Chrome makes of bytes that cannot be compressed.
        assert_eq!(data.len(), 3_006 + 8);
        let mut inflater = Inflater::new();
        inflater.feed(BytesMut::from(&payload(data)[..]));
        assert_eq!(inflater.pull(9_000).unwrap(), Some(&text[..3_000]));
        assert!(inflater.pull(9_000).unwrap().is_none());
    }

    #[test]
    fn a_full_frame_is_one_record() {
        let mut layer = layer(0);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        layer.state = State::Open;
        layer.inflater = Some(Inflater::new());
        app.up.push_slice(&[1; MAX_PAYLOAD - STORED + 1]);
        step(&mut layer, &mut app, &mut wire).unwrap();
        assert_eq!(wire.up.pop().unwrap().len(), 16_384);
        assert_eq!(wire.up.pop().unwrap().len(), 1 + 6 + 6);
    }

    #[test]
    fn only_what_was_offered_may_be_agreed() {
        for (extensions, is_good) in [
            ("permessage-deflate", true),
            (
                "Permessage-Deflate; server_no_context_takeover ;client_no_context_takeover; \
                 server_max_window_bits=10; client_max_window_bits=\"15\"",
                true,
            ),
            ("permessage-deflate; client_max_window_bits", false),
            ("permessage-deflate; server_max_window_bits=7", false),
            ("permessage-deflate; server_max_window_bits=16", false),
            ("permessage-deflate; server_no_context_takeover=1", false),
            (
                "permessage-deflate; server_no_context_takeover; server_no_context_takeover",
                false,
            ),
            ("permessage-deflate; more", false),
            ("permessage-deflate, permessage-deflate", false),
            (
                "permessage-deflate\r\nSec-WebSocket-Extensions: permessage-deflate",
                false,
            ),
            ("x-webkit-deflate-frame", false),
        ] {
            let mut layer = layer(0);
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            step(&mut layer, &mut app, &mut wire).unwrap();
            let line = format!("Sec-WebSocket-Extensions: {extensions}\r\n");
            wire.down.push_slice(&answer_with(&line, b""));
            let result = step(&mut layer, &mut app, &mut wire);
            assert_eq!(result.is_ok(), is_good, "{extensions}");
            assert_eq!(layer.inflater.is_some(), is_good, "{extensions}");
        }
    }

    /// One connection that gets this answer and then its end: whether it offered compression.
    fn connect(plainly: &OtherWay, answer: &[u8]) -> (bool, Result<(), DialError>) {
        let mut layer = layer(0);
        layer.plainly = plainly.clone();
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        step(&mut layer, &mut app, &mut wire).unwrap();
        let request = String::from_utf8(wire.up.pop().unwrap().to_vec()).unwrap();
        wire.down.push_slice(answer);
        wire.down.finish();
        let result = step(&mut layer, &mut app, &mut wire);
        (request.contains("permessage-deflate"), result)
    }

    #[test]
    fn a_server_that_cannot_compress_is_not_asked_again() {
        let bad = served(0xc2, &[0xff; 9]);
        for answer in [
            b"HTTP/1.1 400 a\r\n\r\n".to_vec(),
            b"HTTP/1.1 426 a\r\n\r\n".to_vec(),
            // It hangs up instead of answering, or on the first frame.
            Vec::new(),
            answer_with(AGREED, b""),
            answer_with(AGREED, b"\x88\x02\x03\xea"),
            // It agrees to nonsense, sends nonsense, or compresses without a word.
            answer_with("Sec-WebSocket-Extensions: foo\r\n", b""),
            answer_with(AGREED, &bad),
            answer_with("", &bad),
        ] {
            let plainly = OtherWay::default();
            assert!(connect(&plainly, &answer).0);
            let good = answer_with("", b"\x82\x02ok");
            for _ in 0..2 {
                let (is_offered, result) = connect(&plainly, &good);
                assert!(!is_offered && result.is_ok());
            }
            // Without the offer it fails as well: so that was not it.
            assert!(!connect(&plainly, b"HTTP/1.1 400 a\r\n\r\n").0);
            assert!(connect(&plainly, &good).0);
        }
    }

    #[test]
    fn other_failures_do_not_end_the_offer() {
        for answer in [
            b"HTTP/1.1 404 a\r\n\r\n".to_vec(),
            answer_with("", b""),
            answer_with(AGREED, b"\x82\x02ok"),
            answer_with(AGREED, b"\x82\x02ok\x82\x05cut"),
        ] {
            let plainly = OtherWay::default();
            assert!(connect(&plainly, &answer).0);
            assert!(connect(&plainly, &answer).0);
        }
    }

    #[test]
    fn whatever_comes_compressed_ends() {
        let mut deflater = Deflater::new();
        let text: Vec<u8> = (0..300_u32).flat_map(|n| (n * n).to_le_bytes()).collect();
        let mut frames = served(0xc2, &deflater.message(&text));
        let second = deflater.message(&text[..700]);
        let (left, right) = second.split_at(second.len() / 2);
        frames.extend(served(0x42, left));
        frames.extend_from_slice(b"\x89\x01!");
        frames.extend(served(0x80, right));
        let open = || {
            let mut layer = layer(0);
            layer.state = State::Open;
            layer.inflater = Some(Inflater::new());
            layer
        };
        for seed in 0..5_000 {
            play(seed, &mut open(), b"x", &frames);
        }
    }

    #[test]
    fn whatever_comes_ends() {
        let frames = b"\x82\x7e\x00\x90".iter().copied();
        let frames: Vec<u8> = frames
            .chain([7; 0x90])
            .chain(*b"\x89\x01!\x82\x02ok")
            .collect();
        // `play` feeds the layer another random stream than `answer` knows, so begin open.
        let open = || {
            let mut layer = layer(0);
            layer.state = State::Open;
            layer
        };
        assert_eq!(play(0, &mut open(), b"x", &frames), End::Finished(0x92));
        for seed in 1..5_000 {
            play(seed, &mut open(), b"x", &frames);
            play(
                seed,
                &mut layer(0),
                b"x",
                b"HTTP/1.1 101 Sure\r\nA: b\r\n\r\n",
            );
        }
    }
}
