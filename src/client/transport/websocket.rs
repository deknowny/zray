//! WebSocket (`ws`, RFC 6455).
//!
//! There is no half-close in WebSocket: `Close` ends both directions, and a CDN on the way
//! treats a half-closed connection as a closed one. So the application's end is not passed on,
//! or the rest of the answer would be lost with it.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::{BufMut, BytesMut};
use zray_machine::{DialError, Duplex, Env, Layer, Reason, Stage};

use super::{Plan, browser, h1};
use crate::client::security::Alpn;
use crate::client::settings::{StreamServer, WebSocketSettings};

/// A frame of ours with its header fills one TLS record.
const MAX_PAYLOAD: usize = 16_384 - 14;
/// More does not fit into the headers servers accept.
const MAX_EARLY_DATA: usize = 8192;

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
    Ok(Plan::Layer {
        alpn: Alpn::Only(&["http/1.1"]),
        repeat_on: &[],
        new: Box::new(move || Box::new(WebSocket::new(scheme, settings.clone()))),
    })
}

struct WebSocket {
    scheme: &'static str,
    settings: WebSocketSettings,
    state: State,
    incoming: Incoming,
    is_closed: bool,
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
    Data { left: u64 },
}

impl WebSocket {
    const fn new(scheme: &'static str, settings: WebSocketSettings) -> Self {
        Self {
            scheme,
            settings,
            state: State::New,
            incoming: Incoming::Header,
            is_closed: false,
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
        let request = h1::upgrade(self.scheme, host, path, &key, &early);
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
            if let Incoming::Data { left } = &mut self.incoming {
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
            if first & 0x70 != 0 || second & 0x80 != 0 {
                return Err(protocol("a frame with flags nobody agreed on"));
            }
            let (kind, is_final) = (first & 0x0f, first & 0x80 != 0);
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
            if matches!(kind, opcode::CONTINUATION | opcode::TEXT | opcode::BINARY) {
                wire.down.skip(head);
                self.incoming = Incoming::Data { left: length };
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
                    wire.up.push(frame(env, opcode::PONG, &control[head..]));
                }
                opcode::PING | opcode::PONG => {}
                opcode::CLOSE => {
                    wire.up.push(frame(env, opcode::CLOSE, &control[head..]));
                    wire.up.finish();
                    app.down.finish();
                    self.is_closed = true;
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
}

impl Layer for WebSocket {
    fn advance(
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
            self.state = State::Open;
        }
        if self.state != State::Open {
            return Ok(());
        }
        if !self.is_closed && !app.down.is_ended() {
            self.read(env, app, wire)?;
        }
        if self.is_closed || app.down.is_ended() {
            app.up.skip(app.up.len());
            wire.down.skip(wire.down.len());
            wire.up.finish();
            return Ok(());
        }
        while wire.up.room() > 0 {
            let Some(data) = app.up.pop_up_to(MAX_PAYLOAD) else {
                break;
            };
            wire.up.push(frame(env, opcode::BINARY, &data));
        }
        Ok(())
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

/// One whole frame, masked as a client's must be.
fn frame(env: &mut Env<'_>, kind: u8, payload: &[u8]) -> BytesMut {
    let mask: [u8; 4] = env.bytes();
    let mut out = BytesMut::with_capacity(payload.len() + 14);
    out.put_u8(0x80 | kind);
    match payload.len() {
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
    out.put_slice(payload);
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
    use std::time::{Duration, Instant};

    use zray_machine::SeededRandom;
    use zray_simnet::hostile::{End, play};

    use super::*;

    fn layer(early_data: usize) -> WebSocket {
        let settings = WebSocketSettings {
            host: "h.test".to_owned(),
            path: "/p".to_owned(),
            early_data,
        };
        WebSocket::new("https", settings)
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
        let key = STANDARD.encode(
            Env {
                now: Instant::now(),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            }
            .bytes::<16>(),
        );
        let mut out = format!(
            "HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            accept(&key)
        )
        .into_bytes();
        out.extend_from_slice(frames);
        out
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
