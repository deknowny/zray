//! HTTP/1.1 as far as the transports need it: one request in front of a connection's bytes and
//! one response in front of the answer (RFC 9112).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use zray_machine::{DialError, Duplex, Env, Layer, Pipe, Reason, Stage};

use super::browser;

/// A response's status and headers may take this much.
const MAX_HEAD: usize = 16 * 1024;

/// A response's status and headers; names in lower case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Head {
    pub status: u16,
    pub fields: Vec<(String, String)>,
}

impl Head {
    pub(super) fn value(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Takes the head of a response; `None` until all of it is there.
pub(super) fn take_head(from: &mut Pipe) -> Result<Option<Head>, DialError> {
    let there = from.len().min(MAX_HEAD);
    let bytes = from.peek(there).unwrap_or_default();
    // Whoever does not speak HTTP is found out by the first bytes, not by a timeout.
    let known = bytes.len().min(7);
    if bytes[..known] != b"HTTP/1."[..known] {
        return Err(malformed("the server does not speak HTTP/1.1"));
    }
    let Some(end) = bytes.windows(4).position(|four| four == b"\r\n\r\n") else {
        if there == MAX_HEAD {
            return Err(malformed("endless response headers"));
        }
        if from.is_ended() {
            return Err(DialError::new(
                Stage::Transport,
                Reason::Closed,
                "the server closed the connection instead of answering",
            ));
        }
        return Ok(None);
    };
    let head = parse(&String::from_utf8_lossy(&bytes[..end]))?;
    from.skip(end + 4);
    Ok(Some(head))
}

fn parse(text: &str) -> Result<Head, DialError> {
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .filter(|status| status.len() == 3)
        .and_then(|status| status.parse().ok())
        .ok_or_else(|| malformed("a response without a status"))?;
    let fields = lines
        .map(|line| {
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| malformed("a header without a colon"))?;
            Ok((name.to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect::<Result<_, DialError>>()?;
    Ok(Head { status, fields })
}

fn malformed(detail: &str) -> DialError {
    DialError::new(Stage::Transport, Reason::Protocol, detail)
}

/// The error for a status that is not the expected one.
pub(super) fn refused(status: u16) -> DialError {
    DialError::new(
        Stage::Transport,
        Reason::HttpStatus(status),
        "are the path, the host and the user right?",
    )
}

/// Statuses that find fault with the request itself (Bad Request, Upgrade Required), not with
/// the path or the user.
pub(super) const BAD_REQUEST: &[u16] = &[400, 426];

/// The refusal may have been an accident, or the other way may fail unseen. So it is not kept for ever.
pub(super) const KEPT: Duration = Duration::from_secs(10 * 60);

/// Whether new connections to a server ask in the other way for a while. Shared by all of them.
#[derive(Clone, Debug, Default)]
pub(super) struct OtherWay(Arc<Mutex<Option<Instant>>>);

impl OtherWay {
    fn locked(&self) -> MutexGuard<'_, Option<Instant>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn is_taken(&self, now: Instant) -> bool {
        self.locked().is_some_and(|until| now < until)
    }

    pub(super) fn take(&self, now: Instant) {
        *self.locked() = Some(now + KEPT);
    }

    pub(super) fn leave(&self) {
        *self.locked() = None;
    }
}

/// What Chrome offers with every WebSocket.
const COMPRESSION: &str =
    "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n";

/// The request a browser opens a WebSocket with, in Chrome's order. An empty `key`: not a real
/// WebSocket. `is_squeezed`: it offers compression.
pub(super) fn upgrade(
    scheme: &str,
    host: &str,
    path: &str,
    key: &str,
    is_squeezed: bool,
    early: &str,
) -> String {
    let agent = browser::user_agent();
    let version = if key.is_empty() {
        ""
    } else {
        "Sec-WebSocket-Version: 13\r\n"
    };
    let mut request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Connection: Upgrade\r\n\
         Pragma: no-cache\r\n\
         Cache-Control: no-cache\r\n\
         User-Agent: {agent}\r\n\
         Upgrade: websocket\r\n\
         Origin: {scheme}://{host}\r\n\
         {version}Accept-Encoding: gzip, deflate, br, zstd\r\n\
         Accept-Language: en-US,en;q=0.9\r\n"
    );
    if !key.is_empty() {
        request.push_str(&format!("Sec-WebSocket-Key: {key}\r\n"));
    }
    if is_squeezed {
        request.push_str(COMPRESSION);
    }
    if !early.is_empty() {
        request.push_str(&format!("Sec-WebSocket-Protocol: {early}\r\n"));
    }
    request.push_str("\r\n");
    request
}

/// Refuses what would break out of the request's lines.
pub(super) fn check(name: &str, text: &str) -> Result<(), DialError> {
    if text.bytes().any(|byte| byte <= b' ' || byte == 0x7f) {
        return Err(DialError::new(
            Stage::Transport,
            Reason::Unsupported,
            format!("spaces or control characters in the {name}"),
        ));
    }
    Ok(())
}

/// Bytes as they are, behind one request and one response.
#[derive(Debug)]
pub(super) struct Preamble {
    /// Until it is sent.
    request: Option<String>,
    status: u16,
    /// Nothing may follow the request before the response is there.
    is_patient: bool,
    is_answered: bool,
}

impl Preamble {
    pub(super) const fn new(request: String, status: u16, is_patient: bool) -> Self {
        Self {
            request: Some(request),
            status,
            is_patient,
            is_answered: false,
        }
    }
}

impl Layer for Preamble {
    fn advance(
        &mut self,
        _env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        let may_begin = self.is_patient || !app.up.is_empty() || app.up.is_ended();
        if may_begin && let Some(request) = self.request.take() {
            let mut first = BytesMut::from(request.as_bytes());
            if !self.is_patient
                && let Some(data) = app.up.pop()
            {
                first.extend_from_slice(&data);
            }
            wire.up.push(first);
        }
        if !self.is_answered
            && self.request.is_none()
            && let Some(head) = take_head(&mut wire.down)?
        {
            if head.status != self.status {
                return Err(refused(head.status));
            }
            self.is_answered = true;
        }
        if self.is_answered || (!self.is_patient && self.request.is_none()) {
            if self.is_patient {
                // HTTPUpgrade: Xray hangs up on a half-closed connection and drops what it had
                // to say. So the application's end is not passed on, as in WebSocket.
                while wire.up.room() > 0
                    && let Some(part) = app.up.pop_up_to(wire.up.room())
                {
                    wire.up.push(part);
                }
            } else {
                app.up.forward(&mut wire.up);
            }
        }
        if self.is_answered {
            wire.down.forward(&mut app.down);
        }
        Ok(())
    }

    fn is_open(&self) -> bool {
        self.is_answered || !self.is_patient
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::SeededRandom;
    use zray_simnet::hostile::{End, play};

    use super::*;

    fn step(layer: &mut Preamble, app: &mut Duplex, wire: &mut Duplex) -> Result<(), DialError> {
        let env = &mut Env {
            now: std::time::Instant::now(),
            unix_time: std::time::Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        layer.advance(env, app, wire)
    }

    #[test]
    fn bytes_follow_the_head() {
        for is_patient in [true, false] {
            let mut layer = Preamble::new("GET\r\n\r\n".to_owned(), 101, is_patient);
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            app.up.push_slice(b"first");
            step(&mut layer, &mut app, &mut wire).unwrap();
            let sent = wire.up.pop().unwrap();
            let expected: &[u8] = if is_patient {
                b"GET\r\n\r\n"
            } else {
                b"GET\r\n\r\nfirst"
            };
            assert_eq!((&sent[..], layer.is_open()), (expected, !is_patient));
            for part in [
                &b"HTTP/1.1 101 Sw"[..],
                b"itching\r\nA: b\r",
                b"\n\r\nanswer",
            ] {
                wire.down.push_slice(part);
                step(&mut layer, &mut app, &mut wire).unwrap();
            }
            assert_eq!(app.down.pop().as_deref(), Some(&b"answer"[..]));
            assert!(layer.is_open() && app.up.is_empty());
        }
    }

    /// A path is often the only secret of a link.
    #[test]
    fn a_broken_path_is_named_and_not_repeated() {
        for (name, text) in [("path", "/SECRET a"), ("host", "SECRET\r\nA: b")] {
            let error = check(name, text).unwrap_err();
            let shown = format!("{error} {error:?}");
            assert!(shown.contains(name) && !shown.contains("SECRET"), "{shown}");
        }
        assert!(check("path", "/a?b=%20").is_ok());
    }

    #[test]
    fn a_refusal_has_its_status() {
        let mut layer = Preamble::new("GET\r\n\r\n".to_owned(), 101, true);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        wire.down.push_slice(b"HTTP/1.1 404 Not Found\r\n\r\n");
        let error = step(&mut layer, &mut app, &mut wire).unwrap_err();
        assert_eq!(error.reason, Reason::HttpStatus(404));
        // TLS in place of HTTP.
        let mut pipe = Pipe::default();
        pipe.push_slice(&[0x15, 3, 1]);
        assert_eq!(take_head(&mut pipe).unwrap_err().reason, Reason::Protocol);
    }

    #[test]
    fn whatever_comes_ends() {
        let answer = b"HTTP/1.1 200 OK\r\nContent-Type: a\r\nB: c\r\n\r\nand the rest of it";
        let new = || Preamble::new("GET\r\n\r\n".to_owned(), 200, false);
        assert_eq!(play(0, &mut new(), b"x", answer), End::Finished(18));
        for seed in 1..3_000 {
            play(seed, &mut new(), b"x", answer);
        }
    }
}
