//! HTTPUpgrade: a WebSocket-like upgrade without WebSocket frames.
//!
//! Servers disagree about the request. Some take one with `Sec-WebSocket-Key` for a real WebSocket
//! and speak frames; some web servers in front refuse `Upgrade: websocket` without the key. So the
//! first request has no key, a refusal is followed by one with it, and the server's next connections
//! have the key too, for a while.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zray_machine::{DialError, Duplex, Env, Layer, Reason};

use super::h1::{self, Preamble};
use super::{Plan, browser};
use crate::client::security::Alpn;
use crate::client::settings::StreamServer;

/// Statuses that find fault with the request itself (Bad Request, Upgrade Required), not with
/// the path or the user.
const BAD_REQUEST: &[u16] = &[400, 426];

/// The refusal that brought the key may have been an accident, and a server that speaks frames to
/// a request with a key shows no error here. So the key is not kept for ever.
const KEY_KEPT: Duration = Duration::from_secs(10 * 60);

/// Until when new connections to the server send the key.
type KeyUntil = Arc<Mutex<Option<Instant>>>;

pub(super) fn plan(host: &str, path: &str, server: &StreamServer) -> Result<Plan, DialError> {
    h1::check("host", host)?;
    h1::check("path", path)?;
    let scheme = browser::scheme(server);
    let (host, path) = (host.to_owned(), path.to_owned());
    let key_until = KeyUntil::default();
    Ok(Plan::Layer {
        alpn: Alpn::Only(&["http/1.1"]),
        repeat_on: BAD_REQUEST,
        new: Box::new(move || {
            let (host, path) = (host.clone(), path.clone());
            Box::new(Upgrade {
                request: Box::new(move |key| h1::upgrade(scheme, &host, &path, key, "")),
                key_until: key_until.clone(),
                has_key: false,
                preamble: None,
            })
        }),
    })
}

struct Upgrade {
    /// The request with this key, or without one if it is empty.
    request: Box<dyn Fn(&str) -> String + Send>,
    key_until: KeyUntil,
    /// Decided with the request.
    has_key: bool,
    preamble: Option<Preamble>,
}

fn locked(until: &Mutex<Option<Instant>>) -> MutexGuard<'_, Option<Instant>> {
    until.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Layer for Upgrade {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        if self.preamble.is_none() {
            self.has_key = locked(&self.key_until).is_some_and(|until| env.now < until);
        }
        let preamble = self.preamble.get_or_insert_with(|| {
            let key = if self.has_key {
                STANDARD.encode(env.bytes::<16>())
            } else {
                String::new()
            };
            Preamble::new((self.request)(&key), 101, true)
        });
        let result = preamble.advance(env, app, wire);
        if let Err(error) = &result {
            if self.has_key {
                // It did not help: forgotten at once, whatever the failure.
                *locked(&self.key_until) = None;
            } else if let Reason::HttpStatus(status) = error.reason
                && BAD_REQUEST.contains(&status)
            {
                *locked(&self.key_until) = Some(env.now + KEY_KEPT);
            }
        }
        result
    }

    fn is_open(&self) -> bool {
        self.preamble.as_ref().is_some_and(Layer::is_open)
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::SeededRandom;

    use super::*;
    use crate::client::ServerSettings;
    use crate::link::Link;

    /// One connection at `now` that gets this answer: whether its request had a key, and the end.
    fn connect(plan: &Plan, now: Instant, answer: &str) -> (bool, Result<(), DialError>) {
        let Plan::Layer { new, .. } = plan else {
            panic!("a layer");
        };
        let mut layer = new();
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let mut random = SeededRandom(1);
        let env = &mut Env {
            now,
            unix_time: Duration::ZERO,
            random: &mut random,
        };
        layer.advance(env, &mut app, &mut wire).unwrap();
        let request = wire.up.pop().unwrap();
        let has_key = String::from_utf8_lossy(&request).contains("\r\nSec-WebSocket-Key: ");
        wire.down.push_slice(answer.as_bytes());
        let result = layer.advance(env, &mut app, &mut wire);
        assert_eq!(layer.is_open(), result.is_ok());
        (has_key, result)
    }

    #[test]
    fn a_key_that_brings_frames_is_forgotten_in_time() {
        let link = Link::parse(
            "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@127.0.0.1:1?type=httpupgrade&path=/u",
        )
        .unwrap();
        let ServerSettings::Stream(server) = link.settings else {
            panic!("a stream server");
        };
        let plan = plan("a.example", "/u", &server).unwrap();
        let start = Instant::now();
        // An accident; then the server takes the key for a real WebSocket, and no error shows here.
        let frames = "HTTP/1.1 101 a\r\n\r\n\u{2}\u{2}no";
        let refused = "HTTP/1.1 400 a\r\n\r\n";
        let (has_key, result) = connect(&plan, start, refused);
        assert!(!has_key && result.is_err());
        let last = start + KEY_KEPT - Duration::from_secs(1);
        for now in [start, last] {
            let (has_key, result) = connect(&plan, now, frames);
            assert!(has_key && result.is_ok());
        }
        // Using it did not prolong it.
        let later = start + KEY_KEPT;
        let (has_key, result) = connect(&plan, later, "HTTP/1.1 101 a\r\n\r\n");
        assert!(!has_key && result.is_ok());
        // A server that does want the key says so again.
        assert!(!connect(&plan, later, refused).0);
        assert!(connect(&plan, later, frames).0);
    }
}
