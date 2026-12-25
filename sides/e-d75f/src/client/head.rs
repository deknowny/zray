//! A protocol's request header waiting for company.
//!
//! VLESS, Trojan, VMess and Shadowsocks put their request in the same write as the
//! application's first bytes, so no record or packet has the header's telltale length. If the
//! application stays silent (it waits for the server to speak first), the header goes alone.

use std::time::{Duration, Instant};

use bytes::BytesMut;
use zray_machine::{Env, Pipe};

/// How long a header waits for the first payload: long enough for a client that speaks first,
/// short enough where the server does (SMTP, SSH).
pub const HEAD_DELAY: Duration = Duration::from_millis(100);

/// Payload that may join the header in one write.
const MAX_FIRST_PAYLOAD: usize = 8 * 1024;

/// The header, until it is sent.
#[derive(Debug)]
pub struct Head {
    bytes: Option<Vec<u8>>,
    deadline: Option<Instant>,
}

impl Head {
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Some(bytes),
            deadline: None,
        }
    }

    /// The header went out.
    #[must_use]
    pub const fn is_sent(&self) -> bool {
        self.bytes.is_none()
    }

    /// When the header stops waiting.
    #[must_use]
    pub const fn wake_at(&self) -> Option<Instant> {
        self.deadline
    }

    /// Sends the header if it is time: with the first payload, at the application's end, or
    /// after [`HEAD_DELAY`]. `true` once it is out: the rest of `from` may follow.
    pub fn send(&mut self, env: &Env<'_>, from: &mut Pipe, to: &mut Pipe) -> bool {
        let Some(bytes) = &mut self.bytes else {
            return true;
        };
        let deadline = *self.deadline.get_or_insert(env.now + HEAD_DELAY);
        if let Some(payload) = from.pop_up_to(MAX_FIRST_PAYLOAD) {
            bytes.extend_from_slice(&payload);
        } else if !from.is_ended() && env.now < deadline {
            return false;
        }
        to.push(BytesMut::from(&bytes[..]));
        self.bytes = None;
        self.deadline = None;
        true
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::SeededRandom;

    use super::*;

    #[test]
    fn the_header_waits_for_the_first_payload_but_not_forever() {
        let start = Instant::now();
        let at = |after, from: &mut Pipe, to: &mut Pipe, head: &mut Head| {
            let env = Env {
                now: start + after,
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            head.send(&env, from, to)
        };

        let (mut from, mut to) = (Pipe::default(), Pipe::default());
        let mut head = Head::new(b"head".to_vec());
        assert!(!at(Duration::ZERO, &mut from, &mut to, &mut head));
        assert_eq!(head.wake_at(), Some(start + HEAD_DELAY));
        from.push_slice(b"payload");
        assert!(at(Duration::ZERO, &mut from, &mut to, &mut head));
        assert_eq!(to.pop().as_deref(), Some(&b"headpayload"[..]));

        let mut head = Head::new(b"head".to_vec());
        assert!(!at(Duration::ZERO, &mut from, &mut to, &mut head));
        assert!(at(HEAD_DELAY, &mut from, &mut to, &mut head));
        assert_eq!(to.pop().as_deref(), Some(&b"head"[..]));
        assert_eq!(head.wake_at(), None);
    }
}
