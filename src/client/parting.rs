//! The end of a connection whose server does not end it.
//!
//! WebSocket, HTTPUpgrade and XHTTP's `packet-up` cannot tell the server that our side is done,
//! and Xray before 26.7.28 leaves Shadowsocks 2022 open when told. The application, done and with
//! the whole answer in its hands, would wait for the end forever. So the end is made here, once
//! the answer has been silent long enough. A target that is only slow must not be cut: how long
//! is enough depends on what it has said, and the count begins when all of ours has arrived.
//!
//! Where the end travels both ways silence says nothing about it, and nothing is done.

use std::time::{Duration, Instant};

use zray_machine::{DialError, Duplex, Reason, Stage};

use super::settings::{Protocol, ShadowsocksMethod, StreamServer, Transport, XhttpMode};
use super::transport::xhttp;

/// Silence after an answer that went on after our end.
const AFTER_ANSWER: Duration = Duration::from_secs(7);

/// Silence when all that came was before our end. It may have been about something else
/// (`100 Continue`), and the target may still be working on what it was sent.
const AFTER_EARLIER_ANSWER: Duration = Duration::from_secs(30);

/// Silence after our end that nobody waits out, answer or not: a forgotten connection costs a
/// socket. It is a failure, not an end: nobody has seen the whole answer.
const FORGOTTEN: Duration = Duration::from_secs(300);

/// How often to look whether everything has arrived.
const LOOK: Duration = Duration::from_secs(1);

/// Whether the server learns of our end and answers it with its own.
pub fn is_end_answered(server: &StreamServer) -> bool {
    let is_2022 = matches!(&server.protocol, Protocol::Shadowsocks(settings) if matches!(
        settings.method,
        ShadowsocksMethod::Blake3Aes128Gcm2022
            | ShadowsocksMethod::Blake3Aes256Gcm2022
            | ShadowsocksMethod::Blake3Chacha20Poly1305_2022
    ));
    let is_carried = match &server.transport {
        Transport::WebSocket(_) | Transport::HttpUpgrade { .. } => false,
        Transport::Xhttp(settings) => xhttp::mode(settings.mode, &server.security)
            .is_ok_and(|mode| mode != XhttpMode::PacketUp),
        Transport::Raw
        | Transport::RawHttp { .. }
        | Transport::Grpc(_)
        | Transport::Http2 { .. } => true,
    };
    is_carried && !is_2022
}

/// Watches one connection.
#[derive(Debug, Default)]
pub struct Parting {
    /// After such a silence the answer counts as whole; `None`: nothing came.
    patience: Option<Duration>,
    /// Since when the server is silent and the application waits.
    silent_since: Option<Instant>,
    /// Since when, besides, everything we sent has arrived.
    arrived_since: Option<Instant>,
    looks_at: Option<Instant>,
    is_over: bool,
}

impl Parting {
    /// Called after the layers. `is_answer`: they have just given the application something;
    /// `has_arrived`: nothing of ours is still on its way, as far as anybody knows. Ends `app`
    /// when it is time.
    pub fn advance(
        &mut self,
        now: Instant,
        app: &mut Duplex,
        is_answer: bool,
        has_arrived: bool,
    ) -> Result<(), DialError> {
        if is_answer {
            self.patience = Some(if app.up.is_ended() {
                AFTER_ANSWER
            } else {
                AFTER_EARLIER_ANSWER
            });
        }
        // An application that reads slowly is not a silent server.
        let is_waiting = app.up.is_finished() && app.down.is_empty() && !app.down.is_ended();
        if is_answer || !is_waiting {
            self.silent_since = None;
            self.arrived_since = None;
        }
        self.looks_at = None;
        if !is_waiting {
            return Ok(());
        }
        let forgotten_at = *self.silent_since.get_or_insert(now) + FORGOTTEN;
        if now >= forgotten_at {
            return Err(DialError::new(
                Stage::Proxy,
                Reason::Timeout,
                "the server went silent after our end and did not end the connection",
            ));
        }
        let mut looks_at = forgotten_at;
        if let Some(patience) = self.patience {
            looks_at = if has_arrived {
                *self.arrived_since.get_or_insert(now) + patience
            } else {
                self.arrived_since = None;
                now + LOOK
            };
            if now >= looks_at {
                self.is_over = true;
                app.down.finish();
                return Ok(());
            }
        }
        self.looks_at = Some(looks_at.min(forgotten_at));
        Ok(())
    }

    /// The end was made: whatever else the server says is late.
    pub const fn is_over(&self) -> bool {
        self.is_over
    }

    pub const fn wake_at(&self) -> Option<Instant> {
        self.looks_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Bed {
        start: Instant,
        parting: Parting,
        app: Duplex,
        has_arrived: bool,
    }

    impl Bed {
        fn new() -> Self {
            Self {
                start: Instant::now(),
                parting: Parting::default(),
                app: Duplex::default(),
                has_arrived: true,
            }
        }

        /// Whether the application sees the end, and when to look again.
        fn at(&mut self, seconds: u64) -> Result<(bool, Option<u64>), Reason> {
            self.step(seconds, false)
        }

        /// The application reads the answer as soon as it comes.
        fn answer_at(&mut self, seconds: u64) {
            self.app.down.push_slice(b"answer");
            assert_eq!(self.step(seconds, true), Ok((false, None)));
            self.app.down.pop();
        }

        fn step(&mut self, seconds: u64, is_answer: bool) -> Result<(bool, Option<u64>), Reason> {
            let now = self.start + Duration::from_secs(seconds);
            self.parting
                .advance(now, &mut self.app, is_answer, self.has_arrived)
                .map_err(|error| error.reason)?;
            let wake = self.parting.wake_at().map(|at| (at - self.start).as_secs());
            assert_eq!(self.app.down.is_finished(), self.parting.is_over());
            Ok((self.app.down.is_finished(), wake))
        }
    }

    #[test]
    fn a_silent_server_is_left_after_its_answer() {
        let mut bed = Bed::new();
        bed.app.up.finish();
        assert_eq!(bed.at(0), Ok((false, Some(300))));
        bed.app.down.push_slice(b"answer");
        // Unread, however long.
        assert_eq!(bed.step(1, true), Ok((false, None)));
        assert_eq!(bed.at(1_000), Ok((false, None)));
        bed.app.down.pop();
        assert_eq!(bed.at(1_001), Ok((false, Some(1_008))));
        // It goes on: the silence starts anew.
        bed.answer_at(1_007);
        assert_eq!(bed.at(1_007), Ok((false, Some(1_014))));
        assert_eq!(bed.at(1_013), Ok((false, Some(1_014))));
        assert_eq!(bed.at(1_014), Ok((true, None)));
    }

    #[test]
    fn a_target_that_has_not_answered_the_end_gets_longer() {
        let mut bed = Bed::new();
        bed.answer_at(0);
        // The application is not done.
        assert_eq!(bed.at(1_000), Ok((false, None)));
        bed.app.up.finish();
        assert_eq!(bed.at(1_001), Ok((false, Some(1_031))));
        bed.answer_at(1_030);
        assert_eq!(bed.at(1_030), Ok((false, Some(1_037))));
        assert_eq!(bed.at(1_037), Ok((true, None)));
    }

    /// The upload takes longer than any patience, and the answer comes after it.
    #[test]
    fn a_slow_upload_is_not_cut() {
        let mut bed = Bed::new();
        bed.answer_at(0);
        bed.app.up.finish();
        bed.has_arrived = false;
        for second in 1..100 {
            assert_eq!(bed.at(second), Ok((false, Some(second + 1))));
        }
        bed.has_arrived = true;
        assert_eq!(bed.at(100), Ok((false, Some(130))));
        assert_eq!(bed.at(129), Ok((false, Some(130))));
        bed.answer_at(129);
        assert_eq!(bed.at(136), Ok((false, Some(143))));
        assert_eq!(bed.at(143), Ok((true, None)));
    }

    #[test]
    fn a_forgotten_connection_is_a_failure() {
        // Without an answer, and with an upload nobody confirms.
        for has_answer in [false, true] {
            let mut bed = Bed::new();
            if has_answer {
                bed.answer_at(0);
            }
            bed.has_arrived = false;
            assert_eq!(bed.at(1_000), Ok((false, None)));
            bed.app.up.finish();
            assert!(bed.at(1_000).is_ok());
            assert!(bed.at(1_299).is_ok_and(|(_, wake)| wake == Some(1_300)));
            assert_eq!(bed.at(1_300), Err(Reason::Timeout));
            assert!(!bed.app.down.is_ended());
        }
    }

    #[test]
    fn the_servers_own_end_stops_the_count() {
        let mut bed = Bed::new();
        bed.app.up.finish();
        assert_eq!(bed.at(0), Ok((false, Some(300))));
        bed.app.down.finish();
        let end = bed.start + Duration::from_secs(1_000);
        bed.parting.advance(end, &mut bed.app, false, true).unwrap();
        assert_eq!(bed.parting.wake_at(), None);
    }

    #[test]
    fn the_link_tells_where_ends_are_answered() {
        const VLESS: &str = "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@192.0.2.1:443\
                             ?encryption=none&security=tls&sni=front.test";
        for (link, expected) in [
            (VLESS.to_owned(), true),
            (format!("{VLESS}&type=grpc&serviceName=a"), true),
            (format!("{VLESS}&type=xhttp&mode=stream-one"), true),
            (format!("{VLESS}&type=xhttp"), false),
            (format!("{VLESS}&type=ws"), false),
            (format!("{VLESS}&type=httpupgrade"), false),
            (
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@192.0.2.1:8388".to_owned(),
                true,
            ),
            (
                "ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@192.0.2.1:8388"
                    .to_owned(),
                false,
            ),
        ] {
            let settings = crate::link::Link::parse(&link).unwrap().settings;
            let crate::client::ServerSettings::Stream(server) = settings else {
                panic!("not a stream server");
            };
            assert_eq!(is_end_answered(&server), expected, "{link}");
        }
    }
}
