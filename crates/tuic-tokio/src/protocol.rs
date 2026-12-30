//! The client as [`zray_quic_tokio`] runs it.

use std::time::Instant;

use zray_machine::{Env, PacketDuplex, SessionId, StreamId, Streams};
use zray_outbound::{DialError, Reason, Stage, Target};
use zray_quic::Quic;
use zray_quic_tokio::{Accepted, Protocol};
use zray_tuic::client::{CLOSE_CODE, Client, UdpMode};

pub(crate) struct Tuic {
    client: Client<zray_quic::StreamId>,
    uuid: [u8; 16],
    password: String,
}

impl Tuic {
    pub(crate) fn new(uuid: [u8; 16], password: String, udp_mode: UdpMode) -> Self {
        Self {
            client: Client::new(uuid, udp_mode),
            uuid,
            password,
        }
    }
}

impl Protocol for Tuic {
    fn open_tcp(&mut self, streams: &mut Streams, target: Target) -> StreamId {
        self.client.open_tcp(streams, &target)
    }

    fn unsent(&self, stream: StreamId) -> usize {
        self.client.unsent(stream)
    }

    fn doubts_end(&self, stream: StreamId) -> bool {
        self.client.doubts_end(stream)
    }

    fn open_udp(&mut self) -> SessionId {
        self.client.open_udp()
    }

    fn udp(&mut self, session: SessionId) -> Option<&mut PacketDuplex> {
        self.client.udp(session)
    }

    fn close_udp(&mut self, session: SessionId) {
        self.client.close_udp(session);
    }

    fn advance(
        &mut self,
        env: &mut Env<'_>,
        quic: &mut Quic,
        streams: &mut Streams,
    ) -> Result<(), DialError> {
        if !self.client.is_logged_in() {
            let mut token = [0; 32];
            if !quic.export_keying_material(&mut token, &self.uuid, self.password.as_bytes()) {
                let detail = "TLS gave no keying material for the token";
                return Err(DialError::new(Stage::Proxy, Reason::Local, detail));
            }
            self.client.log_in(&token);
        }
        if quic.is_closed() {
            self.client.end();
        }
        let is_alive = !quic.is_silent();
        self.client.advance(env, quic, streams, is_alive);
        Ok(())
    }

    /// The server never says it.
    fn accepted(&self) -> Option<Accepted> {
        let udp = self.client.relays_udp();
        self.client.is_logged_in().then_some(Accepted { udp })
    }

    fn wake_at(&self) -> Option<Instant> {
        self.client.wake_at()
    }

    fn explain(&self, error: DialError) -> DialError {
        // All a server does about a client it does not know is to close the connection. Before
        // the token was sent, a closed connection says nothing about it.
        let is_refusal = error.reason == Reason::Closed
            && self.client.is_logged_in()
            && !self.client.has_answered();
        if !is_refusal {
            return error;
        }
        let detail = format!(
            "{}; the server had answered nothing: wrong UUID or password?",
            error.detail
        );
        DialError::new(Stage::Proxy, Reason::Auth, detail)
    }

    /// The official server, sing-box and shoes do, see `tests/tuic.rs`.
    fn answers_after_the_end(&self) -> bool {
        true
    }

    fn close_code(&self) -> u32 {
        CLOSE_CODE
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::BytesMut;
    use zray_machine::{Host, SeededRandom, StreamState};
    use zray_quic::Event;
    use zray_quic::testing::Server;

    use super::*;

    /// The client and a server that ends every stream without a word, on one machine.
    struct Bed {
        now: Instant,
        random: SeededRandom,
        quic: Quic,
        server: Server,
        tuic: Tuic,
        streams: Streams,
        is_connected: bool,
        why: Option<DialError>,
    }

    impl Bed {
        /// Everything that happens now, as `zray_quic_tokio` does it.
        fn settle(&mut self) {
            loop {
                let env = &mut Env {
                    now: self.now,
                    unix_time: Duration::ZERO,
                    random: &mut self.random,
                };
                self.quic.advance(env);
                while let Some(event) = self.quic.poll_event() {
                    match event {
                        Event::Connected => self.is_connected = true,
                        Event::Closed(error) => self.why = Some(error),
                        _ => {}
                    }
                }
                if self.is_connected {
                    self.tuic
                        .advance(env, &mut self.quic, &mut self.streams)
                        .unwrap();
                }
                while let Some(transmit) = self.quic.transmit(env) {
                    self.server.receive(self.now, transmit.datagram);
                }
                let back = self.server.run(self.now);
                if back.is_empty() {
                    return;
                }
                for datagram in back {
                    self.quic.receive(env, datagram);
                }
            }
        }
    }

    /// The end of the stream comes first, the end of the connection a little later.
    #[test]
    fn a_wrong_password_is_told_although_the_stream_ends_first() {
        for closes_after in [None, Some(0), Some(1), Some(10), Some(100)] {
            let (now, mut random) = (Instant::now(), SeededRandom(1));
            let quic = Server::client(&mut Env {
                now,
                unix_time: Duration::ZERO,
                random: &mut random,
            });
            let mut bed = Bed {
                now,
                random,
                quic,
                server: Server::answering(Vec::new(), 1000),
                tuic: Tuic::new([1; 16], "another".to_owned(), UdpMode::Datagrams),
                streams: Streams::default(),
                is_connected: false,
                why: None,
            };
            bed.settle();
            assert!(bed.is_connected && bed.tuic.accepted().is_some());
            let id = bed.tuic.open_tcp(
                &mut bed.streams,
                Target::new(Host::parse("chat.example"), 443),
            );
            let up = &mut bed.streams.get_mut(id).unwrap().pipes.up;
            up.push(BytesMut::zeroed(300));
            bed.settle();
            let is_told = |bed: &mut Bed| {
                let entry = bed.streams.get_mut(id).unwrap();
                entry.pipes.down.is_ended() || matches!(entry.state, StreamState::Failed(_))
            };
            assert!(!is_told(&mut bed), "{closes_after:?}: too early");
            // The end is here, only nobody has been told.
            let told_at = bed.tuic.wake_at().unwrap();
            assert_eq!(told_at, bed.now + Duration::from_millis(250));
            if let Some(millis) = closes_after {
                bed.now += Duration::from_millis(millis);
                bed.settle();
                bed.server.close(bed.now);
                bed.settle();
                assert!(!is_told(&mut bed), "{closes_after:?}");
                let why = bed.tuic.explain(bed.why.clone().unwrap());
                assert_eq!((why.stage, why.reason), (Stage::Proxy, Reason::Auth));
            }
            bed.now = told_at;
            bed.settle();
            // Whoever reads late hears the reason, too.
            assert_eq!(
                is_told(&mut bed),
                closes_after.is_none(),
                "{closes_after:?}"
            );
            assert_eq!(bed.why.is_none(), closes_after.is_none());
        }
    }

    #[test]
    fn only_a_server_that_has_the_token_can_refuse_it() {
        let mut tuic = Tuic::new([1; 16], "secret".to_owned(), UdpMode::Datagrams);
        let closed = DialError::new(Stage::Security, Reason::Closed, "closed");
        assert_eq!(tuic.explain(closed.clone()), closed);
        tuic.client.log_in(&[2; 32]);
        let lost = DialError::new(Stage::Transport, Reason::Timeout, "timed out");
        assert_eq!(tuic.explain(lost.clone()), lost);
        let refused = tuic.explain(DialError::new(Stage::Transport, Reason::Closed, "closed"));
        assert_eq!(
            (refused.stage, refused.reason),
            (Stage::Proxy, Reason::Auth)
        );
        assert!(!refused.detail.contains("secret"));
    }
}
