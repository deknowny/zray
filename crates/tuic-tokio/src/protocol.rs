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
    use super::*;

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
