//! The client as [`zray_quic_tokio`] runs it, and the mask as `zray_quic` wants it.

use bytes::BytesMut;
use zray_hysteria1::client::{CLOSE_CODE, Client, Credentials};
use zray_hysteria1::xplus::Xplus;
use zray_hysteria2::brutal::Rate;
use zray_machine::{Env, PacketDuplex, SessionId, StreamId, Streams};
use zray_outbound::{DialError, Reason, Stage, Target};
use zray_quic::{PacketMask, Quic};
use zray_quic_tokio::{Accepted, Protocol};

pub(crate) struct Hysteria {
    client: Client<zray_quic::StreamId>,
    /// What we may send at, once the server says what it takes.
    rate: Rate,
    has_agreed: bool,
}

impl Hysteria {
    pub(crate) fn new(credentials: Credentials, rate: Rate) -> Self {
        Self {
            client: Client::new(credentials),
            rate,
            has_agreed: false,
        }
    }
}

impl Protocol for Hysteria {
    fn open_tcp(&mut self, streams: &mut Streams, target: Target) -> StreamId {
        self.client.open_tcp(streams, &target)
    }

    fn unsent(&self, stream: StreamId) -> usize {
        self.client.unsent(stream)
    }

    /// The server says whether it reached the target. What it threw away it does not tell.
    fn doubts_end(&self, stream: StreamId) -> bool {
        self.client.doubts_end(stream)
    }

    fn open_udp(&mut self) -> SessionId {
        self.client.open_udp()
    }

    fn udp(&mut self, session: SessionId) -> Option<&mut PacketDuplex> {
        self.client.udp(session)
    }

    fn udp_end(&self, session: SessionId) -> Option<DialError> {
        self.client.udp_end(session)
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
        self.client.advance(env.now, quic, streams)?;
        if !self.has_agreed && self.client.accepted().is_some() {
            self.rate.agree(self.client.send_rate());
            self.has_agreed = true;
        }
        Ok(())
    }

    /// Whether it has UDP turned off a server says only when asked for a session.
    fn accepted(&self) -> Option<Accepted> {
        let udp = self.client.relays_udp();
        self.client.accepted().map(|_| Accepted { udp })
    }

    fn explain(&self, error: DialError) -> DialError {
        // Servers say no and close the connection at once: the close overtakes the words.
        if error.reason != Reason::Closed || !self.client.is_being_judged() {
            return error;
        }
        let detail = format!("{}; instead of an answer to auth: wrong?", error.detail);
        DialError::new(Stage::Proxy, Reason::Auth, detail)
    }

    fn close_code(&self) -> u32 {
        CLOSE_CODE
    }
}

pub(crate) struct Mask(pub Xplus);

impl PacketMask for Mask {
    fn wrap(&mut self, env: &mut Env<'_>, packet: &[u8], out: &mut Vec<BytesMut>) {
        out.push(self.0.wrap(env.bytes(), packet));
    }

    fn unwrap(&mut self, _env: &mut Env<'_>, datagram: BytesMut) -> Option<BytesMut> {
        self.0.unwrap(datagram)
    }
}

#[cfg(test)]
mod tests {
    use zray_hysteria1::message::Rates;

    use super::*;

    #[test]
    fn a_close_before_the_hello_is_not_about_auth() {
        let rates = Rates {
            send: 1,
            receive: 1,
        };
        let auth = "secret".to_owned();
        let hysteria = Hysteria::new(Credentials { auth, rates }, Rate::default());
        let closed = DialError::new(Stage::Security, Reason::Closed, "closed");
        assert_eq!(hysteria.explain(closed.clone()), closed);
    }
}
