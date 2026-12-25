//! The client as [`zray_quic_tokio`] runs it.

use zray_hysteria2::brutal::Rate;
use zray_hysteria2::client::{CLOSE_CODE, Client};
use zray_machine::{Env, PacketDuplex, SessionId, StreamId, Streams};
use zray_outbound::{DialError, Target};
use zray_quic::Quic;
use zray_quic_tokio::{Accepted, Protocol};

pub(crate) struct Hysteria {
    client: Client<zray_quic::StreamId>,
    /// What we may send at, once the server says what it takes.
    rate: Rate,
    upload: Option<u64>,
    has_agreed: bool,
}

impl Hysteria {
    pub(crate) const fn new(
        client: Client<zray_quic::StreamId>,
        rate: Rate,
        upload: Option<u64>,
    ) -> Self {
        Self {
            client,
            rate,
            upload,
            has_agreed: false,
        }
    }
}

impl Protocol for Hysteria {
    fn open_tcp(&mut self, streams: &mut Streams, target: Target) -> StreamId {
        self.client.open_tcp(streams, target)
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

    fn close_udp(&mut self, session: SessionId) {
        self.client.close_udp(session);
    }

    fn advance(
        &mut self,
        env: &mut Env<'_>,
        quic: &mut Quic,
        streams: &mut Streams,
    ) -> Result<(), DialError> {
        self.client.advance(env, quic, streams)?;
        if !self.has_agreed
            && let Some(accepted) = self.client.accepted()
        {
            self.rate.agree(accepted.send_rate(self.upload));
            self.has_agreed = true;
        }
        Ok(())
    }

    fn accepted(&self) -> Option<Accepted> {
        let accepted = self.client.accepted()?;
        Some(Accepted { udp: accepted.udp })
    }

    fn close_code(&self) -> u32 {
        CLOSE_CODE
    }
}
