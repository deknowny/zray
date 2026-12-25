//! The client as [`zray_quic_tokio`] runs it, and the mask as `zray_quic` wants it.

use std::time::Instant;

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

    fn finish(&mut self, stream: StreamId, now: Instant) {
        self.client.finish(stream, now);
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

    fn wake_at(&self) -> Option<Instant> {
        self.client.wake_at()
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
    use std::collections::{BTreeMap, VecDeque};
    use std::time::Duration;

    use bytes::Bytes;
    use zray_hysteria1::message::Rates;
    use zray_machine::quic::{self, QuicStreams, Read, Stopped};
    use zray_outbound::Host;
    use zray_quic::{StreamId as Stream, VarInt};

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

    /// The streams of a server that lets the client in, reaches the target, takes nothing for it and ends
    /// without a word.
    #[derive(Default)]
    struct Line {
        opened: u32,
        answers: BTreeMap<Stream, VecDeque<Read>>,
    }

    impl Line {
        const TARGET: u32 = 2;

        fn answer(&mut self, stream: u32, answers: impl Into<VecDeque<Read>>) {
            let stream = VarInt::from_u32(stream).into();
            self.answers.insert(stream, answers.into());
        }
    }

    impl QuicStreams for Line {
        type Stream = Stream;

        fn open_bi(&mut self) -> Option<Stream> {
            self.opened += 1;
            Some(VarInt::from_u32(self.opened).into())
        }
        fn open_uni(&mut self) -> Option<Stream> {
            self.open_bi()
        }
        fn accept_uni(&mut self) -> Option<Stream> {
            None
        }
        fn read(&mut self, stream: Stream, _: usize) -> Read {
            let answers = self.answers.get_mut(&stream);
            answers
                .and_then(VecDeque::pop_front)
                .unwrap_or(Read::Blocked)
        }
        fn write(&mut self, stream: Stream, data: &[u8]) -> Result<usize, Stopped> {
            let is_stuck = stream == Stream::from(VarInt::from_u32(Self::TARGET));
            Ok(if is_stuck { 0 } else { data.len() })
        }
        fn finish(&mut self, _: Stream) {}
        fn reset(&mut self, _: Stream, _: u32) {}
        fn stop(&mut self, _: Stream, _: u32) {}
    }

    impl quic::Quic for Line {
        fn max_datagram_size(&mut self) -> Option<usize> {
            None
        }
        fn send_datagram(&mut self, _: Bytes) {}
        fn read_datagram(&mut self) -> Option<Bytes> {
            None
        }
    }

    /// The driver learns through this alone that the application has ended, and when to come back.
    #[test]
    fn the_driver_hears_when_an_upload_is_given_up() {
        let mut line = Line::default();
        // Yes, two rates and no words; then yes, no session and no words.
        let login = [&[1_u8][..], &[0; 18]].concat();
        let reached = [&[1_u8][..], &[0; 6]].concat();
        line.answer(1, [Read::Data(login.into())]);
        line.answer(Line::TARGET, [Read::Data(reached.into()), Read::End]);
        let rates = Rates {
            send: 1,
            receive: 1,
        };
        let auth = "secret".to_owned();
        let mut hysteria = Hysteria::new(Credentials { auth, rates }, Rate::default());
        let mut streams = Streams::default();
        let target = Target::new(Host::parse("target.invalid"), 80);
        let id = hysteria.open_tcp(&mut streams, target);
        let now = Instant::now();
        hysteria
            .client
            .advance(now, &mut line, &mut streams)
            .unwrap();
        assert!(streams.get(id).unwrap().pipes.down.is_finished());
        assert_eq!(hysteria.wake_at(), None);
        assert!(!hysteria.doubts_end(id));
        hysteria.finish(id, now);
        assert!(hysteria.doubts_end(id));
        assert_eq!(hysteria.wake_at(), Some(now + Duration::from_secs(300)));
    }
}
