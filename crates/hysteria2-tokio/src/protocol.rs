//! The client as [`zray_quic_tokio`] runs it.

use std::time::Instant;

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

    fn finish(&mut self, stream: StreamId, now: Instant) {
        self.client.finish(stream, now);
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

    fn wake_at(&self) -> Option<Instant> {
        self.client.wake_at()
    }

    fn close_code(&self) -> u32 {
        CLOSE_CODE
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::time::Duration;

    use bytes::Bytes;
    use zray_hysteria2::client::Credentials;
    use zray_hysteria2::http3;
    use zray_hysteria2::qpack::NeverIndex;
    use zray_machine::SeededRandom;
    use zray_machine::quic::{self, QuicStreams, Read, Stopped};
    use zray_outbound::Host;
    use zray_quic::{StreamId as Stream, VarInt};

    use super::*;

    /// The streams of a server that lets the client in, reaches the target, takes nothing for it and ends
    /// without a word.
    #[derive(Default)]
    struct Line {
        opened: u32,
        answers: BTreeMap<Stream, VecDeque<Read>>,
    }

    impl Line {
        const TARGET: u32 = 3;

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
        let login = http3::request(&[(":status", b"233", NeverIndex(false))]);
        line.answer(2, [Read::Data(login.into())]);
        // Connected, no message, no padding.
        line.answer(Line::TARGET, [Read::Data(vec![0_u8; 3].into()), Read::End]);
        let credentials = Credentials {
            auth: "secret".to_owned(),
            receive_rate: None,
        };
        let mut hysteria = Hysteria::new(Client::new(credentials), Rate::default(), None);
        let mut streams = Streams::default();
        let target = Target::new(Host::parse("target.invalid"), 80);
        let id = hysteria.open_tcp(&mut streams, target);
        let now = Instant::now();
        let env = &mut Env {
            now,
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        hysteria
            .client
            .advance(env, &mut line, &mut streams)
            .unwrap();
        assert!(streams.get(id).unwrap().pipes.down.is_finished());
        assert_eq!(hysteria.wake_at(), None);
        assert!(!hysteria.doubts_end(id));
        hysteria.finish(id, now);
        assert!(hysteria.doubts_end(id));
        assert_eq!(hysteria.wake_at(), Some(now + Duration::from_secs(300)));
    }
}
