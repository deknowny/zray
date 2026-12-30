//! [`Quic`] as the protocols see it.

use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn_proto::{Dir, StreamId};
use zray_machine::quic::{self, Liveness, QuicStreams, Read, Sending, Stopped};

use crate::machine::{self, Quic};

/// Where the trait's method has the name of the machine's own, the machine's own is called.
impl QuicStreams for Quic {
    type Stream = StreamId;

    fn open_bi(&mut self) -> Option<Self::Stream> {
        self.open_bi()
    }

    fn open_uni(&mut self) -> Option<Self::Stream> {
        self.open_uni()
    }

    fn accept_uni(&mut self) -> Option<Self::Stream> {
        self.accept(Dir::Uni)
    }

    fn read(&mut self, stream: Self::Stream, max: usize) -> Read {
        match self.read(stream, max) {
            machine::Read::Data(data) => Read::Data(data),
            machine::Read::Blocked => Read::Blocked,
            machine::Read::End => Read::End,
            machine::Read::Reset => Read::Reset,
        }
    }

    fn write(&mut self, stream: Self::Stream, data: &[u8]) -> Result<usize, Stopped> {
        match self.write(stream, data) {
            machine::Write::Accepted(count) => Ok(count),
            machine::Write::Blocked => Ok(0),
            machine::Write::Stopped => Err(Stopped),
        }
    }

    fn finish(&mut self, stream: Self::Stream) {
        self.finish(stream);
    }

    fn is_confirmed(&self, stream: Self::Stream) -> bool {
        self.is_confirmed(stream)
    }

    fn reset(&mut self, stream: Self::Stream, code: u32) {
        self.reset(stream, code.into());
    }

    fn stop(&mut self, stream: Self::Stream, code: u32) {
        self.stop(stream, code.into());
    }
}

impl quic::Quic for Quic {
    fn max_datagram_size(&mut self) -> Option<usize> {
        self.max_datagram_size()
    }

    fn send_datagram(&mut self, datagram: Bytes) {
        // One that does not fit is lost, as on any network.
        let _ = self.send_datagram(datagram);
    }

    fn read_datagram(&mut self) -> Option<Bytes> {
        self.read_datagram()
    }
}

impl Liveness for Quic {
    fn check(&mut self, now: Instant) {
        if !self.is_asked() {
            self.check_at(now);
        }
    }

    fn heard_at(&self) -> Option<Instant> {
        self.heard_at()
    }

    fn round_trip(&self) -> Option<Duration> {
        (!self.is_connecting()).then(|| self.rtt())
    }

    fn sending(&self) -> Sending {
        self.sending()
    }
}
