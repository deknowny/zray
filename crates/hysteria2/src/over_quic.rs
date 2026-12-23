//! The client's parts as `zray_quic` wants them, and its QUIC machine as the client does.

use bytes::{Bytes, BytesMut};
use zray_browser_tls::keyshare::Share;
use zray_machine::Env;
use zray_quic::{Dir, Hello, PacketMask, StreamId};

use crate::chrome::{self, ChromeHello};
use crate::quic::{Quic, Read, Stopped};
use crate::salamander::{self, Salamander};

impl Hello for ChromeHello {
    fn suites(&self) -> &[u16] {
        &chrome::SUITES
    }

    fn groups(&self) -> &[u16] {
        &chrome::GROUPS
    }

    fn share_groups(&self) -> &[u16] {
        &chrome::SHARE_GROUPS
    }

    fn schemes(&self) -> &[u16] {
        &chrome::SCHEMES
    }

    fn certificate_compression(&self) -> &[u16] {
        &chrome::CERTIFICATE_COMPRESSION
    }

    fn alpn(&self) -> &[String] {
        self.protocols()
    }

    fn encode(
        &self,
        shares: &[Share],
        cookie: Option<&[u8]>,
        transport_parameters: &[u8],
    ) -> Vec<u8> {
        let shares: Vec<_> = shares
            .iter()
            .map(|share| (share.group, &share.public[..]))
            .collect();
        ChromeHello::encode(self, &shares, cookie, transport_parameters)
    }
}

impl PacketMask for Salamander {
    fn wrap(&mut self, env: &mut Env<'_>, packet: &[u8], out: &mut Vec<BytesMut>) {
        let mut datagram = BytesMut::with_capacity(packet.len() + salamander::OVERHEAD);
        Self::wrap(self, env.bytes(), packet, &mut datagram);
        out.push(datagram);
    }

    fn unwrap(&mut self, _env: &mut Env<'_>, mut datagram: BytesMut) -> Option<BytesMut> {
        Self::unwrap(self, &mut datagram).then_some(datagram)
    }
}

/// Where a trait's method has the name of the machine's own, the machine's own is called.
impl Quic for zray_quic::Quic {
    type Stream = StreamId;

    fn open_bi(&mut self) -> Option<StreamId> {
        self.open_bi()
    }

    fn open_uni(&mut self) -> Option<StreamId> {
        self.open_uni()
    }

    fn accept_uni(&mut self) -> Option<StreamId> {
        self.accept(Dir::Uni)
    }

    fn read(&mut self, stream: StreamId, max: usize) -> Read {
        match self.read(stream, max) {
            zray_quic::Read::Data(data) => Read::Data(data),
            zray_quic::Read::Blocked => Read::Blocked,
            zray_quic::Read::End => Read::End,
            zray_quic::Read::Reset => Read::Reset,
        }
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, Stopped> {
        match self.write(stream, data) {
            zray_quic::Write::Accepted(count) => Ok(count),
            zray_quic::Write::Blocked => Ok(0),
            zray_quic::Write::Stopped => Err(Stopped),
        }
    }

    fn finish(&mut self, stream: StreamId) {
        self.finish(stream);
    }

    fn reset(&mut self, stream: StreamId, code: u32) {
        self.reset(stream, code.into());
    }

    fn stop(&mut self, stream: StreamId, code: u32) {
        self.stop(stream, code.into());
    }

    fn max_datagram_size(&mut self) -> Option<usize> {
        self.max_datagram_size()
    }

    fn send_datagram(&mut self, datagram: Bytes) {
        let _ = self.send_datagram(datagram);
    }

    fn read_datagram(&mut self) -> Option<Bytes> {
        self.read_datagram()
    }
}
