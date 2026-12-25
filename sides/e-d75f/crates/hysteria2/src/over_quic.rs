//! The mask as `zray_quic` wants it.

use bytes::BytesMut;
use zray_machine::Env;
use zray_quic::PacketMask;

use crate::salamander::{self, Salamander};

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
