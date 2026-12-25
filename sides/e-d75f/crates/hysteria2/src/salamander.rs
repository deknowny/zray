//! Salamander: every datagram is a random 8-byte salt and the QUIC packet XORed with
//! BLAKE2b-256(password, salt).

use bytes::{Buf, BytesMut};

use crate::blake2b::Blake2b;

/// Bytes added to a packet.
pub const OVERHEAD: usize = 8;

/// A password ready for use.
#[derive(Clone)]
pub struct Salamander {
    /// The hash with the password already in it.
    keyed: Blake2b<32>,
}

impl Salamander {
    #[must_use]
    pub fn new(password: &[u8]) -> Self {
        let mut keyed = Blake2b::new();
        keyed.update(password);
        Self { keyed }
    }

    /// Appends the datagram for `packet` to `out`. `salt` must be random for every packet.
    pub fn wrap(&self, salt: [u8; OVERHEAD], packet: &[u8], out: &mut BytesMut) {
        out.extend_from_slice(&salt);
        let start = out.len();
        out.extend_from_slice(packet);
        self.apply(&salt, &mut out[start..]);
    }

    /// Turns a datagram into the packet inside; `false`: too short to hold one, drop it.
    /// A wrong password is not visible here: QUIC discards the garbage.
    #[must_use]
    pub fn unwrap(&self, datagram: &mut BytesMut) -> bool {
        let Some((salt, _)) = datagram.split_first_chunk::<OVERHEAD>() else {
            return false;
        };
        let salt = *salt;
        datagram.advance(OVERHEAD);
        self.apply(&salt, datagram);
        !datagram.is_empty()
    }

    fn apply(&self, salt: &[u8], data: &mut [u8]) {
        let mut hash = self.keyed.clone();
        hash.update(salt);
        let mask = hash.finish();
        for chunk in data.chunks_mut(mask.len()) {
            for (byte, mask) in chunk.iter_mut().zip(mask) {
                *byte ^= mask;
            }
        }
    }
}

impl std::fmt::Debug for Salamander {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Salamander")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_survives_and_short_datagrams_do_not() {
        let mask = Salamander::new(b"our own test password");
        let packet: Vec<u8> = (0..=255).cycle().take(1200).collect();
        let mut out = BytesMut::new();
        mask.wrap([7; 8], &packet, &mut out);
        assert_eq!(out.len(), packet.len() + OVERHEAD);
        assert_ne!(out[8..], packet);
        let mut datagram = BytesMut::from(&out[..]);
        assert!(mask.unwrap(&mut datagram));
        assert_eq!(datagram, packet);
        for length in 0..=8 {
            assert!(!mask.unwrap(&mut BytesMut::zeroed(length)));
        }
    }
}
