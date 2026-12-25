//! XPlus: every datagram is a random 16-byte salt and the QUIC packet XORed with
//! SHA-256(password, salt).

use bytes::{Buf, BytesMut};

/// Bytes added to a packet.
pub const OVERHEAD: usize = 16;

/// A password ready for use.
#[derive(Clone)]
pub struct Xplus {
    password: Vec<u8>,
}

impl Xplus {
    #[must_use]
    pub fn new(password: &[u8]) -> Self {
        Self {
            password: password.to_vec(),
        }
    }

    /// The datagram for `packet`. `salt` must be random for every packet.
    #[must_use]
    pub fn wrap(&self, salt: [u8; OVERHEAD], packet: &[u8]) -> BytesMut {
        let mut out = BytesMut::with_capacity(OVERHEAD + packet.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(packet);
        self.apply(salt, &mut out[OVERHEAD..]);
        out
    }

    /// The packet inside; `None`: too short to hold one. A wrong password is not visible here:
    /// QUIC discards the garbage.
    #[must_use]
    pub fn unwrap(&self, mut datagram: BytesMut) -> Option<BytesMut> {
        let salt = *datagram.first_chunk::<OVERHEAD>()?;
        datagram.advance(OVERHEAD);
        self.apply(salt, &mut datagram);
        (!datagram.is_empty()).then_some(datagram)
    }

    fn apply(&self, salt: [u8; OVERHEAD], data: &mut [u8]) {
        let mask = rock::sha2::sha256(&[&self.password[..], &salt].concat());
        for (byte, mask) in data.iter_mut().zip(mask.iter().cycle()) {
            *byte ^= mask;
        }
    }
}

impl std::fmt::Debug for Xplus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Xplus")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_survives_and_short_datagrams_do_not() {
        let mask = Xplus::new(b"our own test password");
        let packet: Vec<u8> = (0..=255).cycle().take(1200).collect();
        let datagram = mask.wrap([7; 16], &packet);
        assert_eq!(datagram.len(), packet.len() + OVERHEAD);
        assert_ne!(datagram[16..], packet);
        // The mask repeats after 32 bytes.
        assert_eq!(datagram[16] ^ packet[0], datagram[48] ^ packet[32]);
        assert_eq!(mask.unwrap(datagram).unwrap(), packet);
        for length in 0..=16 {
            assert!(mask.unwrap(BytesMut::zeroed(length)).is_none());
        }
        assert!(!format!("{mask:?}").contains("password"));
    }
}
