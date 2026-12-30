//! QUIC v1 packet protection (RFC 9001) on rock, behind quinn's crypto traits.

use bytes::BytesMut;
use quinn_proto::crypto::{CryptoError, HeaderKey, HmacKey, KeyPair, Keys, PacketKey};
use quinn_proto::{ConnectionId, Side};
use rock::aead::aes_gcm::{self, Aes128Gcm, Aes256Gcm};
use rock::aead::chacha20poly1305;
use rock::aes::{Aes128, Aes256};
use rock::chacha20;
use zeroize::Zeroizing;
use zray_browser_tls::crypto::{CipherSuite, HashAlg, SecretBytes};

use crate::arrivals::Arrivals;

const TAG_LEN: usize = 16;
/// The initial salt of QUIC v1 (RFC 9001 §5.2).
const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
/// Key and nonce of the Retry integrity tag (RFC 9001 §5.8).
const RETRY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_NONCE: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

enum Aead {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    Chacha(chacha20poly1305::Key),
}

/// One direction's packet protection key.
pub(crate) struct Packet {
    aead: Aead,
    iv: [u8; 12],
    /// Told of everything that is opened.
    arrivals: Option<Arrivals>,
}

impl Packet {
    /// The key is built in place: moving it out of a `Result` would leave a copy behind.
    pub(crate) fn new(suite: CipherSuite, secret: &[u8], arrivals: Option<Arrivals>) -> Self {
        let hash = suite.hash();
        let key = hash.expand_label(secret, b"quic key", b"", suite.key_len());
        let iv = hash.expand_label(secret, b"quic iv", b"", 12);
        Self {
            aead: match suite {
                CipherSuite::Aes128GcmSha256 => Aead::Aes128(Aes128Gcm::new(
                    key[..].try_into().expect("key_len of the suite"),
                )),
                CipherSuite::Aes256GcmSha384 => Aead::Aes256(Aes256Gcm::new(
                    key[..].try_into().expect("key_len of the suite"),
                )),
                CipherSuite::Chacha20Poly1305Sha256 => Aead::Chacha(chacha20poly1305::Key::new(
                    *<&[u8; 32]>::try_from(&key[..]).expect("key_len of the suite"),
                )),
            },
            iv: iv[..].try_into().expect("12 bytes asked for"),
            arrivals,
        }
    }

    fn nonce(&self, packet: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        for (byte, number) in nonce[4..].iter_mut().zip(packet.to_be_bytes()) {
            *byte ^= number;
        }
        nonce
    }
}

impl PacketKey for Packet {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let nonce = self.nonce(packet);
        let (header, rest) = buf.split_at_mut(header_len);
        let (payload, tag_out) = rest.split_at_mut(rest.len() - TAG_LEN);
        let fits = "a datagram is far below the AEAD limit";
        let tag = match &self.aead {
            Aead::Aes128(key) => {
                key.seal_in_place_detached(&nonce, header, payload)
                    .expect(fits)
                    .0
            }
            Aead::Aes256(key) => {
                key.seal_in_place_detached(&nonce, header, payload)
                    .expect(fits)
                    .0
            }
            Aead::Chacha(key) => *key
                .seal_in_place_detached(chacha20poly1305::Nonce::from(nonce), header, payload)
                .expect(fits)
                .as_bytes(),
        };
        tag_out.copy_from_slice(&tag);
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let split = payload.len().checked_sub(TAG_LEN).ok_or(CryptoError)?;
        let nonce = self.nonce(packet);
        let (body, tag) = payload.split_at_mut(split);
        let tag: [u8; TAG_LEN] = (&*tag).try_into().map_err(|_| CryptoError)?;
        match &self.aead {
            Aead::Aes128(key) => key
                .open_in_place_detached(&nonce, header, body, &aes_gcm::Tag(tag))
                .map_err(|_| CryptoError)?,
            Aead::Aes256(key) => key
                .open_in_place_detached(&nonce, header, body, &aes_gcm::Tag(tag))
                .map_err(|_| CryptoError)?,
            Aead::Chacha(key) => key
                .open_in_place_detached(
                    chacha20poly1305::Nonce::from(nonce),
                    header,
                    body,
                    &chacha20poly1305::Tag::from(tag),
                )
                .map_err(|_| CryptoError)?,
        }
        payload.truncate(split);
        if let Some(arrivals) = &self.arrivals {
            arrivals.lock().packet(packet, payload);
        }
        Ok(())
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    // RFC 9001 §6.6.
    fn confidentiality_limit(&self) -> u64 {
        match self.aead {
            Aead::Chacha(_) => u64::MAX,
            _ => 1 << 23,
        }
    }

    fn integrity_limit(&self) -> u64 {
        match self.aead {
            Aead::Chacha(_) => 1 << 36,
            _ => 1 << 52,
        }
    }
}

/// One direction's header protection key.
pub(crate) enum Header {
    Aes128(Aes128),
    Aes256(Aes256),
    Chacha(Zeroizing<[u8; 32]>),
}

impl Header {
    pub(crate) fn new(suite: CipherSuite, secret: &[u8]) -> Self {
        let key = suite
            .hash()
            .expand_label(secret, b"quic hp", b"", suite.key_len());
        match suite {
            CipherSuite::Aes128GcmSha256 => Self::Aes128(Aes128::new(
                key[..].try_into().expect("key_len of the suite"),
            )),
            CipherSuite::Aes256GcmSha384 => Self::Aes256(Aes256::new(
                key[..].try_into().expect("key_len of the suite"),
            )),
            CipherSuite::Chacha20Poly1305Sha256 => Self::Chacha(Zeroizing::new(
                *<&[u8; 32]>::try_from(&key[..]).expect("key_len of the suite"),
            )),
        }
    }

    /// The five mask bytes for the sample after the packet number.
    fn mask(&self, pn_offset: usize, packet: &[u8]) -> [u8; 5] {
        let start = pn_offset + 4;
        let mut sample: [u8; 16] = packet[start..start + 16]
            .try_into()
            .expect("quinn checks for a whole sample");
        match self {
            Self::Aes128(key) => key.encrypt_block(&mut sample),
            Self::Aes256(key) => key.encrypt_block(&mut sample),
            Self::Chacha(key) => {
                let [c0, c1, c2, c3, nonce @ ..] = sample;
                let block = chacha20::keystream_block(
                    chacha20::Key::new(**key),
                    u32::from_le_bytes([c0, c1, c2, c3]),
                    chacha20::Nonce::new(nonce),
                );
                sample.copy_from_slice(&block[..16]);
            }
        }
        [sample[0], sample[1], sample[2], sample[3], sample[4]]
    }
}

/// Header bits under protection: four of a long header, five of a short one.
const fn protected_bits(first: u8) -> u8 {
    if first & 0x80 == 0 { 0x1f } else { 0x0f }
}

impl HeaderKey for Header {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let mask = self.mask(pn_offset, packet);
        packet[0] ^= mask[0] & protected_bits(packet[0]);
        let pn_len = usize::from(packet[0] & 0x03) + 1;
        for (byte, mask) in packet[pn_offset..pn_offset + pn_len]
            .iter_mut()
            .zip(&mask[1..])
        {
            *byte ^= mask;
        }
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let mask = self.mask(pn_offset, packet);
        let pn_len = usize::from(packet[0] & 0x03) + 1;
        packet[0] ^= mask[0] & protected_bits(packet[0]);
        for (byte, mask) in packet[pn_offset..pn_offset + pn_len]
            .iter_mut()
            .zip(&mask[1..])
        {
            *byte ^= mask;
        }
    }

    fn sample_size(&self) -> usize {
        16
    }
}

/// Both directions' keys from their traffic secrets. `arrivals` is told of what they open.
pub(crate) fn keys(
    suite: CipherSuite,
    local: &[u8],
    remote: &[u8],
    arrivals: Option<&Arrivals>,
) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(Header::new(suite, local)),
            remote: Box::new(Header::new(suite, remote)),
        },
        packet: packet_keys(suite, local, remote, arrivals),
    }
}

pub(crate) fn packet_keys(
    suite: CipherSuite,
    local: &[u8],
    remote: &[u8],
    arrivals: Option<&Arrivals>,
) -> KeyPair<Box<dyn PacketKey>> {
    KeyPair {
        local: Box::new(Packet::new(suite, local, None)),
        remote: Box::new(Packet::new(suite, remote, arrivals.cloned())),
    }
}

/// The traffic secret after a key update (RFC 9001 §6.1).
pub(crate) fn next_secret(hash: HashAlg, secret: &[u8]) -> SecretBytes {
    hash.expand_label(secret, b"quic ku", b"", hash.len())
}

/// Client and server secrets of Initial packets.
pub(crate) fn initial_secrets(dst_cid: &[u8]) -> (SecretBytes, SecretBytes) {
    let hash = HashAlg::Sha256;
    let initial = hash.extract(&INITIAL_SALT, dst_cid);
    (
        hash.expand_label(&initial, b"client in", b"", 32),
        hash.expand_label(&initial, b"server in", b"", 32),
    )
}

/// Keys of Initial packets.
pub fn initial(dst_cid: &ConnectionId, side: Side) -> Keys {
    let (client, server) = initial_secrets(dst_cid);
    let (local, remote) = if side.is_client() {
        (&client, &server)
    } else {
        (&server, &client)
    };
    keys(CipherSuite::Aes128GcmSha256, local, remote, None)
}

/// Checks a Retry packet's integrity tag (the last 16 bytes of `payload`).
pub(crate) fn retry_is_valid(orig_dst_cid: &[u8], header: &[u8], payload: &[u8]) -> bool {
    let Some(split) = payload.len().checked_sub(TAG_LEN) else {
        return false;
    };
    let (token, tag) = payload.split_at(split);
    let mut pseudo = vec![orig_dst_cid.len() as u8];
    pseudo.extend_from_slice(orig_dst_cid);
    pseudo.extend_from_slice(header);
    pseudo.extend_from_slice(token);
    let expected = Aes128Gcm::new(&RETRY_KEY)
        .seal_in_place_detached(&RETRY_NONCE, &pseudo, &mut [])
        .expect("an empty plaintext");
    rock::constant_time_eq(&expected.0, tag)
}

/// The key of our stateless reset tokens.
pub(crate) struct ResetKey(pub [u8; 32]);

impl HmacKey for ResetKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        signature_out.copy_from_slice(&HashAlg::Sha256.hmac(&self.0, &[data]));
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        if rock::constant_time_eq(&HashAlg::Sha256.hmac(&self.0, &[data]), signature) {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        hex::decode(text.replace(char::is_whitespace, "")).unwrap()
    }

    /// RFC 9001 appendix A.1 and A.2: the client's Initial header protection.
    #[test]
    fn client_initial_of_rfc_9001() {
        let (client, server) = initial_secrets(&unhex("8394c8f03e515708"));
        assert_eq!(
            *client,
            unhex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
        );
        assert_eq!(
            *server,
            unhex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")
        );
        let header = Header::new(CipherSuite::Aes128GcmSha256, &client);
        let mut packet = unhex("c300000001088394c8f03e5157080000449e00000002");
        packet.extend(unhex("d1b1c98dd7689fb8ec11d242b123dc9b"));
        header.encrypt(18, &mut packet);
        assert_eq!(
            packet[..22],
            unhex("c000000001088394c8f03e5157080000449e7b9aec34")
        );
        header.decrypt(18, &mut packet);
        assert_eq!(packet[18..22], [0, 0, 0, 2]);
    }

    /// RFC 9001 appendix A.4.
    #[test]
    fn retry_of_rfc_9001() {
        let packet =
            unhex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
        let cid = unhex("8394c8f03e515708");
        assert!(retry_is_valid(&cid, &packet[..15], &packet[15..]));
        assert!(!retry_is_valid(&cid[1..], &packet[..15], &packet[15..]));
        assert!(!retry_is_valid(&cid, &packet[..15], &packet[30..]));
    }

    /// RFC 9001 appendix A.5: a ChaCha20-Poly1305 short header packet.
    #[test]
    fn chacha_short_header_of_rfc_9001() {
        let secret = unhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
        let suite = CipherSuite::Chacha20Poly1305Sha256;
        let mut packet = unhex("4200bff401");
        packet.extend([0; TAG_LEN]);
        Packet::new(suite, &secret, None).encrypt(654_360_564, &mut packet, 4);
        Header::new(suite, &secret).encrypt(1, &mut packet);
        assert_eq!(packet, unhex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));
        Header::new(suite, &secret).decrypt(1, &mut packet);
        let mut payload = BytesMut::from(&packet[4..]);
        Packet::new(suite, &secret, None)
            .decrypt(654_360_564, &packet[..4], &mut payload)
            .unwrap();
        assert_eq!(payload[..], [1]);
    }

    /// Two packets in one datagram: a damaged one is refused and leaves the other as it was.
    #[test]
    fn a_damaged_packet_does_not_touch_its_neighbour() {
        let header = [0x40, 1, 2, 3];
        let suites = [
            CipherSuite::Aes128GcmSha256,
            CipherSuite::Aes256GcmSha384,
            CipherSuite::Chacha20Poly1305Sha256,
        ];
        for suite in suites {
            let key = Packet::new(suite, &[3; 48][..suite.hash().len()], None);
            for len in [1, 15, 16, 17, 100, 255, 256, 257, 1350] {
                let sealed = |number, byte| {
                    let mut packet = header.to_vec();
                    packet.extend(vec![byte; len]);
                    packet.extend([0; TAG_LEN]);
                    key.encrypt(number, &mut packet, header.len());
                    packet.split_off(header.len())
                };
                let one = [sealed(1, 7), sealed(2, 8)].concat();
                for at in [0, len / 2, len - 1, len, len + TAG_LEN - 1] {
                    for damaged in [0, 1] {
                        let mut first = BytesMut::from(&one[..]);
                        first[damaged * (len + TAG_LEN) + at] ^= 1;
                        let second = first.split_off(len + TAG_LEN);
                        for (place, mut packet) in [first, second].into_iter().enumerate() {
                            let opened = key.decrypt(place as u64 + 1, &header, &mut packet);
                            let what = format!("{suite:?}, byte {at} of {len}");
                            assert_eq!(opened.is_ok(), place != damaged, "{what}");
                            if place != damaged {
                                assert!(packet[..] == vec![7 + place as u8; len], "{what}");
                            }
                        }
                    }
                }
            }
        }
    }
}
