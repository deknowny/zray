//! What the encrypted protocols share: an AEAD chosen by the settings, nonces that count, and
//! units collected from a pipe.

use bytes::BytesMut;
use rock::aead::{aes_gcm, chacha20poly1305};
use zeroize::Zeroize;
use zray_machine::Pipe;

pub const TAG_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;

/// The AEADs of the protocols here: the same nonce and tag for all.
pub enum Aead {
    Aes128Gcm(aes_gcm::Aes128Gcm),
    Aes256Gcm(aes_gcm::Aes256Gcm),
    Chacha20Poly1305(chacha20poly1305::Key),
    /// Its nonce is twice as long; what is behind the first 12 bytes is zero here.
    Xchacha20Poly1305(LongKey),
}

/// A key of XChaCha20-Poly1305, wiped when dropped.
pub struct LongKey([u8; 32]);

impl LongKey {
    pub const fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    /// The key and the nonce for one message.
    fn at(&self, nonce: &[u8; NONCE_LEN]) -> (Aead, [u8; NONCE_LEN]) {
        let mut long = [0; 24];
        long[..NONCE_LEN].copy_from_slice(nonce);
        extended_chacha20(&self.0, &long)
    }
}

impl Drop for LongKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The data does not carry the tag this key makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forged;

impl Aead {
    /// Encrypts `data` from `start` on and appends the tag.
    pub fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], data: &mut BytesMut, start: usize) {
        if let Self::Xchacha20Poly1305(key) = self {
            let (key, nonce) = key.at(nonce);
            return key.seal(&nonce, aad, data, start);
        }
        let plain = &mut data[start..];
        // The only error is a length far above any buffer here.
        const FITS: &str = "a unit is shorter than the cipher's limit";
        let tag = match self {
            Self::Aes128Gcm(key) => key.seal_in_place_detached(nonce, aad, plain).expect(FITS).0,
            Self::Aes256Gcm(key) => key.seal_in_place_detached(nonce, aad, plain).expect(FITS).0,
            Self::Chacha20Poly1305(key) => key
                .seal_in_place_detached((*nonce).into(), aad, plain)
                .expect(FITS)
                .into(),
            Self::Xchacha20Poly1305(_) => return,
        };
        data.extend_from_slice(&tag);
    }

    /// Checks and decrypts `data`, its tag at the end, and cuts the tag off.
    pub fn open(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        data: &mut BytesMut,
    ) -> Result<(), Forged> {
        if let Self::Xchacha20Poly1305(key) = self {
            let (key, nonce) = key.at(nonce);
            return key.open(&nonce, aad, data);
        }
        let length = data.len().checked_sub(TAG_LEN).ok_or(Forged)?;
        let (sealed, tag) = data.split_at_mut(length);
        let tag: [u8; TAG_LEN] = (&*tag).try_into().map_err(|_| Forged)?;
        let is_ours = match self {
            Self::Aes128Gcm(key) => key
                .open_in_place_detached(nonce, aad, sealed, &aes_gcm::Tag(tag))
                .is_ok(),
            Self::Aes256Gcm(key) => key
                .open_in_place_detached(nonce, aad, sealed, &aes_gcm::Tag(tag))
                .is_ok(),
            Self::Chacha20Poly1305(key) => key
                .open_in_place_detached(
                    (*nonce).into(),
                    aad,
                    sealed,
                    &chacha20poly1305::Tag::new(tag),
                )
                .is_ok(),
            Self::Xchacha20Poly1305(_) => false,
        };
        data.truncate(length);
        if is_ours { Ok(()) } else { Err(Forged) }
    }
}

/// An AEAD whose nonce is the number of units before, little-endian.
pub struct Counting {
    key: Aead,
    units: u64,
}

impl Counting {
    pub const fn new(key: Aead) -> Self {
        Self { key, units: 0 }
    }

    fn next(&mut self) -> [u8; NONCE_LEN] {
        let mut nonce = [0; NONCE_LEN];
        nonce[..8].copy_from_slice(&self.units.to_le_bytes());
        self.units += 1;
        nonce
    }

    /// Appends `plain`, sealed, to `out`.
    pub fn seal_onto(&mut self, plain: &[u8], out: &mut BytesMut) {
        let nonce = self.next();
        let start = out.len();
        out.extend_from_slice(plain);
        self.key.seal(&nonce, &[], out, start);
    }

    pub fn open(&mut self, data: &mut BytesMut) -> Result<(), Forged> {
        let nonce = self.next();
        self.key.open(&nonce, &[], data)
    }
}

/// The one-message key and nonce of XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha): ChaCha20's
/// rounds over the key and the long nonce's front make the key, its back stays the nonce.
pub fn extended_chacha20(key: &[u8; 32], nonce: &[u8; 24]) -> (Aead, [u8; NONCE_LEN]) {
    const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
    let word = |bytes: &[u8]| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let mut rest = [0; 12];
    rest.copy_from_slice(&nonce[4..16]);
    let block = rock::chacha20::keystream_block(*key, word(nonce), rest);
    // The block has the starting state added at the end; HChaCha20 has not.
    let mut out = [0; 32];
    for place in 0..4 {
        let first = word(&block[4 * place..]).wrapping_sub(CONSTANTS[place]);
        let last = word(&block[48 + 4 * place..]).wrapping_sub(word(&nonce[4 * place..]));
        out[4 * place..][..4].copy_from_slice(&first.to_le_bytes());
        out[16 + 4 * place..][..4].copy_from_slice(&last.to_le_bytes());
    }
    let mut short = [0; NONCE_LEN];
    short[4..].copy_from_slice(&nonce[16..]);
    (
        Aead::Chacha20Poly1305(chacha20poly1305::Key::new(out)),
        short,
    )
}

/// Collects a unit that may be larger than the pipe it comes through.
#[derive(Debug, Default)]
pub struct Collector {
    part: BytesMut,
}

impl Collector {
    /// Exactly `count` bytes (more than none), or `None` until they are there. Ask for the same
    /// `count` until then.
    pub fn take(&mut self, from: &mut Pipe, count: usize) -> Option<BytesMut> {
        while self.part.len() < count {
            let more = from.pop_up_to(count - self.part.len())?;
            if self.part.is_empty() {
                self.part = more;
            } else {
                self.part.extend_from_slice(&more);
            }
        }
        Some(std::mem::take(&mut self.part))
    }

    /// Nothing of the next unit came yet.
    pub fn is_empty(&self) -> bool {
        self.part.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unit_larger_than_the_pipe_is_collected() {
        let (mut pipe, mut collector) = (Pipe::new(10), Collector::default());
        let mut pushed = 0;
        let unit = loop {
            if let Some(unit) = collector.take(&mut pipe, 25) {
                break unit;
            }
            assert!(pipe.room() > 0, "stuck after {pushed}");
            pipe.push_slice(&[pushed; 10]);
            pushed += 1;
        };
        assert_eq!((unit.len(), pushed), (25, 3));
        assert!(collector.is_empty());
        assert_eq!(pipe.len(), 5);
    }

    /// draft-irtf-cfrg-xchacha-03, appendix A.3.1.
    #[test]
    fn xchacha20_poly1305_draft_vector() {
        let key: [u8; 32] = std::array::from_fn(|place| 0x80 + place as u8);
        let nonce: [u8; 24] = std::array::from_fn(|place| 0x40 + place as u8);
        let aad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let mut data = BytesMut::from(
            "Ladies and Gentlemen of the class of '99: If I could offer you \
             only one tip for the future, sunscreen would be it.",
        );
        let (key, nonce) = extended_chacha20(&key, &nonce);
        key.seal(&nonce, &aad, &mut data, 0);
        assert_eq!(hex::encode(&data[..16]), "bd6d179d3e83d43b9576579493c0e939");
        assert_eq!(
            hex::encode(&data[data.len() - 16..]),
            "c0875924c1c7987947deafd8780acf49"
        );
    }

    #[test]
    fn units_open_in_order_only() {
        let key = || Counting::new(Aead::Aes128Gcm(aes_gcm::Aes128Gcm::new(&[1; 16])));
        let (mut sealer, mut opener) = (key(), key());
        let (mut first, mut second) = (BytesMut::new(), BytesMut::new());
        sealer.seal_onto(b"first", &mut first);
        sealer.seal_onto(b"second", &mut second);
        assert_eq!(key().open(&mut second.clone()), Err(Forged));
        opener.open(&mut first).unwrap();
        opener.open(&mut second).unwrap();
        assert_eq!((&first[..], &second[..]), (&b"first"[..], &b"second"[..]));
        assert_eq!(opener.open(&mut BytesMut::from(&b"short"[..])), Err(Forged));
    }
}
