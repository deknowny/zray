//! What a link or a server's settings say about REALITY: keys and short IDs, and their spelling.

use std::fmt;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rock::{mldsa, x25519};
use thiserror::Error;
use zeroize::Zeroizing;

/// A value that cannot be what it is meant to be. It does not repeat the value: that may be a key.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("{parameter}: expected {expected}")]
pub struct BadParameter {
    pub parameter: &'static str,
    pub expected: &'static str,
}

/// Writes the key to `out`: a private one returned in a `Result` would leave copies behind.
fn key_from_text(
    parameter: &'static str,
    text: &str,
    out: &mut [u8; 32],
) -> Result<(), BadParameter> {
    match &URL_SAFE_NO_PAD.decode(text).map(Zeroizing::new) {
        Ok(bytes) if bytes.len() == out.len() => {
            out.copy_from_slice(bytes);
            Ok(())
        }
        _ => Err(BadParameter {
            parameter,
            expected: "32 bytes in base64url without padding",
        }),
    }
}

/// The server's public key, `pbk` in links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKeyBytes([u8; 32]);

impl PublicKeyBytes {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// # Errors
    ///
    /// When `text` is not 32 bytes in base64url.
    pub fn from_base64_url(text: &str) -> Result<Self, BadParameter> {
        let mut key = Self([0; 32]);
        key_from_text("public key", text, &mut key.0)?;
        Ok(key)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_base64_url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

/// The key of the server's second, post-quantum signature (ML-DSA-65), `pqv` in links.
#[derive(Clone, PartialEq, Eq)]
pub struct SignatureKey(Arc<mldsa::PublicKey>);

impl SignatureKey {
    /// # Errors
    ///
    /// When there are not 1952 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BadParameter> {
        mldsa::PublicKey::from_bytes(bytes)
            .map(|key| Self(Arc::new(key)))
            .map_err(|_| BadParameter {
                parameter: "ML-DSA-65 key",
                expected: "1952 bytes",
            })
    }

    /// Whether `signature` over `message` was made with this key's private half.
    pub(super) fn has_signed(&self, message: &[u8], signature: &[u8]) -> bool {
        self.0.verify(message, b"", signature).is_ok()
    }
}

impl fmt::Debug for SignatureKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SignatureKey(..)")
    }
}

/// The server's private key. A client never has it; `zray x25519` makes it.
#[derive(Clone)]
pub struct PrivateKey(Zeroizing<[u8; 32]>);

impl PrivateKey {
    /// Any 32 random bytes are a key.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// # Errors
    ///
    /// When `text` is not 32 bytes in base64url.
    pub fn from_base64_url(text: &str) -> Result<Self, BadParameter> {
        let mut key = Self(Zeroizing::new([0; 32]));
        key_from_text("private key", text, &mut key.0)?;
        Ok(key)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_base64_url(&self) -> String {
        URL_SAFE_NO_PAD.encode(*self.0)
    }

    #[must_use]
    pub fn public_key(&self) -> PublicKeyBytes {
        let key = x25519::PrivateKey::from_bytes(*self.0);
        PublicKeyBytes(*key.public_key().as_bytes())
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PrivateKey(..)")
    }
}

impl PartialEq for PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        rock::constant_time_eq(&self.0[..], &other.0[..])
    }
}

impl Eq for PrivateKey {}

/// Tells the server which of its clients this is, `sid` in links. Up to 8 bytes; the server
/// compares all 8, so a shorter one is the same as itself with zeros behind.
#[derive(Clone, PartialEq, Eq)]
pub struct ShortId {
    padded: [u8; 8],
    length: usize,
}

impl ShortId {
    /// # Errors
    ///
    /// When there are more than 8 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BadParameter> {
        let mut padded = [0; 8];
        let start = padded.get_mut(..bytes.len()).ok_or(BadParameter {
            parameter: "short id",
            expected: "at most 8 bytes",
        })?;
        start.copy_from_slice(bytes);
        Ok(Self {
            padded,
            length: bytes.len(),
        })
    }

    /// # Errors
    ///
    /// When `text` is not an even number of up to 16 hexadecimal digits.
    pub fn from_hex(text: &str) -> Result<Self, BadParameter> {
        let bytes = hex::decode(text).map_err(|_| BadParameter {
            parameter: "short id",
            expected: "an even number of hexadecimal digits, 16 at most",
        })?;
        Self::from_bytes(&bytes)
    }

    /// As given, without the zeros behind.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.padded[..self.length]
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.as_bytes())
    }

    /// As it travels.
    pub(super) const fn padded(&self) -> &[u8; 8] {
        &self.padded
    }
}

/// A short ID is a password of sorts.
impl fmt::Debug for ShortId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ShortId(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_private_key_leads_to_its_public_key() {
        // RFC 7748, 6.1.
        let key = |text: &str| <[u8; 32]>::try_from(hex::decode(text).unwrap()).unwrap();
        let bob = PrivateKey::from_bytes(key(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ));
        assert_eq!(
            bob.public_key().as_bytes(),
            &key("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
    }

    #[test]
    fn keys_are_written_as_they_are_read() {
        let private = PrivateKey::from_bytes([0xfb; 32]);
        let text = private.to_base64_url();
        assert_eq!(text.len(), 43);
        assert!(!text.contains(['+', '/', '=']));
        assert_eq!(PrivateKey::from_base64_url(&text), Ok(private.clone()));
        let public = private.public_key();
        assert_eq!(
            PublicKeyBytes::from_base64_url(&public.to_base64_url()),
            Ok(public)
        );
    }

    #[test]
    fn other_texts_are_not_keys() {
        let good = PublicKeyBytes::from_bytes([1; 32]).to_base64_url();
        for bad in [
            "",
            &good[1..],
            &format!("{good}="),
            &format!("{good}AAAA"),
            "?",
        ] {
            let error = PublicKeyBytes::from_base64_url(bad).unwrap_err();
            assert_eq!(error.parameter, "public key");
            assert!(PrivateKey::from_base64_url(bad).is_err());
        }
    }

    #[test]
    fn short_ids_keep_their_length_and_travel_with_zeros() {
        for (text, padded) in [
            ("", [0; 8]),
            ("0a1b", [0x0a, 0x1b, 0, 0, 0, 0, 0, 0]),
            (
                "0123456789abcdef",
                [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            ),
        ] {
            let id = ShortId::from_hex(text).unwrap();
            assert_eq!(id.to_hex(), text);
            assert_eq!(id.padded(), &padded);
            assert_eq!(ShortId::from_hex(&text.to_uppercase()), Ok(id));
        }
        for bad in ["a", "0g", "0123456789abcdef00"] {
            assert!(ShortId::from_hex(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn secrets_are_not_printed() {
        let id = ShortId::from_hex("0a1b").unwrap();
        let shown = format!("{:?} {id:?}", PrivateKey::from_bytes([7; 32]));
        assert_eq!(shown, "PrivateKey(..) ShortId(..)");
    }
}
