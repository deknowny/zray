//! The client's proof, hidden in the ClientHello.
//!
//! TLS 1.3 keeps the 32 bytes of the session ID only for old middleboxes, and browsers fill them
//! at random. Here they are a sealed note to the server:
//!
//! ```text
//! note:    version (3) | 0 | Unix time (4) | short ID (8)        16 bytes, and a tag of 16
//! key:     HKDF-SHA256(salt: random[..20], X25519(hello's key, server's key), "REALITY")
//! nonce:   random[20..]
//! sealed:  AES-256-GCM; the associated data is the hello itself with zeros for the session ID
//! ```

use std::ops::Range;
use std::time::{SystemTime, UNIX_EPOCH};

use rock::aead::aes_gcm::Aes256Gcm;
use rock::hkdf;
use rock::sha2::Sha256;
use rock::x25519;
use zeroize::Zeroizing;
use zray_browser_tls::{Error, HelloMutator};

use super::keys::{PublicKeyBytes, ShortId};

/// The Xray whose client this is as far as the server can tell. A server may refuse others.
const VERSION: [u8; 3] = [26, 11, 9];

// Where things are in a ClientHello message: type (1), length (3), version (2), random (32),
// length of the session ID (1), session ID (32).
const SALT: Range<usize> = 6..26;
const NONCE: Range<usize> = 26..38;
const SESSION_ID_LENGTH: usize = 38;
const NOTE: Range<usize> = 39..55;
const TAG: Range<usize> = 55..71;

/// Marks every hello for one server.
#[derive(Debug)]
pub(super) struct Marker {
    pub server: PublicKeyBytes,
    pub short_id: ShortId,
}

impl HelloMutator for Marker {
    fn mutate(&self, hello: &mut [u8], private: &[u8; 32]) -> Result<(), Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        self.mark(hello, private, now)
    }
}

impl Marker {
    /// Puts the note into `hello`, whose X25519 key is `private`.
    fn mark(&self, hello: &mut [u8], private: &[u8; 32], unix_time: u64) -> Result<(), Error> {
        let mut key = Zeroizing::new([0; 32]);
        secret(hello, private, &self.server, &mut key)?;
        let mut note = [0; 16];
        note[..3].copy_from_slice(&VERSION);
        // Four bytes last until 2106.
        note[4..8].copy_from_slice(&(unix_time as u32).to_be_bytes());
        note[8..].copy_from_slice(self.short_id.padded());
        hello[NOTE.start..TAG.end].fill(0);
        let tag = Aes256Gcm::new(&key)
            .seal_in_place_detached(&nonce(hello), hello, &mut note)
            .map_err(|_| Error::InvalidInput("REALITY: a hello too long to seal"))?;
        hello[NOTE].copy_from_slice(&note);
        hello[TAG].copy_from_slice(tag.as_bytes());
        Ok(())
    }
}

fn nonce(hello: &[u8]) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce.copy_from_slice(&hello[NONCE]);
    nonce
}

/// The secret that a hello shares with its server. `private` and `public` are the two ends' X25519
/// keys, one of them the hello's. It is written to `key`: moving a secret out of a `Result` would
/// leave a copy behind.
pub(super) fn secret(
    hello: &[u8],
    private: &[u8; 32],
    public: &PublicKeyBytes,
    key: &mut [u8; 32],
) -> Result<(), Error> {
    if hello.len() < TAG.end || hello[SESSION_ID_LENGTH] != 32 {
        return Err(Error::InvalidInput(
            "REALITY: a hello without a session ID of 32 bytes",
        ));
    }
    let shared = &x25519::PrivateKey::from_bytes(*private)
        .agree(&x25519::PublicKey::from_bytes(*public.as_bytes()));
    let Ok(shared) = shared else {
        return Err(Error::InvalidInput(
            "REALITY: the server's public key is not a usable one",
        ));
    };
    hkdf::extract::<Sha256>(&hello[SALT], shared.as_bytes())
        .expand(&[b"REALITY"], key)
        .map_err(|_| Error::InvalidInput("REALITY: no key"))
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::super::keys::PrivateKey;
    use super::*;

    const SERVER: [u8; 32] = [0x42; 32];
    const TIME: u64 = 1_797_987_314;

    /// Reads the note as the server does, with its own private key and the hello's public one.
    fn read_note(hello: &[u8], client: &PublicKeyBytes) -> Option<[u8; 16]> {
        let mut key = [0; 32];
        secret(hello, &SERVER, client, &mut key).unwrap();
        let mut note: [u8; 16] = hello[NOTE].try_into().unwrap();
        let tag = rock::aead::aes_gcm::Tag(hello[TAG].try_into().unwrap());
        let mut blank = hello.to_vec();
        blank[NOTE.start..TAG.end].fill(0);
        Aes256Gcm::new(&key)
            .open_in_place_detached(&nonce(hello), &blank, &mut note, &tag)
            .ok()
            .map(|()| note)
    }

    fn marker() -> Marker {
        Marker {
            server: PrivateKey::from_bytes(SERVER).public_key(),
            short_id: ShortId::from_hex("0a1b").unwrap(),
        }
    }

    /// Hellos that Xray 26.11.9 sent to a server with this key: they show that the key, the nonce
    /// and the note are what they should be.
    #[test]
    fn xrays_notes_can_be_read() {
        let capture: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/reality/xray_hello.json"))
                .unwrap();
        assert_eq!(
            capture["public_key"].as_str().unwrap(),
            marker().server.to_base64_url()
        );
        for browser in ["chrome", "firefox"] {
            let seen = &capture[browser];
            let hello = hex::decode(seen["hello"].as_str().unwrap()).unwrap();
            let client = hex::decode(seen["x25519"].as_str().unwrap()).unwrap();
            let client = PublicKeyBytes::from_bytes(client.try_into().unwrap());
            let note = read_note(&hello, &client).unwrap();
            assert_eq!(note[..4], [26, 11, 9, 0], "{browser}");
            let time = u32::from_be_bytes(note[4..8].try_into().unwrap());
            let recorded = seen["unix_time"].as_u64().unwrap();
            assert!(u64::from(time).abs_diff(recorded) <= 2, "{browser}");
            assert_eq!(note[8..], [0x0a, 0x1b, 0, 0, 0, 0, 0, 0], "{browser}");
        }
    }

    #[test]
    fn the_server_reads_our_note_and_nobody_changes_the_hello() {
        let client = PrivateKey::from_bytes([0x17; 32]);
        let mut hello: Vec<u8> = (0..=255).cycle().take(600).collect();
        hello[SESSION_ID_LENGTH] = 32;
        let before = hello.clone();
        marker().mark(&mut hello, client.as_bytes(), TIME).unwrap();
        assert_eq!(hello[..NOTE.start], before[..NOTE.start]);
        assert_eq!(hello[TAG.end..], before[TAG.end..]);

        let mut expected = [26, 11, 9, 0, 0, 0, 0, 0, 0x0a, 0x1b, 0, 0, 0, 0, 0, 0];
        expected[4..8].copy_from_slice(&(TIME as u32).to_be_bytes());
        assert_eq!(read_note(&hello, &client.public_key()), Some(expected));
        hello[300] ^= 1;
        assert_eq!(read_note(&hello, &client.public_key()), None);
    }

    #[test]
    fn hellos_and_keys_that_cannot_work_are_refused() {
        let private = [0x17; 32];
        let mut short = vec![0; TAG.end - 1];
        short[SESSION_ID_LENGTH] = 32;
        let empty_session_id = vec![0; 600];
        for mut hello in [Vec::new(), short, empty_session_id] {
            assert!(marker().mark(&mut hello, &private, TIME).is_err());
        }
        let mut hello = vec![0; 600];
        hello[SESSION_ID_LENGTH] = 32;
        let marker = Marker {
            server: PublicKeyBytes::from_bytes([0; 32]),
            ..marker()
        };
        assert!(marker.mark(&mut hello, &private, TIME).is_err());
    }
}
