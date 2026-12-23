// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! X25519 and REALITY authentication key operations.

use aes_gcm::{Aes256Gcm, KeyInit};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use sha2::Sha256;
use tracing::{debug, warn};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::error::{Result, ZrayError};

use super::constants::{AUTH_KEY_SALT_LEN, CLIENT_RANDOM_LEN, X25519_KEY_LEN};

/// X25519 private key bytes used by REALITY.
#[derive(Clone, Debug, Eq, PartialEq, Zeroize)]
pub struct PrivateKey([u8; X25519_KEY_LEN]);

impl PrivateKey {
    /// Creates a private key from raw X25519 scalar bytes.
    pub const fn from_bytes(bytes: [u8; X25519_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Parses a private key from Xray-compatible raw URL-safe base64.
    pub fn from_base64_url(input: &str) -> Result<Self> {
        let key = Self(decode_key_base64_url(input, "private key")?);
        debug!(encoded_len = input.len(), "private key parsed");
        Ok(key)
    }

    /// Returns private key bytes.
    pub const fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }

    /// Encodes private key bytes as Xray-compatible raw URL-safe base64.
    pub fn to_base64_url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// Computes the corresponding X25519 public key.
    pub fn public_key(&self) -> PublicKeyBytes {
        let secret = StaticSecret::from(self.0);
        let public = PublicKeyBytes(PublicKey::from(&secret).to_bytes());
        debug!(key_len = X25519_KEY_LEN, "public key derived");
        public
    }

    /// Computes the X25519 shared secret with a peer public key.
    pub fn diffie_hellman(&self, peer: &PublicKeyBytes) -> SharedSecret {
        let secret = StaticSecret::from(self.0);
        let public = PublicKey::from(peer.0);
        let shared = SharedSecret(secret.diffie_hellman(&public).to_bytes());
        debug!(key_len = X25519_KEY_LEN, "shared secret derived");
        shared
    }
}

/// X25519 public key bytes used by REALITY.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKeyBytes([u8; X25519_KEY_LEN]);

impl PublicKeyBytes {
    /// Creates a public key from raw X25519 bytes.
    pub const fn from_bytes(bytes: [u8; X25519_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Parses a public key from Xray-compatible raw URL-safe base64.
    pub fn from_base64_url(input: &str) -> Result<Self> {
        let key = Self(decode_key_base64_url(input, "public key")?);
        debug!(encoded_len = input.len(), "public key parsed");
        Ok(key)
    }

    /// Returns public key bytes.
    pub const fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }

    /// Encodes public key bytes as Xray-compatible raw URL-safe base64.
    pub fn to_base64_url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

/// X25519 shared secret before REALITY's HKDF step.
#[derive(Clone, Debug, Eq, PartialEq, Zeroize)]
pub struct SharedSecret([u8; X25519_KEY_LEN]);

impl SharedSecret {
    /// Returns shared secret bytes.
    pub const fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }
}

/// REALITY authentication key derived from X25519 shared secret and
/// ClientHello random.
#[derive(Clone, Debug, Eq, PartialEq, Zeroize)]
pub struct AuthKey([u8; X25519_KEY_LEN]);

impl AuthKey {
    /// Derives the REALITY authentication key using HKDF-SHA256 with
    /// `client_random[..20]` as salt and `REALITY` as info.
    pub fn derive(shared_secret: &SharedSecret, client_random: &[u8; CLIENT_RANDOM_LEN]) -> Self {
        let hkdf = Hkdf::<Sha256>::new(
            Some(&client_random[..AUTH_KEY_SALT_LEN]),
            shared_secret.as_bytes(),
        );
        let mut output = [0; X25519_KEY_LEN];
        hkdf.expand(b"REALITY", &mut output)
            .expect("REALITY HKDF output length is fixed and valid");
        debug!(
            salt_len = AUTH_KEY_SALT_LEN,
            output_len = X25519_KEY_LEN,
            "auth key derived"
        );
        Self(output)
    }

    /// Returns the authentication key bytes.
    pub const fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }

    pub(super) fn cipher(&self) -> Result<Aes256Gcm> {
        Aes256Gcm::new_from_slice(&self.0).map_err(|_| {
            warn!(key_len = self.0.len(), "auth key length is invalid");
            ZrayError::Protocol {
                protocol: "reality",
                reason: "auth key length is invalid",
            }
        })
    }
}

fn decode_key_base64_url(input: &str, name: &'static str) -> Result<[u8; X25519_KEY_LEN]> {
    let decoded = URL_SAFE_NO_PAD.decode(input).map_err(|_| {
        warn!(
            key = name,
            encoded_len = input.len(),
            "key base64 is invalid"
        );
        ZrayError::Protocol {
            protocol: "reality",
            reason: name,
        }
    })?;
    let decoded_len = decoded.len();
    decoded.try_into().map_err(|_| {
        warn!(
            key = name,
            decoded_len,
            expected_len = X25519_KEY_LEN,
            "key length is invalid"
        );
        ZrayError::Protocol {
            protocol: "reality",
            reason: name,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PRIVATE_KEY: &str = "SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg";
    const TEST_PUBLIC_KEY: &str = "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ";

    #[test]
    fn derives_xray_public_key_from_private_key() {
        let private = PrivateKey::from_base64_url(TEST_PRIVATE_KEY).unwrap();
        let public = private.public_key();

        assert_eq!(public.to_base64_url(), TEST_PUBLIC_KEY);
    }
}
