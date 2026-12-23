// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! REALITY certificate authentication primitives.
//!
//! REALITY authenticates its synthetic Ed25519 certificate by storing
//! `HMAC-SHA512(auth_key, ed25519_public_key)` in the certificate signature
//! field. This module exposes that byte-level operation for client-side
//! verification and server-side certificate construction.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use subtle::ConstantTimeEq;
use tracing::{debug, warn};

use crate::error::{Result, ZrayError};

use super::keys::AuthKey;

type HmacSha512 = Hmac<Sha512>;

/// Number of bytes in an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Number of bytes in REALITY's HMAC-SHA512 certificate signature.
pub const REALITY_CERTIFICATE_SIGNATURE_LEN: usize = 64;

/// REALITY certificate signature bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RealityCertificateSignature([u8; REALITY_CERTIFICATE_SIGNATURE_LEN]);

impl RealityCertificateSignature {
    /// Creates a signature from raw bytes.
    pub const fn from_bytes(bytes: [u8; REALITY_CERTIFICATE_SIGNATURE_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw signature bytes.
    pub const fn as_bytes(&self) -> &[u8; REALITY_CERTIFICATE_SIGNATURE_LEN] {
        &self.0
    }
}

/// Transcript material used by REALITY's optional ML-DSA certificate extension.
///
/// The server signs `HMAC-SHA512(auth_key, ed25519_public_key)`,
/// `client_hello.raw`, and `server_hello.raw` with ML-DSA-65. This type only
/// prepares the HMAC transcript input; ML-DSA signing and verification live in
/// a later layer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RealityMldsaTranscript {
    digest: [u8; REALITY_CERTIFICATE_SIGNATURE_LEN],
}

impl RealityMldsaTranscript {
    /// Builds the ML-DSA transcript digest input from certificate and handshake
    /// bytes.
    #[tracing::instrument(
        name = "r.mldsa",
        skip(auth_key, ed25519_public_key, client_hello_raw, server_hello_raw),
        fields(client_hello_len = client_hello_raw.len(), server_hello_len = server_hello_raw.len())
    )]
    pub fn from_handshakes(
        auth_key: &AuthKey,
        ed25519_public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
        client_hello_raw: &[u8],
        server_hello_raw: &[u8],
    ) -> Result<Self> {
        let mut mac = certificate_mac(auth_key)?;
        mac.update(ed25519_public_key);
        mac.update(client_hello_raw);
        mac.update(server_hello_raw);

        let mut digest = [0; REALITY_CERTIFICATE_SIGNATURE_LEN];
        digest.copy_from_slice(&mac.finalize().into_bytes());
        debug!(
            client_hello_len = client_hello_raw.len(),
            server_hello_len = server_hello_raw.len(),
            "ml-dsa transcript digest prepared"
        );
        Ok(Self { digest })
    }

    /// Returns the digest bytes that are signed or verified by ML-DSA-65.
    pub const fn as_bytes(&self) -> &[u8; REALITY_CERTIFICATE_SIGNATURE_LEN] {
        &self.digest
    }
}

/// Computes the REALITY certificate signature for an Ed25519 public key.
pub fn sign_certificate_public_key(
    auth_key: &AuthKey,
    ed25519_public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
) -> Result<RealityCertificateSignature> {
    let mut mac = certificate_mac(auth_key)?;
    mac.update(ed25519_public_key);

    let mut signature = [0; REALITY_CERTIFICATE_SIGNATURE_LEN];
    signature.copy_from_slice(&mac.finalize().into_bytes());
    debug!(
        public_key_len = ED25519_PUBLIC_KEY_LEN,
        signature_len = REALITY_CERTIFICATE_SIGNATURE_LEN,
        "certificate public key signed"
    );
    Ok(RealityCertificateSignature(signature))
}

/// Verifies the REALITY certificate signature for an Ed25519 public key.
pub fn verify_certificate_public_key(
    auth_key: &AuthKey,
    ed25519_public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
    signature: &RealityCertificateSignature,
) -> Result<bool> {
    let expected = sign_certificate_public_key(auth_key, ed25519_public_key)?;
    let verified = expected.as_bytes().ct_eq(signature.as_bytes()).into();
    if verified {
        debug!(
            signature_len = REALITY_CERTIFICATE_SIGNATURE_LEN,
            "certificate public key verified"
        );
    } else {
        warn!(
            signature_len = REALITY_CERTIFICATE_SIGNATURE_LEN,
            "certificate public key verification failed"
        );
    }
    Ok(verified)
}

fn certificate_mac(auth_key: &AuthKey) -> Result<HmacSha512> {
    HmacSha512::new_from_slice(auth_key.as_bytes()).map_err(|_| {
        warn!(
            key_len = auth_key.as_bytes().len(),
            "auth key length is invalid"
        );
        ZrayError::Protocol {
            protocol: "reality",
            reason: "auth key length is invalid",
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::reality::{AuthKey, CLIENT_RANDOM_LEN, PrivateKey, PublicKeyBytes};

    const TEST_PRIVATE_KEY: &str = "SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg";
    const TEST_PUBLIC_KEY: &str = "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ";

    #[test]
    fn signs_and_verifies_certificate_public_key() {
        let auth_key = auth_key();
        let public_key = [9; ED25519_PUBLIC_KEY_LEN];

        let signature = sign_certificate_public_key(&auth_key, &public_key).unwrap();

        assert!(verify_certificate_public_key(&auth_key, &public_key, &signature).unwrap());
    }

    #[test]
    fn rejects_modified_certificate_public_key_signature() {
        let auth_key = auth_key();
        let public_key = [9; ED25519_PUBLIC_KEY_LEN];
        let mut signature = *sign_certificate_public_key(&auth_key, &public_key)
            .unwrap()
            .as_bytes();
        signature[0] ^= 1;
        let signature = RealityCertificateSignature::from_bytes(signature);

        assert!(!verify_certificate_public_key(&auth_key, &public_key, &signature).unwrap());
    }

    #[test]
    fn prepares_mldsa_transcript_digest() {
        let auth_key = auth_key();
        let public_key = [9; ED25519_PUBLIC_KEY_LEN];
        let transcript = RealityMldsaTranscript::from_handshakes(
            &auth_key,
            &public_key,
            b"client hello",
            b"server hello",
        )
        .unwrap();

        assert_eq!(
            transcript.as_bytes().len(),
            REALITY_CERTIFICATE_SIGNATURE_LEN
        );
        assert_ne!(
            transcript.as_bytes(),
            &[0; REALITY_CERTIFICATE_SIGNATURE_LEN]
        );
    }

    fn auth_key() -> AuthKey {
        let private = PrivateKey::from_base64_url(TEST_PRIVATE_KEY).unwrap();
        let public = PublicKeyBytes::from_base64_url(TEST_PUBLIC_KEY).unwrap();
        let shared = private.diffie_hellman(&public);
        AuthKey::derive(&shared, &client_random())
    }

    fn client_random() -> [u8; CLIENT_RANDOM_LEN] {
        [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ]
    }
}
