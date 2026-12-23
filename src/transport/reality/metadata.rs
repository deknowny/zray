// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! REALITY ClientHello session ID metadata sealing.

use aes_gcm::Nonce;
use aes_gcm::aead::AeadInPlace;
use tracing::{debug, warn};

use crate::error::{Result, ZrayError};

use super::constants::{
    AUTH_KEY_SALT_LEN, CLIENT_RANDOM_LEN, MAX_SHORT_ID_LEN, METADATA_PLAINTEXT_LEN,
    SEALED_METADATA_LEN,
};
use super::keys::AuthKey;
use super::short_id::ShortId;

/// Client metadata stored in REALITY's encrypted TLS session ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientMetadata {
    /// Client version: major, minor, patch.
    pub version: [u8; 3],
    /// Reserved byte preserved for Xray wire compatibility.
    pub reserved: u8,
    /// Unix timestamp encoded as big-endian seconds.
    pub unix_time: u32,
    /// Short ID padded to the fixed 8-byte server lookup representation.
    pub short_id: [u8; MAX_SHORT_ID_LEN],
}

impl ClientMetadata {
    /// Creates client metadata from version, unix time, and short ID.
    pub fn new(version: [u8; 3], unix_time: u32, short_id: &ShortId) -> Self {
        let metadata = Self {
            version,
            reserved: 0,
            unix_time,
            short_id: short_id.padded_bytes(),
        };
        debug!(
            version = ?version,
            unix_time,
            short_id_len = short_id.as_bytes().len(),
            "client metadata created"
        );
        metadata
    }

    /// Parses metadata from the 16-byte plaintext stored by Xray clients.
    pub fn from_plaintext(plaintext: [u8; METADATA_PLAINTEXT_LEN]) -> Self {
        let mut version = [0; 3];
        version.copy_from_slice(&plaintext[..3]);

        let mut time_bytes = [0; 4];
        time_bytes.copy_from_slice(&plaintext[4..8]);

        let mut short_id = [0; MAX_SHORT_ID_LEN];
        short_id.copy_from_slice(&plaintext[8..16]);

        let metadata = Self {
            version,
            reserved: plaintext[3],
            unix_time: u32::from_be_bytes(time_bytes),
            short_id,
        };
        debug!(
            version = ?metadata.version,
            unix_time = metadata.unix_time,
            "client metadata parsed"
        );
        metadata
    }

    /// Encodes metadata into the 16-byte plaintext used before AES-GCM sealing.
    pub fn to_plaintext(self) -> [u8; METADATA_PLAINTEXT_LEN] {
        let mut plaintext = [0; METADATA_PLAINTEXT_LEN];
        plaintext[..3].copy_from_slice(&self.version);
        plaintext[3] = self.reserved;
        plaintext[4..8].copy_from_slice(&self.unix_time.to_be_bytes());
        plaintext[8..16].copy_from_slice(&self.short_id);
        plaintext
    }
}

/// Seals client metadata into the 32-byte TLS session ID value used by REALITY.
///
/// `client_hello_raw` must be the exact ClientHello bytes used as AEAD
/// associated data: the whole ClientHello before the session ID is
/// replaced with the sealed bytes.
#[tracing::instrument(
    name = "r.seal",
    skip(auth_key, client_random, client_hello_raw, metadata),
    fields(aad_len = client_hello_raw.len(), version = ?metadata.version, unix_time = metadata.unix_time)
)]
pub fn seal_client_metadata(
    auth_key: &AuthKey,
    client_random: &[u8; CLIENT_RANDOM_LEN],
    client_hello_raw: &[u8],
    metadata: ClientMetadata,
) -> Result<[u8; SEALED_METADATA_LEN]> {
    debug!(
        aad_len = client_hello_raw.len(),
        version = ?metadata.version,
        unix_time = metadata.unix_time,
        "sealing client metadata"
    );
    let cipher = auth_key.cipher()?;
    let nonce = Nonce::from_slice(&client_random[AUTH_KEY_SALT_LEN..]);
    let mut buffer = metadata.to_plaintext().to_vec();
    let tag = cipher
        .encrypt_in_place_detached(nonce, client_hello_raw, &mut buffer)
        .map_err(|_| {
            warn!(aad_len = client_hello_raw.len(), "metadata seal failed");
            ZrayError::Protocol {
                protocol: "reality",
                reason: "metadata seal failed",
            }
        })?;

    let mut sealed = [0; SEALED_METADATA_LEN];
    sealed[..METADATA_PLAINTEXT_LEN].copy_from_slice(&buffer);
    sealed[METADATA_PLAINTEXT_LEN..].copy_from_slice(&tag);
    debug!(sealed_len = SEALED_METADATA_LEN, "client metadata sealed");
    Ok(sealed)
}

/// Opens the 32-byte REALITY session ID value into client metadata.
///
/// The associated data must be byte-for-byte identical to the ClientHello used
/// during sealing, including the unsealed session ID at the fixed TLS location.
#[tracing::instrument(
    name = "r.open",
    skip(auth_key, client_random, client_hello_raw, sealed),
    fields(aad_len = client_hello_raw.len(), sealed_len = SEALED_METADATA_LEN)
)]
pub fn open_client_metadata(
    auth_key: &AuthKey,
    client_random: &[u8; CLIENT_RANDOM_LEN],
    client_hello_raw: &[u8],
    sealed: &[u8; SEALED_METADATA_LEN],
) -> Result<ClientMetadata> {
    debug!(aad_len = client_hello_raw.len(), "opening client metadata");
    let cipher = auth_key.cipher()?;
    let nonce = Nonce::from_slice(&client_random[AUTH_KEY_SALT_LEN..]);
    let mut buffer = sealed[..METADATA_PLAINTEXT_LEN].to_vec();
    let tag = aes_gcm::Tag::from_slice(&sealed[METADATA_PLAINTEXT_LEN..]);

    cipher
        .decrypt_in_place_detached(nonce, client_hello_raw, &mut buffer, tag)
        .map_err(|_| {
            warn!(
                aad_len = client_hello_raw.len(),
                "metadata authentication failed"
            );
            ZrayError::Protocol {
                protocol: "reality",
                reason: "metadata authentication failed",
            }
        })?;

    let mut plaintext = [0; METADATA_PLAINTEXT_LEN];
    plaintext.copy_from_slice(&buffer);
    let metadata = ClientMetadata::from_plaintext(plaintext);
    debug!(
        version = ?metadata.version,
        unix_time = metadata.unix_time,
        "client metadata opened"
    );
    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::reality::{PrivateKey, PublicKeyBytes};

    const TEST_PRIVATE_KEY: &str = "SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg";
    const TEST_PUBLIC_KEY: &str = "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ";

    #[test]
    fn encodes_client_metadata_as_xray_session_id_plaintext() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let metadata = ClientMetadata::new([1, 8, 24], 0x66778899, &short_id);

        assert_eq!(
            metadata.to_plaintext(),
            [
                1, 8, 24, 0, 0x66, 0x77, 0x88, 0x99, 0x5e, 0xed, 0x0f, 0x1a, 0x2b, 0x3c, 0x4d, 0x6e
            ]
        );
        assert_eq!(
            ClientMetadata::from_plaintext(metadata.to_plaintext()),
            metadata
        );
    }

    #[test]
    fn seals_and_opens_client_metadata() {
        let auth_key = auth_key([
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ]);
        let client_random = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ];
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let metadata = ClientMetadata::new([1, 8, 24], 0x66778899, &short_id);
        let client_hello_raw = b"client hello bytes with original session id";

        let sealed =
            seal_client_metadata(&auth_key, &client_random, client_hello_raw, metadata).unwrap();
        let opened =
            open_client_metadata(&auth_key, &client_random, client_hello_raw, &sealed).unwrap();

        assert_ne!(&sealed[..METADATA_PLAINTEXT_LEN], metadata.to_plaintext());
        assert_eq!(opened, metadata);
    }

    #[test]
    fn rejects_metadata_when_associated_data_changes() {
        let client_random = [7; CLIENT_RANDOM_LEN];
        let auth_key = auth_key(client_random);
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let metadata = ClientMetadata::new([1, 8, 24], 0x66778899, &short_id);

        let sealed =
            seal_client_metadata(&auth_key, &client_random, b"original aad", metadata).unwrap();

        assert!(open_client_metadata(&auth_key, &client_random, b"changed aad", &sealed).is_err());
    }

    fn auth_key(client_random: [u8; CLIENT_RANDOM_LEN]) -> AuthKey {
        let private = PrivateKey::from_base64_url(TEST_PRIVATE_KEY).unwrap();
        let public = PublicKeyBytes::from_base64_url(TEST_PUBLIC_KEY).unwrap();
        AuthKey::derive(&private.diffie_hellman(&public), &client_random)
    }
}
