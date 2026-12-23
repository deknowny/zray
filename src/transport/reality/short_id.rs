// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! REALITY short ID representation.

use arrayvec::ArrayVec;
use tracing::{debug, warn};
use zeroize::Zeroize;

use crate::error::{Result, ZrayError};

use super::constants::MAX_SHORT_ID_LEN;

/// REALITY short ID stored in fixed-capacity memory.
#[derive(Clone, Debug, Eq, PartialEq, Zeroize)]
pub struct ShortId {
    bytes: ArrayVec<u8, MAX_SHORT_ID_LEN>,
}

impl ShortId {
    /// Creates a short ID from raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut short_id = ArrayVec::new();
        short_id.try_extend_from_slice(bytes).map_err(|_| {
            warn!(
                len = bytes.len(),
                max_len = MAX_SHORT_ID_LEN,
                "short id is too long"
            );
            ZrayError::Protocol {
                protocol: "reality",
                reason: "short id is too long",
            }
        })?;
        debug!(len = bytes.len(), "short id parsed");
        Ok(Self { bytes: short_id })
    }

    /// Parses a short ID from Xray-compatible lowercase or uppercase hex.
    pub fn from_hex(input: &str) -> Result<Self> {
        if input.len() > MAX_SHORT_ID_LEN * 2 || !input.len().is_multiple_of(2) {
            warn!(
                hex_len = input.len(),
                max_hex_len = MAX_SHORT_ID_LEN * 2,
                "short id hex length is invalid"
            );
            return Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "short id hex length is invalid",
            });
        }

        let decoded = hex::decode(input).map_err(|_| {
            warn!(hex_len = input.len(), "short id hex is invalid");
            ZrayError::Protocol {
                protocol: "reality",
                reason: "short id hex is invalid",
            }
        })?;
        Self::from_bytes(&decoded)
    }

    /// Returns the raw short ID bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the short ID in the fixed 8-byte representation used by Xray's
    /// REALITY server-side lookup.
    pub fn padded_bytes(&self) -> [u8; MAX_SHORT_ID_LEN] {
        let mut padded = [0; MAX_SHORT_ID_LEN];
        padded[..self.bytes.len()].copy_from_slice(&self.bytes);
        padded
    }

    /// Encodes the short ID as lowercase hex.
    pub fn to_hex(&self) -> String {
        hex::encode(self.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_pads_short_id_for_lookup() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();

        assert_eq!(short_id.as_bytes(), &[94, 237, 15, 26, 43, 60, 77, 110]);
        assert_eq!(short_id.padded_bytes(), [94, 237, 15, 26, 43, 60, 77, 110]);
        assert_eq!(short_id.to_hex(), "5eed0f1a2b3c4d6e");

        let short = ShortId::from_hex("abcd").unwrap();
        assert_eq!(short.padded_bytes(), [171, 205, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn rejects_invalid_short_id_hex() {
        assert!(ShortId::from_hex("0").is_err());
        assert!(ShortId::from_hex("5eed0f1a2b3c4d6e00").is_err());
        assert!(ShortId::from_hex("not-hex").is_err());
    }
}
