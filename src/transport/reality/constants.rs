// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Constants used by REALITY byte-level operations.

/// Number of bytes in a REALITY X25519 private or public key.
pub const X25519_KEY_LEN: usize = 32;

/// Maximum REALITY short ID length in bytes.
pub const MAX_SHORT_ID_LEN: usize = 8;

/// Number of bytes in the TLS ClientHello random field.
pub const CLIENT_RANDOM_LEN: usize = 32;

/// Number of bytes used as HKDF salt from the ClientHello random prefix.
pub const AUTH_KEY_SALT_LEN: usize = 20;

/// Number of nonce bytes used by AES-GCM from the ClientHello random suffix.
pub const AEAD_NONCE_LEN: usize = 12;

/// Number of plaintext metadata bytes stored in the REALITY session ID.
pub const METADATA_PLAINTEXT_LEN: usize = 16;

/// Number of sealed metadata bytes stored in the REALITY session ID.
pub const SEALED_METADATA_LEN: usize = 32;
