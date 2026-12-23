// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! REALITY transport.
//!
//! REALITY preserves Xray-compatible wire image, ClientHello details, short ID
//! handling, and Vision interaction while wrapping generic streams.

mod accept;
mod browser_choice;
mod certificate;
mod client_hello;
mod client_tls;
mod constants;
mod keys;
mod metadata;
mod service;
mod short_id;
pub(crate) mod tls13;

pub use accept::{AcceptedClientHello, accept_client_hello, accept_client_hello_at};
pub use browser_choice::{BrowserChoice, UnknownBrowser};
pub use certificate::{
    ED25519_PUBLIC_KEY_LEN, REALITY_CERTIFICATE_SIGNATURE_LEN, RealityCertificateSignature,
    RealityMldsaTranscript, sign_certificate_public_key, verify_certificate_public_key,
};
pub use client_hello::{ClientHello, ClientHelloMut};
pub use client_tls::RealityClientStream;
pub use constants::{
    AEAD_NONCE_LEN, AUTH_KEY_SALT_LEN, CLIENT_RANDOM_LEN, MAX_SHORT_ID_LEN, METADATA_PLAINTEXT_LEN,
    SEALED_METADATA_LEN, X25519_KEY_LEN,
};
pub use keys::{AuthKey, PrivateKey, PublicKeyBytes, SharedSecret};
pub use metadata::{ClientMetadata, open_client_metadata, seal_client_metadata};
pub use service::{
    Client, ClientSettings, FallbackDestination, RealityFallback, RealityServerDecision,
    RealityServerStreamDecision, RealityStream, SealedClientHello, Server, ServerSettings,
    parse_client_hello_record,
};
pub use short_id::ShortId;
