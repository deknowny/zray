//! Browser TLS: one implementation of how a connection looks on the wire, for REALITY, MTProxy
//! FakeTLS and TLS transports.
//!
//! - [`profile`]: browser fingerprints taken from captures of real browsers (Chrome 159,
//!   Edge 159, Firefox 162, Safari 27; fixtures in `tests/fixtures`): cipher suites, extension order and
//!   permutation, GREASE, groups (X25519MLKEM768, X25519, P-256), ALPN, ALPS, certificate
//!   compression, ECH GREASE, padding.
//! - [`hello`]: the ClientHello generator for a profile, with real key shares.
//! - [`handshake`]: a TLS 1.3 client on that hello, without IO ([`layer`]: the same with the
//!   records after it, as a sans-IO layer; [`client`]: over a tokio stream): key exchange (X25519MLKEM768 / X25519 /
//!   P-256 / P-384 on HelloRetryRequest), key schedule, AES-GCM and ChaCha20-Poly1305 records,
//!   certificate verification ([`verify`]), session resumption ([`session`]), ALPN.
//! - [`faketls`]: MTProxy's FakeTLS: the same hello byte for byte with the proxy's signature in
//!   the random, and the record framing after it.
//! - [`shaping`]: how records look after the handshake (sizes, coalescing, the first flight,
//!   idle behaviour) so the stream reads as a browser's.
//!
//! Every cryptographic primitive is from `rock` (no C library, no BoringSSL, no Cronet).

#![forbid(unsafe_code)]

pub mod codec;
pub mod config;
pub mod crypto;
mod delegated;
pub mod error;
pub mod faketls;
pub mod handshake;
pub mod hello;
pub mod keyshare;
pub mod layer;
pub mod profile;
pub mod record;
pub mod rng;
pub mod session;
pub mod shaping;
pub mod sigalgs;
pub mod verify;

#[cfg(feature = "tokio")]
pub mod client;
#[cfg(feature = "tokio")]
pub mod stream;

pub use config::{ClientConfig, HelloMutator};
pub use error::Error;
pub use layer::Tls;
pub use profile::Profile;

#[cfg(feature = "tokio")]
pub use client::connect;
#[cfg(feature = "tokio")]
pub use stream::TlsStream;
