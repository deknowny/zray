//! Hysteria 2, client side, as pure state machines: no sockets, clocks, threads or randomness
//! of its own.
//!
//! Sources: the project's public "Protocol" page, RFC 9000, 9114, 9204, 7541 and 7693, and
//! what the reference binary does on the wire.

#![forbid(unsafe_code)]

pub mod auth;
mod blake2b;
pub mod brutal;
pub mod client;
pub mod frame;
#[cfg(feature = "quic")]
mod over_quic;
pub mod salamander;
pub mod udp;

/// The login is an HTTP/3 request.
pub use zray_http3::{message as http3, qpack};
/// What the client needs from its connection.
pub use zray_machine::{quic, varint};
/// Without a mask the connection begins as Chrome's.
#[cfg(feature = "quic")]
pub use zray_quic_chrome::{chrome, flight};
