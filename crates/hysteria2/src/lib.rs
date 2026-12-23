//! Hysteria 2, client side, as pure state machines: no sockets, clocks, threads or randomness
//! of its own.
//!
//! Sources: the project's public "Protocol" page, RFC 9000, 9114, 9204, 7541 and 7693, and
//! what the reference binary does on the wire.

#![forbid(unsafe_code)]

pub mod auth;
mod blake2b;
pub mod brutal;
pub mod chrome;
pub mod client;
#[cfg(feature = "quic")]
pub mod flight;
pub mod frame;
pub mod http3;
#[cfg(feature = "quic")]
mod over_quic;
pub mod qpack;
pub mod quic;
pub mod salamander;
pub mod udp;
pub mod varint;
