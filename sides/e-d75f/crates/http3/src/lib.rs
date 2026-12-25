//! HTTP/3, client side, as pure state machines: no sockets, clocks, threads or randomness.
//!
//! - [`qpack`], [`message`]: the bytes of RFC 9204 and 9114.
//! - [`connection`]: many requests on one QUIC connection ([`zray_machine::quic`]).

#![forbid(unsafe_code)]

pub mod connection;
mod frames;
pub mod message;
pub mod qpack;
