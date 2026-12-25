//! TUIC v5, client side, as pure state machines: no sockets, clocks, threads or randomness of
//! its own.
//!
//! Sources: the protocol's public description, RFC 9000 and 8446, and what servers do on the wire.

#![forbid(unsafe_code)]

pub mod client;
pub mod command;
