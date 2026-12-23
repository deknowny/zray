//! Hysteria 1 (protocol version 3), client side, as pure state machines: no sockets, clocks,
//! threads or randomness of its own.
//!
//! Sources: the project's public "Protocol" page for version 1, RFC 9000 and 9221, and what
//! servers do on the wire. Hysteria 2 is another protocol, see `zray-hysteria2`.

#![forbid(unsafe_code)]

pub mod client;
pub mod message;
pub mod xplus;
