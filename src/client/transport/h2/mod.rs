//! HTTP/2 for the transports that run over it: gRPC, XHTTP and the plain `h2`.
//!
//! - [`hpack`], [`connection`]: RFC 7541 and RFC 9113, the client's side.
//! - [`pool`]: which connection a new request goes to, and when to open another.
//! - [`tunnels`]: the [`Multiplexer`](zray_machine::Multiplexer) all of them share; a transport
//!   only says how one proxied connection becomes requests ([`tunnels::Tunnel`]).

pub(super) mod connection;
pub(super) mod hpack;
pub(super) mod pool;
#[cfg(test)]
mod simulated;
mod tables;
pub(super) mod tunnels;

pub(super) use hpack::Field;
