//! What proxy protocols over QUIC need around them.
//!
//! The protocol ([`Protocol`]) and QUIC (`zray-quic`) are machines without IO. Here is the rest:
//! a task that moves datagrams and keeps time (`connection`), tokio's stream interface
//! (`stream`), attempts within the caller's budget (`dial`), and one connection per server, or
//! two while the network loses much ([`Server`]).

#![forbid(unsafe_code)]

mod connection;
mod dial;
mod ending;
mod pool;
mod protocol;
mod server;
mod stream;
mod verifier;

pub use connection::{Parts, with_env};
pub use protocol::{Accepted, Protocol};
pub use server::{Server, server_name};
pub use verifier::verifier;
