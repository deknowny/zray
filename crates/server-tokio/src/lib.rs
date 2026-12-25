//! Sockets, clocks and names for the machines of `zray-server`.
//!
//! - [`accept`]: takes connections in.
//! - [`control`]: the control socket.
//! - [`serve`]: one client's connection, to a target by TCP or UDP, or to many by Mux.
//! - [`inbound`]: what the connections of one inbound share, and its list of users on the disk.
//! - [`memory`]: the limit for the bytes of all connections together.
//!
//! Not there yet: outside UDP ports that outlive their Mux connection.
//!
//! The server is meant for Linux. On Windows this crate is empty: it has no such sockets and files.
#![cfg(unix)]
#![forbid(unsafe_code)]

pub mod accept;
pub mod control;
mod dial;
pub mod inbound;
mod link;
pub mod memory;
mod mux;
pub mod serve;
mod store;
mod udp;
