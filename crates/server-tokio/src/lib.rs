//! Sockets, clocks and names for the machines of `zray-server`.
//!
//! - [`accept`]: takes connections in.
//! - [`control`]: the control socket.
//! - [`serve`]: one client's connection, to a target by TCP or UDP, or to many by Mux.
//! - [`http`]: the same stream made of the requests of XHTTP, from a proxy.
//! - [`inbound`]: what the connections of one inbound share, and its list of users on the disk.
//! - [`memory`]: the limits for the bytes and outside sockets of all connections together.
//! - [`sockets`]: how many files the process needs.
//!
//! The server is meant for Linux. On Windows this crate is empty: it has no such sockets and files.
#![cfg(unix)]
#![forbid(unsafe_code)]

pub mod accept;
pub mod control;
mod dial;
pub mod http;
pub mod inbound;
mod link;
pub mod memory;
mod mux;
mod outside;
pub mod serve;
pub mod sockets;
mod store;
mod tunnel;
mod udp;
