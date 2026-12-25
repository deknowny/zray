//! The accepting side of VLESS as pure state machines: no sockets, clocks, files or threads.
//!
//! - [`request`]: what a client asks for, read from bytes that may arrive one by one.
//! - [`connection`]: one connection from its first byte to its end.
//! - [`control`]: requests to the control socket and replies.
//! - [`counters`]: bytes and presence by user, inbound and outbound.
//! - [`datagrams`]: UDP by command 2.
//! - [`egress`]: where clients may go through the server.
//! - [`limits`]: how much strangers and users may take.
//! - [`mux`]: the frames in which one connection carries many streams and datagrams.
//! - [`sessions`]: the streams and datagrams of one Mux connection.
//! - [`users`]: who may enter through one inbound, changed in batches while it works, and the
//!   list as it lies on the disk.
//!
//! Sources: the protocol's public description and what programs do on the wire.

#![forbid(unsafe_code)]

pub mod connection;
pub mod control;
pub mod counters;
pub mod datagrams;
pub mod egress;
pub mod limits;
pub mod mux;
pub mod request;
pub mod sessions;
pub mod users;
