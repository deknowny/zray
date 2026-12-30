//! A QUIC client as a pure state machine: datagrams, time and randomness go in; datagrams, a
//! wake-up time, streams and events come out. No sockets, clocks, threads or tokio.
//! The feature `tokio` adds [`Sockets`], the thin layer below it.
//!
//! Loss recovery, flow control and streams are quinn-proto's. Ours are TLS 1.3 inside QUIC on
//! rock ([`Hello`] decides how it looks), masking of whole packets ([`PacketMask`]), moving to
//! another port or network, a fixed sending pace, and errors that name the stage and the reason.

#![forbid(unsafe_code)]

mod arrivals;
pub mod bbr;
mod keys;
mod machine;
mod pace;
mod recovery;
#[cfg(feature = "tokio")]
mod sockets;
pub mod spare;
mod streams;
mod tls;
mod window;

#[cfg(any(test, feature = "testing"))]
#[cfg_attr(not(test), allow(dead_code, unused_imports))] // Other crates get only the server.
pub mod testing;
#[cfg(test)]
mod tests;

pub use keys::initial;
pub use machine::{Config, Event, PacketMask, Path, Quic, Read, Transmit, Write};
pub use quinn_proto::{Dir, StreamId, TransportConfig, VarInt};

/// What decides how much to send. The BBR of quinn-proto is left out on purpose: it overfills
/// queues, [`bbr`] is the one to take.
pub mod congestion {
    pub use crate::recovery::Recovering;
    pub use quinn_proto::congestion::{
        Controller, ControllerFactory, ControllerMetrics, CubicConfig, NewRenoConfig,
    };
}

#[cfg(feature = "tokio")]
pub use sockets::{Bind, Sockets};
pub use tls::Hello;
/// For the fuzzer.
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub use crate::arrivals::fuzz as arrivals;
    pub use crate::tls::fuzzing::*;
}
