//! Sans-IO building blocks: protocols as pure state machines.
//!
//! A machine never touches a socket, a clock, a thread or a random source. It is given bytes,
//! the time and randomness ([`Env`]), and leaves bytes and a wake-up time behind. One thin
//! driver per platform moves the bytes; a test moves them itself, loses or delays some, and
//! replays the same run from a seed.
//!
//! - [`Pipe`], [`Duplex`]: bytes between two neighbours, with backpressure and half-close.
//! - [`Layer`]: one connection's protocol between the application above and the wire below
//!   (VLESS, Trojan, WebSocket, TLS). [`Stack`] puts one layer on another.
//! - [`PacketLayer`]: the same for datagrams carried by a byte stream.
//! - [`Multiplexer`]: many streams over connections it asks for (gRPC, HTTP/2, XHTTP).
//! - [`quic`]: the streams and datagrams of a QUIC connection.
//! - [`varint`]: QUIC's integers, which the protocols on it use too.
//! - [`Opening`], [`Progress`]: what the caller lets an opening cost and what it hears.
//! - [`DialError`]: what failed, for a person and for a machine.

#![forbid(unsafe_code)]

mod env;
mod error;
mod fragments;
mod layer;
mod multiplexer;
mod opening;
mod packets;
mod pipe;
pub mod quic;
mod settings;
mod target;
pub mod varint;

pub use env::{Env, Random, SeededRandom};
pub use error::{DialError, Reason, Stage};
pub use fragments::{
    Fragment, Fragments, MAX_BYTES as MAX_FRAGMENT_BYTES, MAX_WAITING as MAX_FRAGMENTED_PACKETS,
};
pub use layer::{DatagramCodec, Layer, PacketLayer, Stack, Transparent};
pub use multiplexer::{
    LinkEntry, LinkId, LinkState, Links, MAX_REPLAY, MOST_ALONE, Multiplexer, StreamEntry,
    StreamId, StreamState, Streams, Upload,
};
pub use opening::{Observer, Opening, Progress};
pub use packets::{MOST_WAITING, Packet, PacketDuplex, PacketPipe, SessionId};
pub use pipe::{Duplex, Pipe};
pub use settings::{
    CongestionControl, Hysteria1Settings, Hysteria2Settings, PortRange, QuicTls, TuicSettings,
    TuicUdpMode,
};
pub use target::{Host, Target};
