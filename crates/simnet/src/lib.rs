//! A network in memory for sans-IO machines.
//!
//! No sockets, no threads, no clock: time jumps from one event to the next, and everything
//! that looks like chance comes from a seed. The same seed gives the same run, packet by
//! packet, so a failure found once can be replayed for as long as it takes to understand it;
//! [`Trace::digest`] compares two runs in one number.
//!
//! - [`Net`]: a phone, servers, and a [`Path`] to each with its delay, losses and [`Censor`].
//!   TCP is simulated down to segments, because censors count packets and cut at segment
//!   borders. UDP keeps its addresses, so a server sees a client move.
//! - [`World`]: runs a [`Client`] and the servers' [`Service`]s over it, and does to the phone
//!   what life does: another network, no network, sleep, sockets lost while asleep.
//! - [`hostile`]: a server that sends nonsense, for one layer at a time.
//! - [`messenger`]: what a messenger asks of a connection, and how long each step took.
//!
//! What it does not tell: the TCP here is a plain one (slow start, additive increase, selective
//! acknowledgements, no tail loss probe, no pacing), so times compare clients with each other
//! and say nothing exact about a real network. Nor is one of its connections ever faster than 128 KiB
//! for every round trip, see [`Path::rate`]. The censor's rules are models of what was
//! measured from outside, not the rules themselves.

#![forbid(unsafe_code)]

pub mod hostile;
pub mod messenger;
mod net;
mod path;
mod tcp;
mod trace;
mod world;

pub use net::{ConnectionId, Dial, Net, Peer, ServerId, Side, SocketId};
pub use path::{Burst, Censor, Freeze, HandshakeLimit, Path};
pub use tcp::TcpState;
pub use trace::{Cut, Fate, Record, Trace, What};
pub use world::{Client, Host, PacketService, Service, Usage, World};
