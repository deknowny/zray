//! Outbound proxy protocols in Rust, wire-compatible with Xray.
//!
//! The crate is usable both as a ready-to-run proxy engine and as a protocol
//! library. Runtime code owns sockets, tasks, and shutdown; protocol code works
//! over generic `AsyncRead + AsyncWrite` streams; config code converts
//! Xray-compatible files into typed settings.

pub mod buf;
pub mod cli;
pub mod client;
pub mod config;
pub mod core;
pub mod dns;
pub mod error;
pub mod io;
pub mod link;
pub mod net;
pub mod observability;
pub mod proxy;
pub mod runtime;
pub mod session;
pub mod transport;

pub use error::{Result, ZrayError};
pub use io::{RelayStats, copy_bidirectional};
