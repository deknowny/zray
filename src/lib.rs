// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Outbound proxy protocols in Rust, wire-compatible with Xray.
//!
//! The crate is usable both as a ready-to-run proxy engine and as a protocol
//! library. Runtime code owns sockets, tasks, and shutdown; protocol code works
//! over generic `AsyncRead + AsyncWrite` streams; config code converts
//! Xray-compatible files into typed settings.

pub mod buf;
pub mod cli;
pub mod config;
pub mod core;
pub mod dns;
pub mod error;
pub mod io;
pub mod net;
pub mod observability;
pub mod proxy;
pub mod runtime;
pub mod session;
pub mod transport;

pub use error::{Result, ZrayError};
pub use io::{RelayStats, copy_bidirectional};
