// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Observability.
//!
//! The library should emit `tracing` events and keep subscriber setup at the
//! application/runtime boundary. Non-blocking writers must keep their guard
//! alive until shutdown.

use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::SubscriberBuilder;

use crate::error::Result;

/// Logging initialization result.
#[derive(Debug)]
pub struct LoggingGuard {
    /// Guard that flushes non-blocking tracing output on drop.
    pub worker_guard: WorkerGuard,
}

/// Initializes tracing for a binary/runtime embedding.
pub fn init_tracing() -> Result<LoggingGuard> {
    let (writer, worker_guard) = tracing_appender::non_blocking(std::io::stderr());
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let subscriber = SubscriberBuilder::default()
        .with_env_filter(filter)
        .with_writer(writer)
        .finish();
    let _ = tracing::subscriber::set_global_default(subscriber);
    Ok(LoggingGuard { worker_guard })
}
