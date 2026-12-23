// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Transport security and stream wrapping abstractions.
//!
//! Transports wrap already-owned streams. They do not listen, dial, or own the
//! application runtime, which keeps them usable as library components.

pub mod reality;

use crate::error::Result;
use crate::io::StreamIo;

/// Client-side transport wrapper.
#[allow(async_fn_in_trait)]
pub trait ClientTransport: Send + Sync {
    /// Wrapped stream returned after client-side negotiation.
    type Stream<S>: StreamIo
    where
        S: StreamIo + 'static;

    /// Wraps a client stream for an upstream server name.
    async fn wrap_client<S>(&self, stream: S, server_name: &str) -> Result<Self::Stream<S>>
    where
        S: StreamIo + 'static;
}

/// Server-side transport wrapper.
#[allow(async_fn_in_trait)]
pub trait ServerTransport: Send + Sync {
    /// Wrapped stream returned after server-side negotiation.
    type Stream<S>: StreamIo
    where
        S: StreamIo + 'static;

    /// Wraps an accepted stream after server-side negotiation.
    async fn wrap_server<S>(&self, stream: S) -> Result<Self::Stream<S>>
    where
        S: StreamIo + 'static;
}
