// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Proxy protocol abstractions and implementations.
//!
//! Inbound implementations decode a client-facing protocol into a `Session`.
//! Outbound implementations encode a `Session` or destination into an upstream
//! protocol stream. Both sides are generic over IO so the same code can be used
//! by the binary runtime, integration tests, or embedders.

pub mod freedom;
pub mod socks;
pub mod vless;

use crate::error::Result;
use crate::io::StreamIo;
use crate::net::Destination;
use crate::session::{Session, SessionMetadata};

/// Context supplied by runtime code when an inbound accepts a stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceptContext {
    /// Metadata known before protocol decoding.
    pub metadata: Option<SessionMetadata>,
}

/// Context supplied by router/runtime code when an outbound opens a stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectContext {
    /// Session metadata that should influence protocol encoding.
    pub metadata: Option<SessionMetadata>,
}

/// Inbound protocol service over generic streams.
#[allow(async_fn_in_trait)]
pub trait InboundService: Send + Sync {
    /// Accepts and decodes an inbound protocol stream.
    async fn accept<S>(&self, stream: S, context: AcceptContext) -> Result<Session<S>>
    where
        S: StreamIo + 'static;
}

/// Outbound protocol service over generic streams.
#[allow(async_fn_in_trait)]
pub trait OutboundService: Send + Sync {
    /// Stream returned after outbound protocol setup.
    type Stream: StreamIo + 'static;

    /// Connects to a destination using the outbound protocol.
    async fn connect(
        &self,
        destination: &Destination,
        context: ConnectContext,
    ) -> Result<Session<Self::Stream>>;
}
