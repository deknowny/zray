// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Typed error surface for zray.
//!
//! The project intentionally uses explicit `thiserror` error enums instead of
//! dynamic error containers. Module-specific errors should either live near the
//! module that owns the invariant or be represented here when they form part of
//! the public API.

#![allow(clippy::redundant_field_names)] // in code that thiserror generates

use thiserror::Error;

/// Convenient result alias used by public zray APIs.
pub type Result<T> = core::result::Result<T, ZrayError>;

/// Top-level typed error for library and runtime entry points.
#[derive(Debug, Error)]
pub enum ZrayError {
    /// A subsystem has a declared API surface but no active implementation.
    #[error("{component} is unavailable")]
    Unimplemented {
        /// Stable component name used in tests and diagnostics.
        component: &'static str,
    },

    /// A configuration document is syntactically invalid JSON.
    #[error("invalid JSON config: {source}")]
    JsonConfig {
        /// Original serde_json error with line/column information.
        #[from]
        source: serde_json::Error,
    },

    /// Network or filesystem IO failed at a runtime boundary.
    #[error("io error in {context}: {source}")]
    Io {
        /// Static operation name that failed.
        context: &'static str,
        /// Original IO error.
        source: std::io::Error,
    },

    /// A protocol message violated the expected wire format.
    #[error("protocol error in {protocol}: {reason}")]
    Protocol {
        /// Protocol or transport that rejected the data.
        protocol: &'static str,
        /// Static reason suitable for stable compatibility assertions.
        reason: &'static str,
    },

    /// A routing decision could not produce an outbound path.
    #[error("route not found for destination")]
    RouteNotFound,
}

impl ZrayError {
    /// Creates a typed unavailable-component error.
    pub const fn unimplemented(component: &'static str) -> Self {
        Self::Unimplemented { component }
    }

    /// Wraps an IO error with a static operation context.
    pub const fn io(context: &'static str, source: std::io::Error) -> Self {
        Self::Io { context, source }
    }
}
