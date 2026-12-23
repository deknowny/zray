// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! DNS service.
//!
//! DNS behavior must match Xray config semantics for hosts, cache behavior,
//! fakedns, domain strategy, and routing integration.

use std::net::IpAddr;

use crate::error::{Result, ZrayError};

/// DNS client settings after config normalization.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Settings {
    /// Static host mappings preserved from Xray config.
    pub hosts: Vec<(String, IpAddr)>,
}

/// DNS lookup service.
#[derive(Clone, Debug)]
pub struct Resolver {
    settings: Settings,
}

impl Resolver {
    /// Creates a resolver from typed settings.
    pub const fn new(settings: Settings) -> Self {
        Self { settings }
    }

    /// Returns the immutable DNS settings snapshot.
    pub const fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Resolves a domain name into IP addresses.
    pub async fn lookup(&self, _domain: &str) -> Result<Vec<IpAddr>> {
        Err(ZrayError::unimplemented("dns::Resolver::lookup"))
    }
}
