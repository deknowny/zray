// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Core instance graph.
//!
//! The core module owns the high-level dependency graph assembled from typed
//! settings. It should stay independent from CLI concerns so the crate can be
//! embedded as a library.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use tracing::debug;

use crate::config::{Config, XrayConfig};
use crate::error::{Result, ZrayError};

/// Immutable runtime state shared by managers and tasks.
#[derive(Debug)]
pub struct InstanceState {
    /// Monotonic configuration revision.
    pub revision: u64,
    /// Current normalized configuration snapshot.
    pub config: Config,
}

/// Running zray instance.
#[derive(Debug)]
pub struct Instance {
    state: Arc<ArcSwap<InstanceState>>,
    next_revision: AtomicU64,
}

impl Instance {
    /// Builds an instance from normalized config without starting listeners.
    pub fn build(config: Config) -> Result<Self> {
        let state = InstanceState {
            revision: 0,
            config,
        };
        Ok(Self {
            state: Arc::new(ArcSwap::from_pointee(state)),
            next_revision: AtomicU64::new(1),
        })
    }

    /// Returns the current immutable state snapshot.
    pub fn state(&self) -> Arc<InstanceState> {
        self.state.load_full()
    }

    /// Atomically replaces the current normalized configuration snapshot.
    ///
    /// Existing tasks that already loaded a state keep using the old `Arc`.
    /// New calls to `state` observe the replacement immediately. Reload
    /// needs no locks in the stream processing
    /// path.
    pub fn reload(&self, config: Config) -> Arc<InstanceState> {
        let revision = self.next_revision.fetch_add(1, Ordering::Relaxed);
        let state = Arc::new(InstanceState { revision, config });
        self.state.store(Arc::clone(&state));
        debug!(revision, "config reloaded");
        state
    }

    /// Normalizes a raw Xray-compatible config and installs it atomically.
    pub fn reload_raw(&self, raw: XrayConfig) -> Result<Arc<InstanceState>> {
        Ok(self.reload(Config::normalize(raw)?))
    }

    /// Starts runtime-owned listeners and background tasks.
    pub async fn start(&self) -> Result<()> {
        Err(ZrayError::unimplemented("core::Instance::start"))
    }

    /// Initiates graceful shutdown and waits for owned tasks to finish.
    pub async fn shutdown(&self) -> Result<()> {
        Err(ZrayError::unimplemented("core::Instance::shutdown"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::InboundProtocol;

    #[test]
    fn reload_keeps_old_snapshot_and_publishes_new_state() {
        let initial = Config::normalize(
            XrayConfig::from_json(
                r#"{
                    "inbounds": [{ "tag": "first", "protocol": "socks", "settings": {} }]
                }"#,
            )
            .unwrap(),
        )
        .unwrap();
        let instance = Instance::build(initial).unwrap();
        let old = instance.state();

        let next = Config::normalize(
            XrayConfig::from_json(
                r#"{
                    "inbounds": [{ "tag": "second", "protocol": "socks", "settings": {} }]
                }"#,
            )
            .unwrap(),
        )
        .unwrap();
        let reloaded = instance.reload(next);
        let current = instance.state();

        assert_eq!(old.revision, 0);
        assert_eq!(old.config.inbounds[0].tag.as_deref(), Some("first"));
        assert_eq!(reloaded.revision, 1);
        assert_eq!(current.revision, 1);
        assert_eq!(current.config.inbounds[0].tag.as_deref(), Some("second"));
    }

    #[test]
    fn reload_raw_normalizes_before_publishing() {
        let initial = Config::default();
        let instance = Instance::build(initial).unwrap();
        let state = instance
            .reload_raw(
                XrayConfig::from_json(
                    r#"{
                        "inbounds": [{
                            "protocol": "socks",
                            "settings": { "auth": "password" }
                        }]
                    }"#,
                )
                .unwrap(),
            )
            .unwrap();

        assert!(matches!(
            state.config.inbounds[0].protocol,
            InboundProtocol::Socks(_)
        ));
        assert_eq!(instance.state().revision, 1);
    }
}
