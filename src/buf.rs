// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Buffer management.
//!
//! This module centralizes `Bytes`, `BytesMut`, buffer pooling, and copy loop
//! allocation policy so protocol modules can share the same ownership and
//! retention rules.

use bytes::{Bytes, BytesMut};

use crate::error::{Result, ZrayError};

/// Owned immutable payload used across protocol boundaries.
pub type Payload = Bytes;

/// Mutable buffer used while decoding or assembling protocol frames.
pub type PayloadMut = BytesMut;

/// Buffer pool configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PoolSettings {
    /// Default capacity for newly acquired buffers.
    pub default_capacity: usize,
    /// Maximum retained capacity before a buffer should be dropped.
    pub max_retain_capacity: usize,
}

impl Default for PoolSettings {
    fn default() -> Self {
        Self {
            default_capacity: 16 * 1024,
            max_retain_capacity: 64 * 1024,
        }
    }
}

/// Buffer pool for reusable payload buffers.
#[derive(Clone, Debug)]
pub struct BufferPool {
    settings: PoolSettings,
}

impl BufferPool {
    /// Creates a buffer pool from settings.
    pub const fn new(settings: PoolSettings) -> Self {
        Self { settings }
    }

    /// Returns the settings controlling buffer retention.
    pub const fn settings(&self) -> PoolSettings {
        self.settings
    }

    /// Acquires a mutable payload buffer.
    pub fn acquire(&self) -> Result<PayloadMut> {
        Err(ZrayError::unimplemented("buf::BufferPool::acquire"))
    }

    /// Releases a mutable payload buffer back to the pool.
    pub fn release(&self, _buffer: PayloadMut) -> Result<()> {
        Err(ZrayError::unimplemented("buf::BufferPool::release"))
    }
}
