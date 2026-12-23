// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! TLS 1.3 session resumption: tickets from NewSessionTicket, kept per server name and used
//! once each (as Chrome does), so a reconnect resumes instead of a full handshake.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::crypto::{CipherSuite, HashAlg};

/// A resumable session.
#[derive(Clone)]
pub struct Ticket {
    pub ticket: Vec<u8>,
    pub psk: Vec<u8>,
    pub suite: CipherSuite,
    pub age_add: u32,
    pub received: Instant,
    pub lifetime: Duration,
    /// The ALPN the session agreed on (a resumed connection must agree on the same).
    pub alpn: Option<String>,
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Ticket")
            .field("suite", &self.suite)
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

impl Ticket {
    #[must_use]
    pub fn hash(&self) -> HashAlg {
        self.suite.hash()
    }

    /// Valid at `now` (with a minute of margin before the server's lifetime ends).
    #[must_use]
    pub fn is_fresh(&self, now: Instant) -> bool {
        let age = now.saturating_duration_since(self.received);
        age + Duration::from_secs(60) < self.lifetime
    }

    /// The obfuscated ticket age (RFC 8446 §4.2.11.1).
    #[must_use]
    pub fn obfuscated_age(&self, now: Instant) -> u32 {
        let age_ms = now.saturating_duration_since(self.received).as_millis() as u32;
        age_ms.wrapping_add(self.age_add)
    }
}

/// Where tickets live; shared by every connection of a client.
pub trait SessionStore: Send + Sync + std::fmt::Debug {
    /// A ticket for `key`, removed from the store (single use).
    fn take(&self, key: &str) -> Option<Ticket>;
    /// Keeps a ticket for `key`.
    fn put(&self, key: &str, ticket: Ticket);
}

/// In-memory store: up to [`MemoryStore::PER_KEY`] tickets per server, newest first.
#[derive(Debug, Default)]
pub struct MemoryStore {
    tickets: Mutex<HashMap<String, Vec<Ticket>>>,
}

impl MemoryStore {
    pub const PER_KEY: usize = 2;
    const MAX_KEYS: usize = 256;
}

impl SessionStore for MemoryStore {
    fn take(&self, key: &str) -> Option<Ticket> {
        let now = Instant::now();
        let mut tickets = self
            .tickets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let list = tickets.get_mut(key)?;
        list.retain(|ticket| ticket.is_fresh(now));
        let ticket = if list.is_empty() {
            None
        } else {
            Some(list.remove(0))
        };
        if list.is_empty() {
            tickets.remove(key);
        }
        ticket
    }

    fn put(&self, key: &str, ticket: Ticket) {
        let mut tickets = self
            .tickets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if tickets.len() >= Self::MAX_KEYS && !tickets.contains_key(key) {
            // Drop the stalest server's tickets.
            let now = Instant::now();
            tickets.retain(|_, list| list.iter().any(|ticket| ticket.is_fresh(now)));
            if tickets.len() >= Self::MAX_KEYS
                && let Some(oldest) = tickets
                    .iter()
                    .min_by_key(|(_, list)| list.first().map(|ticket| ticket.received))
                    .map(|(key, _)| key.clone())
            {
                tickets.remove(&oldest);
            }
        }
        let list = tickets.entry(key.to_owned()).or_default();
        list.insert(0, ticket);
        list.truncate(Self::PER_KEY);
    }
}
