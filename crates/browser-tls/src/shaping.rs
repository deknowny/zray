// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! How the stream looks after the handshake: record sizes, padding, the first flight and
//! idle behaviour, taken from captured browser flows (`tests/fixtures/flows`).
//!
//! Chrome 153 over HTTP/2 (record lengths on the wire, client to server):
//! ChangeCipherSpec 1, Finished 53 (or EncryptedExtensions with ALPS + Finished 63), HTTP/2
//! preface + SETTINGS + WINDOW_UPDATE 87, the first request's HEADERS ~370-470, SETTINGS ACK
//! 26 after the server's SETTINGS, then nothing while the page idles (no keepalive from the
//! client for minutes; a PING only answers the server's). Records follow the application's
//! writes: one record per write, up to 16 KiB; BoringSSL does not pad.
//!
//! What this module adds for transports that carry MTProto (whose own packet sizes are a
//! signature): [`Padding::Browser`] lengthens small records to sizes seen in browser flows
//! (opt-in; [`Shaping::mtproto`] no longer pads, see there), [`FirstFlight`] cuts the first application bytes of a FakeTLS stream like Chrome's first
//! flight, and [`keepalive_interval`] spaces idle keepalives the way a browser tab's
//! traffic is spaced (long and irregular) instead of a fixed timer.

use std::time::Duration;

use crate::profile::Profile;
use crate::{Error, rng};

/// Record padding policy for TLS 1.3 records (inside the encryption; the peer strips it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Padding {
    /// No padding: exactly the browser's record sizes for the same writes.
    None,
    /// Small records grow to a size drawn from browser flows (see [`browser_padded_len`]).
    Browser,
}

/// Write-side shaping of a TLS stream.
#[derive(Clone, Copy, Debug)]
pub struct Shaping {
    /// Largest plaintext per record (BoringSSL: 16384).
    pub max_record: usize,
    pub padding: Padding,
    /// The first application records go unpadded whatever `padding` says: a browser's
    /// HTTP/2 prelude (preface + SETTINGS + WINDOW_UPDATE 87, then HEADERS) keeps its exact
    /// sizes; MTProto comes after it.
    pub exact_first_records: usize,
}

impl Shaping {
    /// The browser's own behaviour: one record per write, no padding.
    #[must_use]
    pub const fn browser_exact() -> Self {
        Self {
            max_record: crate::record::MAX_PLAINTEXT,
            padding: Padding::None,
            exact_first_records: 0,
        }
    }

    /// For MTProto carried inside the browser's own protocol (HTTP/2 to a WEB relay): exactly
    /// the browser's records, unpadded. WebView does not pad its records (BoringSSL pads
    /// nothing), so padding small records to a fixed set of sizes made
    /// every request a recognisable size that the host's system TLS never produces.
    #[must_use]
    pub const fn mtproto() -> Self {
        Self::browser_exact()
    }
}

impl Default for Shaping {
    fn default() -> Self {
        Self::browser_exact()
    }
}

/// Client-to-server record lengths (on the wire, with the 17 bytes of AEAD overhead) seen in
/// Chrome flows after the handshake: control frames, small requests, XHR bodies.
const BROWSER_SMALL_RECORDS: &[usize] = &[
    26, 34, 39, 47, 53, 63, 87, 112, 157, 198, 243, 296, 376, 412, 469, 531, 604, 688, 774, 862,
    951, 1046, 1180, 1309,
];

/// The plaintext length to pad a record of `len` content bytes to under
/// [`Padding::Browser`]: a record below 1.3 KB takes one of the browser lengths at or above
/// it, chosen at random among the next three, so equal MTProto packets do not give equal
/// records; larger records stay as they are (bulk transfers are 16 KiB records in browsers
/// too).
pub fn browser_padded_len(len: usize) -> Result<usize, Error> {
    // Content + content type byte + tag = wire length.
    let wire = len + 1 + crate::crypto::TAG_LEN;
    let candidates: Vec<usize> = BROWSER_SMALL_RECORDS
        .iter()
        .copied()
        .filter(|size| *size >= wire)
        .take(3)
        .collect();
    if candidates.is_empty() {
        return Ok(len);
    }
    let pick = candidates[rng::range(0, candidates.len() as u64 - 1)? as usize];
    Ok(pick - 1 - crate::crypto::TAG_LEN)
}

/// The first application bytes of a FakeTLS stream, cut into records like the browser's
/// first flight after its handshake (wire lengths; FakeTLS records carry no AEAD overhead, so
/// payload = wire length): Chrome's Finished (53) and preface (87), then the rest; Safari's
/// Finished (53) then the rest.
#[derive(Clone, Debug)]
pub struct FirstFlight {
    sizes: Vec<usize>,
}

impl FirstFlight {
    #[must_use]
    pub fn new(profile: Profile) -> Self {
        Self {
            sizes: match profile {
                Profile::Chrome | Profile::AndroidWebView | Profile::TelegramAndroid => {
                    vec![53, 87]
                }
                Profile::Safari => vec![53],
            },
        }
    }

    /// Splits `data` into record payloads: the first-flight sizes while they last, then
    /// records of at most `max_record`.
    pub fn split<'a>(&mut self, mut data: &'a [u8], max_record: usize) -> Vec<&'a [u8]> {
        let mut out = Vec::new();
        while !data.is_empty() {
            let size = if self.sizes.is_empty() {
                max_record
            } else {
                // Only cut where the rest is not a tiny record (a 1-10 byte record is not a
                // browser's): with too little left, the remainder joins this record.
                let wanted = self.sizes.remove(0);
                if data.len() <= wanted + 16 {
                    data.len()
                } else {
                    wanted
                }
            };
            let take = size.min(data.len()).min(max_record);
            out.push(&data[..take]);
            data = &data[take..];
        }
        out
    }

    /// Whether the first flight is still being shaped.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.sizes.is_empty()
    }
}

/// How long an idle connection waits before its next keepalive: browsers send nothing on an
/// idle tab for minutes, and when traffic resumes its spacing is irregular. The interval is
/// drawn around `base` from [0.75 base, 1.5 base] so keepalives never form a fixed rhythm.
pub fn keepalive_interval(base: Duration) -> Duration {
    let millis = base.as_millis() as u64;
    let low = millis * 3 / 4;
    let high = millis * 3 / 2;
    let chosen = rng::range(low, high.max(low)).unwrap_or(millis);
    Duration::from_millis(chosen)
}

/// A short random delay that breaks up bursts of back-to-back small writes (0..=`max_ms`).
pub fn jitter(max_ms: u64) -> Duration {
    Duration::from_millis(rng::range(0, max_ms).unwrap_or(0))
}
