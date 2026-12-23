// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! OS randomness (getrandom: the platform's CSPRNG syscall, no user-space generator).

use crate::Error;

/// Fills `out` from the OS.
pub fn fill(out: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(out).map_err(|_| Error::Random)
}

/// `N` random bytes.
pub fn array<const N: usize>() -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

/// A random `u64`.
pub fn u64() -> Result<u64, Error> {
    Ok(u64::from_le_bytes(array()?))
}

/// A uniform value in `low..=high` (rejection sampling; `low <= high`).
pub fn range(low: u64, high: u64) -> Result<u64, Error> {
    debug_assert!(low <= high);
    let span = high - low;
    if span == u64::MAX {
        return u64();
    }
    let span = span + 1;
    let zone = u64::MAX - (u64::MAX % span);
    loop {
        let value = u64()?;
        if value < zone {
            return Ok(low + value % span);
        }
    }
}

/// Shuffles `items` uniformly (Fisher–Yates).
pub fn shuffle<T>(items: &mut [T]) -> Result<(), Error> {
    for index in (1..items.len()).rev() {
        let other = range(0, index as u64)? as usize;
        items.swap(index, other);
    }
    Ok(())
}
