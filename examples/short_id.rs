// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

use zray::Result;
use zray::transport::reality::ShortId;

fn main() -> Result<()> {
    let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e")?;

    println!("short id hex: {}", short_id.to_hex());
    println!("raw bytes:    {:?}", short_id.as_bytes());
    println!("server key:   {:?}", short_id.padded_bytes());

    Ok(())
}
