// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Command-line entry point for the zray runtime.

#[tokio::main]
async fn main() {
    if let Err(error) = zray::cli::run_from_env().await {
        eprintln!("zray: {error}");
        std::process::exit(1);
    }
}
