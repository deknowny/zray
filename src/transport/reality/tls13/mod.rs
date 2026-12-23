// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! TLS 1.3 server side of REALITY (the client is the shared browser TLS,
//! `zray-browser-tls`, through `reality::client_tls`).

mod asn1;
mod crypto;
mod record;
mod server;
mod stream;

pub(crate) use asn1::parse_reality_certificate;
pub(crate) use stream::{RealityTlsStream, accept};
