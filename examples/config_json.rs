// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

use zray::Result;
use zray::config::{Config, InboundProtocol, OutboundProtocol, XrayConfig};

fn main() -> Result<()> {
    let json = r#"
    {
      "inbounds": [
        {
          "tag": "socks-in",
          "protocol": "socks",
          "settings": {
            "auth": "password",
            "accounts": [
              { "user": "alice", "pass": "secret" }
            ],
            "udp": true
          }
        }
      ],
      "outbounds": [
        {
          "tag": "vless-out",
          "protocol": "vless",
          "settings": {
            "vnext": [
              {
                "address": "server.example",
                "port": 443,
                "users": [
                  {
                    "id": "00112233-4455-6677-8899-aabbccddeeff",
                    "email": "user@example.com",
                    "flow": "xtls-rprx-vision",
                    "encryption": "none"
                  }
                ]
              }
            ]
          },
          "streamSettings": {
            "security": "reality",
            "realitySettings": {
              "serverName": "server.example",
              "publicKey": "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ",
              "shortId": "5eed0f1a2b3c4d6e",
              "fingerprint": "chrome",
              "spiderX": "/"
            }
          }
        }
      ],
      "routing": {
        "rules": [
          {
            "outboundTag": "vless-out",
            "domain": ["domain:example.com"],
            "port": "443",
            "network": "tcp",
            "protocol": ["tls"]
          }
        ]
      }
    }
    "#;

    let raw = XrayConfig::from_json(json)?;
    let config = Config::normalize(raw)?;

    for inbound in &config.inbounds {
        match &inbound.protocol {
            InboundProtocol::Socks(settings) => {
                println!(
                    "inbound {}: socks auth={} udp={} accounts={}",
                    inbound.tag.as_deref().unwrap_or(""),
                    settings.auth_enabled,
                    settings.udp_enabled,
                    settings.accounts.len()
                );
            }
            InboundProtocol::Vless { settings, reality } => {
                println!(
                    "inbound {}: vless users={} reality={}",
                    inbound.tag.as_deref().unwrap_or(""),
                    settings.users.len(),
                    reality.is_some()
                );
            }
        }
    }

    for outbound in &config.outbounds {
        match &outbound.protocol {
            OutboundProtocol::Freedom(settings) => {
                println!(
                    "outbound {}: freedom strategy={:?} redirect={:?}",
                    outbound.tag.as_deref().unwrap_or(""),
                    settings.domain_strategy,
                    settings.redirect
                );
            }
            OutboundProtocol::Vless {
                settings,
                server,
                reality,
            } => {
                println!(
                    "outbound {}: vless user={} target={:?} reality={}",
                    outbound.tag.as_deref().unwrap_or(""),
                    settings.user.email.as_deref().unwrap_or(""),
                    server,
                    reality.is_some()
                );
            }
        }
    }

    Ok(())
}
