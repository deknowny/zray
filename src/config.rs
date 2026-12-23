// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Xray-compatible configuration.
//!
//! Config parsing preserves Xray field names at the JSON boundary and converts
//! supported protocol sections into typed settings used by zray modules.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{debug, warn};

use crate::error::{Result, ZrayError};
use crate::net::{Destination, Host, Network};
use crate::proxy::{freedom, socks, vless};
use crate::transport::reality::{
    BrowserChoice, ClientSettings as RealityClientSettings, PrivateKey, PublicKeyBytes,
    ServerSettings as RealityServerSettings, ShortId,
};

/// Raw top-level Xray configuration document.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct XrayConfig {
    /// Inbound protocol entries from the Xray document.
    #[serde(default)]
    pub inbounds: Vec<Value>,
    /// Outbound protocol entries from the Xray document.
    #[serde(default)]
    pub outbounds: Vec<Value>,
    /// Routing section preserved from the Xray document.
    #[serde(default)]
    pub routing: Option<Value>,
    /// DNS section preserved from the Xray document.
    #[serde(default)]
    pub dns: Option<Value>,
    /// Logging section preserved from the Xray document.
    #[serde(default)]
    pub log: Option<Value>,
}

impl XrayConfig {
    /// Parses an Xray-compatible JSON configuration document.
    pub fn from_json(input: &str) -> Result<Self> {
        Ok(serde_json::from_str(input)?)
    }
}

/// Normalized runtime configuration for supported zray components.
#[derive(Clone, Debug, Default)]
pub struct Config {
    /// Original Xray-compatible configuration.
    pub raw: XrayConfig,
    /// Typed inbound entries in config order.
    pub inbounds: Vec<InboundConfig>,
    /// Typed outbound entries in config order.
    pub outbounds: Vec<OutboundConfig>,
}

impl Config {
    /// Builds normalized config from a raw Xray config.
    pub fn normalize(raw: XrayConfig) -> Result<Self> {
        let inbounds = raw
            .inbounds
            .iter()
            .map(parse_inbound)
            .collect::<Result<Vec<_>>>()?;
        let outbounds = raw
            .outbounds
            .iter()
            .map(parse_outbound)
            .collect::<Result<Vec<_>>>()?;
        if has_routing_rules(raw.routing.as_ref()) {
            return Err(unsupported("routing rules are unsupported"));
        }
        debug!(
            inbound_count = inbounds.len(),
            outbound_count = outbounds.len(),
            "config normalized"
        );
        Ok(Self {
            raw,
            inbounds,
            outbounds,
        })
    }
}

/// Normalized inbound entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundConfig {
    /// Optional inbound tag.
    pub tag: Option<String>,
    /// Optional listen address from the Xray inbound entry.
    pub listen: Option<String>,
    /// Optional listen port from the Xray inbound entry.
    pub port: Option<u16>,
    /// Protocol-specific inbound settings.
    pub protocol: InboundProtocol,
}

/// Supported inbound protocols.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InboundProtocol {
    /// SOCKS inbound settings.
    Socks(socks::Settings),
    /// VLESS inbound settings and optional REALITY server settings.
    Vless {
        /// VLESS settings.
        settings: vless::InboundSettings,
        /// REALITY server settings from `streamSettings.realitySettings`.
        reality: Option<RealityServerSettings>,
    },
}

/// Normalized outbound entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboundConfig {
    /// Optional outbound tag.
    pub tag: Option<String>,
    /// Protocol-specific outbound settings.
    pub protocol: OutboundProtocol,
}

/// Supported outbound protocols.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutboundProtocol {
    /// Freedom direct outbound settings.
    Freedom(freedom::Settings),
    /// VLESS outbound settings, upstream endpoint, and optional REALITY client.
    Vless {
        /// VLESS settings.
        settings: vless::OutboundSettings,
        /// Upstream VLESS server endpoint.
        server: Destination,
        /// REALITY client settings from `streamSettings.realitySettings`.
        reality: Option<RealityClientSettings>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawProxyEntry {
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    listen: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    protocol: String,
    #[serde(default)]
    settings: Value,
    #[serde(default)]
    sniffing: Option<RawSniffingSettings>,
    #[serde(default)]
    stream_settings: Option<RawStreamSettings>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawStreamSettings {
    #[serde(default)]
    security: Option<String>,
    #[serde(default)]
    reality_settings: Option<RawRealitySettings>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRealitySettings {
    #[serde(default)]
    target: Option<StringOrNumber>,
    #[serde(default)]
    dest: Option<StringOrNumber>,
    #[serde(default)]
    server_names: Vec<String>,
    #[serde(default)]
    private_key: Option<String>,
    #[serde(default)]
    min_client_ver: Option<String>,
    #[serde(default)]
    max_client_ver: Option<String>,
    #[serde(default)]
    max_time_diff: Option<u64>,
    #[serde(default)]
    xver: Option<u8>,
    #[serde(default)]
    short_ids: Vec<String>,
    #[serde(default)]
    limit_fallback_upload: RawFallbackLimit,
    #[serde(default)]
    limit_fallback_download: RawFallbackLimit,
    #[serde(default)]
    fingerprint: Option<String>,
    #[serde(default)]
    server_name: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    short_id: Option<String>,
    #[serde(default)]
    spider_x: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
struct RawFallbackLimit {
    #[serde(default)]
    bytes_per_sec: u64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum StringOrNumber {
    String(String),
    Number(u16),
}

impl StringOrNumber {
    fn into_string(self) -> String {
        match self {
            Self::String(value) => value,
            Self::Number(value) => value.to_string(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSniffingSettings {
    #[serde(default)]
    enabled: bool,
}

/// Fails instead of silently ignoring a setting that would change where traffic goes.
fn unsupported(reason: &'static str) -> ZrayError {
    warn!(reason, "config feature is unsupported");
    ZrayError::Protocol {
        protocol: "config",
        reason,
    }
}

fn has_routing_rules(routing: Option<&Value>) -> bool {
    routing
        .and_then(|routing| routing.get("rules"))
        .and_then(Value::as_array)
        .is_some_and(|rules| !rules.is_empty())
}

fn parse_inbound(value: &Value) -> Result<InboundConfig> {
    let raw: RawProxyEntry = serde_json::from_value(value.clone())?;
    if raw.sniffing.is_some_and(|sniffing| sniffing.enabled) {
        return Err(unsupported("inbound sniffing is unsupported"));
    }
    let protocol = match raw.protocol.as_str() {
        "socks" | "mixed" => InboundProtocol::Socks(parse_socks_inbound(raw.settings)?),
        "vless" => InboundProtocol::Vless {
            settings: parse_vless_inbound(raw.settings)?,
            reality: parse_reality_server_settings(raw.stream_settings.as_ref())?,
        },
        _ => {
            warn!(
                protocol = raw.protocol.as_str(),
                "inbound protocol is unsupported"
            );
            return Err(ZrayError::Protocol {
                protocol: "config",
                reason: "inbound protocol is unsupported",
            });
        }
    };
    Ok(InboundConfig {
        tag: raw.tag,
        listen: raw.listen,
        port: raw.port,
        protocol,
    })
}

fn parse_outbound(value: &Value) -> Result<OutboundConfig> {
    let raw: RawProxyEntry = serde_json::from_value(value.clone())?;
    let protocol = match raw.protocol.as_str() {
        "freedom" | "direct" => OutboundProtocol::Freedom(parse_freedom_outbound(raw.settings)?),
        "vless" => {
            let (settings, server) = parse_vless_outbound(raw.settings)?;
            OutboundProtocol::Vless {
                settings,
                server,
                reality: parse_reality_client_settings(raw.stream_settings.as_ref())?,
            }
        }
        _ => {
            warn!(
                protocol = raw.protocol.as_str(),
                "outbound protocol is unsupported"
            );
            return Err(ZrayError::Protocol {
                protocol: "config",
                reason: "outbound protocol is unsupported",
            });
        }
    };
    Ok(OutboundConfig {
        tag: raw.tag,
        protocol,
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSocksInboundSettings {
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    accounts: Vec<RawSocksAccount>,
    #[serde(default)]
    udp: bool,
}

#[derive(Debug, Deserialize)]
struct RawSocksAccount {
    user: String,
    pass: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawFreedomOutboundSettings {
    #[serde(default)]
    target_strategy: Option<String>,
    #[serde(default)]
    domain_strategy: Option<String>,
    #[serde(default)]
    redirect: Option<String>,
}

fn parse_freedom_outbound(value: Value) -> Result<freedom::Settings> {
    if value.is_null() {
        return Ok(freedom::Settings::default());
    }
    let raw: RawFreedomOutboundSettings = serde_json::from_value(value)?;
    let domain_strategy = raw
        .target_strategy
        .as_deref()
        .or(raw.domain_strategy.as_deref())
        .map(parse_freedom_domain_strategy)
        .transpose()?
        .unwrap_or_default();
    let redirect = raw
        .redirect
        .as_deref()
        .map(|value| parse_destination(value, Network::Tcp, "freedom redirect is invalid"))
        .transpose()?;

    Ok(freedom::Settings {
        domain_strategy,
        redirect,
    })
}

fn parse_freedom_domain_strategy(value: &str) -> Result<freedom::DomainStrategy> {
    match value.to_ascii_lowercase().as_str() {
        "" | "asis" => Ok(freedom::DomainStrategy::AsIs),
        "useip" => Ok(freedom::DomainStrategy::UseIp),
        "useipv4" => Ok(freedom::DomainStrategy::UseIpv4),
        "useipv6" => Ok(freedom::DomainStrategy::UseIpv6),
        "useipv4v6" => Ok(freedom::DomainStrategy::UseIpv4v6),
        "useipv6v4" => Ok(freedom::DomainStrategy::UseIpv6v4),
        "forceip" => Ok(freedom::DomainStrategy::ForceIp),
        "forceipv4" => Ok(freedom::DomainStrategy::ForceIpv4),
        "forceipv6" => Ok(freedom::DomainStrategy::ForceIpv6),
        "forceipv4v6" => Ok(freedom::DomainStrategy::ForceIpv4v6),
        "forceipv6v4" => Ok(freedom::DomainStrategy::ForceIpv6v4),
        _ => {
            warn!(strategy = value, "freedom domain strategy is unsupported");
            Err(ZrayError::Protocol {
                protocol: "config",
                reason: "freedom domain strategy is unsupported",
            })
        }
    }
}

fn parse_socks_inbound(value: Value) -> Result<socks::Settings> {
    let raw: RawSocksInboundSettings = serde_json::from_value(value)?;
    let auth_enabled = raw.auth.as_deref() == Some("password");
    let accounts = raw
        .accounts
        .into_iter()
        .map(|account| socks::Account::new(account.user, account.pass))
        .collect();
    Ok(socks::Settings {
        auth_enabled,
        accounts,
        udp_enabled: raw.udp,
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawVlessInboundSettings {
    #[serde(default)]
    clients: Vec<RawVlessUser>,
    #[serde(default)]
    decryption: Option<String>,
    #[serde(default)]
    flow: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawVlessUser {
    id: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    flow: Option<String>,
    #[serde(default)]
    encryption: Option<String>,
}

fn parse_vless_inbound(value: Value) -> Result<vless::InboundSettings> {
    let raw: RawVlessInboundSettings = serde_json::from_value(value)?;
    validate_vless_decryption(raw.decryption.as_deref())?;
    let inherited_flow = raw.flow.unwrap_or_default();
    let users = raw
        .clients
        .into_iter()
        .map(|user| {
            if user.encryption.is_some() {
                warn!(
                    has_encryption = true,
                    "vless inbound user encryption is invalid"
                );
                return Err(ZrayError::Protocol {
                    protocol: "config",
                    reason: "vless inbound user encryption is invalid",
                });
            }
            let flow = user.flow.as_deref().unwrap_or(&inherited_flow);
            vless::User::from_xray_fields(&user.id, user.email, flow)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(vless::InboundSettings { users })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawVlessOutboundSettings {
    #[serde(default)]
    vnext: Vec<RawVlessOutboundServer>,
}

#[derive(Debug, Deserialize)]
struct RawVlessOutboundServer {
    address: String,
    port: u16,
    #[serde(default)]
    users: Vec<RawVlessUser>,
}

fn parse_vless_outbound(value: Value) -> Result<(vless::OutboundSettings, Destination)> {
    let raw: RawVlessOutboundSettings = serde_json::from_value(value)?;
    if raw.vnext.len() != 1 {
        warn!(
            vnext_count = raw.vnext.len(),
            "vless outbound vnext count is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "config",
            reason: "vless outbound vnext count is invalid",
        });
    }
    let mut vnext = raw.vnext.into_iter();
    let server = vnext.next().expect("vnext length was validated");
    if server.users.len() != 1 {
        warn!(
            user_count = server.users.len(),
            "vless outbound user count is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "config",
            reason: "vless outbound user count is invalid",
        });
    }
    let mut users = server.users.into_iter();
    let user = users.next().expect("user length was validated");
    validate_vless_decryption(user.encryption.as_deref())?;
    let flow = user.flow.as_deref().unwrap_or_default();
    let user = vless::User::from_xray_fields(&user.id, user.email, flow)?;
    let flow = user.flow.clone();
    let settings = vless::OutboundSettings { user, flow };
    let destination = Destination::tcp(parse_host(&server.address), server.port);
    Ok((settings, destination))
}

fn parse_reality_server_settings(
    stream: Option<&RawStreamSettings>,
) -> Result<Option<RealityServerSettings>> {
    let Some(raw) = reality_settings(stream)? else {
        return Ok(None);
    };
    let destination = raw
        .target
        .clone()
        .or(raw.dest.clone())
        .map(StringOrNumber::into_string)
        .unwrap_or_default();
    if destination.is_empty() {
        warn!(
            has_destination = false,
            "reality server destination is missing"
        );
        return Err(ZrayError::Protocol {
            protocol: "config",
            reason: "reality server destination is missing",
        });
    }
    if raw.server_names.is_empty() {
        warn!(server_name_count = 0, "reality server names are missing");
        return Err(ZrayError::Protocol {
            protocol: "config",
            reason: "reality server names are missing",
        });
    }
    let Some(private_key) = raw.private_key else {
        warn!(has_private_key = false, "reality private key is missing");
        return Err(ZrayError::Protocol {
            protocol: "config",
            reason: "reality private key is missing",
        });
    };
    if raw.short_ids.is_empty() {
        warn!(short_id_count = 0, "reality short ids are missing");
        return Err(ZrayError::Protocol {
            protocol: "config",
            reason: "reality short ids are missing",
        });
    }
    if raw.limit_fallback_upload.bytes_per_sec != 0
        || raw.limit_fallback_download.bytes_per_sec != 0
    {
        return Err(unsupported("reality fallback limits are unsupported"));
    }
    let xver = raw.xver.unwrap_or_default();
    if xver > 2 {
        warn!(xver, "reality proxy protocol version is invalid");
        return Err(ZrayError::Protocol {
            protocol: "config",
            reason: "reality proxy protocol version is invalid",
        });
    }
    Ok(Some(RealityServerSettings {
        private_key: PrivateKey::from_base64_url(&private_key)?,
        server_names: raw.server_names,
        short_ids: raw
            .short_ids
            .iter()
            .map(|short_id| ShortId::from_hex(short_id))
            .collect::<Result<Vec<_>>>()?,
        min_client_version: raw
            .min_client_ver
            .as_deref()
            .map(parse_reality_version)
            .transpose()?,
        max_client_version: raw
            .max_client_ver
            .as_deref()
            .map(parse_reality_version)
            .transpose()?,
        max_time_diff_secs: raw.max_time_diff,
        destination,
        xver,
    }))
}

fn parse_reality_client_settings(
    stream: Option<&RawStreamSettings>,
) -> Result<Option<RealityClientSettings>> {
    let Some(raw) = reality_settings(stream)? else {
        return Ok(None);
    };
    let public_key = raw.public_key.or(raw.password).ok_or_else(|| {
        warn!(has_public_key = false, "reality public key is missing");
        ZrayError::Protocol {
            protocol: "config",
            reason: "reality public key is missing",
        }
    })?;
    let spider_x = raw.spider_x.unwrap_or_else(|| "/".to_owned());
    if !spider_x.starts_with('/') {
        warn!(spider_x_len = spider_x.len(), "reality spider x is invalid");
        return Err(ZrayError::Protocol {
            protocol: "config",
            reason: "reality spider x is invalid",
        });
    }
    let browser = BrowserChoice::from_setting("fingerprint", raw.fingerprint.as_deref()).map_err(
        |error| {
            warn!(%error, "reality fingerprint is unknown");
            ZrayError::Protocol {
                protocol: "reality",
                reason: "fingerprint is unknown",
            }
        },
    )?;
    Ok(Some(RealityClientSettings {
        server_name: raw.server_name.unwrap_or_default(),
        public_key: PublicKeyBytes::from_base64_url(&public_key)?,
        short_id: raw.short_id.as_deref().map(ShortId::from_hex).transpose()?,
        fingerprint: Some(browser.name.to_owned()),
        spider_x: Some(spider_x),
    }))
}

fn reality_settings(stream: Option<&RawStreamSettings>) -> Result<Option<RawRealitySettings>> {
    let Some(stream) = stream else {
        return Ok(None);
    };
    if stream.security.as_deref() != Some("reality") {
        return Ok(None);
    }
    let Some(reality) = stream.reality_settings.clone() else {
        warn!(security = "reality", "reality settings are missing");
        return Err(ZrayError::Protocol {
            protocol: "config",
            reason: "reality settings are missing",
        });
    };
    Ok(Some(reality))
}

fn parse_reality_version(value: &str) -> Result<[u8; 3]> {
    let mut version = [0; 3];
    let mut count = 0;
    for (index, part) in value.split('.').enumerate() {
        if index >= version.len() {
            warn!(
                version_len = value.len(),
                "reality version has too many parts"
            );
            return Err(ZrayError::Protocol {
                protocol: "config",
                reason: "reality version is invalid",
            });
        }
        version[index] = part.parse::<u8>().map_err(|_| {
            warn!(version_len = value.len(), "reality version part is invalid");
            ZrayError::Protocol {
                protocol: "config",
                reason: "reality version is invalid",
            }
        })?;
        count += 1;
    }
    if count == 0 {
        warn!(version_len = value.len(), "reality version is empty");
        return Err(ZrayError::Protocol {
            protocol: "config",
            reason: "reality version is invalid",
        });
    }
    Ok(version)
}

fn validate_vless_decryption(value: Option<&str>) -> Result<()> {
    match value {
        None | Some("none") => Ok(()),
        Some(_) => {
            warn!(has_decryption = true, "vless decryption is unsupported");
            Err(ZrayError::Protocol {
                protocol: "config",
                reason: "vless decryption is unsupported",
            })
        }
    }
}

fn parse_host(value: &str) -> Host {
    value
        .parse::<IpAddr>()
        .map(Host::Ip)
        .unwrap_or_else(|_| Host::Domain(value.to_owned()))
}

fn parse_destination(value: &str, network: Network, reason: &'static str) -> Result<Destination> {
    let (host, port) = split_host_port(value).ok_or_else(|| {
        warn!(
            destination_len = value.len(),
            "destination address is invalid"
        );
        ZrayError::Protocol {
            protocol: "config",
            reason,
        }
    })?;
    let port = port.parse::<u16>().map_err(|_| {
        warn!(port_len = port.len(), "destination port is invalid");
        ZrayError::Protocol {
            protocol: "config",
            reason,
        }
    })?;
    if host.is_empty() {
        warn!(host_len = 0, "destination host is invalid");
        return Err(ZrayError::Protocol {
            protocol: "config",
            reason,
        });
    }
    Ok(Destination::new(network, parse_host(host), port))
}

fn split_host_port(value: &str) -> Option<(&str, &str)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return Some((host, port));
    }
    value.rsplit_once(':')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Flow;

    const PRIVATE_KEY: &str = "SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg";
    const PUBLIC_KEY: &str = "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ";

    #[test]
    fn normalizes_socks_inbound() {
        let config = XrayConfig::from_json(
            r#"{
                "inbounds": [{
                    "tag": "socks-in",
                    "protocol": "socks",
                    "settings": {
                        "auth": "password",
                        "accounts": [{ "user": "alice", "pass": "secret" }],
                        "udp": true
                    }
                }]
            }"#,
        )
        .unwrap();

        let normalized = Config::normalize(config).unwrap();

        assert_eq!(normalized.inbounds.len(), 1);
        assert_eq!(normalized.inbounds[0].tag.as_deref(), Some("socks-in"));
        assert_eq!(normalized.inbounds[0].listen, None);
        assert_eq!(normalized.inbounds[0].port, None);
        assert_eq!(
            normalized.inbounds[0].protocol,
            InboundProtocol::Socks(socks::Settings {
                auth_enabled: true,
                accounts: vec![socks::Account::new("alice", "secret")],
                udp_enabled: true,
            })
        );
    }

    #[test]
    fn rejects_settings_that_would_be_silently_ignored() {
        let cases = [
            (
                r#"{"inbounds": [{"protocol": "socks", "settings": {}, "sniffing": {"enabled": true}}]}"#,
                "inbound sniffing is unsupported",
            ),
            (
                r#"{"routing": {"rules": [{"outboundTag": "direct"}]}}"#,
                "routing rules are unsupported",
            ),
        ];
        for (json, expected) in cases {
            let error = Config::normalize(XrayConfig::from_json(json).unwrap()).unwrap_err();
            assert!(
                matches!(error, ZrayError::Protocol { protocol: "config", reason } if reason == expected),
                "{error}"
            );
        }
        let empty = r#"{"routing": {"rules": []}, "inbounds": [{"protocol": "socks", "settings": {}, "sniffing": {"enabled": false}}]}"#;
        assert!(Config::normalize(XrayConfig::from_json(empty).unwrap()).is_ok());
    }

    #[test]
    fn normalizes_vless_reality_outbound() {
        let json = format!(
            r#"{{
                "outbounds": [{{
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {{
                        "vnext": [{{
                            "address": "server.example",
                            "port": 443,
                            "users": [{{
                                "id": "00112233-4455-6677-8899-aabbccddeeff",
                                "email": "user@example.com",
                                "flow": "xtls-rprx-vision",
                                "encryption": "none"
                            }}]
                        }}]
                    }},
                    "streamSettings": {{
                        "security": "reality",
                        "realitySettings": {{
                            "serverName": "server.example",
                            "publicKey": "{PUBLIC_KEY}",
                            "shortId": "5eed0f1a2b3c4d6e",
                            "fingerprint": "chrome",
                            "spiderX": "/"
                        }}
                    }}
                }}]
            }}"#
        );
        let config = XrayConfig::from_json(&json).unwrap();

        let normalized = Config::normalize(config).unwrap();

        let OutboundProtocol::Vless {
            settings,
            server,
            reality,
        } = &normalized.outbounds[0].protocol
        else {
            panic!("expected vless outbound");
        };
        assert_eq!(server.network, Network::Tcp);
        assert_eq!(server.port, 443);
        assert_eq!(settings.user.email.as_deref(), Some("user@example.com"));
        assert_eq!(settings.flow, Some(Flow::XtlsRprxVision));
        assert_eq!(
            reality
                .as_ref()
                .unwrap()
                .short_id
                .as_ref()
                .unwrap()
                .to_hex(),
            "5eed0f1a2b3c4d6e"
        );
        assert_eq!(
            reality.as_ref().unwrap().fingerprint.as_deref(),
            Some("chrome")
        );
    }

    #[test]
    fn normalizes_freedom_outbound() {
        let config = XrayConfig::from_json(
            r#"{
                "outbounds": [{
                    "tag": "direct",
                    "protocol": "freedom",
                    "settings": {
                        "domainStrategy": "UseIPv4",
                        "redirect": "127.0.0.1:8080"
                    }
                }]
            }"#,
        )
        .unwrap();

        let normalized = Config::normalize(config).unwrap();

        assert_eq!(normalized.outbounds[0].tag.as_deref(), Some("direct"));
        assert_eq!(
            normalized.outbounds[0].protocol,
            OutboundProtocol::Freedom(freedom::Settings {
                domain_strategy: freedom::DomainStrategy::UseIpv4,
                redirect: Some(Destination::tcp(
                    Host::Ip("127.0.0.1".parse().unwrap()),
                    8080
                )),
            })
        );
    }

    #[test]
    fn normalizes_direct_outbound_alias() {
        let config = XrayConfig::from_json(
            r#"{
                "outbounds": [{
                    "protocol": "direct",
                    "settings": {}
                }]
            }"#,
        )
        .unwrap();

        let normalized = Config::normalize(config).unwrap();

        assert_eq!(
            normalized.outbounds[0].protocol,
            OutboundProtocol::Freedom(freedom::Settings::default())
        );
    }

    #[test]
    fn normalizes_freedom_target_strategy_alias() {
        let config = XrayConfig::from_json(
            r#"{
                "outbounds": [{
                    "protocol": "freedom",
                    "settings": {
                        "domainStrategy": "UseIPv4",
                        "targetStrategy": "ForceIPv6v4"
                    }
                }]
            }"#,
        )
        .unwrap();

        let normalized = Config::normalize(config).unwrap();

        assert_eq!(
            normalized.outbounds[0].protocol,
            OutboundProtocol::Freedom(freedom::Settings {
                domain_strategy: freedom::DomainStrategy::ForceIpv6v4,
                redirect: None,
            })
        );
    }

    #[test]
    fn normalizes_all_freedom_domain_strategies() {
        let strategies = [
            ("AsIs", freedom::DomainStrategy::AsIs),
            ("UseIP", freedom::DomainStrategy::UseIp),
            ("UseIPv4", freedom::DomainStrategy::UseIpv4),
            ("UseIPv6", freedom::DomainStrategy::UseIpv6),
            ("UseIPv4v6", freedom::DomainStrategy::UseIpv4v6),
            ("UseIPv6v4", freedom::DomainStrategy::UseIpv6v4),
            ("ForceIP", freedom::DomainStrategy::ForceIp),
            ("ForceIPv4", freedom::DomainStrategy::ForceIpv4),
            ("ForceIPv6", freedom::DomainStrategy::ForceIpv6),
            ("ForceIPv4v6", freedom::DomainStrategy::ForceIpv4v6),
            ("ForceIPv6v4", freedom::DomainStrategy::ForceIpv6v4),
        ];

        for (input, expected) in strategies {
            assert_eq!(parse_freedom_domain_strategy(input).unwrap(), expected);
        }
    }

    #[test]
    fn rejects_invalid_freedom_domain_strategy() {
        let config = XrayConfig::from_json(
            r#"{
                "outbounds": [{
                    "protocol": "freedom",
                    "settings": { "domainStrategy": "unsafe" }
                }]
            }"#,
        )
        .unwrap();

        assert!(matches!(
            Config::normalize(config),
            Err(ZrayError::Protocol {
                protocol: "config",
                reason: "freedom domain strategy is unsupported"
            })
        ));
    }

    #[test]
    fn rejects_invalid_reality_fingerprint() {
        let json = format!(
            r#"{{
                "outbounds": [{{
                    "protocol": "vless",
                    "settings": {{
                        "vnext": [{{
                            "address": "server.example",
                            "port": 443,
                            "users": [{{
                                "id": "00112233-4455-6677-8899-aabbccddeeff",
                                "encryption": "none"
                            }}]
                        }}]
                    }},
                    "streamSettings": {{
                        "security": "reality",
                        "realitySettings": {{
                            "serverName": "server.example",
                            "publicKey": "{PUBLIC_KEY}",
                            "fingerprint": "unsafe"
                        }}
                    }}
                }}]
            }}"#
        );
        let config = XrayConfig::from_json(&json).unwrap();

        assert!(matches!(
            Config::normalize(config),
            Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "fingerprint is unknown"
            })
        ));
    }

    #[test]
    fn normalizes_vless_reality_inbound() {
        let json = format!(
            r#"{{
                "inbounds": [{{
                    "tag": "vless-in",
                    "protocol": "vless",
                    "settings": {{
                        "decryption": "none",
                        "clients": [{{
                            "id": "00112233-4455-6677-8899-aabbccddeeff",
                            "flow": "xtls-rprx-vision"
                        }}]
                    }},
                    "streamSettings": {{
                        "security": "reality",
                        "realitySettings": {{
                            "dest": "example.com:443",
                            "serverNames": ["example.com"],
                            "privateKey": "{PRIVATE_KEY}",
                            "shortIds": ["5eed0f1a2b3c4d6e"],
                            "minClientVer": "1.8.0",
                            "maxClientVer": "1.9.0",
                            "maxTimeDiff": 30,
                            "xver": 2
                        }}
                    }}
                }}]
            }}"#
        );
        let config = XrayConfig::from_json(&json).unwrap();

        let normalized = Config::normalize(config).unwrap();

        let InboundProtocol::Vless { settings, reality } = &normalized.inbounds[0].protocol else {
            panic!("expected vless inbound");
        };
        assert_eq!(settings.users.len(), 1);
        let reality = reality.as_ref().unwrap();
        assert_eq!(reality.server_names, vec!["example.com".to_owned()]);
        assert_eq!(reality.short_ids[0].to_hex(), "5eed0f1a2b3c4d6e");
        assert_eq!(reality.min_client_version, Some([1, 8, 0]));
        assert_eq!(reality.xver, 2);
    }

    #[test]
    fn rejects_unsupported_inbound_protocol() {
        let config = XrayConfig::from_json(
            r#"{
                "inbounds": [{ "protocol": "vmess", "settings": {} }]
            }"#,
        )
        .unwrap();

        assert!(matches!(
            Config::normalize(config),
            Err(ZrayError::Protocol {
                protocol: "config",
                reason: "inbound protocol is unsupported"
            })
        ));
    }
}
