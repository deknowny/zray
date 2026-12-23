// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Network address and destination primitives.
//!
//! These types are intentionally independent from `tokio::net::TcpStream`.
//! Protocol modules should carry destinations as data and accept generic IO
//! streams, leaving socket ownership to runtime and transport code.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::{BufMut, BytesMut};
use tracing::warn;

use crate::error::{Result, ZrayError};

/// Xray address type byte for IPv4 addresses.
pub const XRAY_ADDRESS_IPV4: u8 = 0x01;
/// Xray address type byte for domain names.
pub const XRAY_ADDRESS_DOMAIN: u8 = 0x02;
/// Xray address type byte for IPv6 addresses.
pub const XRAY_ADDRESS_IPV6: u8 = 0x03;

/// Network family requested by a session or datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Network {
    /// Stream-oriented TCP traffic.
    Tcp,
    /// Datagram-oriented UDP traffic.
    Udp,
}

/// Host component of an Xray-compatible destination.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Host {
    /// IPv4 or IPv6 address.
    Ip(IpAddr),
    /// Domain name as supplied by config or protocol metadata.
    Domain(String),
}

/// Destination endpoint requested by an inbound or outbound protocol.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Destination {
    /// Transport network used for this destination.
    pub network: Network,
    /// Destination host.
    pub host: Host,
    /// Destination port.
    pub port: u16,
}

impl Destination {
    /// Creates a new destination from explicit network, host, and port.
    pub const fn new(network: Network, host: Host, port: u16) -> Self {
        Self {
            network,
            host,
            port,
        }
    }

    /// Creates a TCP destination.
    pub const fn tcp(host: Host, port: u16) -> Self {
        Self::new(Network::Tcp, host, port)
    }

    /// Creates a UDP destination.
    pub const fn udp(host: Host, port: u16) -> Self {
        Self::new(Network::Udp, host, port)
    }
}

/// Concrete peer endpoint observed by runtime code.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Endpoint {
    /// Socket address when the peer is represented by the OS network stack.
    pub socket_addr: SocketAddr,
    /// Network family associated with the endpoint.
    pub network: Network,
}

impl Endpoint {
    /// Creates a new endpoint from a socket address and network.
    pub const fn new(socket_addr: SocketAddr, network: Network) -> Self {
        Self {
            socket_addr,
            network,
        }
    }
}

/// Encodes a port-then-address pair using Xray's common protocol format.
///
/// The encoded bytes are `port_be || address_type || address_body`, where a
/// domain body is `len || ascii_domain`. This is the address serializer used by
/// VLESS request headers and several other Xray protocols.
pub fn encode_port_then_host(out: &mut BytesMut, host: &Host, port: u16) -> Result<()> {
    out.put_u16(port);
    encode_host(out, host)
}

/// Decodes a port-then-address pair using Xray's common protocol format.
pub fn decode_port_then_host(input: &[u8]) -> Result<(Host, u16, usize)> {
    if input.len() < 3 {
        warn!(input_len = input.len(), "xray address is too short");
        return Err(ZrayError::Protocol {
            protocol: "xray address",
            reason: "address is too short",
        });
    }

    let port = u16::from_be_bytes([input[0], input[1]]);
    let (host, consumed) = decode_host(&input[2..])?;
    Ok((host, port, 2 + consumed))
}

/// Encodes a host using Xray's common protocol address format.
pub fn encode_host(out: &mut BytesMut, host: &Host) -> Result<()> {
    match host {
        Host::Ip(IpAddr::V4(ip)) => {
            out.put_u8(XRAY_ADDRESS_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            out.put_u8(XRAY_ADDRESS_IPV6);
            out.extend_from_slice(&ip.octets());
        }
        Host::Domain(domain) => {
            validate_xray_domain(domain)?;
            out.put_u8(XRAY_ADDRESS_DOMAIN);
            out.put_u8(domain.len() as u8);
            out.extend_from_slice(domain.as_bytes());
        }
    }
    Ok(())
}

/// Decodes a host using Xray's common protocol address format.
pub fn decode_host(input: &[u8]) -> Result<(Host, usize)> {
    let Some((&address_type, body)) = input.split_first() else {
        warn!(input_len = input.len(), "xray address type is missing");
        return Err(ZrayError::Protocol {
            protocol: "xray address",
            reason: "address type is missing",
        });
    };

    match address_type {
        XRAY_ADDRESS_IPV4 => {
            if body.len() < 4 {
                warn!(body_len = body.len(), "xray ipv4 address is truncated");
                return Err(ZrayError::Protocol {
                    protocol: "xray address",
                    reason: "ipv4 address is truncated",
                });
            }
            Ok((
                Host::Ip(IpAddr::V4(Ipv4Addr::new(
                    body[0], body[1], body[2], body[3],
                ))),
                1 + 4,
            ))
        }
        XRAY_ADDRESS_IPV6 => {
            if body.len() < 16 {
                warn!(body_len = body.len(), "xray ipv6 address is truncated");
                return Err(ZrayError::Protocol {
                    protocol: "xray address",
                    reason: "ipv6 address is truncated",
                });
            }
            let mut octets = [0; 16];
            octets.copy_from_slice(&body[..16]);
            Ok((Host::Ip(IpAddr::V6(Ipv6Addr::from(octets))), 1 + 16))
        }
        XRAY_ADDRESS_DOMAIN => {
            let Some((&len, rest)) = body.split_first() else {
                warn!(body_len = body.len(), "xray domain length is missing");
                return Err(ZrayError::Protocol {
                    protocol: "xray address",
                    reason: "domain length is missing",
                });
            };
            let len = len as usize;
            if rest.len() < len {
                warn!(
                    domain_len = len,
                    rest_len = rest.len(),
                    "xray domain is truncated"
                );
                return Err(ZrayError::Protocol {
                    protocol: "xray address",
                    reason: "domain is truncated",
                });
            }
            let domain = std::str::from_utf8(&rest[..len]).map_err(|_| {
                warn!(domain_len = len, "xray domain is not valid utf-8");
                ZrayError::Protocol {
                    protocol: "xray address",
                    reason: "domain is not valid utf-8",
                }
            })?;
            validate_xray_domain(domain)?;
            Ok((Host::Domain(domain.to_owned()), 1 + 1 + len))
        }
        _ => {
            warn!(address_type, "xray address type is invalid");
            Err(ZrayError::Protocol {
                protocol: "xray address",
                reason: "address type is invalid",
            })
        }
    }
}

/// Refuses a domain name that a compatible peer would refuse.
pub fn validate_xray_domain(domain: &str) -> Result<()> {
    if domain.is_empty() || domain.len() > u8::MAX as usize {
        warn!(domain_len = domain.len(), "xray domain length is invalid");
        return Err(ZrayError::Protocol {
            protocol: "xray address",
            reason: "domain length is invalid",
        });
    }
    if !domain
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
    {
        warn!(domain_len = domain.len(), "xray domain is invalid");
        return Err(ZrayError::Protocol {
            protocol: "xray address",
            reason: "domain is invalid",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_port_then_domain() {
        let mut encoded = BytesMut::new();

        encode_port_then_host(
            &mut encoded,
            &Host::Domain("www.example.com".to_owned()),
            443,
        )
        .unwrap();
        let (host, port, consumed) = decode_port_then_host(&encoded).unwrap();

        assert_eq!(
            encoded.as_ref(),
            &[
                1,
                187,
                XRAY_ADDRESS_DOMAIN,
                15,
                b'w',
                b'w',
                b'w',
                b'.',
                b'e',
                b'x',
                b'a',
                b'm',
                b'p',
                b'l',
                b'e',
                b'.',
                b'c',
                b'o',
                b'm'
            ]
        );
        assert_eq!(host, Host::Domain("www.example.com".to_owned()));
        assert_eq!(port, 443);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn encodes_and_decodes_ip_hosts() {
        for host in [
            Host::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            Host::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        ] {
            let mut encoded = BytesMut::new();
            encode_port_then_host(&mut encoded, &host, 53).unwrap();

            let (decoded, port, consumed) = decode_port_then_host(&encoded).unwrap();

            assert_eq!(decoded, host);
            assert_eq!(port, 53);
            assert_eq!(consumed, encoded.len());
        }
    }

    #[test]
    fn rejects_invalid_domain() {
        assert!(validate_xray_domain("").is_err());
        assert!(validate_xray_domain("bad/domain").is_err());
    }
}
