// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Direct outbound service.
//!
//! Freedom connects sessions directly to the requested destination, optionally
//! replacing that destination with a configured redirect. The implementation
//! owns TCP dialing while keeping DNS strategy and UDP runtime policy explicit
//! in typed settings.

use std::net::SocketAddr;

use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tracing::{debug, warn};

use crate::error::{Result, ZrayError};
use crate::io::DatagramIo;
use crate::net::{Destination, Host, Network};
use crate::proxy::{ConnectContext, OutboundService};
use crate::session::{Datagram, Session, SessionMetadata};

/// Domain resolution policy from Xray freedom settings.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DomainStrategy {
    /// Dial the destination as it was supplied by routing or protocol metadata.
    #[default]
    AsIs,
    /// Resolve domains before dialing, allowing both IPv4 and IPv6 answers.
    UseIp,
    /// Prefer IPv4 answers for domain destinations.
    UseIpv4,
    /// Prefer IPv6 answers for domain destinations.
    UseIpv6,
    /// Prefer IPv4 answers, then IPv6 answers.
    UseIpv4v6,
    /// Prefer IPv6 answers, then IPv4 answers.
    UseIpv6v4,
    /// Require DNS resolution before dialing, allowing IPv4 and IPv6 answers.
    ForceIp,
    /// Require DNS resolution and IPv4 answers before dialing.
    ForceIpv4,
    /// Require DNS resolution and IPv6 answers before dialing.
    ForceIpv6,
    /// Require DNS resolution, trying IPv4 answers before IPv6 answers.
    ForceIpv4v6,
    /// Require DNS resolution, trying IPv6 answers before IPv4 answers.
    ForceIpv6v4,
}

impl DomainStrategy {
    fn resolves_domain(self) -> bool {
        !matches!(self, Self::AsIs)
    }

    fn requires_ip(self) -> bool {
        matches!(
            self,
            Self::ForceIp
                | Self::ForceIpv4
                | Self::ForceIpv6
                | Self::ForceIpv4v6
                | Self::ForceIpv6v4
        )
    }
}

/// Freedom outbound settings after Xray-compatible config normalization.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Settings {
    /// Domain resolution strategy requested by config.
    pub domain_strategy: DomainStrategy,
    /// Optional destination that replaces the session target before dialing.
    pub redirect: Option<Destination>,
}

/// Freedom outbound service.
#[derive(Clone, Debug)]
pub struct Outbound {
    settings: Settings,
}

impl Outbound {
    /// Creates a freedom outbound from typed settings.
    pub const fn new(settings: Settings) -> Self {
        Self { settings }
    }

    /// Returns the immutable settings snapshot used by this outbound.
    pub const fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Returns the destination that will be used by the direct dial path.
    pub fn effective_destination(&self, destination: &Destination) -> Destination {
        self.settings
            .redirect
            .clone()
            .unwrap_or_else(|| destination.clone())
    }

    async fn connect_tcp(&self, destination: &Destination) -> Result<TcpStream> {
        match &destination.host {
            Host::Ip(ip) => TcpStream::connect(SocketAddr::new(*ip, destination.port))
                .await
                .map_err(|source| {
                    warn!(port = destination.port, "freedom tcp ip dial failed");
                    ZrayError::io("freedom tcp connect", source)
                }),
            Host::Domain(domain) => {
                if !self.settings.domain_strategy.resolves_domain() {
                    return TcpStream::connect((domain.as_str(), destination.port))
                        .await
                        .map_err(|source| {
                            warn!(
                                domain = domain.as_str(),
                                port = destination.port,
                                "freedom tcp domain dial failed"
                            );
                            ZrayError::io("freedom tcp connect", source)
                        });
                }

                match lookup_host((domain.as_str(), destination.port)).await {
                    Ok(addresses) => {
                        let addresses = ordered_addresses(self.settings.domain_strategy, addresses);
                        if !addresses.is_empty() {
                            return connect_addresses(&addresses).await;
                        }
                        warn!(
                            domain = domain.as_str(),
                            strategy = ?self.settings.domain_strategy,
                            "freedom dns returned no usable address"
                        );
                    }
                    Err(source) => {
                        warn!(
                            domain = domain.as_str(),
                            strategy = ?self.settings.domain_strategy,
                            "freedom dns lookup failed"
                        );
                        if self.settings.domain_strategy.requires_ip() {
                            return Err(ZrayError::io("freedom dns lookup", source));
                        }
                    }
                }

                if self.settings.domain_strategy.requires_ip() {
                    warn!(
                        domain = domain.as_str(),
                        strategy = ?self.settings.domain_strategy,
                        "freedom resolved address is required"
                    );
                    return Err(ZrayError::Protocol {
                        protocol: "freedom",
                        reason: "resolved address is required",
                    });
                }

                TcpStream::connect((domain.as_str(), destination.port))
                    .await
                    .map_err(|source| {
                        warn!(
                            domain = domain.as_str(),
                            port = destination.port,
                            "freedom tcp domain dial failed"
                        );
                        ZrayError::io("freedom tcp connect", source)
                    })
            }
        }
    }

    /// Opens a UDP packet path for direct datagram relay.
    ///
    /// The packet path is not connected to a single remote peer. Each outgoing
    /// `Datagram` carries its destination, which matches SOCKS UDP and Xray
    /// packet relay semantics.
    pub async fn connect_udp(&self, destination: &Destination) -> Result<UdpPacketIo> {
        let destination = self.effective_destination(destination);
        if destination.network != Network::Udp {
            warn!(network = ?destination.network, "freedom udp destination is invalid");
            return Err(ZrayError::Protocol {
                protocol: "freedom",
                reason: "udp destination is invalid",
            });
        }
        let remote = resolve_udp_destination(&destination, self.settings.domain_strategy).await?;
        let bind_address = if remote.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind_address).await.map_err(|source| {
            warn!(remote = %remote, "freedom udp bind failed");
            ZrayError::io("freedom udp bind", source)
        })?;
        debug!(remote = %remote, "freedom udp connected");
        Ok(UdpPacketIo {
            socket,
            settings: self.settings.clone(),
            default_destination: destination,
        })
    }
}

/// UDP datagram IO opened by freedom outbound.
#[derive(Debug)]
pub struct UdpPacketIo {
    socket: UdpSocket,
    settings: Settings,
    default_destination: Destination,
}

impl UdpPacketIo {
    /// Returns the initial destination used to select the local UDP socket
    /// family and as library-visible session metadata.
    pub const fn default_destination(&self) -> &Destination {
        &self.default_destination
    }
}

fn ordered_addresses(
    strategy: DomainStrategy,
    addresses: impl IntoIterator<Item = SocketAddr>,
) -> Vec<SocketAddr> {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for address in addresses {
        if address.is_ipv4() {
            ipv4.push(address);
        } else {
            ipv6.push(address);
        }
    }

    match strategy {
        DomainStrategy::AsIs => ipv4.into_iter().chain(ipv6).collect(),
        DomainStrategy::UseIp | DomainStrategy::ForceIp => ipv4.into_iter().chain(ipv6).collect(),
        DomainStrategy::UseIpv4 | DomainStrategy::ForceIpv4 => ipv4,
        DomainStrategy::UseIpv6 | DomainStrategy::ForceIpv6 => ipv6,
        DomainStrategy::UseIpv4v6 | DomainStrategy::ForceIpv4v6 => {
            ipv4.into_iter().chain(ipv6).collect()
        }
        DomainStrategy::UseIpv6v4 | DomainStrategy::ForceIpv6v4 => {
            ipv6.into_iter().chain(ipv4).collect()
        }
    }
}

async fn connect_addresses(addresses: &[SocketAddr]) -> Result<TcpStream> {
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(source) => {
                warn!(remote = %address, "freedom tcp resolved dial failed");
                last_error = Some(source);
            }
        }
    }
    Err(ZrayError::io(
        "freedom tcp connect",
        last_error.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no resolved address")
        }),
    ))
}

async fn resolve_udp_destination(
    destination: &Destination,
    strategy: DomainStrategy,
) -> Result<SocketAddr> {
    match &destination.host {
        Host::Ip(ip) => Ok(SocketAddr::new(*ip, destination.port)),
        Host::Domain(domain) => {
            let addresses = lookup_host((domain.as_str(), destination.port))
                .await
                .map_err(|source| {
                    warn!(
                        domain = domain.as_str(),
                        strategy = ?strategy,
                        "freedom udp dns lookup failed"
                    );
                    ZrayError::io("freedom udp dns lookup", source)
                })?;
            ordered_addresses(strategy, addresses)
                .into_iter()
                .next()
                .ok_or_else(|| {
                    warn!(
                        domain = domain.as_str(),
                        strategy = ?strategy,
                        "freedom udp resolved address is missing"
                    );
                    ZrayError::Protocol {
                        protocol: "freedom",
                        reason: "resolved address is required",
                    }
                })
        }
    }
}

impl DatagramIo for UdpPacketIo {
    async fn recv_datagram(&mut self) -> Result<Datagram> {
        let mut buffer = vec![0; 65_536];
        let (read, peer) = self.socket.recv_from(&mut buffer).await.map_err(|source| {
            warn!(buffer_len = buffer.len(), "freedom udp recv failed");
            ZrayError::io("freedom udp recv", source)
        })?;
        buffer.truncate(read);
        debug!(payload_len = read, peer = %peer, "freedom udp received");
        Ok(Datagram::new(
            Destination::udp(Host::Ip(peer.ip()), peer.port()),
            bytes::Bytes::from(buffer),
        ))
    }

    async fn send_datagram(&mut self, datagram: Datagram) -> Result<()> {
        let destination = self
            .settings
            .redirect
            .clone()
            .unwrap_or(datagram.destination);
        let remote = resolve_udp_destination(&destination, self.settings.domain_strategy).await?;
        self.socket
            .send_to(&datagram.payload, remote)
            .await
            .map_err(|source| {
                warn!(
                    payload_len = datagram.payload.len(),
                    remote = %remote,
                    "freedom udp send failed"
                );
                ZrayError::io("freedom udp send", source)
            })?;
        debug!(
            payload_len = datagram.payload.len(),
            remote = %remote,
            "freedom udp sent"
        );
        Ok(())
    }
}

impl OutboundService for Outbound {
    type Stream = TcpStream;

    async fn connect(
        &self,
        destination: &Destination,
        context: ConnectContext,
    ) -> Result<Session<Self::Stream>> {
        let destination = self.effective_destination(destination);
        if destination.network != Network::Tcp {
            warn!(network = ?destination.network, "freedom network is unsupported");
            return Err(ZrayError::Protocol {
                protocol: "freedom",
                reason: "network is unsupported",
            });
        }

        let stream = self.connect_tcp(&destination).await?;
        let mut metadata = context
            .metadata
            .unwrap_or_else(|| SessionMetadata::new(destination.clone()));
        metadata.destination = destination;
        metadata.network = metadata.destination.network;
        debug!(
            port = metadata.destination.port,
            strategy = ?self.settings.domain_strategy,
            "freedom tcp connected"
        );
        Ok(Session::new(stream, metadata))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    #[ignore = "requires local tcp listener"]
    async fn connects_to_tcp_destination() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = [0; 11];
            stream.read_exact(&mut received).await.unwrap();
            stream.write_all(&received).await.unwrap();
        });
        let outbound = Outbound::new(Settings::default());
        let destination = Destination::tcp(Host::Ip(address.ip()), address.port());

        let mut session = outbound
            .connect(&destination, ConnectContext { metadata: None })
            .await
            .unwrap();

        session.stream.write_all(b"freedom tcp").await.unwrap();
        let mut received = [0; 11];
        session.stream.read_exact(&mut received).await.unwrap();
        server.await.unwrap();
        assert_eq!(&received, b"freedom tcp");
        assert_eq!(session.metadata.destination, destination);
    }

    #[tokio::test]
    #[ignore = "requires local udp socket"]
    async fn relays_udp_datagram_to_destination() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buffer = [0; 64];
            let (read, peer) = socket.recv_from(&mut buffer).await.unwrap();
            socket.send_to(&buffer[..read], peer).await.unwrap();
        });
        let outbound = Outbound::new(Settings::default());
        let destination = Destination::udp(Host::Ip(address.ip()), address.port());
        let mut packet_io = outbound.connect_udp(&destination).await.unwrap();

        packet_io
            .send_datagram(Datagram::new(
                destination,
                bytes::Bytes::from_static(b"freedom udp"),
            ))
            .await
            .unwrap();
        let received = packet_io.recv_datagram().await.unwrap();

        server.await.unwrap();
        assert_eq!(received.payload.as_ref(), b"freedom udp");
    }

    #[tokio::test]
    async fn rejects_udp_destination() {
        let outbound = Outbound::new(Settings::default());
        let destination = Destination::udp(Host::Domain("example.com".to_owned()), 53);

        assert!(matches!(
            outbound
                .connect(&destination, ConnectContext { metadata: None })
                .await,
            Err(ZrayError::Protocol {
                protocol: "freedom",
                reason: "network is unsupported"
            })
        ));
    }

    #[test]
    fn redirect_replaces_destination() {
        let redirect = Destination::tcp(Host::Domain("redirect.example".to_owned()), 8443);
        let outbound = Outbound::new(Settings {
            redirect: Some(redirect.clone()),
            ..Settings::default()
        });
        let destination = Destination::tcp(Host::Domain("target.example".to_owned()), 443);

        assert_eq!(outbound.effective_destination(&destination), redirect);
    }

    #[test]
    fn orders_ipv4_before_ipv6_for_dual_stack_strategy() {
        let ipv4: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let ipv6: SocketAddr = "[::1]:443".parse().unwrap();

        let ordered = ordered_addresses(DomainStrategy::UseIpv4v6, [ipv6, ipv4]);

        assert_eq!(ordered, vec![ipv4, ipv6]);
    }

    #[test]
    fn orders_ipv6_before_ipv4_for_dual_stack_strategy() {
        let ipv4: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let ipv6: SocketAddr = "[::1]:443".parse().unwrap();

        let ordered = ordered_addresses(DomainStrategy::UseIpv6v4, [ipv4, ipv6]);

        assert_eq!(ordered, vec![ipv6, ipv4]);
    }

    #[test]
    fn filters_address_family_for_single_family_strategy() {
        let ipv4: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let ipv6: SocketAddr = "[::1]:443".parse().unwrap();

        assert_eq!(
            ordered_addresses(DomainStrategy::UseIpv4, [ipv6, ipv4]),
            vec![ipv4]
        );
        assert_eq!(
            ordered_addresses(DomainStrategy::ForceIpv6, [ipv4, ipv6]),
            vec![ipv6]
        );
    }
}
