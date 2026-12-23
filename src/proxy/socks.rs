// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! SOCKS inbound service.
//!
//! SOCKS decodes client-facing CONNECT and UDP ASSOCIATE requests into generic
//! sessions without owning listener sockets. The implementation follows SOCKS5
//! framing and keeps socket binding decisions in the runtime layer.

use std::net::SocketAddr;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, warn};

use crate::error::{Result, ZrayError};
use crate::io::StreamIo;
use crate::net::{Destination, Host, Network, validate_xray_domain};
use crate::proxy::{AcceptContext, InboundService};
use crate::session::{Datagram, Session, SessionMetadata};

const SOCKS5_VERSION: u8 = 0x05;
const AUTH_VERSION: u8 = 0x01;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USERNAME_PASSWORD: u8 = 0x02;
const METHOD_NO_ACCEPTABLE: u8 = 0xff;
const AUTH_SUCCESS: u8 = 0x00;
const AUTH_FAILURE: u8 = 0x01;
const COMMAND_CONNECT: u8 = 0x01;
const COMMAND_UDP_ASSOCIATE: u8 = 0x03;
const ADDRESS_IPV4: u8 = 0x01;
const ADDRESS_DOMAIN: u8 = 0x03;
const ADDRESS_IPV6: u8 = 0x04;
const REPLY_SUCCEEDED: u8 = 0x00;
const REPLY_COMMAND_NOT_SUPPORTED: u8 = 0x07;
const UDP_HEADER_MIN_LEN: usize = 4;

/// Username/password credential accepted by a SOCKS inbound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Account {
    /// SOCKS username.
    pub username: String,
    /// SOCKS password.
    pub password: String,
}

impl Account {
    /// Creates a username/password account.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

/// SOCKS inbound settings after Xray-compatible config normalization.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Settings {
    /// Whether username/password authentication is allowed.
    pub auth_enabled: bool,
    /// Accounts accepted when username/password authentication is enabled.
    pub accounts: Vec<Account>,
    /// Whether UDP ASSOCIATE should be accepted.
    pub udp_enabled: bool,
}

/// SOCKS inbound protocol service.
#[derive(Clone, Debug)]
pub struct Inbound {
    settings: Settings,
}

/// Encodes one SOCKS5 UDP datagram.
///
/// The wire format is `RSV RSV FRAG ATYP DST.ADDR DST.PORT DATA`. Fragmented
/// datagrams are rejected because Xray handles only unfragmented SOCKS UDP
/// packets in the normal proxy path.
pub fn encode_udp_datagram(datagram: &Datagram) -> Result<BytesMut> {
    if datagram.payload.is_empty() {
        warn!(payload_len = 0, "socks udp payload is empty");
        return Err(protocol_error("udp payload is empty"));
    }

    let host_len = encoded_host_len(&datagram.destination.host)?;
    let mut out =
        BytesMut::with_capacity(UDP_HEADER_MIN_LEN + host_len + 2 + datagram.payload.len());
    out.put_u16(0);
    out.put_u8(0);
    encode_udp_host(&mut out, &datagram.destination.host)?;
    out.put_u16(datagram.destination.port);
    out.extend_from_slice(&datagram.payload);
    debug!(
        payload_len = datagram.payload.len(),
        packet_len = out.len(),
        "socks udp datagram encoded"
    );
    Ok(out)
}

/// Decodes one SOCKS5 UDP datagram.
pub fn decode_udp_datagram(input: &[u8]) -> Result<Datagram> {
    if input.len() < UDP_HEADER_MIN_LEN {
        warn!(input_len = input.len(), "socks udp packet is too short");
        return Err(protocol_error("udp packet is too short"));
    }
    if input[0] != 0 || input[1] != 0 {
        warn!(
            reserved = u16::from_be_bytes([input[0], input[1]]),
            "socks udp reserved field is invalid"
        );
        return Err(protocol_error("udp reserved field is invalid"));
    }
    if input[2] != 0 {
        warn!(
            fragment = input[2],
            "socks udp fragmentation is unsupported"
        );
        return Err(protocol_error("udp fragmentation is unsupported"));
    }

    let (host, consumed) = decode_udp_host(&input[3..])?;
    let port_offset = 3 + consumed;
    if input.len() < port_offset + 2 {
        warn!(
            input_len = input.len(),
            port_offset, "socks udp port is truncated"
        );
        return Err(protocol_error("udp port is truncated"));
    }
    let port = u16::from_be_bytes([input[port_offset], input[port_offset + 1]]);
    let payload = &input[port_offset + 2..];
    if payload.is_empty() {
        warn!(payload_len = 0, "socks udp payload is empty");
        return Err(protocol_error("udp payload is empty"));
    }

    debug!(
        payload_len = payload.len(),
        port, "socks udp datagram decoded"
    );
    Ok(Datagram::new(
        Destination::udp(host, port),
        Bytes::copy_from_slice(payload),
    ))
}

impl Inbound {
    /// Creates a SOCKS inbound from typed settings.
    pub const fn new(settings: Settings) -> Self {
        Self { settings }
    }

    /// Returns the immutable settings snapshot used by this inbound.
    pub const fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Accepts a SOCKS request and replies with the supplied UDP relay address
    /// when the client requests `UDP ASSOCIATE`.
    pub async fn accept_with_udp_bind<S>(
        &self,
        stream: S,
        context: AcceptContext,
        udp_bind: SocketAddr,
    ) -> Result<Session<S>>
    where
        S: StreamIo + 'static,
    {
        self.accept_with_reply_bind(stream, context, Some(udp_bind))
            .await
    }

    async fn accept_with_reply_bind<S>(
        &self,
        mut stream: S,
        context: AcceptContext,
        udp_bind: Option<SocketAddr>,
    ) -> Result<Session<S>>
    where
        S: StreamIo + 'static,
    {
        negotiate_method(&mut stream, &self.settings).await?;
        let request = read_request(&mut stream).await?;
        let command = request.command;
        let destination = match command {
            SocksCommand::Connect => request.destination,
            SocksCommand::UdpAssociate if self.settings.udp_enabled => request.destination,
            SocksCommand::UdpAssociate => {
                write_reply(&mut stream, REPLY_COMMAND_NOT_SUPPORTED).await?;
                warn!(command = COMMAND_UDP_ASSOCIATE, "socks udp is disabled");
                return Err(ZrayError::Protocol {
                    protocol: "socks",
                    reason: "udp is disabled",
                });
            }
        };

        match (command, udp_bind) {
            (SocksCommand::UdpAssociate, Some(bind)) => {
                write_reply_with_bind(&mut stream, REPLY_SUCCEEDED, bind).await?;
            }
            _ => write_reply(&mut stream, REPLY_SUCCEEDED).await?,
        }
        let mut metadata = context
            .metadata
            .unwrap_or_else(|| SessionMetadata::new(destination.clone()));
        metadata.destination = destination;
        metadata.network = metadata.destination.network;
        debug!(
            network = ?metadata.network,
            port = metadata.destination.port,
            "socks request accepted"
        );
        Ok(Session::new(stream, metadata))
    }
}

fn encoded_host_len(host: &Host) -> Result<usize> {
    Ok(match host {
        Host::Ip(std::net::IpAddr::V4(_)) => 1 + 4,
        Host::Ip(std::net::IpAddr::V6(_)) => 1 + 16,
        Host::Domain(domain) => {
            validate_xray_domain(domain)?;
            1 + 1 + domain.len()
        }
    })
}

fn encode_udp_host(out: &mut BytesMut, host: &Host) -> Result<()> {
    match host {
        Host::Ip(std::net::IpAddr::V4(ip)) => {
            out.put_u8(ADDRESS_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Host::Ip(std::net::IpAddr::V6(ip)) => {
            out.put_u8(ADDRESS_IPV6);
            out.extend_from_slice(&ip.octets());
        }
        Host::Domain(domain) => {
            validate_xray_domain(domain)?;
            out.put_u8(ADDRESS_DOMAIN);
            out.put_u8(domain.len() as u8);
            out.extend_from_slice(domain.as_bytes());
        }
    }
    Ok(())
}

fn decode_udp_host(input: &[u8]) -> Result<(Host, usize)> {
    let Some((&address_type, body)) = input.split_first() else {
        warn!(input_len = input.len(), "socks udp address type is missing");
        return Err(protocol_error("udp address type is missing"));
    };

    match address_type {
        ADDRESS_IPV4 => {
            if body.len() < 4 {
                warn!(body_len = body.len(), "socks udp ipv4 address is truncated");
                return Err(protocol_error("udp ipv4 address is truncated"));
            }
            Ok((
                Host::Ip(std::net::Ipv4Addr::new(body[0], body[1], body[2], body[3]).into()),
                1 + 4,
            ))
        }
        ADDRESS_IPV6 => {
            if body.len() < 16 {
                warn!(body_len = body.len(), "socks udp ipv6 address is truncated");
                return Err(protocol_error("udp ipv6 address is truncated"));
            }
            let mut octets = [0; 16];
            octets.copy_from_slice(&body[..16]);
            Ok((Host::Ip(std::net::Ipv6Addr::from(octets).into()), 1 + 16))
        }
        ADDRESS_DOMAIN => {
            let Some((&domain_len, rest)) = body.split_first() else {
                warn!(body_len = body.len(), "socks udp domain length is missing");
                return Err(protocol_error("udp domain length is missing"));
            };
            let domain_len = domain_len as usize;
            if rest.len() < domain_len {
                warn!(
                    domain_len,
                    rest_len = rest.len(),
                    "socks udp domain is truncated"
                );
                return Err(protocol_error("udp domain is truncated"));
            }
            let domain = std::str::from_utf8(&rest[..domain_len]).map_err(|_| {
                warn!(domain_len, "socks udp domain is not valid utf-8");
                protocol_error("udp domain is not valid utf-8")
            })?;
            validate_xray_domain(domain)?;
            Ok((Host::Domain(domain.to_owned()), 1 + 1 + domain_len))
        }
        _ => {
            warn!(address_type, "socks udp address type is unsupported");
            Err(protocol_error("udp address type is unsupported"))
        }
    }
}

impl InboundService for Inbound {
    async fn accept<S>(&self, stream: S, context: AcceptContext) -> Result<Session<S>>
    where
        S: StreamIo + 'static,
    {
        self.accept_with_reply_bind(stream, context, None).await
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SocksCommand {
    Connect,
    UdpAssociate,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SocksRequest {
    command: SocksCommand,
    destination: Destination,
}

async fn negotiate_method<S>(stream: &mut S, settings: &Settings) -> Result<()>
where
    S: StreamIo,
{
    let version = read_u8(stream, "socks version").await?;
    if version != SOCKS5_VERSION {
        warn!(version, "socks version is invalid");
        return Err(protocol_error("version is invalid"));
    }

    let method_count = read_u8(stream, "socks method count").await? as usize;
    if method_count == 0 {
        warn!(method_count, "socks method list is empty");
        return Err(protocol_error("method list is empty"));
    }
    let mut methods = vec![0; method_count];
    stream.read_exact(&mut methods).await.map_err(|source| {
        warn!(method_count, "socks method list read failed");
        ZrayError::io("socks method list read", source)
    })?;

    let selected = select_method(&methods, settings);
    stream
        .write_all(&[SOCKS5_VERSION, selected])
        .await
        .map_err(|source| {
            warn!(method = selected, "socks method write failed");
            ZrayError::io("socks method write", source)
        })?;

    match selected {
        METHOD_NO_AUTH => Ok(()),
        METHOD_USERNAME_PASSWORD => authenticate(stream, settings).await,
        METHOD_NO_ACCEPTABLE => {
            warn!(method_count, "socks has no acceptable auth method");
            Err(protocol_error("auth method is unsupported"))
        }
        _ => unreachable!("selected method is controlled locally"),
    }
}

fn select_method(methods: &[u8], settings: &Settings) -> u8 {
    if settings.auth_enabled {
        if methods.contains(&METHOD_USERNAME_PASSWORD) {
            return METHOD_USERNAME_PASSWORD;
        }
        return METHOD_NO_ACCEPTABLE;
    }

    if methods.contains(&METHOD_NO_AUTH) {
        METHOD_NO_AUTH
    } else {
        METHOD_NO_ACCEPTABLE
    }
}

async fn authenticate<S>(stream: &mut S, settings: &Settings) -> Result<()>
where
    S: StreamIo,
{
    let version = read_u8(stream, "socks auth version").await?;
    if version != AUTH_VERSION {
        warn!(version, "socks auth version is invalid");
        return Err(protocol_error("auth version is invalid"));
    }

    let username = read_len_prefixed_string(stream, "socks auth username").await?;
    let password = read_len_prefixed_string(stream, "socks auth password").await?;
    let accepted = settings
        .accounts
        .iter()
        .any(|account| account.username == username && account.password == password);
    let status = if accepted { AUTH_SUCCESS } else { AUTH_FAILURE };
    stream
        .write_all(&[AUTH_VERSION, status])
        .await
        .map_err(|source| {
            warn!(status, "socks auth status write failed");
            ZrayError::io("socks auth status write", source)
        })?;
    if !accepted {
        warn!(
            username_len = username.len(),
            "socks auth credentials rejected"
        );
        return Err(protocol_error("auth credentials are rejected"));
    }
    debug!(username_len = username.len(), "socks auth accepted");
    Ok(())
}

async fn read_request<S>(stream: &mut S) -> Result<SocksRequest>
where
    S: StreamIo,
{
    let version = read_u8(stream, "socks request version").await?;
    if version != SOCKS5_VERSION {
        warn!(version, "socks request version is invalid");
        return Err(protocol_error("request version is invalid"));
    }

    let command = match read_u8(stream, "socks command").await? {
        COMMAND_CONNECT => SocksCommand::Connect,
        COMMAND_UDP_ASSOCIATE => SocksCommand::UdpAssociate,
        command => {
            warn!(command, "socks command is unsupported");
            return Err(protocol_error("command is unsupported"));
        }
    };
    let reserved = read_u8(stream, "socks reserved byte").await?;
    if reserved != 0 {
        warn!(reserved, "socks reserved byte is invalid");
        return Err(protocol_error("reserved byte is invalid"));
    }

    let address_type = read_u8(stream, "socks address type").await?;
    let host = read_host(stream, address_type).await?;
    let port = read_u16(stream, "socks port").await?;
    let network = match command {
        SocksCommand::Connect => Network::Tcp,
        SocksCommand::UdpAssociate => Network::Udp,
    };
    debug!(address_type, port, "socks request decoded");
    Ok(SocksRequest {
        command,
        destination: Destination::new(network, host, port),
    })
}

async fn read_host<S>(stream: &mut S, address_type: u8) -> Result<Host>
where
    S: StreamIo,
{
    match address_type {
        ADDRESS_IPV4 => {
            let mut octets = [0; 4];
            stream.read_exact(&mut octets).await.map_err(|source| {
                warn!(address_type, "socks ipv4 read failed");
                ZrayError::io("socks ipv4 read", source)
            })?;
            Ok(Host::Ip(std::net::Ipv4Addr::from(octets).into()))
        }
        ADDRESS_IPV6 => {
            let mut octets = [0; 16];
            stream.read_exact(&mut octets).await.map_err(|source| {
                warn!(address_type, "socks ipv6 read failed");
                ZrayError::io("socks ipv6 read", source)
            })?;
            Ok(Host::Ip(std::net::Ipv6Addr::from(octets).into()))
        }
        ADDRESS_DOMAIN => {
            let domain = read_len_prefixed_string(stream, "socks domain").await?;
            if domain.is_empty() {
                warn!(domain_len = 0, "socks domain is empty");
                return Err(protocol_error("domain is empty"));
            }
            Ok(Host::Domain(domain))
        }
        _ => {
            warn!(address_type, "socks address type is unsupported");
            Err(protocol_error("address type is unsupported"))
        }
    }
}

async fn write_reply<S>(stream: &mut S, reply: u8) -> Result<()>
where
    S: StreamIo,
{
    write_reply_with_bind(
        stream,
        reply,
        SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0),
    )
    .await
}

async fn write_reply_with_bind<S>(stream: &mut S, reply: u8, bind: SocketAddr) -> Result<()>
where
    S: StreamIo,
{
    let mut response = BytesMut::with_capacity(22);
    response.put_u8(SOCKS5_VERSION);
    response.put_u8(reply);
    response.put_u8(0);
    match bind {
        SocketAddr::V4(address) => {
            response.put_u8(ADDRESS_IPV4);
            response.extend_from_slice(&address.ip().octets());
            response.put_u16(address.port());
        }
        SocketAddr::V6(address) => {
            response.put_u8(ADDRESS_IPV6);
            response.extend_from_slice(&address.ip().octets());
            response.put_u16(address.port());
        }
    }
    stream.write_all(&response).await.map_err(|source| {
        warn!(reply, "socks reply write failed");
        ZrayError::io("socks reply write", source)
    })?;
    debug!(reply, bind = %bind, "socks reply written");
    Ok(())
}

async fn read_len_prefixed_string<S>(stream: &mut S, context: &'static str) -> Result<String>
where
    S: StreamIo,
{
    let len = read_u8(stream, context).await? as usize;
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes).await.map_err(|source| {
        warn!(context, len, "socks string read failed");
        ZrayError::io(context, source)
    })?;
    String::from_utf8(bytes).map_err(|_| {
        warn!(context, len, "socks string is not valid utf-8");
        ZrayError::Protocol {
            protocol: "socks",
            reason: context,
        }
    })
}

async fn read_u8<S>(stream: &mut S, context: &'static str) -> Result<u8>
where
    S: StreamIo,
{
    let mut byte = [0];
    stream.read_exact(&mut byte).await.map_err(|source| {
        warn!(context, "socks byte read failed");
        ZrayError::io(context, source)
    })?;
    Ok(byte[0])
}

async fn read_u16<S>(stream: &mut S, context: &'static str) -> Result<u16>
where
    S: StreamIo,
{
    let mut bytes = [0; 2];
    stream.read_exact(&mut bytes).await.map_err(|source| {
        warn!(context, "socks u16 read failed");
        ZrayError::io(context, source)
    })?;
    Ok(u16::from_be_bytes(bytes))
}

const fn protocol_error(reason: &'static str) -> ZrayError {
    ZrayError::Protocol {
        protocol: "socks",
        reason,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use bytes::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn accepts_no_auth_connect_domain() {
        let inbound = Inbound::new(Settings::default());
        let (mut client, server) = tokio::io::duplex(256);

        let client_task = tokio::spawn(async move {
            client.write_all(&[5, 1, METHOD_NO_AUTH]).await.unwrap();
            let mut method = [0; 2];
            client.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, METHOD_NO_AUTH]);

            client
                .write_all(&[
                    5,
                    COMMAND_CONNECT,
                    0,
                    ADDRESS_DOMAIN,
                    11,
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
                    b'm',
                    1,
                    187,
                ])
                .await
                .unwrap();
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], REPLY_SUCCEEDED);
        });

        let session = inbound
            .accept(server, AcceptContext { metadata: None })
            .await
            .unwrap();

        assert_eq!(
            session.metadata.destination,
            Destination::tcp(Host::Domain("example.com".to_owned()), 443)
        );
        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn accepts_username_password_connect() {
        let inbound = Inbound::new(Settings {
            auth_enabled: true,
            accounts: vec![Account::new("user", "pass")],
            udp_enabled: false,
        });
        let (mut client, server) = tokio::io::duplex(256);

        let client_task = tokio::spawn(async move {
            client
                .write_all(&[5, 1, METHOD_USERNAME_PASSWORD])
                .await
                .unwrap();
            let mut method = [0; 2];
            client.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, METHOD_USERNAME_PASSWORD]);

            client
                .write_all(&[1, 4, b'u', b's', b'e', b'r', 4, b'p', b'a', b's', b's'])
                .await
                .unwrap();
            let mut auth = [0; 2];
            client.read_exact(&mut auth).await.unwrap();
            assert_eq!(auth, [1, AUTH_SUCCESS]);

            client
                .write_all(&[
                    5,
                    COMMAND_CONNECT,
                    0,
                    ADDRESS_IPV4,
                    127,
                    0,
                    0,
                    1,
                    0x1f,
                    0x90,
                ])
                .await
                .unwrap();
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], REPLY_SUCCEEDED);
        });

        let session = inbound
            .accept(server, AcceptContext { metadata: None })
            .await
            .unwrap();

        assert_eq!(
            session.metadata.destination,
            Destination::tcp(Host::Ip(std::net::Ipv4Addr::new(127, 0, 0, 1).into()), 8080)
        );
        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_udp_when_disabled() {
        let inbound = Inbound::new(Settings::default());
        let (mut client, server) = tokio::io::duplex(128);

        let client_task = tokio::spawn(async move {
            client.write_all(&[5, 1, METHOD_NO_AUTH]).await.unwrap();
            let mut method = [0; 2];
            client.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, METHOD_NO_AUTH]);
            client
                .write_all(&[
                    5,
                    COMMAND_UDP_ASSOCIATE,
                    0,
                    ADDRESS_IPV4,
                    127,
                    0,
                    0,
                    1,
                    0,
                    53,
                ])
                .await
                .unwrap();
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], REPLY_COMMAND_NOT_SUPPORTED);
        });

        assert!(
            inbound
                .accept(server, AcceptContext { metadata: None })
                .await
                .is_err()
        );
        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn accepts_udp_when_enabled() {
        let inbound = Inbound::new(Settings {
            udp_enabled: true,
            ..Settings::default()
        });
        let (mut client, server) = tokio::io::duplex(128);

        let client_task = tokio::spawn(async move {
            client.write_all(&[5, 1, METHOD_NO_AUTH]).await.unwrap();
            let mut method = [0; 2];
            client.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, METHOD_NO_AUTH]);
            client
                .write_all(&[
                    5,
                    COMMAND_UDP_ASSOCIATE,
                    0,
                    ADDRESS_IPV4,
                    127,
                    0,
                    0,
                    1,
                    0,
                    53,
                ])
                .await
                .unwrap();
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], REPLY_SUCCEEDED);
        });

        let session = inbound
            .accept(server, AcceptContext { metadata: None })
            .await
            .unwrap();

        assert_eq!(session.metadata.network, Network::Udp);
        client_task.await.unwrap();
    }

    #[test]
    fn encodes_and_decodes_udp_domain_datagram() {
        let datagram = Datagram::new(
            Destination::udp(Host::Domain("example.com".to_owned()), 53),
            Bytes::from_static(b"query"),
        );

        let encoded = encode_udp_datagram(&datagram).unwrap();
        let decoded = decode_udp_datagram(&encoded).unwrap();

        assert_eq!(
            encoded.as_ref(),
            &[
                0,
                0,
                0,
                ADDRESS_DOMAIN,
                11,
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
                b'm',
                0,
                53,
                b'q',
                b'u',
                b'e',
                b'r',
                b'y',
            ]
        );
        assert_eq!(decoded, datagram);
    }

    #[test]
    fn encodes_and_decodes_udp_ip_datagrams() {
        let ipv4 = Datagram::new(
            Destination::udp(Host::Ip(Ipv4Addr::new(127, 0, 0, 1).into()), 8080),
            Bytes::from_static(b"v4"),
        );
        let ipv6 = Datagram::new(
            Destination::udp(Host::Ip(Ipv6Addr::LOCALHOST.into()), 8080),
            Bytes::from_static(b"v6"),
        );

        assert_eq!(
            decode_udp_datagram(&encode_udp_datagram(&ipv4).unwrap()).unwrap(),
            ipv4
        );
        assert_eq!(
            decode_udp_datagram(&encode_udp_datagram(&ipv6).unwrap()).unwrap(),
            ipv6
        );
    }

    #[test]
    fn rejects_fragmented_udp_datagram() {
        let err =
            decode_udp_datagram(&[0, 0, 1, ADDRESS_IPV4, 127, 0, 0, 1, 0, 53, b'x']).unwrap_err();

        assert!(matches!(
            err,
            ZrayError::Protocol {
                protocol: "socks",
                reason: "udp fragmentation is unsupported"
            }
        ));
    }
}
