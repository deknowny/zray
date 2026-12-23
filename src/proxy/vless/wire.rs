// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! VLESS header wire encoding.
//!
//! VLESS starts each request with a compact binary header:
//! version, 16-byte user UUID, optional protobuf addons, command, and a
//! port-then-address destination for TCP/UDP commands. The addon protobuf used
//! by Xray currently needs only `Flow = "xtls-rprx-vision"` for Vision.
//! Responses use the same version byte and addon encoding without a command or
//! destination.

use std::net::IpAddr;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, warn};
use uuid::Uuid;

use crate::error::{Result, ZrayError};
use crate::net::{
    Destination, Host, XRAY_ADDRESS_DOMAIN, XRAY_ADDRESS_IPV4, XRAY_ADDRESS_IPV6,
    decode_port_then_host, encode_port_then_host,
};
use crate::session::{Flow, UserId, XTLS_RPRX_VISION};

/// VLESS request header version supported by Xray-core.
pub const VLESS_VERSION: u8 = 0;

const COMMAND_TCP: u8 = 0x01;
const COMMAND_UDP: u8 = 0x02;
const COMMAND_MUX: u8 = 0x03;
const COMMAND_RVS: u8 = 0x04;
const ADDON_FIELD_FLOW: u8 = 0x0a;
const UDP_PACKET_LENGTH_LEN: usize = 2;

/// VLESS request command byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VlessCommand {
    /// Stream request to the encoded destination.
    Tcp,
    /// Packet request to the encoded destination.
    Udp,
    /// Xray mux request using the implicit `v1.mux.cool` target.
    Mux,
    /// Reverse connection request using the implicit `v1.rvs.cool` target.
    Rvs,
}

impl VlessCommand {
    fn as_byte(self) -> u8 {
        match self {
            Self::Tcp => COMMAND_TCP,
            Self::Udp => COMMAND_UDP,
            Self::Mux => COMMAND_MUX,
            Self::Rvs => COMMAND_RVS,
        }
    }

    fn from_byte(value: u8) -> Result<Self> {
        match value {
            COMMAND_TCP => Ok(Self::Tcp),
            COMMAND_UDP => Ok(Self::Udp),
            COMMAND_MUX => Ok(Self::Mux),
            COMMAND_RVS => Ok(Self::Rvs),
            _ => {
                warn!(command = value, "vless request command is invalid");
                Err(ZrayError::Protocol {
                    protocol: "vless",
                    reason: "request command is invalid",
                })
            }
        }
    }
}

/// Destination part of a VLESS request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VlessRequestTarget {
    /// TCP or UDP destination encoded in the request header.
    Destination(Destination),
    /// Implicit Xray mux destination.
    Mux,
    /// Implicit Xray reverse destination.
    Rvs,
}

impl VlessRequestTarget {
    /// Returns the command byte associated with the target.
    pub const fn command(&self) -> VlessCommand {
        match self {
            Self::Destination(destination) => match destination.network {
                crate::net::Network::Tcp => VlessCommand::Tcp,
                crate::net::Network::Udp => VlessCommand::Udp,
            },
            Self::Mux => VlessCommand::Mux,
            Self::Rvs => VlessCommand::Rvs,
        }
    }
}

/// Optional VLESS request addons.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VlessAddons {
    /// Optional flow negotiated by the request, including Vision.
    pub flow: Option<Flow>,
}

impl VlessAddons {
    /// Creates addons carrying the `xtls-rprx-vision` flow.
    pub const fn vision() -> Self {
        Self {
            flow: Some(Flow::XtlsRprxVision),
        }
    }

    /// Creates addons from an optional flow.
    pub fn from_flow(flow: Option<Flow>) -> Self {
        Self { flow }
    }
}

/// Decoded VLESS request header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlessRequestHeader {
    /// Header version. Xray currently uses version 0.
    pub version: u8,
    /// User UUID from the request header.
    pub user: UserId,
    /// Optional header addons.
    pub addons: VlessAddons,
    /// Request target and command.
    pub target: VlessRequestTarget,
}

impl VlessRequestHeader {
    /// Creates a version 0 request header.
    pub const fn new(user: UserId, addons: VlessAddons, target: VlessRequestTarget) -> Self {
        Self {
            version: VLESS_VERSION,
            user,
            addons,
            target,
        }
    }
}

/// Decoded VLESS response header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VlessResponseHeader {
    /// Response version. Xray echoes the request version.
    pub version: u8,
    /// Optional response addons.
    pub addons: VlessAddons,
}

impl VlessResponseHeader {
    /// Creates a response header for a request version.
    pub const fn new(version: u8, addons: VlessAddons) -> Self {
        Self { version, addons }
    }
}

/// Encodes a VLESS request header using Xray-compatible field ordering.
pub fn encode_request_header(header: &VlessRequestHeader) -> Result<BytesMut> {
    if header.version != VLESS_VERSION {
        warn!(version = header.version, "vless request version is invalid");
        return Err(ZrayError::Protocol {
            protocol: "vless",
            reason: "request version is invalid",
        });
    }

    let mut out = BytesMut::with_capacity(encoded_capacity(header));
    out.put_u8(header.version);
    out.extend_from_slice(header.user.uuid.as_bytes());
    encode_addons(&mut out, &header.addons)?;
    out.put_u8(header.target.command().as_byte());
    if let VlessRequestTarget::Destination(destination) = &header.target {
        encode_port_then_host(&mut out, &destination.host, destination.port)?;
    }
    debug!(
        header_len = out.len(),
        command = header.target.command().as_byte(),
        "vless request header encoded"
    );
    Ok(out)
}

/// Decodes a VLESS request header from a byte slice.
pub fn decode_request_header(input: &[u8]) -> Result<(VlessRequestHeader, usize)> {
    let mut cursor = Cursor::new(input);
    let version = cursor.read_u8("request version")?;
    if version != VLESS_VERSION {
        warn!(version, "vless request version is invalid");
        return Err(ZrayError::Protocol {
            protocol: "vless",
            reason: "request version is invalid",
        });
    }

    let id = cursor.read_exact(16, "request user id")?;
    let mut uuid = [0; 16];
    uuid.copy_from_slice(id);
    let user = UserId {
        uuid: Uuid::from_bytes(uuid),
    };
    let addons = decode_addons(&mut cursor)?;
    let command = VlessCommand::from_byte(cursor.read_u8("request command")?)?;
    let target = match command {
        VlessCommand::Tcp | VlessCommand::Udp => {
            let (host, port, consumed) = decode_port_then_host(cursor.remaining())?;
            cursor.advance(consumed)?;
            VlessRequestTarget::Destination(match command {
                VlessCommand::Tcp => Destination::tcp(host, port),
                VlessCommand::Udp => Destination::udp(host, port),
                VlessCommand::Mux | VlessCommand::Rvs => {
                    unreachable!("mux/rvs do not encode a destination")
                }
            })
        }
        VlessCommand::Mux => VlessRequestTarget::Mux,
        VlessCommand::Rvs => VlessRequestTarget::Rvs,
    };
    let consumed = cursor.position();
    debug!(
        consumed,
        command = command.as_byte(),
        has_flow = addons.flow.is_some(),
        "vless request header decoded"
    );
    Ok((
        VlessRequestHeader {
            version,
            user,
            addons,
            target,
        },
        consumed,
    ))
}

/// Encodes a VLESS response header using Xray-compatible field ordering.
pub fn encode_response_header(header: &VlessResponseHeader) -> Result<BytesMut> {
    if header.version != VLESS_VERSION {
        warn!(
            version = header.version,
            "vless response version is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "vless",
            reason: "response version is invalid",
        });
    }

    let mut out = BytesMut::with_capacity(1 + 1 + addon_value_len(&header.addons));
    out.put_u8(header.version);
    encode_addons(&mut out, &header.addons)?;
    debug!(
        header_len = out.len(),
        has_flow = header.addons.flow.is_some(),
        "vless response header encoded"
    );
    Ok(out)
}

/// Decodes a VLESS response header and validates the echoed request version.
pub fn decode_response_header(
    input: &[u8],
    expected_version: u8,
) -> Result<(VlessResponseHeader, usize)> {
    let mut cursor = Cursor::new(input);
    let version = cursor.read_u8("response version")?;
    if version != expected_version {
        warn!(
            version,
            expected_version, "vless response version is unexpected"
        );
        return Err(ZrayError::Protocol {
            protocol: "vless",
            reason: "response version is unexpected",
        });
    }
    let addons = decode_addons(&mut cursor)?;
    let consumed = cursor.position();
    debug!(
        consumed,
        has_flow = addons.flow.is_some(),
        "vless response header decoded"
    );
    Ok((VlessResponseHeader { version, addons }, consumed))
}

/// Reads and decodes one VLESS request header from an async stream.
#[tracing::instrument(name = "v.rq", skip(reader))]
pub async fn read_request_header<R>(reader: &mut R) -> Result<VlessRequestHeader>
where
    R: AsyncRead + Unpin,
{
    let mut raw = BytesMut::with_capacity(64);
    read_exact_into(reader, &mut raw, 1 + 16, "vless request prefix").await?;

    let addons_len = read_u8_into(reader, &mut raw, "vless request addons length").await? as usize;
    read_exact_into(reader, &mut raw, addons_len, "vless request addons").await?;

    let command = read_u8_into(reader, &mut raw, "vless request command").await?;
    if matches!(command, COMMAND_TCP | COMMAND_UDP) {
        read_exact_into(reader, &mut raw, 2 + 1, "vless request destination prefix").await?;
        let address_type = raw[raw.len() - 1];
        match address_type {
            XRAY_ADDRESS_IPV4 => read_exact_into(reader, &mut raw, 4, "vless request ipv4").await?,
            XRAY_ADDRESS_IPV6 => {
                read_exact_into(reader, &mut raw, 16, "vless request ipv6").await?
            }
            XRAY_ADDRESS_DOMAIN => {
                let domain_len =
                    read_u8_into(reader, &mut raw, "vless request domain length").await? as usize;
                read_exact_into(reader, &mut raw, domain_len, "vless request domain").await?;
            }
            _ => {}
        }
    }

    let (header, consumed) = decode_request_header(&raw)?;
    debug!(consumed, raw_len = raw.len(), "vless request header read");
    Ok(header)
}

/// Encodes and writes one VLESS request header to an async stream.
#[tracing::instrument(name = "v.wq", skip(writer, header), fields(version = header.version))]
pub async fn write_request_header<W>(writer: &mut W, header: &VlessRequestHeader) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let encoded = encode_request_header(header)?;
    writer.write_all(&encoded).await.map_err(|source| {
        warn!(
            header_len = encoded.len(),
            "vless request header write failed"
        );
        ZrayError::io("vless request header write", source)
    })?;
    debug!(header_len = encoded.len(), "vless request header written");
    Ok(())
}

/// Reads and decodes one VLESS response header from an async stream.
#[tracing::instrument(name = "v.rs", skip(reader), fields(expected_version))]
pub async fn read_response_header<R>(
    reader: &mut R,
    expected_version: u8,
) -> Result<VlessResponseHeader>
where
    R: AsyncRead + Unpin,
{
    let mut raw = BytesMut::with_capacity(32);
    read_exact_into(reader, &mut raw, 1, "vless response version").await?;
    let addons_len = read_u8_into(reader, &mut raw, "vless response addons length").await? as usize;
    read_exact_into(reader, &mut raw, addons_len, "vless response addons").await?;

    let (header, consumed) = decode_response_header(&raw, expected_version)?;
    debug!(consumed, raw_len = raw.len(), "vless response header read");
    Ok(header)
}

/// Encodes and writes one VLESS response header to an async stream.
#[tracing::instrument(name = "v.ws", skip(writer, header), fields(version = header.version))]
pub async fn write_response_header<W>(writer: &mut W, header: &VlessResponseHeader) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let encoded = encode_response_header(header)?;
    writer.write_all(&encoded).await.map_err(|source| {
        warn!(
            header_len = encoded.len(),
            "vless response header write failed"
        );
        ZrayError::io("vless response header write", source)
    })?;
    debug!(header_len = encoded.len(), "vless response header written");
    Ok(())
}

/// Encodes one VLESS UDP packet body with a two-byte big-endian length prefix.
pub fn encode_udp_packet(payload: &[u8]) -> Result<BytesMut> {
    if payload.is_empty() || payload.len() > u16::MAX as usize {
        warn!(
            payload_len = payload.len(),
            "vless udp packet length is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "vless",
            reason: "udp packet length is invalid",
        });
    }

    let mut out = BytesMut::with_capacity(UDP_PACKET_LENGTH_LEN + payload.len());
    out.put_u16(payload.len() as u16);
    out.extend_from_slice(payload);
    debug!(payload_len = payload.len(), "vless udp packet encoded");
    Ok(out)
}

/// Decodes one VLESS UDP packet body from bytes.
pub fn decode_udp_packet(input: &[u8]) -> Result<(Bytes, usize)> {
    let mut cursor = Cursor::new(input);
    let len = cursor.read_u16("udp packet length")? as usize;
    if len == 0 {
        warn!(payload_len = len, "vless udp packet length is zero");
        return Err(ZrayError::Protocol {
            protocol: "vless",
            reason: "udp packet length is zero",
        });
    }
    let payload = cursor.read_exact(len, "udp packet payload")?;
    let consumed = cursor.position();
    debug!(payload_len = len, consumed, "vless udp packet decoded");
    Ok((Bytes::copy_from_slice(payload), consumed))
}

/// Reads one length-prefixed VLESS UDP packet from an async stream.
#[tracing::instrument(name = "v.urp", skip(reader))]
pub async fn read_udp_packet<R>(reader: &mut R) -> Result<Bytes>
where
    R: AsyncRead + Unpin,
{
    let mut len = [0; UDP_PACKET_LENGTH_LEN];
    reader.read_exact(&mut len).await.map_err(|source| {
        warn!(
            length_len = UDP_PACKET_LENGTH_LEN,
            "vless udp packet length read failed"
        );
        ZrayError::io("vless udp packet length read", source)
    })?;
    let payload_len = u16::from_be_bytes(len) as usize;
    if payload_len == 0 {
        warn!(payload_len, "vless udp packet length is zero");
        return Err(ZrayError::Protocol {
            protocol: "vless",
            reason: "udp packet length is zero",
        });
    }

    let mut payload = BytesMut::zeroed(payload_len);
    reader.read_exact(&mut payload).await.map_err(|source| {
        warn!(payload_len, "vless udp packet payload read failed");
        ZrayError::io("vless udp packet payload read", source)
    })?;
    debug!(payload_len, "vless udp packet read");
    Ok(payload.freeze())
}

/// Writes one length-prefixed VLESS UDP packet to an async stream.
#[tracing::instrument(name = "v.uwp", skip(writer, payload), fields(payload_len = payload.len()))]
pub async fn write_udp_packet<W>(writer: &mut W, payload: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let encoded = encode_udp_packet(payload)?;
    writer.write_all(&encoded).await.map_err(|source| {
        warn!(packet_len = encoded.len(), "vless udp packet write failed");
        ZrayError::io("vless udp packet write", source)
    })?;
    debug!(packet_len = encoded.len(), "vless udp packet written");
    Ok(())
}

async fn read_u8_into<R>(reader: &mut R, raw: &mut BytesMut, context: &'static str) -> Result<u8>
where
    R: AsyncRead + Unpin,
{
    let offset = raw.len();
    read_exact_into(reader, raw, 1, context).await?;
    Ok(raw[offset])
}

async fn read_exact_into<R>(
    reader: &mut R,
    raw: &mut BytesMut,
    len: usize,
    context: &'static str,
) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    let start = raw.len();
    raw.resize(start + len, 0);
    reader
        .read_exact(&mut raw[start..])
        .await
        .map_err(|source| {
            warn!(context, len, "vless header read failed");
            ZrayError::io(context, source)
        })?;
    Ok(())
}

fn encoded_capacity(header: &VlessRequestHeader) -> usize {
    let destination_len = match &header.target {
        VlessRequestTarget::Destination(destination) => match &destination.host {
            Host::Ip(IpAddr::V4(_)) => 2 + 1 + 4,
            Host::Ip(IpAddr::V6(_)) => 2 + 1 + 16,
            Host::Domain(domain) => 2 + 1 + 1 + domain.len(),
        },
        VlessRequestTarget::Mux | VlessRequestTarget::Rvs => 0,
    };
    1 + 16 + 1 + addon_value_len(&header.addons) + 1 + destination_len
}

fn addon_value_len(addons: &VlessAddons) -> usize {
    match addons.flow {
        Some(Flow::XtlsRprxVision) => {
            1 + protobuf_varint_len(XTLS_RPRX_VISION.len()) + XTLS_RPRX_VISION.len()
        }
        Some(Flow::Unknown(ref flow)) => 1 + protobuf_varint_len(flow.len()) + flow.len(),
        None => 0,
    }
}

fn encode_addons(out: &mut BytesMut, addons: &VlessAddons) -> Result<()> {
    let Some(flow) = &addons.flow else {
        out.put_u8(0);
        return Ok(());
    };
    let flow = match flow {
        Flow::XtlsRprxVision => XTLS_RPRX_VISION,
        Flow::Unknown(flow) => flow.as_str(),
    };
    let value_len = 1 + protobuf_varint_len(flow.len()) + flow.len();
    if value_len > u8::MAX as usize {
        warn!(value_len, "vless addons length is too large");
        return Err(ZrayError::Protocol {
            protocol: "vless",
            reason: "addons length is too large",
        });
    }

    out.put_u8(value_len as u8);
    out.put_u8(ADDON_FIELD_FLOW);
    put_protobuf_varint(out, flow.len() as u64);
    out.extend_from_slice(flow.as_bytes());
    Ok(())
}

fn decode_addons(cursor: &mut Cursor<'_>) -> Result<VlessAddons> {
    let len = cursor.read_u8("addons length")? as usize;
    if len == 0 {
        return Ok(VlessAddons::default());
    }
    let end = cursor.checked_end(len, "addons value")?;
    let field = cursor.read_u8("addons field")?;
    if field != ADDON_FIELD_FLOW {
        warn!(field, "vless addons field is unsupported");
        return Err(ZrayError::Protocol {
            protocol: "vless",
            reason: "addons field is unsupported",
        });
    }
    let flow_len = cursor.read_protobuf_varint("addons flow length")? as usize;
    if end.checked_sub(cursor.position()) != Some(flow_len) {
        warn!(
            flow_len,
            remaining = end.saturating_sub(cursor.position()),
            "vless addons flow length is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "vless",
            reason: "addons flow length is invalid",
        });
    }
    let flow = cursor.read_str(flow_len, "addons flow")?;
    let flow = match flow {
        XTLS_RPRX_VISION => Flow::XtlsRprxVision,
        other => Flow::Unknown(other.to_owned()),
    };
    Ok(VlessAddons { flow: Some(flow) })
}

fn put_protobuf_varint(out: &mut BytesMut, mut value: u64) {
    while value >= 0x80 {
        out.put_u8((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.put_u8(value as u8);
}

fn protobuf_varint_len(mut value: usize) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

struct Cursor<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    const fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    const fn position(&self) -> usize {
        self.offset
    }

    fn remaining(&self) -> &'a [u8] {
        &self.input[self.offset..]
    }

    fn advance(&mut self, len: usize) -> Result<()> {
        self.offset = self.checked_end(len, "decoded field")?;
        Ok(())
    }

    fn read_u8(&mut self, field: &'static str) -> Result<u8> {
        let byte = *self.input.get(self.offset).ok_or_else(|| {
            warn!(
                field,
                offset = self.offset,
                "vless request field is truncated"
            );
            ZrayError::Protocol {
                protocol: "vless",
                reason: field,
            }
        })?;
        self.offset += 1;
        Ok(byte)
    }

    fn read_u16(&mut self, field: &'static str) -> Result<u16> {
        let bytes = self.read_exact(2, field)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_exact(&mut self, len: usize, field: &'static str) -> Result<&'a [u8]> {
        let end = self.checked_end(len, field)?;
        let bytes = &self.input[self.offset..end];
        self.offset = end;
        Ok(bytes)
    }

    fn read_str(&mut self, len: usize, field: &'static str) -> Result<&'a str> {
        let bytes = self.read_exact(len, field)?;
        std::str::from_utf8(bytes).map_err(|_| {
            warn!(field, len, "vless request string is not valid utf-8");
            ZrayError::Protocol {
                protocol: "vless",
                reason: field,
            }
        })
    }

    fn read_protobuf_varint(&mut self, field: &'static str) -> Result<u64> {
        let mut value = 0_u64;
        for shift in (0..64).step_by(7) {
            let byte = self.read_u8(field)?;
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        warn!(field, "protobuf varint is too large");
        Err(ZrayError::Protocol {
            protocol: "vless",
            reason: field,
        })
    }

    fn checked_end(&self, len: usize, field: &'static str) -> Result<usize> {
        let Some(end) = self.offset.checked_add(len) else {
            warn!(
                field,
                offset = self.offset,
                len,
                "vless request field length overflows"
            );
            return Err(ZrayError::Protocol {
                protocol: "vless",
                reason: field,
            });
        };
        if end > self.input.len() {
            warn!(
                field,
                offset = self.offset,
                len,
                input_len = self.input.len(),
                "vless request field is truncated"
            );
            return Err(ZrayError::Protocol {
                protocol: "vless",
                reason: field,
            });
        }
        Ok(end)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::net::Network;

    const USER_ID: &str = "00112233-4455-6677-8899-aabbccddeeff";

    #[test]
    fn encodes_xray_compatible_tcp_domain_request() {
        let header = tcp_domain_header(VlessAddons::default());

        let encoded = encode_request_header(&header).unwrap();

        assert_eq!(
            encoded.as_ref(),
            &[
                0, 0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255, 0, 1,
                1, 187, 2, 15, b'w', b'w', b'w', b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e',
                b'.', b'c', b'o', b'm',
            ]
        );
    }

    #[test]
    fn decodes_xray_compatible_tcp_domain_request() {
        let header = tcp_domain_header(VlessAddons::default());
        let encoded = encode_request_header(&header).unwrap();

        let (decoded, consumed) = decode_request_header(&encoded).unwrap();

        assert_eq!(decoded, header);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn encodes_and_decodes_vision_addons() {
        let header = tcp_domain_header(VlessAddons::vision());
        let encoded = encode_request_header(&header).unwrap();

        assert_eq!(encoded[17], 18);
        assert_eq!(&encoded[18..21], &[ADDON_FIELD_FLOW, 16, b'x']);

        let (decoded, consumed) = decode_request_header(&encoded).unwrap();

        assert_eq!(decoded, header);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn encodes_and_decodes_ip_destinations() {
        let user = user();
        let tcp = VlessRequestHeader::new(
            user.clone(),
            VlessAddons::default(),
            VlessRequestTarget::Destination(Destination::tcp(
                Host::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
                80,
            )),
        );
        let udp = VlessRequestHeader::new(
            user,
            VlessAddons::default(),
            VlessRequestTarget::Destination(Destination::udp(
                Host::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                53,
            )),
        );

        assert_eq!(
            decode_request_header(&encode_request_header(&tcp).unwrap())
                .unwrap()
                .0,
            tcp
        );
        assert_eq!(
            decode_request_header(&encode_request_header(&udp).unwrap())
                .unwrap()
                .0,
            udp
        );
    }

    #[test]
    fn encodes_and_decodes_mux_without_destination() {
        let header =
            VlessRequestHeader::new(user(), VlessAddons::default(), VlessRequestTarget::Mux);

        let encoded = encode_request_header(&header).unwrap();
        let (decoded, consumed) = decode_request_header(&encoded).unwrap();

        assert_eq!(encoded.len(), 19);
        assert_eq!(decoded, header);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn rejects_invalid_command() {
        let mut encoded =
            encode_request_header(&tcp_domain_header(VlessAddons::default())).unwrap();
        encoded[18] = 100;

        assert!(decode_request_header(&encoded).is_err());
    }

    #[test]
    fn rejects_invalid_domain() {
        let header = VlessRequestHeader::new(
            user(),
            VlessAddons::default(),
            VlessRequestTarget::Destination(Destination::tcp(
                Host::Domain("bad/domain".to_owned()),
                443,
            )),
        );

        assert!(encode_request_header(&header).is_err());
    }

    #[test]
    fn encodes_and_decodes_empty_response_header() {
        let header = VlessResponseHeader::new(VLESS_VERSION, VlessAddons::default());

        let encoded = encode_response_header(&header).unwrap();
        let (decoded, consumed) = decode_response_header(&encoded, VLESS_VERSION).unwrap();

        assert_eq!(encoded.as_ref(), &[VLESS_VERSION, 0]);
        assert_eq!(decoded, header);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn encodes_and_decodes_vision_response_header() {
        let header = VlessResponseHeader::new(VLESS_VERSION, VlessAddons::vision());

        let encoded = encode_response_header(&header).unwrap();
        let (decoded, consumed) = decode_response_header(&encoded, VLESS_VERSION).unwrap();

        assert_eq!(encoded[1], 18);
        assert_eq!(decoded, header);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn rejects_unexpected_response_version() {
        let encoded = encode_response_header(&VlessResponseHeader::new(
            VLESS_VERSION,
            VlessAddons::default(),
        ))
        .unwrap();

        assert!(decode_response_header(&encoded, 1).is_err());
    }

    #[test]
    fn encodes_and_decodes_udp_packet() {
        let encoded = encode_udp_packet(b"payload").unwrap();

        let (decoded, consumed) = decode_udp_packet(&encoded).unwrap();

        assert_eq!(
            encoded.as_ref(),
            &[0, 7, b'p', b'a', b'y', b'l', b'o', b'a', b'd']
        );
        assert_eq!(decoded.as_ref(), b"payload");
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn rejects_empty_udp_packet() {
        assert!(encode_udp_packet(&[]).is_err());
        assert!(decode_udp_packet(&[0, 0]).is_err());
    }

    #[tokio::test]
    async fn reads_request_header_from_async_stream() {
        let header = tcp_domain_header(VlessAddons::vision());
        let encoded = encode_request_header(&header).unwrap();
        let mut reader = std::io::Cursor::new(encoded);

        let decoded = read_request_header(&mut reader).await.unwrap();

        assert_eq!(decoded, header);
    }

    #[tokio::test]
    async fn writes_request_header_to_async_stream() {
        let header = tcp_domain_header(VlessAddons::default());
        let expected = encode_request_header(&header).unwrap();
        let (mut client, mut server) = tokio::io::duplex(128);

        let writer = tokio::spawn(async move {
            write_request_header(&mut client, &header).await.unwrap();
            client.shutdown().await.unwrap();
        });

        let mut actual = Vec::new();
        server.read_to_end(&mut actual).await.unwrap();
        writer.await.unwrap();

        assert_eq!(actual, expected.as_ref());
    }

    #[tokio::test]
    async fn reads_and_writes_response_header_from_async_stream() {
        let header = VlessResponseHeader::new(VLESS_VERSION, VlessAddons::vision());
        let (mut client, mut server) = tokio::io::duplex(128);

        let writer = tokio::spawn(async move {
            write_response_header(&mut client, &header).await.unwrap();
        });

        let decoded = read_response_header(&mut server, VLESS_VERSION)
            .await
            .unwrap();
        writer.await.unwrap();

        assert_eq!(
            decoded,
            VlessResponseHeader::new(VLESS_VERSION, VlessAddons::vision())
        );
    }

    #[tokio::test]
    async fn reads_and_writes_udp_packet_from_async_stream() {
        let (mut client, mut server) = tokio::io::duplex(128);

        let writer = tokio::spawn(async move {
            write_udp_packet(&mut client, b"hello").await.unwrap();
        });

        let packet = read_udp_packet(&mut server).await.unwrap();
        writer.await.unwrap();

        assert_eq!(packet.as_ref(), b"hello");
    }

    fn tcp_domain_header(addons: VlessAddons) -> VlessRequestHeader {
        VlessRequestHeader::new(
            user(),
            addons,
            VlessRequestTarget::Destination(Destination::new(
                Network::Tcp,
                Host::Domain("www.example.com".to_owned()),
                443,
            )),
        )
    }

    fn user() -> UserId {
        UserId {
            uuid: Uuid::parse_str(USER_ID).unwrap(),
        }
    }
}
