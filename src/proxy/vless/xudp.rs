// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Xray XUDP packet frames carried inside VLESS Mux requests.
//!
//! XUDP reuses the Mux metadata envelope and adds UDP target metadata to packet
//! frames. Xray uses this path when UDP traffic has to travel through a Mux
//! request, including Vision/REALITY UDP forwarding.

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, warn};

use crate::error::{Result, ZrayError};
use crate::net::{Destination, Network, decode_port_then_host, encode_port_then_host};

const STATUS_NEW: u8 = 0x01;
const STATUS_KEEP: u8 = 0x02;
const STATUS_END: u8 = 0x03;
const STATUS_DISCARD: u8 = 0x04;
const OPTION_DATA: u8 = 0x01;
const OPTION_ERROR: u8 = 0x02;
const TARGET_UDP: u8 = 0x02;
const MAX_METADATA_LEN: usize = 512;

/// Session lifecycle status carried by an XUDP frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XudpStatus {
    /// Opens a logical UDP packet session.
    New,
    /// Continues a logical UDP packet session.
    Keep,
    /// Closes a logical UDP packet session.
    End,
    /// Carries a packet that the reader discards.
    Discard,
}

impl XudpStatus {
    const fn as_byte(self) -> u8 {
        match self {
            Self::New => STATUS_NEW,
            Self::Keep => STATUS_KEEP,
            Self::End => STATUS_END,
            Self::Discard => STATUS_DISCARD,
        }
    }

    fn from_byte(value: u8) -> Result<Self> {
        match value {
            STATUS_NEW => Ok(Self::New),
            STATUS_KEEP => Ok(Self::Keep),
            STATUS_END => Ok(Self::End),
            STATUS_DISCARD => Ok(Self::Discard),
            _ => {
                warn!(status = value, "xudp frame status is invalid");
                Err(ZrayError::Protocol {
                    protocol: "xudp",
                    reason: "frame status is invalid",
                })
            }
        }
    }
}

/// Metadata decoded from an XUDP frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XudpFrameMetadata {
    /// Mux session id. Xray's standalone packet writer uses zero.
    pub session_id: u16,
    /// Frame status.
    pub status: XudpStatus,
    /// Frame carries payload data.
    pub has_data: bool,
    /// Frame closes the packet session with error.
    pub has_error: bool,
    /// UDP target carried by `New` frames or per-packet `Keep` frames.
    pub target: Option<Destination>,
    /// Optional global id used by Xray cone-style XUDP routing.
    pub global_id: Option<[u8; 8]>,
}

/// Decoded XUDP frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XudpFrame {
    /// Frame metadata.
    pub metadata: XudpFrameMetadata,
    /// Optional payload carried by data frames.
    pub payload: Bytes,
}

/// Builds a data frame for an XUDP packet.
pub fn data_frame(
    session_id: u16,
    status: XudpStatus,
    target: Option<Destination>,
    global_id: Option<[u8; 8]>,
    payload: Bytes,
) -> XudpFrame {
    XudpFrame {
        metadata: XudpFrameMetadata {
            session_id,
            status,
            has_data: true,
            has_error: false,
            target,
            global_id,
        },
        payload,
    }
}

/// Reads one XUDP frame from an async stream.
pub async fn read_frame<R>(reader: &mut R) -> Result<XudpFrame>
where
    R: AsyncRead + Unpin,
{
    loop {
        let mut len = [0; 2];
        reader.read_exact(&mut len).await.map_err(|source| {
            warn!(length_len = 2, "xudp metadata length read failed");
            ZrayError::io("xudp metadata length read", source)
        })?;
        let metadata_len = u16::from_be_bytes(len) as usize;
        if !(4..=MAX_METADATA_LEN).contains(&metadata_len) {
            warn!(metadata_len, "xudp metadata length is invalid");
            return Err(ZrayError::Protocol {
                protocol: "xudp",
                reason: "metadata length is invalid",
            });
        }
        let mut metadata = BytesMut::zeroed(metadata_len);
        reader.read_exact(&mut metadata).await.map_err(|source| {
            warn!(metadata_len, "xudp metadata read failed");
            ZrayError::io("xudp metadata read", source)
        })?;
        let metadata = decode_metadata(&metadata)?;
        let payload = if metadata.has_data {
            let mut payload_len = [0; 2];
            reader
                .read_exact(&mut payload_len)
                .await
                .map_err(|source| {
                    warn!(length_len = 2, "xudp payload length read failed");
                    ZrayError::io("xudp payload length read", source)
                })?;
            let payload_len = u16::from_be_bytes(payload_len) as usize;
            let mut payload = BytesMut::zeroed(payload_len);
            reader.read_exact(&mut payload).await.map_err(|source| {
                warn!(payload_len, "xudp payload read failed");
                ZrayError::io("xudp payload read", source)
            })?;
            payload.freeze()
        } else {
            Bytes::new()
        };
        if metadata.status == XudpStatus::Discard {
            debug!(payload_len = payload.len(), "xudp discard frame skipped");
            continue;
        }
        debug!(
            session_id = metadata.session_id,
            payload_len = payload.len(),
            "xudp frame read"
        );
        return Ok(XudpFrame { metadata, payload });
    }
}

/// Writes one XUDP frame to an async stream.
pub async fn write_frame<W>(writer: &mut W, frame: &XudpFrame) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let encoded = encode_frame(frame)?;
    writer.write_all(&encoded).await.map_err(|source| {
        warn!(frame_len = encoded.len(), "xudp frame write failed");
        ZrayError::io("xudp frame write", source)
    })?;
    debug!(
        session_id = frame.metadata.session_id,
        frame_len = encoded.len(),
        "xudp frame written"
    );
    Ok(())
}

fn encode_frame(frame: &XudpFrame) -> Result<BytesMut> {
    if frame.payload.len() > u16::MAX as usize {
        warn!(
            payload_len = frame.payload.len(),
            "xudp payload length is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "xudp",
            reason: "payload length is invalid",
        });
    }
    let mut metadata = BytesMut::with_capacity(48);
    metadata.put_u16(frame.metadata.session_id);
    metadata.put_u8(frame.metadata.status.as_byte());
    let mut option = 0;
    if frame.metadata.has_data {
        option |= OPTION_DATA;
    }
    if frame.metadata.has_error {
        option |= OPTION_ERROR;
    }
    metadata.put_u8(option);
    if let Some(target) = &frame.metadata.target {
        if target.network != Network::Udp {
            warn!(network = ?target.network, "xudp target network is invalid");
            return Err(ZrayError::Protocol {
                protocol: "xudp",
                reason: "target network is invalid",
            });
        }
        metadata.put_u8(TARGET_UDP);
        encode_port_then_host(&mut metadata, &target.host, target.port)?;
        if let Some(global_id) = frame.metadata.global_id {
            metadata.extend_from_slice(&global_id);
        }
    }
    let mut out = BytesMut::with_capacity(2 + metadata.len() + 2 + frame.payload.len());
    out.put_u16(metadata.len() as u16);
    out.extend_from_slice(&metadata);
    if frame.metadata.has_data {
        out.put_u16(frame.payload.len() as u16);
        out.extend_from_slice(&frame.payload);
    }
    Ok(out)
}

fn decode_metadata(input: &[u8]) -> Result<XudpFrameMetadata> {
    let session_id = u16::from_be_bytes([input[0], input[1]]);
    let status = XudpStatus::from_byte(input[2])?;
    let option = input[3];
    let mut offset = 4;
    let target = if input.get(offset).copied() == Some(TARGET_UDP) {
        offset += 1;
        let (host, port, consumed) = decode_port_then_host(&input[offset..])?;
        offset += consumed;
        Some(Destination::udp(host, port))
    } else {
        None
    };
    let global_id = if input.len().saturating_sub(offset) >= 8 {
        let mut id = [0; 8];
        id.copy_from_slice(&input[offset..offset + 8]);
        Some(id)
    } else {
        None
    };
    Ok(XudpFrameMetadata {
        session_id,
        status,
        has_data: option & OPTION_DATA != 0,
        has_error: option & OPTION_ERROR != 0,
        target,
        global_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Host;

    #[tokio::test]
    async fn reads_and_writes_xray_shaped_new_frame() {
        let target = Destination::udp(Host::Ip(std::net::Ipv4Addr::LOCALHOST.into()), 1345);
        let frame = data_frame(
            0,
            XudpStatus::New,
            Some(target.clone()),
            Some([7; 8]),
            Bytes::from_static(b"a"),
        );
        let mut encoded = Vec::new();

        write_frame(&mut encoded, &frame).await.unwrap();
        let decoded = read_frame(&mut encoded.as_slice()).await.unwrap();

        assert_eq!(decoded.metadata.session_id, 0);
        assert_eq!(decoded.metadata.status, XudpStatus::New);
        assert_eq!(decoded.metadata.target, Some(target));
        assert_eq!(decoded.metadata.global_id, Some([7; 8]));
        assert_eq!(decoded.payload.as_ref(), b"a");
    }
}
