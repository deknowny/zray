// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Mux frames as a server reads and writes them.
//!
//! One VLESS connection with the Mux command carries many sessions. Everything on it is a frame,
//! numbers are big-endian:
//!
//! ```text
//! frame:        length of the description (2) | description | [length (2) | data]
//! description:  session (2) | status | options | [network | port (2) | kind | address] | padding
//! ```
//!
//! Options are bits: 1, data follow the description; 2, the session ended because of an error.
//! Networks: 1 TCP, 2 UDP. Address kinds: 1 IPv4, 2 a name behind its length, 3 IPv6.
//!
//! [`parse_metadata`] reads a description from a slice and [`encode_frame`] builds a frame in
//! memory; [`read_frame`] and [`write_frame`] move them through a stream.

use std::io;
use std::net::IpAddr;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{Result, ZrayError};
use crate::net::{Destination, Host, Network};

/// Session, status and options: what every description starts with.
const SHORTEST_DESCRIPTION: usize = 4;

/// Longer descriptions are refused; the largest meaningful one is well below.
const LONGEST_DESCRIPTION: usize = 512;

const OPTION_DATA: u8 = 1;
const OPTION_ERROR: u8 = 2;

const NETWORK_TCP: u8 = 1;
const NETWORK_UDP: u8 = 2;

/// What a frame does to its session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MuxStatus {
    /// Opens the session and names its target.
    New,
    /// Carries more data. For UDP it may name the peer of this datagram.
    Keep,
    /// Closes the session.
    End,
    /// Keeps the connection busy; its data mean nothing.
    KeepAlive,
}

impl MuxStatus {
    const fn number(self) -> u8 {
        match self {
            Self::New => 1,
            Self::Keep => 2,
            Self::End => 3,
            Self::KeepAlive => 4,
        }
    }

    const fn from_number(number: u8) -> Option<Self> {
        match number {
            1 => Some(Self::New),
            2 => Some(Self::Keep),
            3 => Some(Self::End),
            4 => Some(Self::KeepAlive),
            _ => None,
        }
    }
}

/// A frame's description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MuxFrameMetadata {
    /// The session's number, chosen by the client.
    pub session_id: u16,
    /// What the frame does.
    pub status: MuxStatus,
    /// The frame has a data part, possibly an empty one.
    pub has_data: bool,
    /// The session ended because of an error.
    pub has_error: bool,
    /// The target of an opening frame, or the peer of a UDP datagram.
    pub target: Option<Destination>,
}

/// A whole frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MuxFrame {
    /// The description.
    pub metadata: MuxFrameMetadata,
    /// The data part; empty when there is none.
    pub payload: Bytes,
}

/// A frame that carries `payload`.
pub const fn data_frame(
    session_id: u16,
    status: MuxStatus,
    target: Option<Destination>,
    payload: Bytes,
) -> MuxFrame {
    MuxFrame {
        metadata: MuxFrameMetadata {
            session_id,
            status,
            has_data: true,
            has_error: false,
            target,
        },
        payload,
    }
}

/// The last frame of a session.
pub const fn end_frame(session_id: u16, has_error: bool) -> MuxFrame {
    MuxFrame {
        metadata: MuxFrameMetadata {
            session_id,
            status: MuxStatus::End,
            has_data: false,
            has_error,
            target: None,
        },
        payload: Bytes::new(),
    }
}

const fn refuse(reason: &'static str) -> ZrayError {
    ZrayError::Protocol {
        protocol: "mux",
        reason,
    }
}

/// Reads a description, without the length in front of it.
///
/// An opening frame has to name a target. A continuing one names a peer only if the UDP network
/// number follows the options. Everything else behind the options is padding.
pub fn parse_metadata(description: &[u8]) -> Result<MuxFrameMetadata> {
    let &[high, low, status, options, ref tail @ ..] = description else {
        return Err(refuse("frame description is too short"));
    };
    let status =
        MuxStatus::from_number(status).ok_or(refuse("frame status is not one of 1 to 4"))?;
    let target = match (status, tail.first()) {
        (MuxStatus::New, _) | (MuxStatus::Keep, Some(&NETWORK_UDP)) => Some(parse_target(tail)?),
        _ => None,
    };
    Ok(MuxFrameMetadata {
        session_id: u16::from_be_bytes([high, low]),
        status,
        has_data: options & OPTION_DATA != 0,
        has_error: options & OPTION_ERROR != 0,
        target,
    })
}

fn parse_target(bytes: &[u8]) -> Result<Destination> {
    let cut = || refuse("frame target is incomplete");
    let &[network, high, low, kind, ref address @ ..] = bytes else {
        return Err(cut());
    };
    let host = match kind {
        1 => Host::Ip(IpAddr::from(*address.first_chunk::<4>().ok_or_else(cut)?)),
        2 => {
            let (&length, rest) = address.split_first().ok_or_else(cut)?;
            let name = rest.get(..usize::from(length)).ok_or_else(cut)?;
            match str::from_utf8(name) {
                Ok(name) if !name.is_empty() => Host::Domain(name.to_owned()),
                _ => return Err(refuse("frame target name is empty or not UTF-8")),
            }
        }
        3 => Host::Ip(IpAddr::from(*address.first_chunk::<16>().ok_or_else(cut)?)),
        _ => return Err(refuse("frame target has an unknown address kind")),
    };
    let port = u16::from_be_bytes([high, low]);
    match network {
        NETWORK_TCP => Ok(Destination::tcp(host, port)),
        NETWORK_UDP => Ok(Destination::udp(host, port)),
        _ => Err(refuse("frame target is neither TCP nor UDP")),
    }
}

/// Builds the bytes of a frame. The target is written in opening frames only.
pub fn encode_frame(frame: &MuxFrame) -> Result<BytesMut> {
    let MuxFrame { metadata, payload } = frame;
    let mut out = BytesMut::with_capacity(32 + payload.len());
    // The description's length is known at the end.
    out.put_u16(0);
    out.put_u16(metadata.session_id);
    out.put_u8(metadata.status.number());
    let data = if metadata.has_data { OPTION_DATA } else { 0 };
    let error = if metadata.has_error { OPTION_ERROR } else { 0 };
    out.put_u8(data | error);
    if metadata.status == MuxStatus::New {
        let target = metadata
            .target
            .as_ref()
            .ok_or(refuse("opening frame has no target"))?;
        put_target(&mut out, target)?;
    }
    // At most 4 + 5 + 255 bytes.
    let length = (out.len() - 2) as u16;
    out[..2].copy_from_slice(&length.to_be_bytes());
    if metadata.has_data {
        let length = u16::try_from(payload.len())
            .map_err(|_| refuse("frame data is longer than 65535 bytes"))?;
        out.put_u16(length);
        out.put_slice(payload);
    }
    Ok(out)
}

fn put_target(out: &mut BytesMut, target: &Destination) -> Result<()> {
    out.put_u8(match target.network {
        Network::Tcp => NETWORK_TCP,
        Network::Udp => NETWORK_UDP,
    });
    out.put_u16(target.port);
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            out.put_u8(1);
            out.put_slice(&ip.octets());
        }
        Host::Domain(name) => {
            let length = u8::try_from(name.len())
                .ok()
                .filter(|&length| length > 0)
                .ok_or(refuse("frame target name does not take 1 to 255 bytes"))?;
            out.put_u8(2);
            out.put_u8(length);
            out.put_slice(name.as_bytes());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            out.put_u8(3);
            out.put_slice(&ip.octets());
        }
    }
    Ok(())
}

/// Reads the next frame. The end of the stream, between frames too, is an IO error.
///
/// Not cancel safe: a dropped future loses the part it has read.
pub async fn read_frame<R>(reader: &mut R) -> Result<MuxFrame>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let lost = |source: io::Error| ZrayError::io("mux frame read", source);
    let length = usize::from(reader.read_u16().await.map_err(lost)?);
    if !(SHORTEST_DESCRIPTION..=LONGEST_DESCRIPTION).contains(&length) {
        return Err(refuse("frame description does not take 4 to 512 bytes"));
    }
    let mut description = [0; LONGEST_DESCRIPTION];
    let description = &mut description[..length];
    reader.read_exact(description).await.map_err(lost)?;
    let metadata = parse_metadata(description)?;
    let mut payload = Vec::new();
    if metadata.has_data {
        payload.resize(usize::from(reader.read_u16().await.map_err(lost)?), 0);
        reader.read_exact(&mut payload).await.map_err(lost)?;
    }
    Ok(MuxFrame {
        metadata,
        payload: payload.into(),
    })
}

/// Writes a frame in one piece and flushes it.
pub async fn write_frame<W>(writer: &mut W, frame: &MuxFrame) -> Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let lost = |source: io::Error| ZrayError::io("mux frame write", source);
    let bytes = encode_frame(frame)?;
    writer.write_all(&bytes).await.map_err(lost)?;
    writer.flush().await.map_err(lost)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason<T: std::fmt::Debug>(result: Result<T>) -> &'static str {
        match result {
            Err(ZrayError::Protocol {
                protocol: "mux",
                reason,
            }) => reason,
            other => panic!("not a mux error: {other:?}"),
        }
    }

    fn host(text: &str) -> Host {
        text.parse()
            .map_or_else(|_| Host::Domain(text.to_owned()), Host::Ip)
    }

    #[tokio::test]
    async fn frames_survive_the_trip_whatever_the_target() {
        for name in ["192.0.2.7", "2001:db8::7", "mux.test"] {
            for target in [
                Destination::tcp(host(name), 80),
                Destination::udp(host(name), 5353),
            ] {
                let sent = data_frame(
                    0x0102,
                    MuxStatus::New,
                    Some(target),
                    Bytes::from_static(b"payload"),
                );
                // The pipe holds a single byte: every read is cut.
                let (mut near, mut far) = tokio::io::duplex(1);
                let (written, read) =
                    tokio::join!(write_frame(&mut near, &sent), read_frame(&mut far));
                written.unwrap();
                assert_eq!(read.unwrap(), sent);
            }
        }
    }

    #[test]
    fn bytes_on_the_wire() {
        let target = Destination::tcp(host("192.0.2.7"), 80);
        let open = data_frame(9, MuxStatus::New, Some(target), Bytes::from_static(b"hi"));
        assert_eq!(
            encode_frame(&open).unwrap()[..],
            *b"\x00\x0c\x00\x09\x01\x01\x01\x00\x50\x01\xc0\x00\x02\x07\x00\x02hi"
        );
        let peer = Destination::udp(host("192.0.2.7"), 80);
        let keep = data_frame(9, MuxStatus::Keep, Some(peer), Bytes::new());
        assert_eq!(
            encode_frame(&keep).unwrap()[..],
            *b"\x00\x04\x00\x09\x02\x01\x00\x00"
        );
        assert_eq!(
            encode_frame(&end_frame(9, true)).unwrap()[..],
            *b"\x00\x04\x00\x09\x03\x02"
        );
    }

    #[test]
    fn only_udp_continuations_name_a_peer() {
        let target = |description: &[u8]| parse_metadata(description).unwrap().target;
        let peer = Destination::udp(host("192.0.2.7"), 80);
        assert_eq!(
            target(b"\x00\x00\x02\x01\x02\x00\x50\x01\xc0\x00\x02\x07padding"),
            Some(peer)
        );
        for description in [
            &b"\x00\x00\x02\x01"[..],
            b"\x00\x00\x02\x01\x01\x00\x50\x01\xc0\x00\x02\x07",
            b"\x00\x00\x02\x01\x00\x00",
            b"\x00\x00\x03\x00\x02\x00\x50\x01\xc0\x00\x02\x07",
            b"\x00\x00\x04\x00\x02",
        ] {
            assert_eq!(target(description), None, "{description:?}");
        }
    }

    #[test]
    fn bad_descriptions_are_refused() {
        for (description, expected) in [
            (&b"\x00\x00\x01"[..], "frame description is too short"),
            (b"\x00\x00\x00\x00", "frame status is not one of 1 to 4"),
            (b"\x00\x00\x05\x00", "frame status is not one of 1 to 4"),
            (b"\x00\x00\x01\x00", "frame target is incomplete"),
            (
                b"\x00\x00\x01\x00\x01\x00\x50\x01\xc0\x00",
                "frame target is incomplete",
            ),
            (
                b"\x00\x00\x01\x00\x01\x00\x50\x02",
                "frame target is incomplete",
            ),
            (
                b"\x00\x00\x01\x00\x01\x00\x50\x02\x03ab",
                "frame target is incomplete",
            ),
            (
                b"\x00\x00\x01\x00\x01\x00\x50\x03\x20",
                "frame target is incomplete",
            ),
            (b"\x00\x00\x02\x01\x02\x00", "frame target is incomplete"),
            (
                b"\x00\x00\x01\x00\x01\x00\x50\x02\x00",
                "frame target name is empty or not UTF-8",
            ),
            (
                b"\x00\x00\x01\x00\x01\x00\x50\x02\x01\xff",
                "frame target name is empty or not UTF-8",
            ),
            (
                b"\x00\x00\x01\x00\x01\x00\x50\x04zzzz",
                "frame target has an unknown address kind",
            ),
            (
                b"\x00\x00\x01\x00\x03\x00\x50\x01\xc0\x00\x02\x07",
                "frame target is neither TCP nor UDP",
            ),
        ] {
            assert_eq!(
                reason(parse_metadata(description)),
                expected,
                "{description:?}"
            );
        }
    }

    #[test]
    fn frames_that_cannot_be_written_are_refused() {
        let no_target = data_frame(1, MuxStatus::New, None, Bytes::new());
        assert_eq!(
            reason(encode_frame(&no_target)),
            "opening frame has no target"
        );
        let name = Destination::tcp(Host::Domain("n".repeat(256)), 1);
        let long_name = data_frame(1, MuxStatus::New, Some(name), Bytes::new());
        assert_eq!(
            reason(encode_frame(&long_name)),
            "frame target name does not take 1 to 255 bytes"
        );
        let data = |length| data_frame(1, MuxStatus::Keep, None, Bytes::from(vec![0; length]));
        assert!(encode_frame(&data(65_535)).is_ok());
        assert_eq!(
            reason(encode_frame(&data(65_536))),
            "frame data is longer than 65535 bytes"
        );
    }

    #[tokio::test]
    async fn lengths_are_checked_and_cut_streams_are_io_errors() {
        for length in [0u16, 3, 513, u16::MAX] {
            let bytes = length.to_be_bytes();
            assert_eq!(
                reason(read_frame(&mut &bytes[..]).await),
                "frame description does not take 4 to 512 bytes"
            );
        }
        let mut padded = vec![0x02, 0x00, 0, 1, 4, 0];
        padded.resize(2 + LONGEST_DESCRIPTION, 0);
        assert_eq!(
            read_frame(&mut &padded[..]).await.unwrap().metadata.status,
            MuxStatus::KeepAlive
        );

        let whole = data_frame(3, MuxStatus::Keep, None, Bytes::from_static(b"data"));
        let whole = encode_frame(&whole).unwrap();
        for length in 0..whole.len() {
            let result = read_frame(&mut &whole[..length]).await;
            assert!(matches!(result, Err(ZrayError::Io { .. })), "{length}");
        }
    }
}
