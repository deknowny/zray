//! UDP inside a stream of AnyTLS: "UDP over TCP", version 2
//! (sing-box.sagernet.org, configuration/shared/udp-over-tcp).
//!
//! ```text
//! stream to:  sp.v2.udp-over-tcp.arpa
//! request:    0 (any peer) address            the types of SOCKS5
//! datagram:   address length (2) payload      both ways; types 0 IPv4, 1 IPv6, 2 name
//! ```

use bytes::{Buf, Bytes, BytesMut};
use zray_machine::{
    DialError, Duplex, Env, Host, Packet, PacketDuplex, PacketLayer, Pipe, Reason, Stage, Target,
};

use super::address;

const MAGIC_NAME: &str = "sp.v2.udp-over-tcp.arpa";
/// The name decides, nobody connects to the port.
const MAGIC_PORT: u16 = 443;

/// This protocol's address types and SOCKS5's for the same.
const TYPES: [(u8, u8); 3] = [(0, 1), (1, 4), (2, 3)];

/// The longest address: a type, a length, 255 bytes of a name, a port.
const MAX_ADDRESS: usize = 1 + 1 + 255 + 2;

/// The largest payload of UDP over IPv4.
const MAX_DATAGRAM: usize = 65_507;

/// What fits into the pipe with its address: larger ones do not come over UDP.
const MAX_INCOMING: usize = 65_536;

pub(super) struct Datagrams {
    /// The stream's target; `None`: sent.
    stream: Option<BytesMut>,
    /// The request, sent with the first datagram.
    request: Option<Vec<u8>>,
}

impl Datagrams {
    pub(super) fn new(first: &Target) -> Result<Self, DialError> {
        let mut stream = Vec::new();
        let magic = Target::new(Host::Domain(MAGIC_NAME.to_owned()), MAGIC_PORT);
        address::put(&mut stream, &magic)?;
        let mut request = vec![0];
        address::put(&mut request, first)?;
        Ok(Self {
            stream: Some(BytesMut::from(&stream[..])),
            request: Some(request),
        })
    }
}

/// Takes one datagram; `Ok(None)`: not whole yet.
fn take_datagram(from: &mut Pipe) -> Result<Option<Packet>, DialError> {
    let malformed = |detail| DialError::new(Stage::Proxy, Reason::Protocol, detail);
    let front = from.len().min(MAX_ADDRESS + 2);
    let Some(front) = from.peek(front).filter(|front| !front.is_empty()) else {
        return Ok(None);
    };
    let Some((_, socks)) = TYPES.iter().find(|(ours, _)| *ours == front[0]) else {
        return Err(malformed("a datagram with an unknown address type"));
    };
    let mut front = front.to_vec();
    front[0] = *socks;
    let Some((peer, length)) = address::read(&front) else {
        return if front.len() < MAX_ADDRESS {
            Ok(None)
        } else {
            Err(malformed("a datagram without a source"))
        };
    };
    let Some(&[high, low]) = front.get(length..length + 2) else {
        return Ok(None);
    };
    let whole = length + 2 + usize::from(u16::from_be_bytes([high, low]));
    if whole > MAX_INCOMING {
        return Err(malformed("a datagram above the limit"));
    }
    let Some(mut packet) = from.take(whole) else {
        return Ok(None);
    };
    packet.advance(length + 2);
    Ok(Some(Packet {
        payload: Bytes::from(packet),
        peer,
    }))
}

impl PacketLayer for Datagrams {
    fn max_payload(&self) -> usize {
        MAX_DATAGRAM
    }

    fn advance(
        &mut self,
        _env: &mut Env<'_>,
        app: &mut PacketDuplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        if let Some(stream) = self.stream.take() {
            wire.up.push(stream);
        }
        while wire.up.room() > 0
            && let Some(packet) = app.up.pop()
        {
            if packet.payload.len() > MAX_DATAGRAM {
                continue;
            }
            let request = self.request.take();
            let start = request.as_ref().map_or(0, Vec::len);
            let mut out = request.unwrap_or_default();
            out.reserve(MAX_ADDRESS + 2 + packet.payload.len());
            // Only this datagram is lost, not those to other targets.
            if address::put(&mut out, &packet.peer).is_err() {
                // The request goes with the next one.
                self.request = (start > 0).then_some(out);
                continue;
            }
            if let Some((ours, _)) = TYPES.iter().find(|(_, socks)| *socks == out[start]) {
                out[start] = *ours;
            }
            out.extend_from_slice(&(packet.payload.len() as u16).to_be_bytes());
            out.extend_from_slice(&packet.payload);
            wire.up.push(BytesMut::from(&out[..]));
        }
        if app.up.is_finished() {
            wire.up.finish();
        }
        while app.down.room() > 0 {
            if let Some(packet) = take_datagram(&mut wire.down)? {
                app.down.push(packet);
                continue;
            }
            if wire.down.is_ended() {
                app.down.finish();
            }
            break;
        }
        Ok(())
    }
}
