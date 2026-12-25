//! Trojan, the client side (trojan-gfw.github.io/trojan/protocol).
//!
//! ```text
//! request:   hex(SHA-224(password)) (56) CRLF command (1) address CRLF
//! command:   1 TCP: the bytes follow with no framing     3 UDP: datagrams follow
//! datagram:  address length (2) CRLF payload              both ways
//! ```
//!
//! Addresses are SOCKS5's. There is no answer of the server's own: one that does not know the
//! password passes the connection to a web site, or closes it.

use std::time::Instant;

use bytes::{Buf, Bytes, BytesMut};
use rock::sha2::sha224;
use zray_machine::{
    DialError, Duplex, Env, Layer, Packet, PacketDuplex, PacketLayer, Pipe, Reason, Stage, Target,
};

use super::late_end::LateEnd;
use super::{ProxyProtocol, Udp, address};
use crate::client::head::Head;
use crate::client::settings::TrojanSettings;

const COMMAND_TCP: u8 = 1;
const COMMAND_UDP: u8 = 3;
const CRLF: &[u8; 2] = b"\r\n";

/// The largest datagram sent: servers use buffers of 8 KiB.
const MAX_DATAGRAM: usize = 8 * 1024;

/// The longest address: a type, a length, 255 bytes of a name, a port.
const MAX_ADDRESS: usize = 1 + 1 + 255 + 2;

pub(super) fn protocol(settings: &TrojanSettings) -> Result<Box<dyn ProxyProtocol>, DialError> {
    Ok(Box::new(Trojan {
        user: hex::encode(sha224(settings.password.as_bytes())),
    }))
}

struct Trojan {
    /// What stands for the password on the wire: as secret as the password.
    user: String,
}

impl std::fmt::Debug for Trojan {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Trojan").finish_non_exhaustive()
    }
}

impl Trojan {
    fn request(&self, command: u8, target: &Target) -> Result<Head, DialError> {
        let mut out = self.user.clone().into_bytes();
        out.extend_from_slice(CRLF);
        out.push(command);
        address::put(&mut out, target)?;
        out.extend_from_slice(CRLF);
        Ok(Head::new(out))
    }
}

impl ProxyProtocol for Trojan {
    fn tcp(&self, target: &Target) -> Result<Box<dyn Layer>, DialError> {
        Ok(Box::new(Stream {
            head: self.request(COMMAND_TCP, target)?,
            is_answered: false,
            end: LateEnd::default(),
        }))
    }

    fn udp(&self, first: &Target, _resume: [u8; 8]) -> Result<Udp, DialError> {
        Ok(Udp::Stream(Box::new(Datagrams {
            head: self.request(COMMAND_UDP, first)?,
            framed: Pipe::default(),
        })))
    }
}

struct Stream {
    head: Head,
    is_answered: bool,
    end: LateEnd,
}

impl Layer for Stream {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        if self.head.send(env, &mut app.up, &mut wire.up) {
            while wire.up.room() > 0
                && let Some(data) = app.up.pop()
            {
                wire.up.push(data);
            }
        }
        self.is_answered |= !wire.down.is_empty();
        if !self.is_answered && wire.down.is_ended() {
            // It may also be a target that had nothing to say. Trojan does not tell.
            return Err(DialError::new(
                Stage::Proxy,
                Reason::Closed,
                "closed without an answer: wrong password, unreachable target, or a target that said nothing",
            ));
        }
        wire.down.forward(&mut app.down);
        self.end.advance(env, app, wire);
        Ok(())
    }

    fn wake_at(&self) -> Option<Instant> {
        self.head.wake_at().or(self.end.wake_at())
    }

    fn is_replayable(&self) -> bool {
        true
    }
}

struct Datagrams {
    head: Head,
    /// Datagrams with their addresses, not sent yet.
    framed: Pipe,
}

/// Takes one datagram; `Ok(None)`: not whole yet.
fn take_datagram(from: &mut Pipe) -> Result<Option<Packet>, DialError> {
    let malformed = |detail| DialError::new(Stage::Proxy, Reason::Protocol, detail);
    let front = from.len().min(MAX_ADDRESS + 4);
    let Some(front) = from.peek(front) else {
        return Ok(None);
    };
    let Some((peer, length)) = address::read(front) else {
        // Cut, or something else: a site's page, most likely.
        return match front {
            [] => Ok(None),
            [1 | 3 | 4, ..] if front.len() < MAX_ADDRESS => Ok(None),
            _ => Err(malformed(
                "the answer is not Trojan's: a wrong password shows a web site",
            )),
        };
    };
    let Some(rest) = front.get(length..length + 4) else {
        return Ok(None);
    };
    if rest[2..] != CRLF[..] {
        return Err(malformed("a malformed datagram"));
    }
    let size = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    if size > MAX_INCOMING {
        return Err(malformed("a datagram above the limit"));
    }
    let Some(mut packet) = from.take(length + 4 + size) else {
        return Ok(None);
    };
    packet.advance(length + 4);
    Ok(Some(Packet {
        payload: Bytes::from(packet),
        peer,
    }))
}

/// What fits into the pipe with its address: larger ones do not come over UDP.
const MAX_INCOMING: usize = 65_507 - MAX_ADDRESS - 4;

impl PacketLayer for Datagrams {
    fn max_payload(&self) -> usize {
        MAX_DATAGRAM
    }

    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut PacketDuplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        while self.framed.room() > 0
            && let Some(packet) = app.up.pop()
        {
            if packet.payload.len() > MAX_DATAGRAM {
                continue;
            }
            let mut out = Vec::with_capacity(MAX_ADDRESS + 4 + packet.payload.len());
            // Only this datagram is lost, not those to other targets.
            if address::put(&mut out, &packet.peer).is_err() {
                continue;
            }
            out.extend_from_slice(&(packet.payload.len() as u16).to_be_bytes());
            out.extend_from_slice(CRLF);
            out.extend_from_slice(&packet.payload);
            self.framed.push(BytesMut::from(&out[..]));
        }
        if app.up.is_finished() {
            self.framed.finish();
        }
        if self.head.send(env, &mut self.framed, &mut wire.up) {
            self.framed.forward(&mut wire.up);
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

    fn wake_at(&self) -> Option<Instant> {
        self.head.wake_at()
    }
}

#[cfg(test)]
mod tests;
