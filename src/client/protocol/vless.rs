//! VLESS, the client side.
//!
//! The request names the user and what to connect to, the application's bytes follow with no
//! framing. All numbers are big-endian:
//!
//! ```text
//! request:  version 0 | user (16) | n | extras (n) | command | [port (2) | address]
//! address:  1 | IPv4 (4)     2 | n | name (n)     3 | IPv6 (16)
//! extras:   empty, or a protobuf message whose field 1 is the flow's name
//! answer:   version 0 | n | extras (n) | the target's bytes
//! ```
//!
//! The server answers when the target does, so silence means nothing; an unknown user is only
//! ever seen as a closed connection.
//!
//! UDP travels as Mux frames (command 3, which has no address) of a single session, number 0.
//! Every frame carries its own peer, so one connection serves a whole local socket:
//!
//! ```text
//! frame:    length of the description (2) | description | [length (2) | datagram]
//! description:  session (2) | state | options | [network | port (2) | address | [resume (8)]]
//! ```
//!
//! `resume` stands in the opening frame only. A server that sees it again on another connection
//! continues the session there with the same outside port, and ends it on the old connection.
//!
//! VLESS has a second way to carry UDP (command 2: one peer per connection, no addresses). It is
//! not used: servers take Mux frames for every port, and the target of each datagram is kept.

use std::net::IpAddr;

use bytes::{BufMut, BytesMut};
use zray_machine::{
    DialError, Duplex, Env, Host, Layer, Packet, PacketDuplex, PacketLayer, Pipe, Reason, Stack,
    Stage, Target,
};

use super::vision::Vision;
use super::vless_encryption::Encryption;
use super::{ProxyProtocol, Udp};
use crate::client::head::Head;
use crate::client::settings::{Security, StreamServer, Transport, VlessSettings};
use crate::client::unsupported;

/// The version in both headers.
const VERSION: u8 = 0;

/// The flow as it is written on the wire, whatever variant the settings ask for.
const VISION_FLOW: &str = "xtls-rprx-vision";

/// The port plain Vision keeps UDP away from.
const QUIC_PORT: u16 = 443;

/// The largest datagram a server accepts; a larger one costs the whole connection.
const LARGEST_DATAGRAM: usize = 8 * 1024;

/// The longest frame description a server accepts, and so do we.
const LONGEST_DESCRIPTION: usize = 512;

/// Checks the settings and returns the protocol with its credentials.
pub(super) fn protocol(
    settings: &VlessSettings,
    server: &StreamServer,
) -> Result<Box<dyn ProxyProtocol>, DialError> {
    let encryption = settings.encryption.as_deref();
    let encryption = encryption.map(Encryption::parse).transpose()?;
    // The encryption is all Vision needs below it, whatever carries it.
    if settings.vision.is_some() && encryption.is_none() {
        if server.transport != Transport::Raw {
            return Err(unsupported("flow xtls-rprx-vision over this transport"));
        }
        if server.security == Security::None {
            return Err(unsupported("flow xtls-rprx-vision without TLS or REALITY"));
        }
    }
    Ok(Box::new(Vless {
        user: *settings.user.as_bytes(),
        encryption,
        vision: settings.vision.is_some(),
        shuns_quic: settings.vision.is_some_and(|vision| !vision.allow_udp443),
    }))
}

/// One user of one server.
struct Vless {
    user: [u8; 16],
    encryption: Option<Encryption>,
    vision: bool,
    /// UDP to [`QUIC_PORT`] is refused.
    shuns_quic: bool,
}

/// The user ID is the credential and stays out.
impl std::fmt::Debug for Vless {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Vless")
            .field("encryption", &self.encryption.is_some())
            .field("vision", &self.vision)
            .field("shuns_quic", &self.shuns_quic)
            .finish_non_exhaustive()
    }
}

impl Vless {
    /// The request; `None` asks for Mux.
    fn request(&self, target: Option<&Target>) -> Result<Vec<u8>, DialError> {
        let mut out = Vec::with_capacity(64);
        out.push(VERSION);
        out.extend_from_slice(&self.user);
        if self.vision {
            let name = VISION_FLOW.as_bytes();
            // Protobuf: field 1, length-delimited.
            out.extend_from_slice(&[name.len() as u8 + 2, 0x0a, name.len() as u8]);
            out.extend_from_slice(name);
        } else {
            out.push(0);
        }
        match target {
            Some(target) => {
                out.push(1);
                put_target(&mut out, target)?;
            }
            None => out.push(3),
        }
        Ok(out)
    }

    fn open(&self, target: Option<&Target>) -> Result<Box<dyn Layer>, DialError> {
        let request = self.request(target)?;
        let layer: Box<dyn Layer> = if self.vision {
            Box::new(Vision::new(self.user, request, target.is_some()))
        } else {
            Box::new(Exchange {
                request: Head::new(request),
                answered: false,
                needs_data: target.is_some(),
            })
        };
        Ok(match &self.encryption {
            Some(encryption) => Box::new(Stack::new(layer, encryption.layer())),
            None => layer,
        })
    }
}

impl ProxyProtocol for Vless {
    fn tcp(&self, target: &Target) -> Result<Box<dyn Layer>, DialError> {
        self.open(Some(target))
    }

    fn udp(&self, first: &Target, resume: [u8; 8]) -> Result<Udp, DialError> {
        if self.shuns_quic && first.port == QUIC_PORT {
            return Err(unsupported(
                "UDP to port 443 with flow xtls-rprx-vision (xtls-rprx-vision-udp443 allows it)",
            ));
        }
        // A target that cannot be written is reported here, where the caller still listens.
        put_target(&mut Vec::new(), first)?;
        Ok(mux(self.open(None)?, resume, self.shuns_quic))
    }
}

/// Datagrams as Mux frames over `carrier`, a connection opened for Mux.
pub(super) fn mux(carrier: Box<dyn Layer>, resume: [u8; 8], shuns_quic: bool) -> Udp {
    let datagrams = Datagrams {
        shuns_quic,
        resume,
        home: None,
        incoming: Incoming::Description,
        over: false,
    };
    Udp::Stream(Box::new(Stack::new(datagrams, carrier)))
}

/// Port, address type, address.
pub(super) fn put_target(out: &mut impl BufMut, target: &Target) -> Result<(), DialError> {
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
                .ok_or_else(|| {
                    DialError::new(
                        Stage::Proxy,
                        Reason::Unsupported,
                        format!("a target name of {} bytes (1 to 255 fit)", name.len()),
                    )
                })?;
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

fn broken(detail: impl Into<String>) -> DialError {
    DialError::new(Stage::Proxy, Reason::Protocol, detail)
}

/// The next `count` bytes without taking them. `Ok(None)`: not here yet; an error when the
/// stream ended before them.
fn await_bytes<'a>(
    from: &'a mut Pipe,
    count: usize,
    what: &str,
) -> Result<Option<&'a [u8]>, DialError> {
    if from.len() < count && from.is_ended() {
        return Err(broken(format!("the connection ended inside {what}")));
    }
    Ok(from.peek(count))
}

/// The request in front of the application's bytes, the answer's header in front of the target's.
#[derive(Debug)]
struct Exchange {
    request: Head,
    answered: bool,
    /// Nothing has come from the target yet. A server sends the header and an orderly end also when
    /// it could not reach the target, and an upload must not look delivered then.
    needs_data: bool,
}

impl Exchange {
    /// Takes the answer's header; `true` once it is gone.
    fn read_answer(&mut self, from: &mut Pipe) -> Result<bool, DialError> {
        if self.answered {
            return Ok(true);
        }
        if from.is_finished() {
            return Err(DialError::new(
                Stage::Proxy,
                Reason::Closed,
                "closed without an answer: unknown user, unreachable target, or a target that said nothing",
            ));
        }
        let Some(&version) = from.peek(1).and_then(<[u8]>::first) else {
            return Ok(false);
        };
        if version != VERSION {
            return Err(broken(format!("the answer has version {version}, not 0")));
        }
        const PART: &str = "the answer's header";
        let Some(&[_, extras]) = await_bytes(from, 2, PART)? else {
            return Ok(false);
        };
        // Nothing in the extras matters to a client.
        let length = 2 + usize::from(extras);
        if await_bytes(from, length, PART)?.is_none() {
            return Ok(false);
        }
        from.skip(length);
        self.answered = true;
        Ok(true)
    }
}

impl Layer for Exchange {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        if self.request.send(env, &mut app.up, &mut wire.up) {
            app.up.forward(&mut wire.up);
        }
        if self.read_answer(&mut wire.down)? {
            if self.needs_data && wire.down.is_finished() {
                return Err(DialError::new(
                    Stage::Proxy,
                    Reason::Closed,
                    "closed after an empty answer: unreachable target, or a target that said nothing",
                ));
            }
            self.needs_data &= wire.down.is_empty();
            wire.down.forward(&mut app.down);
        }
        Ok(())
    }

    fn wake_at(&self) -> Option<std::time::Instant> {
        self.request.wake_at()
    }
}

/// Frame states.
const OPENING: u8 = 1;
const ONGOING: u8 = 2;
const ENDING: u8 = 3;
const IDLING: u8 = 4;

/// Frame options, as bits.
const HAS_DATA: u8 = 1;
const FAILED: u8 = 2;

/// The network number of UDP.
const UDP: u8 = 2;

/// Datagrams as Mux frames of one session.
#[derive(Debug)]
struct Datagrams {
    shuns_quic: bool,
    /// Chosen by the caller for its local socket and repeated when it connects again. The server
    /// sees it, so it must not tell anything about the socket; all zeros mean no resumption.
    resume: [u8; 8],
    /// The peer of the opening frame, once it is sent: whom an answer without an address is from.
    home: Option<Target>,
    incoming: Incoming,
    /// The server ended the session.
    over: bool,
}

/// What the next bytes from the server are. A frame is taken apart piece by piece, so that the
/// pipe never has to hold a whole one.
#[derive(Debug)]
enum Incoming {
    Description,
    /// The length of the data, then the data; without a peer it is dropped.
    Length(Option<Target>),
    Data(Option<Target>, usize),
}

impl Datagrams {
    /// Whether a datagram can be sent at all. The driver has already told the caller about
    /// oversized ones; UDP allows the rest to vanish.
    fn accepts(&self, packet: &Packet) -> bool {
        !(packet.payload.is_empty()
            || packet.payload.len() > LARGEST_DATAGRAM
            || self.shuns_quic && packet.peer.port == QUIC_PORT)
    }

    /// The frame for one datagram.
    fn frame(&mut self, packet: &Packet) -> Result<BytesMut, DialError> {
        let opening = self.home.is_none();
        let mut description = BytesMut::with_capacity(32);
        description.put_u16(0);
        description.put_u8(if opening { OPENING } else { ONGOING });
        description.put_u8(HAS_DATA);
        description.put_u8(UDP);
        put_target(&mut description, &packet.peer)?;
        if opening {
            description.put_slice(&self.resume);
            self.home = Some(packet.peer.clone());
        }
        let mut frame = BytesMut::with_capacity(4 + description.len() + packet.payload.len());
        // Both lengths fit: a name has at most 255 bytes, `accepts` limits the payload.
        frame.put_u16(description.len() as u16);
        frame.put_slice(&description);
        frame.put_u16(packet.payload.len() as u16);
        frame.put_slice(&packet.payload);
        Ok(frame)
    }

    /// Takes one piece of a frame; `false` when it is not complete yet.
    fn receive(&mut self, from: &mut Pipe, app: &mut PacketDuplex) -> Result<bool, DialError> {
        match &mut self.incoming {
            Incoming::Description => {
                if from.is_finished() {
                    self.over = true;
                    return Ok(false);
                }
                const PART: &str = "a UDP frame";
                let Some(&[high, low]) = await_bytes(from, 2, PART)? else {
                    return Ok(false);
                };
                let length = usize::from(u16::from_be_bytes([high, low]));
                if !(4..=LONGEST_DESCRIPTION).contains(&length) {
                    return Err(broken(format!("a UDP frame description of {length} bytes")));
                }
                let Some(bytes) = await_bytes(from, 2 + length, PART)? else {
                    return Ok(false);
                };
                let (state, options) = (bytes[4], bytes[5]);
                let addressed = &bytes[6..];
                let peer = match state {
                    ONGOING if addressed.is_empty() => self.home.clone(),
                    ONGOING => Some(read_peer(addressed)?),
                    IDLING => None,
                    ENDING if options & FAILED != 0 => {
                        return Err(DialError::new(
                            Stage::Target,
                            Reason::Closed,
                            "the server ended the UDP session because of an error",
                        ));
                    }
                    ENDING => {
                        self.over = true;
                        return Ok(false);
                    }
                    other => return Err(broken(format!("a UDP frame in state {other}"))),
                };
                from.skip(2 + length);
                if options & HAS_DATA != 0 {
                    self.incoming = Incoming::Length(peer);
                }
            }
            Incoming::Length(peer) => {
                let Some(&[high, low]) = await_bytes(from, 2, "a UDP frame")? else {
                    return Ok(false);
                };
                let length = usize::from(u16::from_be_bytes([high, low]));
                self.incoming = Incoming::Data(peer.take(), length);
                from.skip(2);
            }
            Incoming::Data(peer, length) => {
                if await_bytes(from, *length, "a datagram")?.is_none() {
                    return Ok(false);
                }
                let payload = from.take(*length).unwrap_or_default().freeze();
                if let Some(peer) = peer.take()
                    && !payload.is_empty()
                {
                    app.down.push(Packet { payload, peer });
                }
                self.incoming = Incoming::Description;
            }
        }
        Ok(true)
    }
}

/// The peer in a frame's description, after the options. Bytes behind it are padding.
fn read_peer(bytes: &[u8]) -> Result<Target, DialError> {
    let peer = match *bytes {
        [UDP, high, low, ref address @ ..] => {
            let port = u16::from_be_bytes([high, low]);
            read_host(address).map(|host| Target::new(host, port))
        }
        _ => None,
    };
    peer.ok_or_else(|| broken("a UDP frame with an unreadable peer"))
}

/// Address type and address.
fn read_host(bytes: &[u8]) -> Option<Host> {
    let (&kind, rest) = bytes.split_first()?;
    match kind {
        1 => Some(Host::Ip(IpAddr::from(*rest.first_chunk::<4>()?))),
        2 => {
            let (&length, rest) = rest.split_first()?;
            let name = rest.get(..usize::from(length))?;
            let name = str::from_utf8(name).ok().filter(|name| !name.is_empty())?;
            Some(Host::Domain(name.to_owned()))
        }
        3 => Some(Host::Ip(IpAddr::from(*rest.first_chunk::<16>()?))),
        _ => None,
    }
}

impl PacketLayer for Datagrams {
    fn advance(
        &mut self,
        _env: &mut Env<'_>,
        app: &mut PacketDuplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        while !self.over && app.down.room() > 0 && self.receive(&mut wire.down, app)? {}
        if self.over {
            app.down.finish();
            wire.up.finish();
            while app.up.pop().is_some() {}
            return Ok(());
        }
        while wire.up.room() > 0 {
            let Some(packet) = app.up.pop() else {
                break;
            };
            if self.accepts(&packet)
                && let Ok(frame) = self.frame(&packet)
            {
                wire.up.push(frame);
            }
        }
        if app.up.is_finished() {
            wire.up.finish();
        }
        Ok(())
    }

    fn max_payload(&self) -> usize {
        LARGEST_DATAGRAM
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use zray_machine::SeededRandom;

    use super::*;
    use crate::client::settings;

    const USER: [u8; 16] = *b"\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x01";

    const RESUME: [u8; 8] = *b"resume-1";

    fn vless(vision: bool) -> Vless {
        Vless {
            user: USER,
            encryption: None,
            vision,
            shuns_quic: vision,
        }
    }

    fn target(host: &str, port: u16) -> Target {
        Target::new(Host::parse(host), port)
    }

    fn packet(host: &str, port: u16, payload: &[u8]) -> Packet {
        Packet {
            payload: bytes::Bytes::copy_from_slice(payload),
            peer: target(host, port),
        }
    }

    fn with_env<T>(after: Duration, run: impl FnOnce(&mut Env<'_>) -> T) -> T {
        run(&mut Env {
            now: Instant::now() + after,
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(7),
        })
    }

    fn drain(pipe: &mut Pipe) -> Vec<u8> {
        std::iter::from_fn(|| pipe.pop()).flatten().collect()
    }

    /// An open UDP session: the opening frame for 192.0.2.1:5000 has been sent.
    fn session() -> (Datagrams, PacketDuplex, Duplex) {
        let mut layer = Datagrams {
            shuns_quic: false,
            resume: RESUME,
            home: None,
            incoming: Incoming::Description,
            over: false,
        };
        let (mut app, mut wire) = (PacketDuplex::default(), Duplex::default());
        app.up.push(packet("192.0.2.1", 5000, b"one"));
        step(&mut layer, &mut app, &mut wire).unwrap();
        (layer, app, wire)
    }

    fn step(
        layer: &mut Datagrams,
        app: &mut PacketDuplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        with_env(Duration::ZERO, |env| layer.advance(env, app, wire))
    }

    #[test]
    fn requests_name_the_user_the_command_and_the_target() {
        let request = |target: Option<Target>| vless(false).request(target.as_ref()).unwrap();
        let mut start = vec![0];
        start.extend_from_slice(&USER);
        start.push(0);

        let mut expected = start.clone();
        expected.extend_from_slice(&[1, 0x01, 0xbb, 1, 192, 0, 2, 1]);
        assert_eq!(request(Some(target("192.0.2.1", 443))), expected);

        let mut expected = start.clone();
        expected.extend_from_slice(b"\x01\x00\x50\x02\x09zray.test");
        assert_eq!(request(Some(target("zray.test", 80))), expected);

        let mut expected = start.clone();
        expected.extend_from_slice(&[1, 0, 80, 3, 0x20, 1, 0xd, 0xb8]);
        expected.extend_from_slice(&[0; 11]);
        expected.push(5);
        assert_eq!(request(Some(target("2001:db8::5", 80))), expected);

        start.push(3);
        assert_eq!(request(None), start);
    }

    #[test]
    fn vision_is_named_in_the_extras() {
        let request = vless(true).request(None).unwrap();
        assert_eq!(&request[17..], b"\x12\x0a\x10xtls-rprx-vision\x03");
    }

    #[test]
    fn names_that_do_not_fit_are_refused_before_anything_is_sent() {
        for name in [String::new(), "n".repeat(256)] {
            let target = Target::new(Host::Domain(name), 80);
            assert_eq!(
                vless(false).tcp(&target).err().map(|error| error.reason),
                Some(Reason::Unsupported)
            );
            assert!(vless(false).udp(&target, RESUME).is_err());
        }
        let longest = Target::new(Host::Domain("n".repeat(255)), 80);
        assert!(vless(false).tcp(&longest).is_ok());
    }

    #[test]
    fn plain_vision_refuses_udp_to_port_443() {
        assert!(vless(true).udp(&target("192.0.2.1", 443), RESUME).is_err());
        assert!(vless(true).udp(&target("192.0.2.1", 444), RESUME).is_ok());
        assert!(vless(false).udp(&target("192.0.2.1", 443), RESUME).is_ok());
        let mut allowed = vless(true);
        allowed.shuns_quic = false;
        assert!(allowed.udp(&target("192.0.2.1", 443), RESUME).is_ok());
    }

    #[test]
    fn settings_that_cannot_work_are_refused() {
        let server = |transport, security| StreamServer {
            server: target("192.0.2.1", 443),
            protocol: settings::Protocol::Trojan(settings::TrojanSettings {
                password: String::new(),
            }),
            transport,
            security,
            fragments: Vec::new(),
        };
        let mut vless = VlessSettings {
            user: uuid::Uuid::from_bytes(USER),
            vision: None,
            encryption: None,
        };
        let plain = server(Transport::Raw, Security::None);
        assert!(protocol(&vless, &plain).is_ok());
        vless.vision = Some(settings::Vision {
            allow_udp443: false,
        });
        assert!(protocol(&vless, &plain).is_err());
        let upgraded = server(
            Transport::HttpUpgrade {
                host: String::new(),
                path: "/".into(),
            },
            Security::None,
        );
        assert!(protocol(&vless, &upgraded).is_err());
        vless.vision = None;
        assert!(protocol(&vless, &upgraded).is_ok());
        vless.encryption = Some("mlkem768x25519plus".into());
        let error = protocol(&vless, &plain).unwrap_err();
        assert_eq!(error.reason, Reason::Unsupported);
    }

    #[test]
    fn a_connection_carries_bytes_both_ways_and_closes_by_halves() {
        let mut layer = vless(false).tcp(&target("192.0.2.1", 80)).unwrap();
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let mut advance = |app: &mut Duplex, wire: &mut Duplex| {
            with_env(Duration::ZERO, |env| layer.advance(env, app, wire))
        };
        app.up.push_slice(b"question");
        app.up.finish();
        advance(&mut app, &mut wire).unwrap();
        let first = wire.up.pop().unwrap();
        assert!(first.starts_with(&[0]) && first.ends_with(b"\x01\xc0\x00\x02\x01question"));
        assert!(wire.up.is_finished());

        // The answer's header, with extras, one byte at a time.
        for byte in [0, 3, 9, 9, 9] {
            wire.down.push_slice(&[byte]);
            advance(&mut app, &mut wire).unwrap();
            assert!(app.down.is_empty());
        }
        wire.down.push_slice(b"answer");
        wire.down.finish();
        advance(&mut app, &mut wire).unwrap();
        assert_eq!(drain(&mut app.down), b"answer");
        assert!(app.down.is_finished());
    }

    #[test]
    fn a_silent_application_does_not_hold_the_request_back() {
        let mut layer = vless(false).tcp(&target("192.0.2.1", 25)).unwrap();
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        with_env(Duration::ZERO, |env| {
            layer.advance(env, &mut app, &mut wire)
        })
        .unwrap();
        assert!(wire.up.is_empty() && layer.wake_at().is_some());
        with_env(Duration::from_secs(1), |env| {
            layer.advance(env, &mut app, &mut wire)
        })
        .unwrap();
        assert_eq!(drain(&mut wire.up).len(), 26);
        assert_eq!(layer.wake_at(), None);
    }

    #[test]
    fn bad_answers_are_told_apart() {
        for (answer, reason) in [
            (&b""[..], Reason::Closed),
            (b"\x01", Reason::Protocol),
            (b"HTTP/1.1 400", Reason::Protocol),
            (b"\x00", Reason::Protocol),
            // What Xray says when it could not reach the target.
            (b"\x00\x00", Reason::Closed),
            (b"\x00\x01a", Reason::Closed),
            (b"\x00\x05abc", Reason::Protocol),
        ] {
            let mut layer = vless(false).tcp(&target("192.0.2.1", 80)).unwrap();
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            wire.down.push_slice(answer);
            wire.down.finish();
            let error = with_env(Duration::ZERO, |env| {
                layer.advance(env, &mut app, &mut wire)
            })
            .unwrap_err();
            assert_eq!(error.reason, reason, "{answer:?}");
        }
    }

    #[test]
    fn one_byte_of_an_answer_makes_a_later_end_ordinary() {
        let mut layer = vless(false).tcp(&target("192.0.2.1", 443)).unwrap();
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let mut advance = |after: u64, app: &mut Duplex, wire: &mut Duplex| {
            with_env(Duration::from_secs(after), |env| {
                layer.advance(env, app, wire)
            })
        };
        wire.down.push_slice(&[0, 0, 7]);
        advance(0, &mut app, &mut wire).unwrap();
        assert_eq!(drain(&mut app.down), [7]);
        // Idle for an hour, then the server closes, in the middle of an upload.
        advance(3600, &mut app, &mut wire).unwrap();
        app.up.push_slice(b"more");
        wire.down.finish();
        advance(3600, &mut app, &mut wire).unwrap();
        assert!(app.down.is_finished() && !app.up.is_ended());
    }

    #[test]
    fn a_udp_session_may_end_without_an_answer() {
        let mut layer = vless(false).open(None).unwrap();
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        wire.down.push_slice(&[0, 0]);
        wire.down.finish();
        with_env(Duration::ZERO, |env| {
            layer.advance(env, &mut app, &mut wire)
        })
        .unwrap();
        assert!(app.down.is_finished());
    }

    #[test]
    fn frames_carry_the_peer_and_only_the_first_one_the_resume_id() {
        let (mut layer, mut app, mut wire) = session();
        let first = drain(&mut wire.up);
        assert_eq!(
            first[..14],
            *b"\x00\x14\x00\x00\x01\x01\x02\x13\x88\x01\xc0\x00\x02\x01"
        );
        assert_eq!(first[14..22], RESUME);
        assert_eq!(first[22..], *b"\x00\x03one");

        app.up.push(packet("b.test", 53, b"two"));
        app.up.finish();
        step(&mut layer, &mut app, &mut wire).unwrap();
        let expected = b"\x00\x0f\x00\x00\x02\x01\x02\x00\x35\x02\x06b.test\x00\x03two";
        assert_eq!(drain(&mut wire.up), expected);
        assert!(wire.up.is_finished());
    }

    #[test]
    fn datagrams_that_cannot_travel_vanish_alone() {
        let (mut layer, mut app, mut wire) = session();
        layer.shuns_quic = true;
        drain(&mut wire.up);
        app.up.push(packet("192.0.2.1", 1, b""));
        app.up
            .push(packet("192.0.2.1", 2, &[0; LARGEST_DATAGRAM + 1]));
        app.up.push(packet("192.0.2.1", QUIC_PORT, b"x"));
        app.up.push(Packet {
            payload: bytes::Bytes::from_static(b"x"),
            peer: Target::new(Host::Domain("n".repeat(300)), 1),
        });
        app.up.push(packet("192.0.2.1", 3, &[0; LARGEST_DATAGRAM]));
        step(&mut layer, &mut app, &mut wire).unwrap();
        assert_eq!(drain(&mut wire.up).len(), 14 + 2 + LARGEST_DATAGRAM);
    }

    #[test]
    fn answers_come_with_their_peers_however_they_are_cut() {
        let mut stream = Vec::new();
        // Another peer, with padding behind the address.
        stream.extend_from_slice(b"\x00\x0e\x00\x00\x02\x01\x02\x00\x07\x01\xc0\x00\x02\x09zz");
        stream.extend_from_slice(b"\x00\x02hi");
        // No address: the first peer. Then a keepalive with data and one without.
        stream.extend_from_slice(b"\x00\x04\x00\x00\x02\x01\x00\x02yo");
        stream.extend_from_slice(b"\x00\x04\x00\x00\x04\x01\x00\x03zzz");
        stream.extend_from_slice(b"\x00\x04\x00\x00\x04\x00");
        // A name.
        stream.extend_from_slice(b"\x00\x0d\x00\x00\x02\x01\x02\x00\x08\x02\x04a.bc\x00\x01!");
        for cut in 1..=stream.len() {
            let (mut layer, mut app, mut wire) = session();
            for part in stream.chunks(cut) {
                wire.down.push_slice(part);
                step(&mut layer, &mut app, &mut wire).unwrap();
            }
            let got: Vec<Packet> = std::iter::from_fn(|| app.down.pop()).collect();
            let expected = [
                packet("192.0.2.9", 7, b"hi"),
                packet("192.0.2.1", 5000, b"yo"),
                packet("a.bc", 8, b"!"),
            ];
            assert_eq!(got, expected, "cut {cut}");
        }
    }

    #[test]
    fn a_full_size_answer_fits_through_the_pipe() {
        let (mut layer, mut app, mut wire) = session();
        let body = vec![5; usize::from(u16::MAX)];
        wire.down.push_slice(b"\x00\x04\x00\x00\x02\x01\xff\xff");
        let mut parts = body.chunks(1000);
        while wire.down.room() > 0 {
            let Some(part) = parts.next() else { break };
            wire.down.push_slice(part);
            step(&mut layer, &mut app, &mut wire).unwrap();
        }
        assert_eq!(
            app.down.pop().map(|packet| packet.payload.len()),
            Some(body.len())
        );
    }

    #[test]
    fn the_session_ends_with_the_stream_or_an_ending_frame() {
        for ending in [&b""[..], b"\x00\x04\x00\x00\x03\x00"] {
            let (mut layer, mut app, mut wire) = session();
            wire.down.push_slice(ending);
            if ending.is_empty() {
                wire.down.finish();
            }
            step(&mut layer, &mut app, &mut wire).unwrap();
            assert!(app.down.is_finished() && wire.up.is_ended());
            app.up.push(packet("192.0.2.1", 5000, b"late"));
            step(&mut layer, &mut app, &mut wire).unwrap();
            assert!(app.up.is_empty());
        }
    }

    #[test]
    fn broken_frames_are_errors() {
        for (bytes, reason) in [
            (&b"\x00\x04\x00\x00\x03\x02"[..], Reason::Closed),
            (b"\x00\x03\x00\x00\x02", Reason::Protocol),
            (b"\x02\x01", Reason::Protocol),
            (b"\x00\x04\x00\x00\x01\x01", Reason::Protocol),
            (b"\x00\x04\x00\x00\x09\x01", Reason::Protocol),
            (b"\x00\x05\x00\x00\x02\x01\x02", Reason::Protocol),
            (
                b"\x00\x0c\x00\x00\x02\x01\x01\x00\x07\x01\xc0\x00\x02\x09",
                Reason::Protocol,
            ),
            (
                b"\x00\x0a\x00\x00\x02\x01\x02\x00\x07\x02\x09a",
                Reason::Protocol,
            ),
            (
                b"\x00\x0a\x00\x00\x02\x01\x02\x00\x07\x02\x01\xff",
                Reason::Protocol,
            ),
            (b"\x00", Reason::Protocol),
            (b"\x00\x04\x00\x00\x02\x01\x00", Reason::Protocol),
            (b"\x00\x04\x00\x00\x02\x01\x00\x05four", Reason::Protocol),
        ] {
            let (mut layer, mut app, mut wire) = session();
            wire.down.push_slice(bytes);
            wire.down.finish();
            let error = step(&mut layer, &mut app, &mut wire).unwrap_err();
            assert_eq!(error.reason, reason, "{bytes:?}");
        }
    }

    #[test]
    fn noise_never_panics() {
        use zray_machine::Random;
        let mut noise = SeededRandom(99);
        for round in 0..20_000 {
            let (mut layer, mut app, mut wire) = session();
            let mut bytes = [0; 40];
            noise.fill(&mut bytes);
            if round % 2 == 0 {
                // A plausible start gets the noise further in.
                let length = 4 + bytes[0] % 24;
                bytes[..6].copy_from_slice(&[0, length, 0, 0, 2, 1]);
                bytes[6] = 2;
                bytes[9] = 1 + bytes[9] % 4;
            }
            wire.down.push_slice(&bytes);
            wire.down.finish();
            let _ = step(&mut layer, &mut app, &mut wire);
        }
    }

    #[test]
    fn damaged_answers_end_in_data_or_an_error() {
        use zray_simnet::hostile::{End, play};
        let answer = b"\x00\x03\x01\x02\x03the target's bytes";
        let whole = |seed| {
            let mut layer = vless(false).tcp(&target("192.0.2.1", 80)).unwrap();
            play(seed, &mut *layer, b"question", answer)
        };
        assert_eq!(whole(0), End::Finished(18));
        for seed in 1..3_000 {
            whole(seed);
        }
    }
}
