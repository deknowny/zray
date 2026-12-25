//! The client on one QUIC connection: authentication, then TCP streams and UDP sessions.

use std::collections::BTreeMap;

use bytes::{Bytes, BytesMut};
pub use zray_machine::SessionId;
use zray_machine::{
    DialError, Env, Host, Packet, PacketDuplex, Reason, Stage, StreamEntry, StreamId, StreamState,
    Streams, Target,
};

use crate::auth::{self, Accepted};
use crate::frame::{self, FrameError};
use crate::http3::{self, Http3Error, Part, ResponseReader};
use crate::quic::{Quic, Read};
use crate::udp::{self, Reassembler};

/// HTTP/3's codes for closing without an error and for a request we no longer need (RFC 9114,
/// 8.1).
const H3_NO_ERROR: u32 = 0x100;
const H3_REQUEST_CANCELLED: u32 = 0x10c;

/// How much of an answer we read at once while its head is not complete.
const HEAD_READ: usize = 4 * 1024;

/// What the user gave.
#[derive(Clone)]
pub struct Credentials {
    pub auth: String,
    /// How fast the server may send, bytes per second.
    pub receive_rate: Option<u64>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("receive_rate", &self.receive_rate)
            .finish_non_exhaustive()
    }
}

/// The machine. Call [`Client::advance`] once the QUIC handshake is over and after any change.
#[derive(Debug)]
pub struct Client<S> {
    credentials: Credentials,
    phase: Phase<S>,
    /// Streams the server opened for HTTP/3: read and forgotten.
    ignored: Vec<S>,
    tcp: BTreeMap<StreamId, Tcp<S>>,
    udp: BTreeMap<SessionId, PacketDuplex>,
    next_session: u32,
    next_packet: u16,
    reassembler: Reassembler,
}

#[derive(Debug)]
enum Phase<S> {
    Start,
    Asked {
        stream: S,
        unsent: Bytes,
        reader: ResponseReader,
    },
    Ready(Accepted),
    Failed(DialError),
}

#[derive(Debug)]
struct Tcp<S> {
    target: Target,
    /// `None`: the server had no stream for us yet.
    stream: Option<S>,
    /// Taken from the application (or our request), not yet accepted by QUIC.
    unsent: Bytes,
    finished: bool,
    /// The answer, while it is incomplete; `None`: answered.
    head: Option<Vec<u8>>,
}

impl<S: Copy + Ord> Client<S> {
    #[must_use]
    pub fn new(credentials: Credentials) -> Self {
        Self {
            credentials,
            phase: Phase::Start,
            ignored: Vec::new(),
            tcp: BTreeMap::new(),
            udp: BTreeMap::new(),
            next_session: 1,
            next_packet: 1,
            reassembler: Reassembler::default(),
        }
    }

    /// What the server agreed to, once it did.
    #[must_use]
    pub fn accepted(&self) -> Option<Accepted> {
        match self.phase {
            Phase::Ready(accepted) => Some(accepted),
            _ => None,
        }
    }

    /// Starts a TCP connection to `target`. The application may write at once.
    pub fn open_tcp(&mut self, streams: &mut Streams, target: Target) -> StreamId {
        let id = streams.add();
        self.tcp.insert(
            id,
            Tcp {
                target,
                stream: None,
                unsent: Bytes::new(),
                finished: false,
                head: Some(Vec::new()),
            },
        );
        id
    }

    /// How many bytes of a stream were taken from the application and wait for QUIC to take them.
    #[must_use]
    pub fn unsent(&self, id: StreamId) -> usize {
        self.tcp.get(&id).map_or(0, |tcp| tcp.unsent.len())
    }

    /// Starts a UDP session: a port of its own on the server.
    pub fn open_udp(&mut self) -> SessionId {
        let id = SessionId(self.next_session);
        self.next_session = self.next_session.wrapping_add(1);
        self.udp.insert(id, PacketDuplex::default());
        id
    }

    /// The datagrams of a session.
    pub fn udp(&mut self, session: SessionId) -> Option<&mut PacketDuplex> {
        self.udp.get_mut(&session)
    }

    /// Forgets a session. The server learns nothing: it frees the port when it has been idle.
    pub fn close_udp(&mut self, session: SessionId) {
        self.udp.remove(&session);
    }

    /// Does whatever is possible now. An error is final and is repeated by every later call;
    /// close the QUIC connection with [`CLOSE_CODE`].
    pub fn advance<Q: Quic<Stream = S>>(
        &mut self,
        env: &mut Env<'_>,
        quic: &mut Q,
        streams: &mut Streams,
    ) -> Result<(), DialError> {
        self.drain_ignored(quic);
        if let Err(error) = self.authenticate(env, quic) {
            for id in std::mem::take(&mut self.tcp).into_keys() {
                if let Some(entry) = streams.get_mut(id) {
                    entry.state = StreamState::Failed(error.clone());
                }
            }
            self.phase = Phase::Failed(error.clone());
            return Err(error);
        }
        let Phase::Ready(accepted) = self.phase else {
            return Ok(());
        };
        self.tcp.retain(|id, tcp| {
            let Some(entry) = streams.get_mut(*id) else {
                tcp.abandon(quic);
                return false;
            };
            if entry.abandoned {
                tcp.abandon(quic);
                streams.remove(*id);
                return false;
            }
            match tcp.advance(env, quic, entry) {
                Ok(()) => true,
                Err(error) => {
                    tcp.abandon(quic);
                    entry.state = StreamState::Failed(error);
                    false
                }
            }
        });
        if accepted.udp {
            self.send_packets(quic);
        }
        self.receive_packets(quic);
        Ok(())
    }

    fn drain_ignored<Q: Quic<Stream = S>>(&mut self, quic: &mut Q) {
        while let Some(stream) = quic.accept_uni() {
            self.ignored.push(stream);
        }
        self.ignored.retain(|stream| {
            loop {
                match quic.read(*stream, HEAD_READ) {
                    Read::Data(_) => {}
                    Read::Blocked => return true,
                    Read::End | Read::Reset => return false,
                }
            }
        });
    }

    fn authenticate<Q: Quic<Stream = S>>(
        &mut self,
        env: &mut Env<'_>,
        quic: &mut Q,
    ) -> Result<(), DialError> {
        if matches!(self.phase, Phase::Start) {
            let (Some(control), Some(stream)) = (quic.open_uni(), quic.open_bi()) else {
                return Err(DialError::new(
                    Stage::Transport,
                    Reason::Protocol,
                    "the server allows no streams for HTTP/3",
                ));
            };
            // A few bytes on a fresh connection: the window has room for them.
            let settings = http3::control_stream();
            if quic.write(control, &settings) != Ok(settings.len()) {
                return Err(closed("the server refused the control stream"));
            }
            let padding = random(env, &auth::PADDING);
            self.phase = Phase::Asked {
                stream,
                unsent: auth::request(
                    &self.credentials.auth,
                    self.credentials.receive_rate,
                    &padding,
                )
                .into(),
                reader: ResponseReader::default(),
            };
        }
        let (stream, unsent, reader) = match &mut self.phase {
            Phase::Asked {
                stream,
                unsent,
                reader,
            } => (*stream, unsent, reader),
            Phase::Failed(error) => return Err(error.clone()),
            Phase::Start | Phase::Ready(_) => return Ok(()),
        };
        if !unsent.is_empty() {
            // A server may answer without reading everything; the answer decides.
            let sent = quic.write(stream, unsent).unwrap_or(unsent.len());
            let _ = unsent.split_to(sent);
            if unsent.is_empty() {
                quic.finish(stream);
            }
        }
        loop {
            match quic.read(stream, HEAD_READ) {
                Read::Data(data) => reader.push(data),
                Read::Blocked => return Ok(()),
                Read::End => return Err(http_error(Http3Error::Ended)),
                Read::Reset => return Err(closed("the server reset the authentication")),
            }
            // The head comes first, and nothing after it is of interest.
            let Some(Part::Head(response)) = reader.next_part().map_err(http_error)? else {
                continue;
            };
            let accepted = auth::accepted(&response).map_err(|status| {
                DialError::new(
                    Stage::Proxy,
                    Reason::Auth,
                    format!("the server answered {status}: wrong password, or not Hysteria 2"),
                )
            })?;
            quic.stop(stream, H3_NO_ERROR);
            self.phase = Phase::Ready(accepted);
            return Ok(());
        }
    }

    fn send_packets<Q: Quic<Stream = S>>(&mut self, quic: &mut Q) {
        let Some(limit) = quic.max_datagram_size() else {
            return;
        };
        for (session, packets) in &mut self.udp {
            while let Some(packet) = packets.up.pop() {
                self.next_packet = self.next_packet.wrapping_add(1);
                // `None`: larger than any UDP packet can be. Nobody could deliver it.
                let datagrams = udp::split(
                    session.0,
                    self.next_packet,
                    &packet.peer.to_string(),
                    &packet.payload,
                    limit,
                );
                for datagram in datagrams.into_iter().flatten() {
                    quic.send_datagram(datagram);
                }
            }
        }
    }

    fn receive_packets<Q: Quic<Stream = S>>(&mut self, quic: &mut Q) {
        while let Some(datagram) = quic.read_datagram() {
            let Some(received) = self.reassembler.push(datagram) else {
                continue;
            };
            let Some(packets) = self.udp.get_mut(&SessionId(received.session)) else {
                continue;
            };
            // Nobody reads: drop it, as a socket buffer would.
            if packets.down.room() > 0
                && let Some(peer) = parse_target(&received.address)
            {
                packets.down.push(Packet {
                    payload: received.payload,
                    peer,
                });
            }
        }
    }
}

/// The code to close the QUIC connection with.
pub const CLOSE_CODE: u32 = H3_NO_ERROR;

impl<S: Copy + Ord> Tcp<S> {
    fn advance<Q: Quic<Stream = S>>(
        &mut self,
        env: &mut Env<'_>,
        quic: &mut Q,
        entry: &mut StreamEntry,
    ) -> Result<(), DialError> {
        let stream = match self.stream {
            Some(stream) => stream,
            None => {
                let Some(stream) = quic.open_bi() else {
                    return Ok(());
                };
                let padding = random(env, &frame::PADDING);
                self.unsent = frame::tcp_request(&self.target.to_string(), &padding).into();
                *self.stream.insert(stream)
            }
        };
        self.send(quic, stream, entry);
        if let Some(head) = &mut self.head {
            // The answer first; what follows it is already the target's.
            loop {
                match quic.read(stream, HEAD_READ) {
                    Read::Data(data) => head.extend_from_slice(&data),
                    Read::Blocked => return Ok(()),
                    Read::End | Read::Reset => {
                        return Err(closed("the server closed the stream without an answer"));
                    }
                }
                let mut rest = &head[..];
                let Some(response) = frame::take_tcp_response(&mut rest).map_err(frame_error)?
                else {
                    continue;
                };
                if !response.connected {
                    return Err(DialError::new(
                        Stage::Target,
                        Reason::Refused,
                        response.message,
                    ));
                }
                entry.state = StreamState::Open;
                entry.pipes.down.push_slice(rest);
                self.head = None;
                break;
            }
        }
        while entry.pipes.down.room() > 0 {
            match quic.read(stream, entry.pipes.down.room()) {
                Read::Data(data) => entry.pipes.down.push(BytesMut::from(data)),
                Read::Blocked => break,
                Read::End => entry.pipes.down.finish(),
                Read::Reset => return Err(closed("the server reset the stream")),
            }
        }
        Ok(())
    }

    /// The server may stop reading while the target still talks: then what the application
    /// writes is dropped, and the other direction goes on.
    fn send<Q: Quic<Stream = S>>(&mut self, quic: &mut Q, stream: S, entry: &mut StreamEntry) {
        while !self.finished {
            if self.unsent.is_empty() {
                match entry.pipes.up.pop() {
                    Some(chunk) => self.unsent = chunk.freeze(),
                    None => {
                        if entry.pipes.up.is_finished() {
                            quic.finish(stream);
                            self.finished = true;
                        }
                        return;
                    }
                }
            }
            let sent = quic
                .write(stream, &self.unsent)
                .unwrap_or(self.unsent.len());
            let _ = self.unsent.split_to(sent);
            if !self.unsent.is_empty() {
                return;
            }
        }
    }

    fn abandon<Q: Quic<Stream = S>>(&mut self, quic: &mut Q) {
        if let Some(stream) = self.stream.take() {
            if !self.finished {
                quic.reset(stream, H3_REQUEST_CANCELLED);
            }
            quic.stop(stream, H3_REQUEST_CANCELLED);
        }
    }
}

fn random(env: &mut Env<'_>, length: &std::ops::RangeInclusive<u32>) -> Vec<u8> {
    let length = env.range(*length.start(), *length.end());
    let mut bytes = vec![0; length as usize];
    env.random.fill(&mut bytes);
    bytes
}

fn closed(detail: &str) -> DialError {
    DialError::new(Stage::Proxy, Reason::Closed, detail)
}

fn http_error(error: Http3Error) -> DialError {
    DialError::new(Stage::Transport, Reason::Protocol, error.to_string())
}

fn frame_error(error: FrameError) -> DialError {
    DialError::new(Stage::Proxy, Reason::Protocol, error.to_string())
}

fn parse_target(address: &str) -> Option<Target> {
    let (host, port) = address.rsplit_once(':')?;
    Some(Target::new(Host::parse(host), port.parse().ok()?))
}
