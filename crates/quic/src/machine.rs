//! One QUIC connection to one server.

use std::collections::VecDeque;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use quinn_proto::{
    Connection, ConnectionError, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig,
    Event as ProtoEvent, RandomConnectionIdGenerator, ReadError, SendDatagramError, StreamEvent,
    StreamId, TransportConfig, VarInt, WriteError,
};
use zray_browser_tls::Error as TlsError;
use zray_browser_tls::verify::ServerCertVerifier;
use zray_machine::{DialError, Env, PortRange, Reason, Stage};

use crate::keys::ResetKey;
use crate::pace::Pace;
use crate::tls::{ClientConfig, Hello};

/// Silence after the first packet that means UDP does not get through.
const NO_ANSWER: Duration = Duration::from_secs(5);
/// Limit of the handshake with a server that does answer.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// How long a connection may stay silent after [`Quic::revive`] or [`Quic::check`].
const REVIVE_RTTS: u32 = 6;
const REVIVE_MIN: Duration = Duration::from_secs(1);
const REVIVE_MAX: Duration = Duration::from_secs(3);
/// Datagrams kept for keys that are still to come: more than a server's first flight, and
/// little enough for a stranger to waste.
const MOST_EARLY: usize = 8;
/// What quinn knows the server by. The real address is the driver's business: it changes with
/// ports and networks, which must not look like the server moving.
const SERVER: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);

/// Hides whole UDP datagrams (Salamander and the like).
pub trait PacketMask: Send {
    /// Adds the datagrams that carry `packet` to `out`, usually one.
    fn wrap(&mut self, env: &mut Env<'_>, packet: &[u8], out: &mut Vec<BytesMut>);
    /// The packet inside; `None` when the datagram is damaged or the packet is not whole yet.
    fn unwrap(&mut self, env: &mut Env<'_>, datagram: BytesMut) -> Option<BytesMut>;
}

/// What a connection is made with.
pub struct Config {
    /// The name (or address) the certificate must be for.
    pub verify_name: String,
    pub verifier: Arc<dyn ServerCertVerifier>,
    pub hello: Box<dyn Hello>,
    pub transport: Arc<TransportConfig>,
    /// Length of the destination connection ID of the first packet, 8 to 20.
    pub first_id_len: usize,
    pub mask: Option<Box<dyn PacketMask>>,
    /// At least one port; more than one means hopping.
    pub ports: Vec<PortRange>,
    /// Time between hops.
    pub hop_interval: Duration,
    /// The handshake is given up then at the latest, whatever our own limits are.
    pub deadline: Option<Instant>,
    /// Bytes per second to send at, shared with the congestion controller; 0: quinn paces.
    pub pace: Arc<AtomicU64>,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("verify_name", &self.verify_name)
            .field("ports", &self.ports)
            .field("masked", &self.mask.is_some())
            .finish_non_exhaustive()
    }
}

/// Where a datagram leaves from and goes to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Path {
    /// Grows with every move. For a new number the driver opens a new local socket; it still
    /// reads the previous one for a while, for what was under way.
    pub socket: u64,
    /// The server's port.
    pub port: u16,
}

/// A datagram to send.
#[derive(Debug)]
pub struct Transmit {
    pub path: Path,
    pub datagram: BytesMut,
}

#[derive(Debug)]
pub enum Event {
    /// The server's first packet came: UDP gets through. Reported once.
    Heard,
    /// The handshake is over.
    Connected,
    Readable(StreamId),
    Writable(StreamId),
    /// The server opened streams of this kind.
    Opened(Dir),
    /// More streams of this kind may be opened.
    Available(Dir),
    /// [`Quic::read_datagram`] has something.
    Datagram,
    /// The connection is over; reported once, unless closed by [`Quic::close`].
    Closed(DialError),
}

/// What a stream had to read.
#[derive(Debug, Eq, PartialEq)]
pub enum Read {
    Data(Bytes),
    /// Nothing yet; [`Event::Readable`] follows.
    Blocked,
    /// The server finished its side.
    End,
    /// The server gave the stream up, or it is not open.
    Reset,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Write {
    /// So many bytes were taken.
    Accepted(usize),
    /// No room; [`Event::Writable`] follows.
    Blocked,
    /// The server does not want more, or the stream is not open.
    Stopped,
}

/// The machine. After any call that takes [`Env`] or changes a stream: send everything
/// [`Quic::transmit`] gives, handle everything [`Quic::poll_event`] gives, and call
/// [`Quic::advance`] at [`Quic::wake_at`].
pub struct Quic {
    endpoint: Endpoint,
    handle: ConnectionHandle,
    connection: Connection,
    mask: Option<Box<dyn PacketMask>>,
    ports: Vec<PortRange>,
    hop_interval: Duration,
    /// `None` with a single port.
    hop_at: Option<Instant>,
    path: Path,
    rate: Arc<AtomicU64>,
    pace: Pace,
    /// The pace holds packets back until then.
    paced_until: Option<Instant>,
    /// Packets of the handshake that came before their keys (RFC 9001 §5.7). Dropped, they
    /// would cost a retransmission timeout of the server.
    early: Vec<BytesMut>,
    /// Masked datagrams of one packet that are still to be sent.
    masked: VecDeque<BytesMut>,
    wrapped: Vec<BytesMut>,
    packet: Vec<u8>,
    events: VecDeque<Event>,
    /// Why TLS failed; quinn carries only text.
    tls_failure: Arc<OnceLock<TlsError>>,
    started: Instant,
    handshake_until: Option<Instant>,
    connected: bool,
    /// Something of the server's has arrived at all.
    heard: bool,
    /// The connection dies then unless the server is heard first.
    revive_until: Option<Instant>,
    closed: bool,
}

impl fmt::Debug for Quic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Quic")
            .field("path", &self.path)
            .field("connected", &self.connected)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

fn local(detail: impl Into<String>) -> DialError {
    DialError::new(Stage::Connect, Reason::Local, detail)
}

/// Whether a datagram begins with an Initial packet (RFC 9000 §17.2.2): its keys are always there.
fn is_initial(datagram: &[u8]) -> bool {
    datagram.first().is_some_and(|first| first & 0xb0 == 0x80)
}

/// A port of `ports`, each equally likely.
fn random_port(env: &mut Env<'_>, ports: &[PortRange]) -> Option<u16> {
    let size = |range: &PortRange| u32::from(range.last.saturating_sub(range.first)) + 1;
    let total: u32 = ports.iter().map(size).sum();
    let mut index = env.range(0, total.checked_sub(1)?);
    for range in ports {
        if index < size(range) {
            return range.first.checked_add(u16::try_from(index).ok()?);
        }
        index -= size(range);
    }
    None
}

impl Quic {
    /// Starts connecting.
    pub fn new(config: Config, env: &mut Env<'_>) -> Result<Self, DialError> {
        let port = random_port(env, &config.ports).ok_or_else(|| local("no server port"))?;
        let hops = config.ports.len() > 1 || config.ports.iter().any(|p| p.first < p.last);

        let mut endpoint_config = EndpointConfig::new(Arc::new(ResetKey(env.bytes())));
        // One connection per socket needs no ID of ours, and browsers send none.
        endpoint_config.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(0)));
        endpoint_config.grease_quic_bit(false);
        endpoint_config.rng_seed(Some(env.bytes()));
        let mut endpoint = Endpoint::new(Arc::new(endpoint_config), None, true, None);

        let tls_failure = Arc::new(OnceLock::new());
        let mut client = quinn_proto::ClientConfig::new(Arc::new(ClientConfig {
            verify_name: config.verify_name,
            verifier: config.verifier,
            unix_time: env.unix_time,
            hello: Mutex::new(Some(config.hello)),
            failure: tls_failure.clone(),
        }));
        client.transport_config(config.transport);
        let first_id: [u8; 20] = env.bytes();
        let first_id_len = config.first_id_len.clamp(8, 20);
        client.initial_dst_cid_provider(Arc::new(move || {
            quinn_proto::ConnectionId::new(&first_id[..first_id_len])
        }));
        let (handle, connection) = endpoint
            .connect(env.now, client, SERVER, "server")
            .map_err(|error| match tls_failure.get() {
                Some(error) => tls_error(error),
                None => local(error.to_string()),
            })?;
        Ok(Self {
            endpoint,
            handle,
            connection,
            mask: config.mask,
            ports: config.ports,
            hop_interval: config.hop_interval,
            hop_at: hops.then(|| env.now + config.hop_interval),
            path: Path { socket: 0, port },
            rate: config.pace,
            pace: Pace::new(env.now),
            paced_until: None,
            early: Vec::new(),
            masked: VecDeque::new(),
            wrapped: Vec::new(),
            packet: Vec::new(),
            events: VecDeque::new(),
            tls_failure,
            started: env.now,
            handshake_until: config.deadline,
            connected: false,
            heard: false,
            revive_until: None,
            closed: false,
        })
    }

    /// Takes a datagram that came from the server's address (the driver checks it).
    pub fn receive(&mut self, env: &mut Env<'_>, datagram: BytesMut) {
        let packet = match &mut self.mask {
            Some(mask) => mask.unwrap(env, datagram),
            None => Some(datagram),
        };
        let Some(packet) = packet else { return };
        if self.connected || self.closed {
            self.take(env, packet);
            return;
        }
        if !is_initial(&packet) && self.early.len() < MOST_EARLY {
            self.early.push(packet.clone());
        }
        if self.take(env, packet) {
            // It may have brought the keys for what overtook it. Packets known already are
            // ignored, and those still without keys wait for the next.
            for packet in self.early.clone() {
                self.take(env, packet);
            }
        }
        if self.connected {
            self.early = Vec::new();
        }
    }

    /// Hands a packet to quinn. True: it could be decrypted.
    fn take(&mut self, env: &mut Env<'_>, packet: BytesMut) -> bool {
        let mut understood = false;
        // A client has nothing to answer to strays, so what quinn would reply is dropped.
        let mut reply = Vec::new();
        let event = self
            .endpoint
            .handle(env.now, SERVER, None, None, packet, &mut reply);
        if let Some(DatagramEvent::ConnectionEvent(_, event)) = event {
            let before = self.connection.stats().frame_rx;
            self.connection.handle_event(event);
            // Only frames that decrypted prove that the server is there.
            if format!("{before:?}") != format!("{:?}", self.connection.stats().frame_rx) {
                if !std::mem::replace(&mut self.heard, true) {
                    self.events.push_back(Event::Heard);
                }
                self.revive_until = None;
                understood = true;
            }
        }
        self.settle();
        understood
    }

    /// Handles everything whose time has come. Harmless at any moment.
    pub fn advance(&mut self, env: &mut Env<'_>) {
        while self
            .connection
            .poll_timeout()
            .is_some_and(|at| at <= env.now)
        {
            self.connection.handle_timeout(env.now);
        }
        self.settle();
        if self.closed {
            return;
        }
        if let Some((at, error)) = self.deadline()
            && at <= env.now
        {
            self.fail(env, error);
            return;
        }
        if self.connected && self.hop_at.is_some_and(|at| at <= env.now) {
            self.move_to_new_socket(env);
        }
    }

    /// When to call [`Quic::advance`] even if nothing arrives.
    pub fn wake_at(&mut self) -> Option<Instant> {
        let mut at = self.connection.poll_timeout();
        if !self.closed {
            let deadline = self.deadline().map(|deadline| deadline.0);
            let hop = self.hop_at.filter(|_| self.connected);
            at = at.into_iter().chain(deadline).chain(hop).min();
        }
        at.into_iter().chain(self.paced_until).min()
    }

    /// The nearest moment at which the connection is given up, and why.
    fn deadline(&self) -> Option<(Instant, DialError)> {
        if !self.connected {
            let (own, stage, reason, detail) = if self.heard {
                let detail = "no QUIC handshake in time";
                (HANDSHAKE, Stage::Security, Reason::Timeout, detail)
            } else {
                let detail = "no UDP answer";
                (NO_ANSWER, Stage::Connect, Reason::UdpBlocked, detail)
            };
            let own = self.started + own;
            return Some(match self.handshake_until.filter(|given| *given < own) {
                // Too short a silence to blame UDP for it.
                Some(given) => (given, DialError::new(stage, Reason::Timeout, detail)),
                None => (own, DialError::new(stage, reason, detail)),
            });
        }
        let at = self.revive_until?;
        let detail = "the server is silent after the network changed";
        Some((at, DialError::new(Stage::Connect, Reason::Timeout, detail)))
    }

    /// The next datagram to send now.
    pub fn transmit(&mut self, env: &mut Env<'_>) -> Option<Transmit> {
        // A mask may hold a packet back until it has seen the next one.
        while self.masked.is_empty() {
            if !self.next_packet(env) {
                return None;
            }
        }
        Some(Transmit {
            path: self.path,
            datagram: self.masked.pop_front()?,
        })
    }

    /// Gives the next packet to the mask, and what comes of it to `masked`. False: there is
    /// none, or its time has not come.
    fn next_packet(&mut self, env: &mut Env<'_>) -> bool {
        self.paced_until = None;
        let rate = self.rate.load(Ordering::Relaxed);
        if rate > 0
            && !self.closed
            && let Err(at) = self.pace.check(rate, env.now)
        {
            self.paced_until = Some(at);
            return false;
        }
        self.packet.clear();
        let sent = self
            .connection
            .poll_transmit(env.now, 1, &mut self.packet)
            .is_some();
        self.settle();
        if !sent {
            return false;
        }
        self.pace.spend(self.packet.len());
        match &mut self.mask {
            Some(mask) => {
                mask.wrap(env, &self.packet, &mut self.wrapped);
                self.masked.extend(self.wrapped.drain(..));
            }
            None => self.masked.push_back(BytesMut::from(&self.packet[..])),
        }
        true
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// The network changed: go on from a new socket, with a fresh estimate of the path. If the
    /// server does not answer there within a few round trips, the connection is over.
    pub fn network_changed(&mut self, env: &mut Env<'_>) {
        if self.closed {
            return;
        }
        let limit = self.revive_limit();
        self.connection.path_changed(env.now);
        self.move_to_new_socket(env);
        self.revive_until = self.connected.then(|| env.now + limit);
    }

    /// The application is back from the background: find out quickly whether the connection
    /// still works, instead of waiting for its idle timeout. Hand over the datagrams that
    /// waited in the socket first.
    pub fn revive(&mut self, env: &mut Env<'_>) {
        self.advance(env);
        if self.closed || !self.connected {
            return;
        }
        let limit = self.revive_limit();
        // Those datagrams waited as long as we slept, and quinn took that for the path's
        // round-trip time: it would repeat lost packets only after seconds.
        self.connection.path_changed(env.now);
        self.expect_answer(env, limit);
    }

    /// Asks the server for a sign of life; without one within a few round trips the connection
    /// is over. For a connection that is about to be used after a pause.
    pub fn check(&mut self, env: &mut Env<'_>) {
        if !self.closed && self.connected {
            let limit = self.revive_limit();
            self.expect_answer(env, limit);
        }
    }

    fn expect_answer(&mut self, env: &Env<'_>, limit: Duration) {
        self.connection.ping();
        // A second call must not give a silent server more time.
        self.revive_until.get_or_insert(env.now + limit);
    }

    /// By the best round-trip time: the average may hold a sleep.
    fn revive_limit(&self) -> Duration {
        (self.connection.min_rtt() * REVIVE_RTTS).clamp(REVIVE_MIN, REVIVE_MAX)
    }

    /// The next packet leaves from a socket of its own, for any of the server's ports. For the
    /// server that is a client whose address changed (RFC 9000, section 9): it goes on with the
    /// connection once a packet from there arrives, so one is sent now, under an ID the old
    /// address has not shown.
    fn move_to_new_socket(&mut self, env: &mut Env<'_>) {
        if let Some(port) = random_port(env, &self.ports) {
            self.path.port = port;
        }
        self.path.socket += 1;
        self.connection.local_address_changed();
        if let Some(at) = &mut self.hop_at {
            *at = env.now + self.hop_interval;
        }
    }

    /// Ends the connection; what [`Quic::transmit`] gives afterwards tells the server.
    pub fn close(&mut self, env: &mut Env<'_>, code: VarInt) {
        self.closed = true;
        self.connection.close(env.now, code, Bytes::new());
        self.settle();
    }

    fn fail(&mut self, env: &mut Env<'_>, error: DialError) {
        self.close(env, VarInt::from_u32(0));
        self.events.push_back(Event::Closed(error));
    }

    /// Whether [`Quic::close`] was called or [`Event::Closed`] reported.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// The smoothed round-trip time.
    #[must_use]
    pub fn rtt(&self) -> Duration {
        self.connection.rtt()
    }

    /// Passes events between quinn's halves and out.
    fn settle(&mut self) {
        while let Some(event) = self.connection.poll_endpoint_events() {
            if let Some(event) = self.endpoint.handle_event(self.handle, event) {
                self.connection.handle_event(event);
            }
        }
        while let Some(event) = self.connection.poll() {
            let event = match event {
                ProtoEvent::HandshakeDataReady | ProtoEvent::DatagramsUnblocked => continue,
                ProtoEvent::Connected => {
                    self.connected = true;
                    Event::Connected
                }
                ProtoEvent::ConnectionLost { reason } => {
                    if std::mem::replace(&mut self.closed, true) {
                        continue;
                    }
                    Event::Closed(self.lost(&reason))
                }
                ProtoEvent::DatagramReceived => Event::Datagram,
                ProtoEvent::Stream(event) => match event {
                    StreamEvent::Opened { dir } => Event::Opened(dir),
                    StreamEvent::Readable { id } => Event::Readable(id),
                    // A stopped stream shows its state on the next write.
                    StreamEvent::Writable { id } | StreamEvent::Stopped { id, .. } => {
                        Event::Writable(id)
                    }
                    StreamEvent::Available { dir } => Event::Available(dir),
                    StreamEvent::Finished { .. } => continue,
                },
            };
            self.events.push_back(event);
        }
    }

    fn lost(&self, error: &ConnectionError) -> DialError {
        if let Some(error) = self.tls_failure.get() {
            return tls_error(error);
        }
        let stage = if self.connected {
            Stage::Transport
        } else {
            Stage::Security
        };
        let reason = match error {
            ConnectionError::TimedOut => Reason::Timeout,
            ConnectionError::ConnectionClosed(_) if !self.connected => Reason::Tls,
            ConnectionError::ConnectionClosed(_)
            | ConnectionError::ApplicationClosed(_)
            | ConnectionError::Reset => Reason::Closed,
            ConnectionError::VersionMismatch | ConnectionError::TransportError(_) => {
                Reason::Protocol
            }
            ConnectionError::LocallyClosed | ConnectionError::CidsExhausted => Reason::Local,
        };
        DialError::new(stage, reason, error.to_string())
    }
}

/// Streams and datagrams.
impl Quic {
    /// A new two-way stream; `None` until the server allows more ([`Event::Available`]).
    pub fn open_bi(&mut self) -> Option<StreamId> {
        self.connection.streams().open(Dir::Bi)
    }

    /// A new stream only we send on.
    pub fn open_uni(&mut self) -> Option<StreamId> {
        self.connection.streams().open(Dir::Uni)
    }

    /// The next stream the server opened.
    pub fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        self.connection.streams().accept(dir)
    }

    /// At most `limit` bytes in order.
    pub fn read(&mut self, stream: StreamId, limit: usize) -> Read {
        let mut receive = self.connection.recv_stream(stream);
        let Ok(mut chunks) = receive.read(true) else {
            return Read::Reset;
        };
        let read = match chunks.next(limit) {
            Ok(Some(chunk)) => Read::Data(chunk.bytes),
            Ok(None) => Read::End,
            Err(ReadError::Blocked) => Read::Blocked,
            Err(ReadError::Reset(_)) => Read::Reset,
        };
        // Whether credit is now due shows at the next `transmit` anyway.
        let _ = chunks.finalize();
        read
    }

    pub fn write(&mut self, stream: StreamId, data: &[u8]) -> Write {
        match self.connection.send_stream(stream).write(data) {
            Ok(taken) => Write::Accepted(taken),
            Err(WriteError::Blocked) => Write::Blocked,
            Err(WriteError::Stopped(_) | WriteError::ClosedStream) => Write::Stopped,
        }
    }

    /// Ends our side; the other goes on.
    pub fn finish(&mut self, stream: StreamId) {
        // Fails only for a stream that is over already.
        let _ = self.connection.send_stream(stream).finish();
    }

    /// Gives our side up; what was not delivered is lost.
    pub fn reset(&mut self, stream: StreamId, code: VarInt) {
        let _ = self.connection.send_stream(stream).reset(code);
    }

    /// Asks the server to send no more on `stream`.
    pub fn stop(&mut self, stream: StreamId, code: VarInt) {
        let _ = self.connection.recv_stream(stream).stop(code);
    }

    /// The largest datagram that fits now; `None` when the server takes none.
    pub fn max_datagram_size(&mut self) -> Option<usize> {
        self.connection.datagrams().max_size()
    }

    /// Queues a datagram. When the queue is full the oldest ones go: a call needs the newest.
    pub fn send_datagram(&mut self, data: Bytes) -> Result<(), DialError> {
        self.connection
            .datagrams()
            .send(data, true)
            .map_err(|error| {
                let reason = match error {
                    SendDatagramError::TooLarge => Reason::DatagramTooLarge,
                    _ => Reason::Unsupported,
                };
                DialError::new(Stage::Transport, reason, error.to_string())
            })
    }

    pub fn read_datagram(&mut self) -> Option<Bytes> {
        self.connection.datagrams().recv()
    }
}

fn tls_error(error: &TlsError) -> DialError {
    let reason = match error {
        TlsError::Certificate(_) => Reason::Certificate,
        _ => Reason::Tls,
    };
    DialError::new(Stage::Security, reason, error.to_string())
}
