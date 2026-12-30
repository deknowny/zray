//! One QUIC connection to one server.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use quinn_proto::{
    Connection, ConnectionError, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig,
    Event as ProtoEvent, FrameStats, RandomConnectionIdGenerator, ReadError, SendDatagramError,
    StreamEvent, StreamId, TransportConfig, VarInt, WriteError,
};
use zray_browser_tls::Error as TlsError;
use zray_browser_tls::verify::ServerCertVerifier;
use zray_machine::quic::Sending;
use zray_machine::{DialError, Env, PortRange, Reason, Stage};

use crate::keys::ResetKey;
use crate::pace::Pace;
use crate::recovery::{Recovery, Step};
use crate::spare::{Health, PATIENCE};
use crate::tls::{ClientConfig, Hello};
use crate::window::Window;

/// Silence after the first packet that means UDP does not get through.
const NO_ANSWER: Duration = Duration::from_secs(5);
/// Limit of the handshake with a server that does answer.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// What waits at least behind the congestion window with [`Quic::keep_queue_short`], so that an
/// acknowledgement finds something to send. Else it is a quarter of the window.
const LEAST_AHEAD: u64 = 64 * 1024;
/// So much of what was written lately a stream may write past the limit of the others. Of the last
/// bytes no more than four times as many are remembered for every stream that writes much.
const LIGHT_SHARE: usize = 32 * 1024;
/// Of all that may be unconfirmed, this much is only for such streams: where the network takes more
/// than may be kept, one long upload would hold all of it, and no other stream would get a word out.
/// The more a stream has written, the less of it is open to that stream: many uploads that begin at
/// once all seem to write little, and must not fill it either.
const LIGHT_ROOM: u64 = 128 * 1024;
/// A stream asks for room by so much. The last of the room is out of reach for everybody who has so
/// much to write at once, and stays for small requests however many uploads there are.
const LIGHT_STEP: usize = 4 * 1024;

/// How long a connection may stay silent after [`Quic::revive`] or [`Quic::network_changed`]
/// before it is over, and after [`Quic::check`] before it is in doubt.
const REVIVE_RTTS: u32 = 6;
const REVIVE_MIN: Duration = Duration::from_secs(1);
const REVIVE_MAX: Duration = Duration::from_secs(3);
/// Datagrams kept for keys that are still to come: more than a server's first flight, and
/// little enough for a stranger to waste.
const MOST_EARLY: usize = 8;
/// Pings sent into the silence after a request: the first a little later than an answer
/// should have come, then ever more rarely. See [`Quic::nudge`].
pub(crate) const NUDGES: i32 = 15;
/// So many when the stream has had answers before: a request may still be lost there, but much
/// of what is written needs no answer, and every ping costs battery.
const WARM_NUDGES: i32 = 4;
/// A server heard so lately is taken for alive without waiting for another sign.
const LATELY: Duration = Duration::from_secs(1);
const NUDGE_SLACK: Duration = Duration::from_millis(25);
/// The hello goes again after this: later than most servers answer, so rarely in vain.
const HELLO_AGAIN: Duration = Duration::from_millis(200);
/// The longest pause between pings, unless a round trip is longer.
const NUDGE_PAUSE: Duration = Duration::from_millis(500);
/// Datagrams of the handshake kept to be sent again.
const MOST_FLIGHT: usize = 3;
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
    /// While the server is silent and owes an acknowledgement, let no more than about two seconds pass without a
    /// packet, instead of one reminder in all. An upload gets over a longer pause of the network. For 30 s, so for
    /// idle timeouts up to that: quinn's own probes after them come later than without.
    pub insists: bool,
    /// Bytes per second to send at, whatever the congestion controller says; 0: it decides.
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
    recovery: Recovery,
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
    /// After so much silence the server has given us up, if it said so.
    patience: Arc<OnceLock<Duration>>,
    started: Instant,
    handshake_until: Option<Instant>,
    connected: bool,
    /// Something of the server's has arrived at all.
    heard: bool,
    /// The connection dies then unless the server is heard first.
    revive_until: Option<Instant>,
    /// The sign of life is worth waiting for: nothing else says that the server is there.
    silent: bool,
    /// When the server was heard last, on the present network.
    heard_at: Option<Instant>,
    /// What comes to older sockets says nothing about the present network.
    trusted_socket: u64,
    /// Streams with a request of ours and no word of an answer yet.
    unanswered: BTreeSet<StreamId>,
    /// Our side has ended, and the server has not confirmed all of it.
    unconfirmed: BTreeSet<StreamId>,
    /// Streams that had an answer before.
    warm: BTreeSet<StreamId>,
    /// Datagrams with long headers, as they left, that the server may have missed: the hello
    /// until it answers, then what ended our side of the handshake.
    flight: Vec<BytesMut>,
    /// Something was written since the last [`Quic::transmit`].
    asked: bool,
    nudge_at: Option<Instant>,
    nudged: i32,
    /// How many are allowed.
    pub(crate) nudges: i32,
    /// The connection is in doubt then unless the server is heard first.
    check_until: Option<Instant>,
    /// When the unanswered check was made.
    checked_at: Option<Instant>,
    in_doubt: bool,
    /// See [`Quic::keep_queue_short`].
    most_kept: Option<u64>,
    is_queue_short: bool,
    /// The highest limit at which a stream that writes little found no room, until it is woken.
    light_waits: Option<u64>,
    /// How much each stream wrote lately, see [`LIGHT_SHARE`].
    shares: BTreeMap<StreamId, usize>,
    /// See [`Quic::lend_room`].
    window: Option<Window>,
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
        let patience = Arc::new(OnceLock::new());
        let mut client = quinn_proto::ClientConfig::new(Arc::new(ClientConfig {
            verify_name: config.verify_name,
            verifier: config.verifier,
            unix_time: env.unix_time,
            hello: Mutex::new(Some(config.hello)),
            failure: tls_failure.clone(),
            patience: patience.clone(),
        }));
        client.transport_config(config.transport);
        let first_id: [u8; 20] = env.bytes();
        let first_id_len = config.first_id_len.clamp(8, 20);
        // No part of what is sent with the usual length of 8.
        let chance = u64::from(u16::from_le_bytes([first_id[18], first_id[19]]));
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
            recovery: Recovery::new(&connection, chance, config.insists),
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
            patience,
            started: env.now,
            handshake_until: config.deadline,
            connected: false,
            heard: false,
            revive_until: None,
            silent: false,
            heard_at: None,
            trusted_socket: 0,
            unanswered: BTreeSet::new(),
            unconfirmed: BTreeSet::new(),
            warm: BTreeSet::new(),
            flight: Vec::new(),
            asked: true,
            nudge_at: None,
            nudged: 0,
            nudges: NUDGES,
            check_until: None,
            checked_at: None,
            in_doubt: false,
            most_kept: None,
            is_queue_short: false,
            light_waits: None,
            shares: BTreeMap::new(),
            window: None,
            closed: false,
        })
    }

    /// Takes a datagram that came from the server's address (the driver checks it) to the
    /// present socket.
    pub fn receive(&mut self, env: &mut Env<'_>, datagram: BytesMut) {
        self.receive_on(env, self.path.socket, datagram);
    }

    /// The same for the socket with that number, see [`Path::socket`].
    pub fn receive_on(&mut self, env: &mut Env<'_>, socket: u64, datagram: BytesMut) {
        let is_late = socket < self.trusted_socket;
        let packet = match &mut self.mask {
            Some(mask) => mask.unwrap(env, datagram),
            None => Some(datagram),
        };
        let Some(packet) = packet else { return };
        if self.connected || self.closed {
            self.take(env, packet, is_late);
            return;
        }
        if !is_initial(&packet) && self.early.len() < MOST_EARLY {
            self.early.push(packet.clone());
        }
        if self.take(env, packet, is_late) {
            // It may have brought the keys for what overtook it. Packets known already are
            // ignored, and those still without keys wait for the next.
            for packet in self.early.clone() {
                self.take(env, packet, is_late);
            }
        }
        if self.connected {
            self.early = Vec::new();
        }
    }

    /// Hands a packet to quinn. True: it could be decrypted. `is_late`: it came the way of a
    /// network that we have left.
    fn take(&mut self, env: &mut Env<'_>, packet: BytesMut, is_late: bool) -> bool {
        let mut understood = false;
        // A client has nothing to answer to strays, so what quinn would reply is dropped.
        let mut reply = Vec::new();
        let event = self
            .endpoint
            .handle(env.now, SERVER, None, None, packet, &mut reply);
        if let Some(DatagramEvent::ConnectionEvent(_, event)) = event {
            let was_silent = self.recovery.was_silent(env.now);
            let before = counts(&self.connection.stats().frame_rx);
            self.wake_light();
            self.connection.handle_event(event);
            // Only frames that decrypted prove that the server is there.
            if before != counts(&self.connection.stats().frame_rx) {
                if !std::mem::replace(&mut self.heard, true) {
                    self.flight.clear();
                    // From here on the real round trip sets the pauses.
                    self.asked = true;
                    self.nudged = 0;
                    self.events.push_back(Event::Heard);
                }
                if !is_late {
                    if self.connected {
                        self.recovery
                            .heard(env.now, was_silent, &mut self.connection);
                    }
                    self.revive_until = None;
                    self.trust();
                    self.heard_at = Some(env.now);
                }
                understood = true;
            }
        }
        self.settle();
        understood
    }

    /// Handles everything whose time has come. Harmless at any moment.
    pub fn advance(&mut self, env: &mut Env<'_>) {
        let mut is_probing = false;
        while self
            .connection
            .poll_timeout()
            .is_some_and(|at| at <= env.now)
        {
            self.connection.handle_timeout(env.now);
            is_probing = true;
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
        if self.check_until.is_some_and(|at| at <= env.now) {
            self.check_until = None;
            self.in_doubt = true;
        }
        if self.given_up_at().is_some_and(|at| at <= env.now) {
            self.in_doubt = true;
        }
        if self.connected && self.hop_at.is_some_and(|at| at <= env.now) {
            self.move_to_new_socket(env);
        }
        // What a timer has just asked for has not left yet. Only then is it known whether more is needed.
        let step = self.next_step(Some(env.now));
        let step = step.filter(|(at, _)| *at <= env.now);
        if let Some((_, step)) = step.filter(|(_, step)| !is_probing || *step != Step::Again) {
            let timer = self.connection.poll_timeout();
            if let Some(probe) = self.recovery.remind(env, step, timer) {
                // Our reminders have put it off, see `recovery.rs`: it leaves when it was due. quinn is told a time
                // that has not come. That is the time of its nearest timer, so no other one runs out with it, and
                // the packet leaves at the real time.
                self.connection.handle_timeout(probe);
                self.settle();
            } else {
                self.connection.ping();
            }
        }
        self.nudge(env.now);
    }

    /// What is lost at the beginning is sent again only when a timer runs out, and that time
    /// doubles with every loss. But an acknowledgement of anything later tells the sender of
    /// the loss at once (RFC 9002 §6.1). So while an answer is awaited in silence, something
    /// goes out now and then:
    /// - the hello again, as long as nothing came back at all;
    /// - then a ping: the server acknowledges it, and it carries our acknowledgements, which
    ///   show the server what of its own was lost;
    /// - and until the server confirms the handshake, our last flight of it: without that the
    ///   server can read nothing that follows.
    fn nudge(&mut self, now: Instant) {
        let content = self.connected && self.unanswered.is_empty();
        if content || self.closed || self.nudges == 0 {
            self.nudge_at = None;
        } else if std::mem::take(&mut self.asked) {
            self.nudge_at = (self.nudged < self.most_nudges()).then(|| now + self.nudge_after());
        } else if self.nudge_at.is_some_and(|at| at <= now) {
            if self.connected && self.connection.stats().frame_rx.handshake_done > 0 {
                self.flight.clear();
            }
            self.masked.extend(self.flight.iter().cloned());
            if self.heard {
                self.connection.ping();
            }
            self.nudged += 1;
            self.nudge_at = (self.nudged < self.most_nudges()).then(|| now + self.nudge_after());
        }
    }

    /// When the server's idle timeout is over by what we have heard. It may live on there: the server may
    /// have heard us later.
    ///
    /// The limit: no server gives up before three probe timeouts (RFC 9000, section 10.1), and quinn does
    /// not tell its own. They exceed a timeout of 10 s on ways with round trips of more than a second. A
    /// server that lives and is silent as long costs a handshake there, and nothing breaks.
    fn given_up_at(&self) -> Option<Instant> {
        let at = self.heard_at? + *self.patience.get()?;
        (self.connected && !self.closed).then_some(at)
    }

    /// What the recovery is to do next. What comes after `by` may be left out.
    fn next_step(&mut self, by: Option<Instant>) -> Option<(Instant, Step)> {
        if !Recovery::may_act(self.heard_at, by) {
            return None;
        }
        let patience = self.patience.get().copied();
        let timer = self.connection.poll_timeout();
        let step = self.recovery.next_step(self.heard_at, patience, timer);
        step.filter(|_| self.connected && !self.closed)
    }

    fn most_nudges(&self) -> i32 {
        if self.connected && self.unanswered.is_subset(&self.warm) {
            self.nudges.min(WARM_NUDGES)
        } else {
            self.nudges
        }
    }

    fn nudge_after(&self) -> Duration {
        let first = if self.heard {
            self.connection.rtt().mul_f32(1.25) + NUDGE_SLACK
        } else {
            HELLO_AGAIN
        };
        let grown = first.mul_f32(1.5_f32.powi(self.nudged));
        grown.min(NUDGE_PAUSE.max(first))
    }

    /// When to call [`Quic::advance`] even if nothing arrives.
    pub fn wake_at(&mut self) -> Option<Instant> {
        let mut at = self.connection.poll_timeout();
        if !self.closed {
            let deadline = self.deadline().map(|deadline| deadline.0);
            let hop = self.hop_at.filter(|_| self.connected);
            let given_up = self.given_up_at().filter(|_| !self.in_doubt);
            let doubt = self.check_until.into_iter().chain(given_up).min();
            let reminder = self.next_step(at).map(|step| step.0);
            let more = deadline
                .into_iter()
                .chain(hop)
                .chain(doubt)
                .chain(reminder)
                .chain(self.nudge_at);
            at = at.into_iter().chain(more).min();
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
        if self.asked {
            self.nudge(env.now);
        }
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
        let mut rate = self.rate.load(Ordering::Relaxed);
        if rate == 0 {
            // quinn itself paces by the window alone and only reports what the controller asks.
            let metrics = self.connection.congestion_state().metrics();
            rate = metrics.pacing_rate.unwrap_or(0) / 8;
        }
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
            Some(mask) => mask.wrap(env, &self.packet, &mut self.wrapped),
            None => self.wrapped.push(BytesMut::from(&self.packet[..])),
        }
        let long = self.packet.first().is_some_and(|first| first & 0x80 != 0);
        if long && (self.connected || !self.heard) {
            let room = MOST_FLIGHT.saturating_sub(self.flight.len());
            self.flight.extend(self.wrapped.iter().take(room).cloned());
        }
        self.masked.extend(self.wrapped.drain(..));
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
        self.recovery.start_afresh(env.now, &mut self.connection);
        self.move_to_new_socket(env);
        self.trusted_socket = self.path.socket;
        self.heard_at = None;
        self.revive_until = self.connected.then(|| env.now + limit);
        self.trust();
        self.silent = self.connected;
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
        self.recovery.start_afresh(env.now, &mut self.connection);
        self.connection.ping();
        // A second call must not give a silent server more time.
        self.revive_until.get_or_insert(env.now + limit);
        self.trust();
        self.silent = true;
    }

    /// Asks the server for a sign of life; without one within a few round trips the connection
    /// is [in doubt](Self::is_in_doubt). For a connection that is about to be used. It is not
    /// over then: with one packet in five lost, a server that lives is silent as long now and
    /// again, and other streams would die with the connection.
    pub fn check(&mut self, env: &mut Env<'_>) {
        self.check_at(env.now);
    }

    pub(crate) fn sending(&self) -> Sending {
        Sending {
            pieces: self.connection.stats().frame_tx.stream,
            idle_at: self.recovery.idle_at(),
        }
    }

    pub(crate) fn check_at(&mut self, now: Instant) {
        if self.closed || !self.connected {
            return;
        }
        self.connection.ping();
        // A second call must not give a silent server more time.
        if self.checked_at.is_none() {
            self.checked_at = Some(now);
            self.check_until = Some(now + self.revive_limit());
        }
        let lately = self.heard_at.is_some_and(|at| now < at + LATELY);
        self.silent |= !lately;
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> String {
        state(&self.connection, self.path.socket)
    }

    #[cfg(test)]
    pub(crate) fn is_reminding(&self) -> bool {
        self.recovery.is_reminding()
    }

    #[cfg(test)]
    pub(crate) fn lost_packets(&self) -> u64 {
        self.connection.stats().path.lost_packets
    }

    /// Bytes that left above the congestion window.
    #[cfg(test)]
    pub(crate) fn above(&self) -> u64 {
        self.recovery.above()
    }

    /// How often the path was started afresh, and forgotten again because of an old packet.
    #[cfg(test)]
    pub(crate) fn resets(&self) -> (u64, u64) {
        self.recovery.resets
    }

    /// Only quinn's own probes leave in a silence.
    #[cfg(test)]
    pub(crate) const fn never_remind(&mut self) {
        self.recovery.never_reminds = true;
    }

    #[cfg(test)]
    pub(crate) const fn reminders(&self) -> u64 {
        self.recovery.reminders
    }

    /// One of ours is to leave now and has not yet.
    #[cfg(test)]
    pub(crate) fn is_reminder_due(&mut self, now: Instant) -> bool {
        let step = self.next_step(Some(now));
        step.is_some_and(|(at, step)| at <= now && step != Step::Probe)
    }

    #[cfg(test)]
    pub(crate) const fn last_step(&self) -> Option<Step> {
        self.recovery.last_step
    }

    /// What is remembered of quinn's next probe.
    #[cfg(test)]
    pub(crate) const fn probe_after(&self) -> Option<Duration> {
        self.recovery.probe_after()
    }

    /// Probes that left when they were due although quinn's timer, the second time, had been put off.
    #[cfg(test)]
    pub(crate) fn hurried(&self) -> &[(Instant, Instant)] {
        &self.recovery.hurried
    }

    /// Of the probes that our reminders have put off, how many left as probes, how many as a ping because
    /// another timer of quinn's came first, and how many as a ping for no reason.
    #[cfg(test)]
    pub(crate) fn probes(&self) -> [usize; 3] {
        let pinged = &self.recovery.pinged;
        let is_right =
            |(probe, timer): &&(Instant, Instant)| *timer + Duration::from_millis(1) < *probe;
        let right = pinged.iter().filter(is_right).count();
        [self.recovery.hurried.len(), right, pinged.len() - right]
    }

    /// The usual round trip, which tells how long a silence is a pause.
    #[cfg(test)]
    pub(crate) fn usual_round_trip(&self) -> Duration {
        self.recovery.round_trip()
    }

    /// What a server sees of a client that moves: checks of the path and changes of its ID.
    #[cfg(test)]
    pub(crate) fn moves(&self) -> u64 {
        let sent = self.connection.stats().frame_tx;
        sent.path_challenge + sent.path_response + sent.retire_connection_id
    }

    /// Whether to wait for the sign of life asked for before relying on the connection.
    pub const fn is_silent(&self) -> bool {
        self.silent || self.in_doubt
    }

    /// The sign of life did not come in time, or the server's idle timeout is over. New streams are
    /// better off on another connection; those there are wait on, until the server is heard or the
    /// idle timeout.
    pub const fn is_in_doubt(&self) -> bool {
        self.in_doubt
    }

    /// For the choice between connections.
    pub fn health(&self, now: Instant) -> Health {
        let is_given_up = self.given_up_at().is_some_and(|at| at <= now);
        let silent = self
            .checked_at
            .map_or(Duration::ZERO, |at| now.saturating_duration_since(at));
        Health {
            in_doubt: self.in_doubt || is_given_up,
            // Not worth waiting for.
            silent: if is_given_up {
                silent.max(PATIENCE)
            } else {
                silent
            },
        }
    }

    const fn trust(&mut self) {
        self.check_until = None;
        self.checked_at = None;
        self.in_doubt = false;
        self.silent = false;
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

    /// When the last genuine packet came; after a change of network, on the new one.
    #[must_use]
    pub const fn heard_at(&self) -> Option<Instant> {
        self.heard_at
    }

    pub(crate) const fn is_connecting(&self) -> bool {
        !self.connected
    }

    /// A check is under way, and the server has not been heard since.
    pub(crate) const fn is_asked(&self) -> bool {
        self.checked_at.is_some()
    }

    /// The protocol the server chose.
    #[must_use]
    pub fn alpn(&self) -> Option<String> {
        let data = self.connection.crypto_session().handshake_data()?;
        data.downcast::<String>().ok().map(|name| *name)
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
                    StreamEvent::Writable { id } => {
                        // Mostly all that waited are woken together. Whoever still finds no room says
                        // so again with its next write.
                        self.light_waits = None;
                        Event::Writable(id)
                    }
                    // The server must hear how much was sent (RFC 9000 §3.5): until then the stream
                    // is not over for it and holds a part of the window that all streams share.
                    // The next write tells the caller.
                    StreamEvent::Stopped { id, error_code } => {
                        self.reset(id, error_code);
                        Event::Writable(id)
                    }
                    StreamEvent::Available { dir } => Event::Available(dir),
                    StreamEvent::Finished { id } => {
                        self.unconfirmed.remove(&id);
                        continue;
                    }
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
    /// Bytes that only the two ends of this connection know (RFC 8446 §7.5). False: the
    /// handshake is not over, or `out` is too long.
    #[must_use]
    pub fn export_keying_material(&self, out: &mut [u8], label: &[u8], context: &[u8]) -> bool {
        let session = self.connection.crypto_session();
        session.export_keying_material(out, label, context).is_ok()
    }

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

    /// From now on answers that lie unread, see [`Quic::note_unread`], take no room from the others.
    /// `ordinary` and `each`: the receive windows of the connection and of a stream, as in the
    /// [`TransportConfig`](crate::TransportConfig). The server is never allowed more than `most`
    /// bytes that nobody has read.
    pub const fn lend_room(&mut self, ordinary: u32, each: u32, most: u32) {
        self.window = Some(Window::new(ordinary as u64, each as u64, most as u64));
    }

    /// So many answers lie unread now. To be told after every turn, also when it is the same number.
    pub fn note_unread(&mut self, count: usize) {
        let window = self.window.as_mut().and_then(|window| window.turn(count));
        if let Some(window) = window.and_then(|window| VarInt::from_u64(window).ok()) {
            self.connection.set_receive_window(window);
        }
    }

    /// So many bytes more than usual the server may send because of unread answers. They may lie in
    /// memory.
    #[must_use]
    pub fn lent(&self) -> u64 {
        self.window.as_ref().map_or(0, Window::extra)
    }

    /// At most `limit` bytes in order.
    pub fn read(&mut self, stream: StreamId, limit: usize) -> Read {
        let mut receive = self.connection.recv_stream(stream);
        let Ok(mut chunks) = receive.read(true) else {
            self.forget(stream);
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
        match &read {
            Read::Data(data) => {
                if let Some(window) = &mut self.window {
                    window.read(data.len());
                }
                self.unanswered.remove(&stream);
                self.warm.insert(stream);
            }
            Read::End | Read::Reset => self.forget(stream),
            Read::Blocked => {}
        }
        read
    }

    /// No answer is to come on it any more.
    fn forget(&mut self, stream: StreamId) {
        self.unanswered.remove(&stream);
        self.warm.remove(&stream);
    }

    pub fn write(&mut self, stream: StreamId, data: &[u8]) -> Write {
        let Some(most) = self.most_kept.filter(|_| !data.is_empty()) else {
            return self.put(stream, data);
        };
        let room = LIGHT_ROOM.min(most / 2);
        let heavy_most = self.heavy_most(most);
        let mut share = self.shares.get(&stream).copied().unwrap_or_default();
        let mut taken = 0;
        while taken < data.len() {
            let rest = &data[taken..];
            let light = LIGHT_SHARE.saturating_sub(share).min(LIGHT_STEP);
            let (part, limit) = if light == 0 {
                (rest, heavy_most)
            } else {
                let part = &rest[..light.min(rest.len())];
                let after = (share + part.len()) as u64;
                (part, most - room * after / LIGHT_SHARE as u64)
            };
            self.connection.set_send_window(limit);
            match self.put(stream, part) {
                Write::Accepted(count) => {
                    taken += count;
                    share += count;
                    if count < part.len() {
                        break;
                    }
                }
                Write::Blocked => {
                    if light > 0 {
                        self.light_waits = self.light_waits.max(Some(limit));
                    }
                    break;
                }
                Write::Stopped => {
                    self.shares.remove(&stream);
                    self.connection.set_send_window(heavy_most);
                    return Write::Stopped;
                }
            }
        }
        // quinn wakes by the limit it was told last. A higher one would wake a refused upload at
        // once, again and again; see `wake_light` for the others.
        self.connection.set_send_window(heavy_most);
        if taken > 0 {
            self.share(stream, taken);
            Write::Accepted(taken)
        } else {
            Write::Blocked
        }
    }

    /// How much may be unconfirmed for a stream that writes much.
    fn heavy_most(&self, most: u64) -> u64 {
        let heavy_most = most - LIGHT_ROOM.min(most / 2);
        if !self.is_queue_short {
            return heavy_most;
        }
        let window = self.connection.congestion_state().window();
        heavy_most.min(window.saturating_add((window / 4).max(LEAST_AHEAD)))
    }

    /// Before a datagram is read, which may confirm something, and after a stream was given up: a
    /// stream that writes little is woken at the limit where it was refused, not at the lower one of
    /// the uploads. On a slow line it would wait for long.
    fn wake_light(&mut self) {
        if let (Some(most), Some(limit)) = (self.most_kept, self.light_waits) {
            let limit = limit.max(self.heavy_most(most));
            self.connection.set_send_window(limit);
        }
    }

    /// Remembers who writes much. Older bytes count less and less.
    fn share(&mut self, stream: StreamId, written: usize) {
        *self.shares.entry(stream).or_default() += written;
        // More is remembered when several write much. Else each of many uploads would seem to write
        // little, and together they would fill the room that is not for them.
        let largest = self.shares.values().copied().max().unwrap_or_default();
        let heavy = self.shares.values().filter(|share| **share >= largest / 8);
        if self.shares.values().sum::<usize>() > 4 * LIGHT_SHARE * heavy.count() {
            self.shares.retain(|_, share| {
                *share /= 2;
                *share > 0
            });
        }
    }

    fn put(&mut self, stream: StreamId, data: &[u8]) -> Write {
        // With no room in the connection quinn says only that, and the caller would wait for good.
        if !matches!(self.connection.send_stream(stream).stopped(), Ok(None)) {
            return Write::Stopped;
        }
        match self.connection.send_stream(stream).write(data) {
            Ok(taken) => {
                if stream.dir() == Dir::Bi && self.may_be_answered(stream) {
                    // More of a first request is still the same request.
                    if self.unanswered.insert(stream) || self.warm.contains(&stream) {
                        self.nudged = 0;
                    }
                    self.asked = true;
                }
                Write::Accepted(taken)
            }
            Err(WriteError::Blocked) => Write::Blocked,
            Err(WriteError::Stopped(_) | WriteError::ClosedStream) => Write::Stopped,
        }
    }

    /// The server's side of the stream is not read to its end, nor given up by us. Looking takes
    /// nothing from it.
    fn may_be_answered(&mut self, stream: StreamId) -> bool {
        self.connection.recv_stream(stream).read(true).is_ok()
    }

    /// From now on [`Quic::write`] takes little more than the network does at present, and never
    /// more than `most` bytes the server has not confirmed. Streams with something to send take
    /// turns packet by packet, so of several that were filled one after another none would be whole
    /// before the last. What is not taken yet the caller can keep in order. Streams that write
    /// little do not wait for that queue.
    pub const fn keep_queue_short(&mut self, most: u64) {
        self.most_kept = Some(most);
        self.is_queue_short = true;
    }

    /// From now on streams that write little find room when long uploads have filled the `most`
    /// bytes that are theirs. Unlike [`Quic::keep_queue_short`] it takes nothing from an upload:
    /// after a loss everything that follows counts as unconfirmed, and a short queue runs dry.
    /// Where the server itself takes no more on the connection, room here does not help.
    pub const fn keep_room(&mut self, most: u64) {
        self.most_kept = Some(most.saturating_add(LIGHT_ROOM));
        self.is_queue_short = false;
    }

    /// The plain limit of quinn, without room for anybody.
    #[cfg(test)]
    pub fn keep_most(&mut self, most: u64) {
        self.connection.set_send_window(most);
    }

    /// How many streams [`Quic::write`] remembers.
    #[cfg(test)]
    pub fn remembered(&self) -> usize {
        self.shares.len()
    }

    /// Ends our side; the other goes on.
    pub fn finish(&mut self, stream: StreamId) {
        self.shares.remove(&stream);
        // Fails only for a stream that is over already.
        if self.connection.send_stream(stream).finish().is_ok() {
            self.unconfirmed.insert(stream);
        }
    }

    /// After [`Quic::finish`]: the server has confirmed everything, or it no longer matters.
    #[must_use]
    pub fn is_confirmed(&self, stream: StreamId) -> bool {
        !self.unconfirmed.contains(&stream)
    }

    /// Gives our side up; what was not delivered is lost.
    pub fn reset(&mut self, stream: StreamId, code: VarInt) {
        self.shares.remove(&stream);
        let _ = self.connection.send_stream(stream).reset(code);
        self.unconfirmed.remove(&stream);
        self.wake_light();
    }

    /// Asks the server to send no more on `stream`.
    pub fn stop(&mut self, stream: StreamId, code: VarInt) {
        // What the server has given up was counted as read when that came, and there is nothing left to stop.
        let reset = self.connection.recv_stream(stream).received_reset();
        if matches!(reset, Ok(Some(_))) {
            self.forget(stream);
            return;
        }
        // Quinn does not say how much it drops with a stream, and that pays a debt off too. So whoever
        // gives an unread answer up has to have told [`Quic::note_unread`] before: this makes the debt.
        if self.lent() > 0 {
            while matches!(self.read(stream, usize::MAX), Read::Data(_)) {}
        }
        let _ = self.connection.recv_stream(stream).stop(code);
        self.forget(stream);
    }

    /// The largest datagram that fits now; `None` when the server takes none.
    pub fn max_datagram_size(&mut self) -> Option<usize> {
        // A server says with a zero, too, that it takes none (RFC 9221, 3).
        self.connection
            .datagrams()
            .max_size()
            .filter(|size| *size > 0)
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

/// All of `frames`, which quinn gives no way to compare.
pub(crate) fn counts(frames: &FrameStats) -> [u64; 24] {
    [
        frames.acks,
        frames.ack_frequency,
        frames.crypto,
        frames.connection_close,
        frames.data_blocked,
        frames.datagram,
        frames.handshake_done.into(),
        frames.immediate_ack,
        frames.max_data,
        frames.max_stream_data,
        frames.max_streams_bidi,
        frames.max_streams_uni,
        frames.new_connection_id,
        frames.new_token,
        frames.path_challenge,
        frames.path_response,
        frames.ping,
        frames.reset_stream,
        frames.retire_connection_id,
        frames.stream_data_blocked,
        frames.streams_blocked_bidi,
        frames.streams_blocked_uni,
        frames.stop_sending,
        frames.stream,
    ]
}

/// For the messages of tests.
#[cfg(test)]
pub(crate) fn state(connection: &Connection, socket: u64) -> String {
    let stats = connection.stats();
    format!(
        "socket {socket}, window {}, rtt {:?}, lost {}, black holes {}, sent {}, got {}, streams {}/{}, closed {}",
        stats.path.cwnd,
        stats.path.rtt,
        stats.path.lost_packets,
        stats.path.black_holes_detected,
        stats.udp_tx.datagrams,
        stats.udp_rx.datagrams,
        stats.frame_tx.stream,
        stats.frame_rx.stream,
        connection.is_closed(),
    )
}

fn tls_error(error: &TlsError) -> DialError {
    let reason = match error {
        TlsError::Certificate(_) => Reason::Certificate,
        _ => Reason::Tls,
    };
    DialError::new(Stage::Security, reason, error.to_string())
}
