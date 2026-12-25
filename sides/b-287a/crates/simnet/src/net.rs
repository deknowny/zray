//! The phone, the servers and the packets between them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zray_machine::{Random, Reason, SeededRandom};

use crate::path::{Freeze, HandshakeLimit, Path};
use crate::tcp::{Segment, Tcp, TcpState};
use crate::trace::{Cut, Fate, Trace, What, checksum};

/// IP and TCP headers with timestamps.
const TCP_HEADERS: usize = 52;
/// IP and UDP headers.
const UDP_HEADERS: usize = 28;
/// How much later than the others a reordered packet comes, at least.
const LATE: u64 = 5_000_000;

/// A server and the path to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerId(pub u64);

/// A TCP connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(pub u64);

/// The phone's UDP socket for one server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocketId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Side {
    Client,
    Server,
}

impl Side {
    const fn other(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

impl fmt::Display for Side {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Client => "up",
            Self::Server => "down",
        })
    }
}

/// The address a server sees datagrams come from. It changes when the phone moves to another
/// network and when the NAT forgets a mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Peer {
    pub socket: SocketId,
    /// The phone's address, counted from zero.
    pub address: u64,
    /// The port the NAT gave, counted from zero for the socket.
    pub port: u64,
}

/// One attempt at a server, however it ended: what a planner is charged for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dial {
    pub server: ServerId,
    pub at: Duration,
    /// When the phone sent its first bytes, the hello.
    pub spoke: Option<Duration>,
}

#[derive(Debug)]
struct Connection {
    server: ServerId,
    begun: u64,
    spoke: Option<u64>,
    address: u64,
    client: Tcp,
    /// Exists since the opening arrived.
    remote: Option<Tcp>,
    silent: Option<Cut>,
    /// Counted towards [`Freeze`].
    counted: u64,
    /// Where the ClientHello ends, when the first segment began one.
    hello_end: Option<u64>,
    last_packet: u64,
    /// Fire times already in the queue, by side.
    timers: [Option<u64>; 2],
}

impl Connection {
    fn end(&mut self, side: Side) -> Option<&mut Tcp> {
        match side {
            Side::Client => Some(&mut self.client),
            Side::Server => self.remote.as_mut(),
        }
    }
}

#[derive(Debug)]
struct Socket {
    server: ServerId,
    address: u64,
    port: u64,
    last_packet: Option<u64>,
    inbox: VecDeque<Bytes>,
}

/// One direction of a path.
#[derive(Debug)]
struct Lane {
    random: SeededRandom,
    lost_last: bool,
    /// The sender's line is busy until then.
    busy_until: u64,
    last_arrival: u64,
}

#[derive(Debug)]
struct Server {
    path: Path,
    up: Lane,
    down: Lane,
    shaking: BTreeSet<ConnectionId>,
    begun: VecDeque<u64>,
    banned_until: u64,
    inbox: VecDeque<(Peer, Bytes)>,
}

#[derive(Debug)]
enum Event {
    Segment(ConnectionId, Side, Segment),
    Datagram(Peer, ServerId, Side, Bytes),
    Timer(ConnectionId, Side),
}

/// Packets and bytes that left a side, headers included, lost ones too.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sent {
    pub packets: u64,
    pub bytes: u64,
}

/// The network. All its methods take effect at the current moment; [`Net::advance_to`] moves it.
#[derive(Debug)]
pub struct Net {
    base: Instant,
    now: u64,
    seed: u64,
    events: BTreeMap<(u64, u64), Event>,
    sequence: u64,
    servers: BTreeMap<ServerId, Server>,
    connections: BTreeMap<ConnectionId, Connection>,
    sockets: BTreeMap<SocketId, Socket>,
    next_id: u64,
    address: u64,
    offline: bool,
    trace: Trace,
    pub(crate) up: Sent,
    pub(crate) down: Sent,
    /// The client has something to look at.
    pub(crate) client_touched: bool,
    pub(crate) touched: BTreeSet<ConnectionId>,
    pub(crate) touched_servers: BTreeSet<ServerId>,
}

/// An independent stream of chance for each use of one seed.
pub(crate) fn random_for(seed: u64, purpose: u64) -> SeededRandom {
    let mut bytes = [0; 16];
    SeededRandom(seed).fill(&mut bytes);
    let (a, b) = bytes.split_at(8);
    let number = |part: &[u8]| part.iter().fold(0, |sum, byte| sum << 8 | u64::from(*byte));
    SeededRandom(number(a) ^ (number(b) | 1).wrapping_mul(purpose + 1))
}

fn roll(random: &mut SeededRandom, sides: u64) -> u64 {
    let mut bytes = [0; 8];
    random.fill(&mut bytes);
    u64::from_le_bytes(bytes) % sides.max(1)
}

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

impl Net {
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            base: Instant::now(),
            now: 0,
            seed,
            events: BTreeMap::new(),
            sequence: 0,
            servers: BTreeMap::new(),
            connections: BTreeMap::new(),
            sockets: BTreeMap::new(),
            next_id: 0,
            address: 0,
            offline: false,
            trace: Trace::default(),
            up: Sent::default(),
            down: Sent::default(),
            client_touched: false,
            touched: BTreeSet::new(),
            touched_servers: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn now(&self) -> Instant {
        self.base + self.elapsed()
    }

    /// Since the start.
    #[must_use]
    pub const fn elapsed(&self) -> Duration {
        Duration::from_nanos(self.now)
    }

    #[must_use]
    pub const fn trace(&self) -> &Trace {
        &self.trace
    }

    pub fn note(&mut self, text: impl Into<String>) {
        self.record(What::Note(text.into()));
    }

    fn record(&mut self, what: What) {
        self.trace.add(Duration::from_nanos(self.now), what);
    }

    fn take_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id - 1
    }

    pub fn add_server(&mut self, path: Path) -> ServerId {
        let id = ServerId(self.servers.len() as u64);
        let lane = |direction| Lane {
            random: random_for(self.seed, 2 * id.0 + direction),
            lost_last: false,
            busy_until: 0,
            last_arrival: 0,
        };
        let (up, down) = (lane(0), lane(1));
        self.servers.insert(
            id,
            Server {
                path,
                up,
                down,
                shaking: BTreeSet::new(),
                begun: VecDeque::new(),
                banned_until: 0,
                inbox: VecDeque::new(),
            },
        );
        id
    }

    /// # Panics
    ///
    /// If this network has no such server.
    pub fn path_mut(&mut self, server: ServerId) -> &mut Path {
        &mut self.server(server).path
    }

    fn server(&mut self, id: ServerId) -> &mut Server {
        self.servers.get_mut(&id).expect("a server of this network")
    }

    /// The phone moves to another network. Nobody tells the open connections.
    pub fn change_address(&mut self) {
        self.address += 1;
        self.note(format!("address {}", self.address));
    }

    /// Without a network every packet disappears.
    pub fn set_offline(&mut self, offline: bool) {
        self.offline = offline;
        self.note(if offline { "offline" } else { "online" });
    }

    /// The phone's system closes the sockets of a sleeping application; servers learn nothing.
    pub fn lose_client_sockets(&mut self) {
        for connection in self.connections.values_mut() {
            connection.client.fail(Reason::Closed);
        }
        self.sockets.clear();
        self.client_touched = true;
        self.note("sockets lost");
    }

    /// Every TCP connection the phone began, in order.
    pub fn dials(&self) -> impl Iterator<Item = Dial> {
        self.connections.values().map(|connection| Dial {
            server: connection.server,
            at: Duration::from_nanos(connection.begun),
            spoke: connection.spoke.map(Duration::from_nanos),
        })
    }

    // TCP.

    pub(crate) fn connect(&mut self, server: ServerId) -> ConnectionId {
        let id = ConnectionId(self.take_id());
        let mss = self.server(server).path.mtu - TCP_HEADERS;
        self.connections.insert(
            id,
            Connection {
                server,
                begun: self.now,
                spoke: None,
                address: self.address,
                client: Tcp::new(true, mss, self.now),
                remote: None,
                silent: None,
                counted: 0,
                hello_end: None,
                last_packet: self.now,
                timers: [None; 2],
            },
        );
        self.flush(id, Side::Client);
        id
    }

    /// Lets `act` use one end of a connection, then sends what became due. `None`: no such end.
    pub(crate) fn with<R>(
        &mut self,
        id: ConnectionId,
        side: Side,
        act: impl FnOnce(&mut Tcp) -> R,
    ) -> Option<R> {
        let result = act(self.connections.get_mut(&id)?.end(side)?);
        self.flush(id, side);
        Some(result)
    }

    pub(crate) fn server_of(&self, id: ConnectionId) -> Option<ServerId> {
        self.connections
            .get(&id)
            .map(|connection| connection.server)
    }

    fn flush(&mut self, id: ConnectionId, side: Side) {
        while let Some(segment) = self
            .connections
            .get_mut(&id)
            .and_then(|connection| connection.end(side))
            .and_then(|end| end.transmit(self.now))
        {
            self.send_segment(id, side, segment);
        }
        let now = self.now;
        let Some(connection) = self.connections.get_mut(&id) else {
            return;
        };
        if side == Side::Client && matches!(connection.client.state, TcpState::Failed(_)) {
            let server = connection.server;
            self.server(server).shaking.remove(&id);
            return;
        }
        let deadline = connection.end(side).and_then(|end| end.deadline());
        let pending = &mut connection.timers[side as usize];
        if let Some(deadline) = deadline
            && pending.is_none_or(|pending| pending > deadline)
        {
            let at = deadline.max(now);
            *pending = Some(at);
            self.schedule(at, Event::Timer(id, side));
        }
    }

    fn schedule(&mut self, at: u64, event: Event) {
        self.sequence += 1;
        self.events.insert((at, self.sequence), event);
    }

    fn send_segment(&mut self, id: ConnectionId, side: Side, segment: Segment) {
        if side == Side::Client
            && !segment.payload.is_empty()
            && let Some(connection) = self.connections.get_mut(&id)
        {
            connection.spoke.get_or_insert(self.now);
        }
        let cut = match side {
            Side::Client => self.judge_segment(id, side, &segment),
            Side::Server => None,
        };
        let server = self.connections[&id].server;
        let size = segment.payload.len() + TCP_HEADERS;
        let fate = self.carry(server, side, size, cut);
        self.record_segment(id, side, &segment, fate);
        if let Fate::Arrives(at) = fate {
            self.schedule(nanos(at), Event::Segment(id, side, segment));
        }
    }

    fn record_segment(&mut self, id: ConnectionId, from: Side, segment: &Segment, fate: Fate) {
        let flag = match segment {
            Segment { rst: true, .. } => 'R',
            Segment { syn: true, .. } => 'S',
            Segment { fin: true, .. } => 'F',
            _ => '.',
        };
        self.record(What::Tcp {
            connection: id,
            from,
            flag,
            seq: segment.seq,
            bytes: segment.payload.len(),
            ack: segment.ack,
            content: checksum(&segment.payload),
            fate,
        });
    }

    /// The operator looks at a segment: on its way up when it was sent, on its way down when it
    /// is about to arrive.
    fn judge_segment(&mut self, id: ConnectionId, side: Side, segment: &Segment) -> Option<Cut> {
        let now = self.now;
        let connection = self.connections.get_mut(&id)?;
        if self.offline {
            return Some(Cut::Offline);
        }
        if connection.address != self.address {
            return Some(Cut::OldAddress);
        }
        let server_id = connection.server;
        let server = self.servers.get_mut(&server_id)?;
        let censor = &server.path.censor;
        if censor.address_silent {
            return Some(Cut::AddressSilent);
        }
        let idle = now - connection.last_packet;
        if censor.nat_idle.is_some_and(|limit| idle >= nanos(limit)) {
            connection.silent.get_or_insert(Cut::NatForgot);
        }
        let bytes = segment.payload.len() as u64;
        let mut banned = false;
        if side == Side::Client && bytes > 0 && connection.silent.is_none() {
            if let Some(hello_end) = connection.hello_end {
                if segment.seq > 0 && segment.seq < hello_end && censor.cuts_big_hello {
                    connection.silent = Some(Cut::BigHello);
                } else if segment.seq >= hello_end {
                    server.shaking.remove(&id);
                }
            } else if segment.seq == 0
                && let [0x16, _, _, high, low, ..] = segment.payload[..]
            {
                connection.hello_end = Some(5 + u64::from(u16::from_be_bytes([high, low])));
                if censor.hello_rule.is_some_and(|rule| rule(&segment.payload)) {
                    connection.silent = Some(Cut::HelloRule);
                } else {
                    server.shaking.insert(id);
                    if let Some(limit) = censor.handshakes {
                        banned = server.count_handshake(now, limit);
                        if now < server.banned_until {
                            connection.silent = Some(Cut::Banned);
                        }
                    }
                }
            }
        }
        if connection.silent.is_none()
            && let Some(freeze) = server.path.censor.freeze
        {
            let from_server = side == Side::Server;
            let (counts, limit) = match freeze {
                Freeze::ServerPackets(limit) => (u64::from(from_server && bytes > 0), limit.into()),
                Freeze::AllPackets(limit) => (1, limit.into()),
                Freeze::ServerBytes(limit) => (if from_server { bytes } else { 0 }, limit),
            };
            if connection.counted + counts > limit {
                connection.silent = Some(Cut::Frozen);
            }
            connection.counted += counts;
        }
        if connection.silent.is_none() {
            connection.last_packet = now;
        } else {
            server.shaking.remove(&id);
        }
        let cut = connection.silent;
        if banned {
            self.record(What::Ban(server_id));
        }
        cut
    }

    /// Delay, line speed and chance of one direction.
    fn carry(&mut self, server: ServerId, side: Side, size: usize, cut: Option<Cut>) -> Fate {
        let now = self.now;
        let sent = match side {
            Side::Client => &mut self.up,
            Side::Server => &mut self.down,
        };
        sent.packets += 1;
        sent.bytes += size as u64;
        if let Some(cut) = cut {
            return Fate::Cut(cut);
        }
        let Server { path, up, down, .. } = self.servers.get_mut(&server).expect("checked");
        let lane = match side {
            Side::Client => up,
            Side::Server => down,
        };
        // Always the same number of rolls, so that a changed rule does not shift the rest.
        let lost = roll(&mut lane.random, 1000);
        let late = roll(&mut lane.random, 1000) < u64::from(path.reorder);
        let jitter = roll(&mut lane.random, nanos(path.jitter).saturating_add(1));
        let chance = if lane.lost_last {
            path.loss.max(path.loss_run)
        } else {
            path.loss
        };
        lane.lost_last = lost < u64::from(chance);
        let mut leaves = now;
        if let Some(rate) = path.rate {
            let start = lane.busy_until.max(now);
            if start - now > nanos(path.queue) {
                return Fate::Overflowed;
            }
            leaves = start + (size as u64).saturating_mul(1_000_000_000) / rate.max(1);
            lane.busy_until = leaves;
        }
        if lane.lost_last {
            return Fate::Lost;
        }
        let mut arrives = (leaves + nanos(path.delay) + jitter).max(lane.last_arrival);
        if late {
            arrives += LATE + nanos(path.delay) / 4;
        } else {
            lane.last_arrival = arrives;
        }
        Fate::Arrives(Duration::from_nanos(arrives))
    }

    fn arrive_segment(&mut self, id: ConnectionId, from: Side, segment: Segment) {
        if from == Side::Server
            && let Some(cut) = self.judge_segment(id, from, &segment)
        {
            self.record_segment(id, from, &segment, Fate::Cut(cut));
            return;
        }
        let now = self.now;
        let Some(connection) = self.connections.get_mut(&id) else {
            return;
        };
        let server = connection.server;
        let to = from.other();
        if to == Side::Server && connection.remote.is_none() {
            let path = &self.servers[&server].path;
            if path.port_closed {
                let refusal = Segment {
                    rst: true,
                    ..Segment::default()
                };
                self.send_segment(id, to, refusal);
                return;
            }
            // Only an opening makes a connection; a stray segment is as good as lost.
            if !segment.syn {
                return;
            }
            connection.remote = Some(Tcp::new(false, path.mtu - TCP_HEADERS, now));
        }
        if let Some(end) = connection.end(to) {
            end.on_segment(now, segment);
        }
        self.flush(id, to);
        self.touch(id, to);
    }

    fn touch(&mut self, id: ConnectionId, side: Side) {
        match side {
            Side::Client => self.client_touched = true,
            Side::Server => {
                self.touched.insert(id);
            }
        }
    }

    // UDP.

    pub(crate) fn open_socket(&mut self, server: ServerId) -> SocketId {
        let id = SocketId(self.take_id());
        self.sockets.insert(
            id,
            Socket {
                server,
                address: self.address,
                port: 0,
                last_packet: None,
                inbox: VecDeque::new(),
            },
        );
        id
    }

    pub(crate) fn close_socket(&mut self, id: SocketId) {
        self.sockets.remove(&id);
    }

    /// `false`: the socket is gone.
    pub(crate) fn send_datagram(&mut self, id: SocketId, payload: Bytes) -> bool {
        let now = self.now;
        let Some(socket) = self.sockets.get_mut(&id) else {
            return false;
        };
        let censor = &self.servers[&socket.server].path.censor;
        let forgotten = socket.last_packet.is_some_and(|last| {
            censor
                .nat_idle
                .is_some_and(|limit| now - last >= nanos(limit))
        });
        if forgotten || socket.address != self.address {
            socket.address = self.address;
            socket.port += 1;
        }
        let peer = Peer {
            socket: id,
            address: socket.address,
            port: socket.port,
        };
        let server = socket.server;
        let cut = self.judge_datagram(peer, server, payload.len());
        if cut.is_none()
            && let Some(socket) = self.sockets.get_mut(&id)
        {
            socket.last_packet = Some(now);
        }
        self.carry_datagram(peer, server, Side::Client, payload, cut);
        true
    }

    pub(crate) fn answer_datagram(&mut self, server: ServerId, peer: Peer, payload: Bytes) {
        self.carry_datagram(peer, server, Side::Server, payload, None);
    }

    fn carry_datagram(
        &mut self,
        peer: Peer,
        server: ServerId,
        from: Side,
        payload: Bytes,
        cut: Option<Cut>,
    ) {
        let size = payload.len() + UDP_HEADERS;
        let too_large = size > self.servers[&server].path.mtu;
        let cut = cut.or_else(|| too_large.then_some(Cut::TooLarge));
        let fate = self.carry(server, from, size, cut);
        self.record_datagram(peer, from, &payload, fate);
        if let Fate::Arrives(at) = fate {
            self.schedule(nanos(at), Event::Datagram(peer, server, from, payload));
        }
    }

    fn record_datagram(&mut self, peer: Peer, from: Side, payload: &[u8], fate: Fate) {
        self.record(What::Datagram {
            socket: peer.socket,
            from,
            bytes: payload.len(),
            content: checksum(payload),
            fate,
        });
    }

    fn judge_datagram(&self, peer: Peer, server: ServerId, bytes: usize) -> Option<Cut> {
        let path = &self.servers[&server].path;
        if self.offline {
            Some(Cut::Offline)
        } else if peer.address != self.address {
            Some(Cut::OldAddress)
        } else if path.censor.address_silent {
            Some(Cut::AddressSilent)
        } else if path.censor.udp_silent {
            Some(Cut::UdpSilent)
        } else if bytes + UDP_HEADERS > path.mtu {
            Some(Cut::TooLarge)
        } else {
            None
        }
    }

    fn arrive_datagram(&mut self, peer: Peer, server: ServerId, from: Side, payload: Bytes) {
        if from == Side::Client {
            if self.servers[&server].path.port_closed {
                self.record_datagram(peer, from, &payload, Fate::Cut(Cut::PortClosed));
                return;
            }
            self.server(server).inbox.push_back((peer, payload));
            self.touched_servers.insert(server);
            return;
        }
        // The socket was closed meanwhile.
        let Some(socket) = self.sockets.get(&peer.socket) else {
            return;
        };
        let (port, last) = (socket.port, socket.last_packet);
        let limit = self.servers[&server].path.censor.nat_idle;
        let idle = last.map_or(0, |last| self.now - last);
        let forgotten = port != peer.port || limit.is_some_and(|limit| idle >= nanos(limit));
        let cut = self
            .judge_datagram(peer, server, payload.len())
            .or_else(|| forgotten.then_some(Cut::NatForgot));
        if let Some(cut) = cut {
            self.record_datagram(peer, from, &payload, Fate::Cut(cut));
            return;
        }
        let now = self.now;
        if let Some(socket) = self.sockets.get_mut(&peer.socket) {
            socket.last_packet = Some(now);
            socket.inbox.push_back(payload);
        }
        self.client_touched = true;
    }

    /// `None`: nothing waits.
    pub(crate) fn receive_datagram(&mut self, id: SocketId) -> Option<Bytes> {
        self.sockets.get_mut(&id)?.inbox.pop_front()
    }

    pub(crate) fn has_socket(&self, id: SocketId) -> bool {
        self.sockets.contains_key(&id)
    }

    pub(crate) fn server_inbox(&mut self, id: ServerId) -> VecDeque<(Peer, Bytes)> {
        std::mem::take(&mut self.server(id).inbox)
    }

    // Time.

    /// When the next packet arrives or a timer fires.
    #[must_use]
    pub fn next_at(&self) -> Option<Instant> {
        let ((at, _), _) = self.events.first_key_value()?;
        Some(self.base + Duration::from_nanos(*at))
    }

    /// Everything up to and including `to` happens.
    pub(crate) fn advance_to(&mut self, to: Instant) {
        let to = nanos(to.saturating_duration_since(self.base));
        while let Some(entry) = self.events.first_entry() {
            let (at, _) = *entry.key();
            if at > to {
                break;
            }
            let event = entry.remove();
            self.now = at;
            match event {
                Event::Segment(id, from, segment) => self.arrive_segment(id, from, segment),
                Event::Datagram(peer, server, from, payload) => {
                    self.arrive_datagram(peer, server, from, payload);
                }
                Event::Timer(id, side) => self.on_timer(id, side, at),
            }
        }
        self.now = self.now.max(to);
    }

    fn on_timer(&mut self, id: ConnectionId, side: Side, at: u64) {
        let Some(connection) = self.connections.get_mut(&id) else {
            return;
        };
        // An earlier one was scheduled since and did the work.
        if connection.timers[side as usize] != Some(at) {
            return;
        }
        connection.timers[side as usize] = None;
        let mut failed = false;
        if let Some(end) = connection.end(side) {
            end.on_time(at);
            failed = matches!(end.state, TcpState::Failed(_));
        }
        self.flush(id, side);
        if failed {
            self.touch(id, side);
        }
    }
}

impl Server {
    /// Whether this handshake brought a new ban.
    fn count_handshake(&mut self, now: u64, limit: HandshakeLimit) -> bool {
        self.begun.push_back(now);
        if now < self.banned_until {
            return false;
        }
        let too_many = limit
            .unfinished
            .is_some_and(|allowed| self.shaking.len() > allowed);
        let too_fast = limit.burst.is_some_and(|burst| {
            while self
                .begun
                .front()
                .is_some_and(|at| now - at > nanos(burst.window))
            {
                self.begun.pop_front();
            }
            let gaps = self.begun.iter().zip(self.begun.iter().skip(1));
            // The first of a hurried series counts too.
            let (hurried, _) = gaps.fold((0, false), |(count, running), (before, after)| {
                if after - before < nanos(burst.gap) {
                    (count + if running { 1 } else { 2 }, true)
                } else {
                    (count, false)
                }
            });
            hurried > burst.count
        });
        if too_many || too_fast {
            self.banned_until = now + nanos(limit.ban);
            self.begun.clear();
        }
        too_many || too_fast
    }
}
