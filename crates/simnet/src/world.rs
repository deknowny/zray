//! Runs a client and servers over a [`Net`].

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zray_machine::{DialError, Duplex, Env, Pipe, Reason, SeededRandom, Stage};

use crate::net::{ConnectionId, Net, Peer, ServerId, Side, SocketId, random_for};
use crate::path::Path;
use crate::tcp::{Tcp, TcpState};

/// The wall clock at the start of every run.
const UNIX_START: Duration = Duration::from_secs(1_800_000_000);

/// More rounds than this at one moment: somebody asks to be woken in the past.
const SPIN: usize = 100_000;

/// The application on the phone with everything it is made of.
pub trait Client {
    /// Does whatever is possible now. Called at the start, when a packet for the phone arrived
    /// and at [`Client::wake_at`]; never while the phone sleeps.
    fn advance(&mut self, host: &mut Host<'_>);

    fn wake_at(&self) -> Option<Instant> {
        None
    }
}

/// A server's side of one TCP connection. `wire.up` comes from the client, `wire.down` goes to
/// it. An error resets the connection.
pub trait Service {
    fn advance(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError>;

    fn wake_at(&self) -> Option<Instant> {
        None
    }
}

/// A server's UDP port.
pub trait PacketService {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        inbox: &mut VecDeque<(Peer, Bytes)>,
        outbox: &mut Vec<(Peer, Bytes)>,
    );

    fn wake_at(&self) -> Option<Instant> {
        None
    }
}

/// What the client may do to the world.
#[derive(Debug)]
pub struct Host<'a> {
    net: &'a mut Net,
    random: &'a mut SeededRandom,
    connections: &'a mut u64,
}

impl Host<'_> {
    #[must_use]
    pub fn now(&self) -> Instant {
        self.net.now()
    }

    /// Since the start of the run.
    #[must_use]
    pub const fn elapsed(&self) -> Duration {
        self.net.elapsed()
    }

    pub fn env(&mut self) -> Env<'_> {
        Env {
            now: self.net.now(),
            unix_time: UNIX_START + self.net.elapsed(),
            random: self.random,
        }
    }

    /// Writes a line into the trace.
    pub fn note(&mut self, text: impl Into<String>) {
        self.net.note(text);
    }

    pub fn connect(&mut self, server: ServerId) -> ConnectionId {
        *self.connections += 1;
        self.net.connect(server)
    }

    /// Moves bytes and ends between a connection and the pipes above it.
    ///
    /// # Errors
    ///
    /// The connection failed; it is gone.
    pub fn pump(&mut self, id: ConnectionId, wire: &mut Duplex) -> Result<TcpState, DialError> {
        pump(self.net, id, Side::Client, &mut wire.up, &mut wire.down)
    }

    /// Closes the socket: the server sees the end of the stream.
    pub fn close(&mut self, id: ConnectionId) {
        self.net.with(id, Side::Client, Tcp::abandon);
    }

    /// A UDP socket for one server.
    pub fn open_socket(&mut self, server: ServerId) -> SocketId {
        self.net.open_socket(server)
    }

    pub fn close_socket(&mut self, id: SocketId) {
        self.net.close_socket(id);
    }

    /// `false` once the phone's system took the socket away.
    pub fn send(&mut self, id: SocketId, datagram: Bytes) -> bool {
        self.net.send_datagram(id, datagram)
    }

    pub fn receive(&mut self, id: SocketId) -> Option<Bytes> {
        self.net.receive_datagram(id)
    }

    #[must_use]
    pub fn has_socket(&self, id: SocketId) -> bool {
        self.net.has_socket(id)
    }
}

fn pump(
    net: &mut Net,
    id: ConnectionId,
    side: Side,
    out: &mut Pipe,
    into: &mut Pipe,
) -> Result<TcpState, DialError> {
    let state = net.with(id, side, |end| {
        while let Some(chunk) = out.pop_up_to(end.room()) {
            end.write(&chunk);
        }
        if out.is_finished() {
            end.finish();
        }
        while into.room() > 0 {
            let Some(data) = end.read() else {
                break;
            };
            into.push_slice(&data);
        }
        if end.is_ended() {
            into.finish();
        }
        end.state
    });
    match state {
        Some(TcpState::Failed(reason)) => Err(DialError::new(Stage::Connect, reason, "")),
        Some(state) => Ok(state),
        None => Err(DialError::new(
            Stage::Connect,
            Reason::Closed,
            "no such connection",
        )),
    }
}

/// What a run cost the phone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Moments at which the client had to run.
    pub wakeups: u64,
    /// TCP connections begun.
    pub connections: u64,
    pub packets_up: u64,
    /// With IP and TCP or UDP headers, lost packets included.
    pub bytes_up: u64,
    pub packets_down: u64,
    pub bytes_down: u64,
}

type NewService = Box<dyn FnMut() -> Box<dyn Service>>;

struct Session {
    service: Box<dyn Service>,
    wire: Duplex,
}

/// The phone, its application, the servers and the network between them.
pub struct World<C> {
    pub client: C,
    net: Net,
    client_random: SeededRandom,
    server_random: SeededRandom,
    listeners: BTreeMap<ServerId, NewService>,
    sessions: BTreeMap<ConnectionId, Session>,
    packet_services: BTreeMap<ServerId, Box<dyn PacketService>>,
    asleep: bool,
    connections: u64,
    wakeups: u64,
    last_wakeup: Option<Instant>,
}

impl<C: Client> World<C> {
    /// The client gets its first `advance` when the world first runs. Chance on the paths, in
    /// the client and in the servers comes from separate streams of `seed`: another client
    /// meets the same losses.
    #[must_use]
    pub fn new(seed: u64, client: C) -> Self {
        let mut net = Net::new(seed);
        net.client_touched = true;
        Self {
            client,
            net,
            client_random: random_for(seed, u64::MAX - 1),
            server_random: random_for(seed, u64::MAX - 2),
            listeners: BTreeMap::new(),
            sessions: BTreeMap::new(),
            packet_services: BTreeMap::new(),
            asleep: false,
            connections: 0,
            wakeups: 0,
            last_wakeup: None,
        }
    }

    /// Adds a server; servers are numbered from zero in the order they are added.
    pub fn add_server(&mut self, path: Path) -> ServerId {
        self.net.add_server(path)
    }

    /// Who answers the server's TCP port. Without one, connections open and nobody speaks.
    pub fn listen(
        &mut self,
        server: ServerId,
        service: impl FnMut() -> Box<dyn Service> + 'static,
    ) {
        self.listeners.insert(server, Box::new(service));
    }

    /// Who answers the server's UDP port.
    pub fn listen_packets(&mut self, server: ServerId, service: impl PacketService + 'static) {
        self.packet_services.insert(server, Box::new(service));
    }

    /// The network, to change its paths and to read its trace.
    pub const fn net(&mut self) -> &mut Net {
        &mut self.net
    }

    #[must_use]
    pub const fn usage(&self) -> Usage {
        Usage {
            wakeups: self.wakeups,
            connections: self.connections,
            packets_up: self.net.up.packets,
            bytes_up: self.net.up.bytes,
            packets_down: self.net.down.packets,
            bytes_down: self.net.down.bytes,
        }
    }

    /// The system stops the application: it does not run until [`World::wake`]. Its sockets
    /// go on acknowledging until their buffers are full.
    pub fn sleep(&mut self) {
        self.asleep = true;
        self.net.note("asleep");
    }

    pub fn wake(&mut self) {
        self.asleep = false;
        self.net.client_touched = true;
        self.net.note("awake");
    }

    /// Lets the client run although nothing arrived: a test gave it something to do.
    pub const fn nudge(&mut self) {
        self.net.client_touched = true;
    }

    /// Runs until `until` since the start.
    ///
    /// # Panics
    ///
    /// If a machine keeps asking to be woken in the past.
    pub fn run(&mut self, until: Duration) {
        let end = self.net.now() + until.saturating_sub(self.net.elapsed());
        loop {
            self.settle();
            let client = (!self.asleep).then(|| self.client.wake_at()).flatten();
            let sessions = self
                .sessions
                .values()
                .filter_map(|session| session.service.wake_at());
            let packets = self
                .packet_services
                .values()
                .filter_map(|service| service.wake_at());
            let next = sessions
                .chain(packets)
                .chain(client)
                .chain(self.net.next_at())
                .min()
                .filter(|next| *next <= end);
            let Some(next) = next else {
                break;
            };
            self.net.advance_to(next);
        }
        self.net.advance_to(end);
    }

    /// Everybody does what can be done at this moment.
    fn settle(&mut self) {
        let mut rounds = 0;
        while self.advance_client() | self.advance_sessions() | self.advance_packets() {
            rounds += 1;
            assert!(rounds < SPIN, "a machine asks to be woken in the past");
        }
    }

    fn is_due(&self, wake_at: Option<Instant>) -> bool {
        wake_at.is_some_and(|at| at <= self.net.now())
    }

    fn advance_client(&mut self) -> bool {
        if self.asleep || !(self.net.client_touched || self.is_due(self.client.wake_at())) {
            return false;
        }
        self.net.client_touched = false;
        let now = self.net.now();
        if self.last_wakeup != Some(now) {
            self.last_wakeup = Some(now);
            self.wakeups += 1;
        }
        self.client.advance(&mut Host {
            net: &mut self.net,
            random: &mut self.client_random,
            connections: &mut self.connections,
        });
        true
    }

    fn advance_sessions(&mut self) -> bool {
        let mut touched = std::mem::take(&mut self.net.touched);
        for (id, session) in &self.sessions {
            if self.is_due(session.service.wake_at()) {
                touched.insert(*id);
            }
        }
        for id in &touched {
            if !self.sessions.contains_key(id) {
                let server = self.net.server_of(*id);
                let Some(new) = server.and_then(|server| self.listeners.get_mut(&server)) else {
                    continue;
                };
                let service = new();
                self.sessions.insert(
                    *id,
                    Session {
                        service,
                        wire: Duplex::default(),
                    },
                );
            }
            if self.advance_session(*id).is_err() {
                self.sessions.remove(id);
                self.net.with(*id, Side::Server, Tcp::reset);
            }
        }
        !touched.is_empty()
    }

    fn advance_session(&mut self, id: ConnectionId) -> Result<(), DialError> {
        let Some(session) = self.sessions.get_mut(&id) else {
            return Ok(());
        };
        let Session { service, wire } = session;
        loop {
            let before = wire.version();
            pump(
                &mut self.net,
                id,
                Side::Server,
                &mut wire.down,
                &mut wire.up,
            )?;
            service.advance(
                &mut Env {
                    now: self.net.now(),
                    unix_time: UNIX_START + self.net.elapsed(),
                    random: &mut self.server_random,
                },
                wire,
            )?;
            pump(
                &mut self.net,
                id,
                Side::Server,
                &mut wire.down,
                &mut wire.up,
            )?;
            if wire.version() == before {
                return Ok(());
            }
        }
    }

    fn advance_packets(&mut self) -> bool {
        let mut touched = std::mem::take(&mut self.net.touched_servers);
        for (id, service) in &self.packet_services {
            if self.is_due(service.wake_at()) {
                touched.insert(*id);
            }
        }
        for id in &touched {
            let mut inbox = self.net.server_inbox(*id);
            let Some(service) = self.packet_services.get_mut(id) else {
                continue;
            };
            let mut outbox = Vec::new();
            service.advance(
                &mut Env {
                    now: self.net.now(),
                    unix_time: UNIX_START + self.net.elapsed(),
                    random: &mut self.server_random,
                },
                &mut inbox,
                &mut outbox,
            );
            for (peer, payload) in outbox {
                self.net.answer_datagram(*id, peer, payload);
            }
        }
        !touched.is_empty()
    }
}
