//! The HTTP/2 transports without sockets: over bad networks that repeat from a seed, and
//! against a server that sends nonsense.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use zray_machine::{
    DialError, Duplex, Env, Layer, LinkId, LinkState, Links, Multiplexer, Reason, SeededRandom,
    Stage, StreamId, StreamState, Streams,
};
use zray_simnet::hostile::{End, play};
use zray_simnet::{Censor, Client, ConnectionId, Host, Path, ServerId, Service, TcpState, World};

use super::super::{Plan, plan};
use super::hpack::{Decoder, Encoder};
use crate::client::ServerSettings;
use crate::link::Link;

const MODES: [&str; 5] = [
    "type=xhttp&path=/p&mode=stream-one",
    "type=xhttp&path=/p&mode=stream-up",
    "type=xhttp&path=/p&mode=packet-up",
    "type=http&path=/p",
    "type=grpc&serviceName=p",
];

fn machine(transport: &str) -> Box<dyn Multiplexer> {
    let link = format!(
        "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@192.0.2.1:443\
         ?encryption=none&security=tls&sni=front.test&{transport}#x"
    );
    let ServerSettings::Stream(server) = Link::parse(&link).unwrap().settings else {
        panic!("not a stream server");
    };
    match plan(&server).unwrap() {
        Plan::Multiplexer { machine, .. } => machine,
        _ => panic!("{transport} does not share connections"),
    }
}

fn frame(out: &mut BytesMut, kind: u8, flags: u8, id: u32, payload: &[u8]) {
    out.put_uint(payload.len() as u64, 3);
    out.put_u8(kind);
    out.put_u8(flags);
    out.put_u32(id);
    out.put_slice(payload);
}

/// An HTTP/2 server that sends every upload back as its session's download. It knows only what
/// our client uses, and its connections do not know each other's sessions.
struct Echo {
    greeted: bool,
    decoder: Decoder,
    encoder: Encoder,
    /// Where a request's body goes: the stream of the download.
    uploads: BTreeMap<u32, u32>,
    /// Streams of downloads by session.
    sessions: BTreeMap<String, u32>,
    out: BytesMut,
    /// Says nothing to the first upload until this much of it came.
    holds: usize,
    held: Vec<(u32, Vec<u8>)>,
    /// Not for merging: what comes now is answered then.
    answers_at: Option<Instant>,
    later: Vec<(Instant, u32, Vec<u8>)>,
}

impl Echo {
    fn new() -> Self {
        Self {
            holds: 0,
            held: Vec::new(),
            answers_at: None,
            later: Vec::new(),
            greeted: false,
            decoder: Decoder::new(4096),
            encoder: Encoder::new(),
            uploads: BTreeMap::new(),
            sessions: BTreeMap::new(),
            out: BytesMut::new(),
        }
    }

    fn answer(&mut self, id: u32, is_last: bool) {
        let block = self.encoder.encode(&[
            (":status".to_owned(), "200".to_owned()),
            ("x-padding".to_owned(), "X".repeat(300)),
        ]);
        frame(&mut self.out, 1, 4 | u8::from(is_last), id, &block);
    }

    /// Sends upload data back and lets more come.
    fn echo(&mut self, id: u32, payload: &[u8]) {
        let to = self.uploads[&id];
        match self.answers_at {
            Some(at) => self.later.push((at, to, payload.to_vec())),
            None => frame(&mut self.out, 0, 0, to, payload),
        }
        let more = (payload.len() as u32).to_be_bytes();
        frame(&mut self.out, 8, 0, 0, &more);
        frame(&mut self.out, 8, 0, id, &more);
    }

    fn request(&mut self, id: u32, block: &[u8]) {
        let fields = self.decoder.decode(block).unwrap();
        let value = |name| super::connection::value(&fields, name).unwrap();
        let path = value(":path");
        let session = path
            .strip_prefix("/p/")
            .map(|rest| rest.split('/').next().unwrap_or_default().to_owned())
            .filter(|session| session.len() == 36);
        let Some(session) = session else {
            self.uploads.insert(id, id);
            return self.answer(id, false);
        };
        if value(":method") == "GET" {
            self.sessions.insert(session, id);
            self.answer(id, false);
        } else {
            self.uploads.insert(id, self.sessions[&session]);
        }
    }
}

impl Service for Echo {
    fn advance(&mut self, _env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        if !self.greeted {
            let Some(preface) = wire.up.take(24) else {
                return Ok(());
            };
            assert!(preface.starts_with(b"PRI * HTTP/2.0"));
            self.greeted = true;
            frame(&mut self.out, 4, 0, 0, &[]);
        }
        while let Some(head) = wire.up.peek(9) {
            let length = usize::from(head[1]) << 8 | usize::from(head[2]);
            let (kind, flags) = (head[3], head[4]);
            let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
            let Some(whole) = wire.up.take(9 + length) else {
                break;
            };
            let payload = &whole[9..];
            match kind {
                0 => {
                    let to = self.uploads[&id];
                    let is_last = flags & 1 != 0;
                    if to == 1 && self.holds > 0 {
                        self.holds = self.holds.saturating_sub(length);
                        self.held.push((id, payload.to_vec()));
                        if self.holds == 0 {
                            for (id, payload) in std::mem::take(&mut self.held) {
                                self.echo(id, &payload);
                            }
                        }
                    } else if !payload.is_empty() {
                        self.echo(id, payload);
                    }
                    if is_last && to == id {
                        frame(&mut self.out, 0, 1, to, &[]);
                    } else if is_last {
                        self.answer(id, true);
                    }
                }
                1 => {
                    assert!(flags & 4 != 0);
                    self.request(id, &payload[5..]);
                }
                4 if flags & 1 == 0 => frame(&mut self.out, 4, 1, 0, &[]),
                6 if flags & 1 == 0 => frame(&mut self.out, 6, 1, 0, payload),
                _ => {}
            }
        }
        while !self.out.is_empty() && wire.down.room() > 0 {
            let size = self.out.len().min(wire.down.room());
            wire.down.push(self.out.split_to(size));
        }
        Ok(())
    }
}

/// An application that sends `size` bytes at `at` and waits for them to come back.
struct Task {
    at: Duration,
    size: usize,
    stream: Option<StreamId>,
    sent: usize,
    received: usize,
    done: Option<Duration>,
}

/// The driver with its applications, for the simulated network.
struct Phone {
    machine: Box<dyn Multiplexer>,
    streams: Streams,
    links: Links,
    connections: BTreeMap<LinkId, ConnectionId>,
    tasks: Vec<Task>,
    /// Connections somebody pays for.
    allowed: usize,
    /// At this time the connections there are fall silent; new ones work.
    silence_at: Duration,
    silent: Vec<ConnectionId>,
    /// Tell the machine about the silence.
    is_told: bool,
    start: Option<Instant>,
    /// The most connections at a time.
    peak: usize,
    /// Nothing passes on any connection from the first moment to the second of each.
    pauses: Vec<(Duration, Duration)>,
    elapsed: Duration,
    /// When requests failed.
    ends: Vec<(usize, Duration)>,
    /// How long an application waits for the first byte.
    waits: Option<Duration>,
    /// When connections were begun and when they opened.
    dials: Vec<Duration>,
    opens: Vec<Duration>,
    /// Connections that still open: when each is given up, as the real driver does.
    opening: BTreeMap<LinkId, Instant>,
    /// Whether they are given up at all.
    gives_up: bool,
    /// A lost task is noted here, and the others go on. `None`: it is a failure of the test.
    lost: Option<Vec<usize>>,
}

impl Phone {
    fn new(transport: &str, tasks: &[(u64, usize)]) -> Self {
        Self {
            machine: machine(transport),
            streams: Streams::default(),
            links: Links::default(),
            connections: BTreeMap::new(),
            tasks: tasks
                .iter()
                .map(|(at, size)| Task {
                    at: Duration::from_millis(*at),
                    size: *size,
                    stream: None,
                    sent: 0,
                    received: 0,
                    done: None,
                })
                .collect(),
            allowed: usize::MAX,
            silence_at: Duration::MAX,
            silent: Vec::new(),
            is_told: false,
            start: None,
            peak: 0,
            pauses: Vec::new(),
            elapsed: Duration::ZERO,
            ends: Vec::new(),
            waits: None,
            dials: Vec::new(),
            opens: Vec::new(),
            opening: BTreeMap::new(),
            gives_up: false,
            lost: None,
        }
    }

    /// Changes when the machine moves data of an application or drops a stream.
    fn versions(&mut self) -> Vec<u64> {
        let streams = self.streams.iter_mut();
        // An application is told about a failure as well.
        streams
            .map(|(_, entry)| {
                entry.pipes.version() * 2 + u64::from(matches!(entry.state, StreamState::Failed(_)))
            })
            .collect()
    }

    fn gives_up_at(&self, start: Instant) -> Option<Instant> {
        let waits = self.waits?;
        let waiting = self.tasks.iter().filter(|one| one.received == 0);
        let ends = waiting.map(|one| one.at + waits);
        ends.filter(|at| *at > self.elapsed)
            .min()
            .map(|at| start + at)
    }

    fn pause_ends(&self, start: Instant) -> Option<Instant> {
        let ends = self.pauses.iter().map(|(_, to)| *to);
        ends.filter(|to| *to > self.elapsed)
            .min()
            .map(|to| start + to)
    }

    /// Applications read and write what they can.
    fn work(&mut self, now: Duration) {
        for (number, task) in self.tasks.iter_mut().enumerate() {
            if now < task.at || task.done.is_some() {
                continue;
            }
            if self
                .lost
                .as_ref()
                .is_some_and(|lost| lost.contains(&number))
            {
                continue;
            }
            let id = *task.stream.get_or_insert_with(|| self.streams.add());
            let entry = self.streams.get_mut(id).unwrap();
            if let StreamState::Failed(error) = &entry.state {
                if let Some(lost) = &mut self.lost {
                    lost.push(number);
                    self.ends.push((number, now));
                    entry.abandoned = true;
                    continue;
                }
                panic!("task {number} at {now:?}: {error}");
            }
            if task.received == 0
                && self.waits.is_some_and(|waits| now >= task.at + waits)
                && let Some(lost) = &mut self.lost
            {
                lost.push(number);
                entry.abandoned = true;
                continue;
            }
            let byte = |place: usize| (place * 7 + number) as u8;
            while entry.pipes.up.room() > 0 && task.sent < task.size {
                let size = (task.size - task.sent).min(5_000);
                let part: BytesMut = (task.sent..task.sent + size).map(byte).collect();
                entry.pipes.up.push(part);
                task.sent += size;
            }
            while let Some(part) = entry.pipes.down.pop() {
                for got in part {
                    assert_eq!(got, byte(task.received), "task {number}");
                    task.received += 1;
                }
            }
            if task.received == task.size {
                task.done = Some(now);
                entry.abandoned = true;
            }
        }
    }
}

impl Client for Phone {
    fn advance(&mut self, host: &mut Host<'_>) {
        self.start.get_or_insert(host.now());
        self.elapsed = host.elapsed();
        if host.elapsed() >= self.silence_at {
            self.silence_at = Duration::MAX;
            self.silent.extend(self.connections.values());
            if self.is_told {
                self.machine.network_changed(host.now());
            }
        }
        loop {
            self.work(host.elapsed());
            let before = self.versions();
            self.machine
                .advance(&mut host.env(), &mut self.streams, &mut self.links);
            // The applications have something to read or room to write.
            let mut moved = self.versions() != before;
            let links = &mut self.links;
            self.connections.retain(|id, connection| {
                let is_needed = links.get_mut(*id).is_some();
                if !is_needed {
                    host.close(*connection);
                }
                is_needed
            });
            for (id, entry) in links.iter_mut() {
                if matches!(entry.state, LinkState::Failed(_)) {
                    continue;
                }
                if !self.connections.contains_key(&id) {
                    if self.allowed == 0 {
                        let error = DialError::new(Stage::Connect, Reason::BudgetSpent, "");
                        entry.state = LinkState::Failed(error);
                        moved = true;
                        continue;
                    }
                    self.allowed -= 1;
                    self.dials.push(host.elapsed());
                }
                let connection = *self
                    .connections
                    .entry(id)
                    .or_insert_with(|| host.connect(ServerId(0)));
                self.peak = self.peak.max(self.connections.len());
                if self.gives_up && entry.state == LinkState::Connecting {
                    let begun = host.now();
                    let end = *self
                        .opening
                        .entry(id)
                        .or_insert(begun + Duration::from_secs(8));
                    if host.now() >= end {
                        self.opening.remove(&id);
                        let error = DialError::new(Stage::Connect, Reason::Timeout, "");
                        entry.state = LinkState::Failed(error);
                        moved = true;
                        continue;
                    }
                } else {
                    self.opening.remove(&id);
                }
                let elapsed = host.elapsed();
                if self
                    .pauses
                    .iter()
                    .any(|(from, to)| *from <= elapsed && elapsed < *to)
                {
                    continue;
                }
                if self.silent.contains(&connection) {
                    continue;
                }
                let before = entry.pipes.version();
                match host.pump(connection, &mut entry.pipes) {
                    Ok(TcpState::Open) if entry.state == LinkState::Connecting => {
                        self.opens.push(host.elapsed());
                        entry.state = LinkState::Open {
                            alpn: Some("h2".to_owned()),
                        };
                        moved = true;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        entry.state = LinkState::Failed(error);
                        moved = true;
                    }
                }
                moved |= entry.pipes.version() != before;
            }
            if !moved {
                break;
            }
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        let start = self.start?;
        let tasks = self.tasks.iter().filter(|task| task.stream.is_none());
        let next = tasks.map(|task| start + task.at);
        let silence = start.checked_add(self.silence_at);
        let opening = self
            .opening
            .iter()
            .filter(|(id, _)| self.connections.contains_key(*id));
        let opening = opening.map(|(_, end)| *end).min();
        next.chain(self.machine.wake_at())
            .chain(silence)
            .chain(self.pause_ends(start))
            .chain(self.gives_up_at(start))
            .chain(opening)
            .min()
    }
}

fn world(seed: u64, transport: &str, path: Path, tasks: &[(u64, usize)]) -> World<Phone> {
    let mut world = World::new(seed, Phone::new(transport, tasks));
    let id = world.add_server(path);
    world.listen(id, || Box::new(Echo::new()));
    world
}

#[test]
fn bad_networks_lose_nothing_and_repeat() {
    let path = Path {
        loss: 30,
        loss_run: 300,
        reorder: 20,
        jitter: Duration::from_millis(30),
        rate: Some(400_000),
        ..Path::default()
    };
    for transport in MODES {
        for seed in 0..8 {
            let run = || {
                let tasks = [(0, 150_000), (10, 1), (500, 60_000), (2_000, 300)];
                let mut world = world(seed, transport, path.clone(), &tasks);
                world.run(Duration::from_secs(120));
                for (number, task) in world.client.tasks.iter().enumerate() {
                    let received = task.received;
                    assert!(
                        task.done.is_some(),
                        "{transport}, seed {seed}, task {number}: {received}"
                    );
                }
                // A stall may look like death.
                let connections = world.usage().connections;
                assert!(connections <= 3, "{transport}, seed {seed}: {connections}");
                world.net().trace().digest()
            };
            assert_eq!(run(), run(), "{transport}, seed {seed}");
        }
    }
}

/// While the application was asleep the carrier forgot the connection. The next request must
/// not wait for TCP to notice.
#[test]
fn a_connection_dead_after_sleep_is_replaced_soon() {
    for transport in MODES {
        let path = Path {
            censor: Censor {
                nat_idle: Some(Duration::from_secs(30)),
                ..Censor::default()
            },
            ..Path::default()
        };
        let mut world = world(1, transport, path, &[(0, 1_000), (100_000, 1_000)]);
        world.run(Duration::from_secs(110));
        let done = world.client.tasks[1].done.expect(transport);
        let took = done - Duration::from_secs(100);
        assert!(took < Duration::from_millis(1_500), "{transport}: {took:?}");
        assert_eq!(world.usage().connections, 2, "{transport}");
    }
}

/// Runs `tasks` while the connections of the first second die without a word, and says how
/// long the last one took and how many connections there were.
fn after_silence(transport: &str, is_told: bool, tasks: &[(u64, usize)]) -> (Duration, u64) {
    let mut world = world(1, transport, Path::default(), tasks);
    world.client.silence_at = Duration::from_secs(1);
    world.client.is_told = is_told;
    world.run(Duration::from_secs(10));
    let last = world.client.tasks.last().unwrap();
    let done = last.done.expect(transport);
    (done - last.at, world.usage().connections)
}

#[test]
fn the_first_request_after_silence_gets_through() {
    for transport in MODES {
        let (took, connections) = after_silence(transport, false, &[(0, 1_000), (3_000, 1_000)]);
        assert!(took < Duration::from_millis(500), "{transport}: {took:?}");
        assert_eq!(connections, 2, "{transport}");
    }
}

/// The request right after the silence is lost: nobody could know. The next one must not be.
#[test]
fn a_request_without_answer_warns_the_next() {
    for transport in MODES {
        let tasks = [(0, 1_000), (500, 1_000), (1_010, 1_000), (4_000, 1_000)];
        let (took, connections) = after_silence(transport, false, &tasks);
        assert!(took < Duration::from_millis(500), "{transport}: {took:?}");
        assert_eq!(connections, 2, "{transport}");
    }
}

/// The connection opened instead of the silent one died too. It had more patience, but not
/// without end.
#[test]
fn a_replacement_that_dies_is_replaced() {
    for transport in MODES {
        let tasks = [(0, 1_000), (3_000, 1_000), (8_000, 1_000)];
        let mut world = world(1, transport, Path::default(), &tasks);
        world.client.silence_at = Duration::from_secs(1);
        world.run(Duration::from_secs(4));
        world.client.silence_at = Duration::from_secs(5);
        world.run(Duration::from_secs(14));
        let last = &world.client.tasks[2];
        let took = last.done.expect(transport) - last.at;
        // 4.5 s of patience, a connection and the answer.
        assert!(took < Duration::from_secs(5), "{transport}: {took:?}");
        assert_eq!(world.usage().connections, 3, "{transport}");
    }
}

#[test]
fn a_change_of_network_costs_the_next_request_nothing() {
    for transport in MODES {
        let tasks = [(0, 1_000), (500, 1_000), (1_010, 1_000)];
        let (took, connections) = after_silence(transport, true, &tasks);
        assert!(took < Duration::from_millis(500), "{transport}: {took:?}");
        assert_eq!(connections, 2, "{transport}");
    }
}

#[test]
fn a_slow_server_is_not_a_dead_one() {
    let path = Path {
        delay: Duration::from_millis(400),
        ..Path::default()
    };
    for transport in MODES {
        let tasks = [(0, 1_000), (4_000, 1_000), (9_000, 1_000), (9_100, 1_000)];
        let mut world = world(1, transport, path.clone(), &tasks);
        world.run(Duration::from_secs(30));
        let all = world.client.tasks.iter().all(|task| task.done.is_some());
        assert!(all, "{transport}");
        assert_eq!(world.usage().connections, 1, "{transport}");
    }
}

/// Five seconds of upload stand before every question, and the server is silent until it has
/// them all. Requests meanwhile may get one more connection, not one each.
#[test]
fn a_full_queue_does_not_open_connections_without_end() {
    const SIZE: usize = 60_000;
    let path = Path {
        rate: Some(12_000),
        ..Path::default()
    };
    let mut tasks = vec![(0, SIZE)];
    tasks.extend((0..6).map(|number| (1_000 + number * 700, 500)));
    for transport in MODES {
        let mut world = World::new(1, Phone::new(transport, &tasks));
        let id = world.add_server(path.clone());
        let is_first = std::cell::Cell::new(true);
        world.listen(id, move || {
            let mut echo = Echo::new();
            echo.holds = if is_first.replace(false) { SIZE } else { 0 };
            Box::new(echo)
        });
        world.run(Duration::from_secs(60));
        let all = world.client.tasks.iter().all(|task| task.done.is_some());
        assert!(all, "{transport}");
        let connections = world.usage().connections;
        assert!(connections <= 2, "{transport}: {connections}");
    }
}

/// Connections open, and nobody ever speaks.
#[test]
fn silence_everywhere_does_not_open_connections_without_end() {
    let tasks: Vec<_> = (0..10).map(|number| (number * 1_200, 1_000)).collect();
    for transport in MODES {
        let mut world = World::new(1, Phone::new(transport, &tasks));
        world.add_server(Path::default());
        world.run(Duration::from_secs(14));
        assert_eq!(world.usage().connections, 3, "{transport}");
    }
}

/// The connection has carried its requests and nobody pays for another: the upload goes on.
#[test]
fn an_upload_outlives_its_connections_share() {
    let extra = "%7B%22scMaxEachPostBytes%22:5000,%22xmux%22:%7B%22hMaxRequestTimes%22:3%7D%7D";
    let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
    let mut world = world(1, &transport, Path::default(), &[(0, 100_000)]);
    world.client.allowed = 1;
    world.run(Duration::from_secs(60));
    assert!(world.client.tasks[0].done.is_some());
    assert_eq!(world.usage().connections, 1);
}

/// One stream of a multiplexer on one connection, as a [`Layer`].
struct Alone {
    machine: Box<dyn Multiplexer>,
    streams: Streams,
    links: Links,
    stream: StreamId,
}

impl Alone {
    fn new(transport: &str) -> Self {
        let mut streams = Streams::default();
        Self {
            machine: machine(transport),
            stream: streams.add(),
            streams,
            links: Links::default(),
        }
    }
}

impl Layer for Alone {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        let entry = self.streams.get_mut(self.stream).unwrap();
        std::mem::swap(&mut entry.pipes, app);
        if self.links.is_empty() {
            // The request goes out before anything comes: a server does not answer sooner.
            self.machine
                .advance(env, &mut self.streams, &mut self.links);
            let link = self.links.get_mut(LinkId(0)).unwrap();
            link.state = LinkState::Open { alpn: None };
            self.machine
                .advance(env, &mut self.streams, &mut self.links);
            let link = self.links.get_mut(LinkId(0)).unwrap();
            while let Some(part) = link.pipes.up.pop() {
                wire.up.push(part);
            }
        }
        // Another connection, after a goodbye on the first, never opens.
        if let Some(link) = self.links.get_mut(LinkId(0)) {
            std::mem::swap(&mut link.pipes, wire);
        }
        self.machine
            .advance(env, &mut self.streams, &mut self.links);
        if let Some(link) = self.links.get_mut(LinkId(0)) {
            std::mem::swap(&mut link.pipes, wire);
        }
        let entry = self.streams.get_mut(self.stream).unwrap();
        std::mem::swap(&mut entry.pipes, app);
        match &entry.state {
            StreamState::Failed(error) => Err(error.clone()),
            _ => Ok(()),
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        self.machine.wake_at()
    }
}

/// A whole answer to the first request: settings, headers, a ping, data and the end.
fn whole_answer(data: &[u8]) -> Vec<u8> {
    let mut out = BytesMut::new();
    let mut encoder = Encoder::new();
    let field = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    frame(&mut out, 4, 0, 0, &[0, 4, 0, 1, 0, 0, 0, 3, 0, 0, 0, 100]);
    let head = [field(":status", "200"), field("content-type", "text/plain")];
    frame(&mut out, 1, 4, 1, &encoder.encode(&head));
    frame(&mut out, 6, 0, 0, &[7; 8]);
    let (one, two) = data.split_at(data.len() / 2);
    frame(&mut out, 0, 0, 1, one);
    frame(&mut out, 8, 0, 0, &[0, 0, 4, 0]);
    frame(&mut out, 0, 0, 1, two);
    let end = [field("grpc-status", "0")];
    frame(&mut out, 1, 5, 1, &encoder.encode(&end));
    out.to_vec()
}

#[test]
fn whatever_the_server_sends_ends() {
    for transport in MODES {
        let data: &[u8] = if transport.contains("grpc") {
            b"\0\0\0\0\x0d\x0a\x0bhalf a word\0\0\0\0\0"
        } else {
            b"half a word"
        };
        let answer = whole_answer(data);
        let ended = play(0, &mut Alone::new(transport), b"question", &answer);
        assert_eq!(ended, End::Finished(11), "{transport}");
        for seed in 1..3_000 {
            play(seed, &mut Alone::new(transport), b"question", &answer);
        }
    }
}

/// A server that hangs up at once gets one connection from a request, not an endless row.
#[test]
fn a_goodbye_before_the_first_request_is_the_answer() {
    let mut goodbye = BytesMut::new();
    frame(&mut goodbye, 7, 0, 0, &[0; 8]);
    for transport in MODES {
        let mut machine = machine(transport);
        let (mut streams, mut links) = (Streams::default(), Links::default());
        let id = streams.add();
        let mut random = SeededRandom(1);
        let mut env = Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut random,
        };
        machine.advance(&mut env, &mut streams, &mut links);
        for (_, link) in links.iter_mut() {
            link.state = LinkState::Open { alpn: None };
            link.pipes.down.push(goodbye.clone());
        }
        machine.advance(&mut env, &mut streams, &mut links);
        let StreamState::Failed(error) = &streams.get_mut(id).unwrap().state else {
            panic!("{transport}: still trying");
        };
        assert_eq!(error.reason, Reason::Closed, "{transport}");
    }
}

#[test]
fn a_refusal_says_what_it_was() {
    let mut out = BytesMut::new();
    let status = [(":status".to_owned(), "404".to_owned())];
    frame(&mut out, 1, 5, 1, &Encoder::new().encode(&status));
    for transport in MODES {
        let End::Failed(error) = play(0, &mut Alone::new(transport), b"question", &out) else {
            panic!("{transport}: accepted");
        };
        assert_eq!(error.stage, Stage::Transport);
        assert_eq!(error.reason, Reason::HttpStatus(404), "{transport}");
    }
}

/// Some servers drop the rest of the answer at the end of a gRPC request.
#[test]
fn a_grpc_request_ends_after_a_quiet_answer() {
    let mut layer = Alone::new("type=grpc&serviceName=p");
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    let start = Instant::now();
    let mut ends = |millis, app: &mut Duplex, answer: &[u8]| {
        wire.down.push_slice(answer);
        let env = &mut Env {
            now: start + Duration::from_millis(millis),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        layer.advance(env, app, &mut wire).unwrap();
        let mut sent = BytesMut::new();
        while let Some(part) = wire.up.pop() {
            sent.extend_from_slice(&part);
        }
        let mut frames = sent
            .strip_prefix(&b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..])
            .unwrap_or(&sent);
        let mut is_ended = false;
        while let [_, high, low, kind, flags, _, _, _, _, rest @ ..] = frames {
            is_ended |= *kind == 0 && flags & 1 != 0;
            frames = &rest[usize::from(u16::from_be_bytes([*high, *low]))..];
        }
        (
            is_ended,
            layer
                .wake_at()
                .is_some_and(|at| at <= start + Duration::from_millis(millis + 2_000)),
        )
    };
    app.up.push_slice(b"question");
    app.up.finish();
    assert_eq!(ends(0, &mut app, b""), (false, true));
    let mut answer = BytesMut::new();
    let field = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    let head = Encoder::new().encode(&[field(":status", "200")]);
    frame(&mut answer, 4, 0, 0, &[]);
    frame(&mut answer, 1, 4, 1, &head);
    frame(&mut answer, 0, 0, 1, b"\0\0\0\0\x06\x0a\x04word");
    assert_eq!(ends(1_500, &mut app, &answer), (false, true));
    assert_eq!(app.down.pop().unwrap()[..], *b"word");
    // Taking it is a sign of life as well.
    assert_eq!(ends(1_600, &mut app, b""), (false, true));
    assert!(!ends(3_500, &mut app, b"").0);
    assert!(ends(3_600, &mut app, b"").0);
}

/// Not for merging: prints what happens in many networks, to compare versions.
fn print_table(
    name: &str,
    tasks: &[(u64, usize)],
    breaks: &[(Option<u64>, &str)],
    budgets: &[usize],
    length: u64,
    seeds: u64,
) {
    let clean = Path {
        delay: Duration::from_millis(30),
        ..Path::default()
    };
    let paths = [
        clean.clone(),
        Path {
            rate: Some(200_000),
            ..clean.clone()
        },
        Path {
            jitter: Duration::from_millis(60),
            loss: 20,
            ..clean.clone()
        },
        Path {
            loss: 50,
            loss_run: 400,
            reorder: 20,
            rate: Some(400_000),
            ..clean
        },
    ];
    let mut table = String::new();
    for (mode, transport) in MODES.into_iter().enumerate() {
        for (number, path) in paths.iter().enumerate() {
            for (silence, how) in breaks {
                for allowed in budgets {
                    for seed in 0..seeds {
                        let mut world = world(seed, transport, path.clone(), tasks);
                        world.client.gives_up = true;

                        world.client.allowed = *allowed;
                        world.client.lost = Some(Vec::new());
                        world.client.is_told = *how == "true";
                        if let Some(at) = silence {
                            let at = Duration::from_millis(*at);
                            world.client.waits = match *how {
                                "pause15" | "flap15" => Some(Duration::from_secs(15)),
                                "pause30" => Some(Duration::from_secs(30)),
                                _ => None,
                            };
                            if how.starts_with("pause") {
                                let from = Duration::from_millis(2_050);
                                world.client.pauses = vec![(from, from + at)];
                            } else if how.starts_with("flap") {
                                let away = Duration::from_millis(8_500);
                                let mut from = Duration::from_millis(2_050);
                                for _ in 0..12 {
                                    world.client.pauses.push((from, from + away));
                                    from += away + at;
                                }
                            } else {
                                world.client.silence_at = at;
                            }
                        }
                        let run =
                            std::panic::AssertUnwindSafe(|| world.run(Duration::from_secs(length)));
                        let is_whole = std::panic::catch_unwind(run).is_ok();
                        // A task neither done nor lost hangs.
                        let lost = world.client.lost.clone().unwrap_or_default();
                        let all = world.client.tasks.iter().enumerate();
                        let hang = all.filter(|(n, one)| one.done.is_none() && !lost.contains(n));
                        let is_whole = is_whole && hang.count() == 0;
                        let saved = (0_usize, 0_usize);
                        let done: Vec<_> = world
                            .client
                            .tasks
                            .iter()
                            .map(|task| task.done.map(|at| at.as_micros()))
                            .collect();
                        let connections = (world.usage().connections, world.client.peak);
                        table += &format!(
                            "CASE {name} {mode} {number} {silence:?} {how} {} {seed} | {is_whole} {connections:?} {done:?} | {saved:?} {:?} {:?}\n",
                            *allowed == 2,
                            millis(&world.client.dials),
                            millis(&world.client.opens)
                        );
                    }
                }
            }
        }
    }
    panic!("\n{table}");
}

#[test]
#[ignore]
fn compare_few_requests() {
    let mut tasks = vec![(0, 300); 8];
    tasks.extend([(100, 60_000); 6]);
    tasks.extend([
        (2_000, 300),
        (2_600, 300),
        (4_000, 40_000),
        (12_000, 300),
        (70_000, 300),
    ]);
    tasks.extend([(71_000, 100_000); 8]);
    let breaks = [
        (None, "calm"),
        (Some(2_300), "false"),
        (Some(2_300), "true"),
    ];
    print_table("few", &tasks, &breaks, &[usize::MAX, 2], 150, 10);
}

#[test]
#[ignore]
fn compare_crowds() {
    let mut tasks = vec![(0, 300); 40];
    tasks.extend([(40, 300); 20]);
    tasks.extend([(90, 5_000); 10]);
    tasks.extend([(2_000, 300); 40]);
    tasks.extend([(2_500, 20_000); 4]);
    tasks.extend([(6_000, 300), (9_000, 300), (15_000, 300), (40_000, 300)]);
    tasks.extend([(70_000, 300); 40]);
    let breaks = [
        (None, "calm"),
        (Some(30), "false"),
        (Some(2_050), "false"),
        (Some(2_050), "true"),
        (Some(5_000), "pause"),
        (Some(10_000), "pause"),
        (Some(12_000), "pause"),
        (Some(30_000), "pause"),
        (Some(60_000), "pause"),
        (Some(10_000), "pause15"),
        (Some(12_000), "pause15"),
        (Some(30_000), "pause15"),
        (Some(60_000), "pause15"),
        (Some(10_000), "pause30"),
        (Some(12_000), "pause30"),
        (Some(30_000), "pause30"),
        (Some(60_000), "pause30"),
    ];
    print_table("crowd", &tasks, &breaks, &[usize::MAX], 150, 10);
}

fn millis(all: &[Duration]) -> Vec<u128> {
    all.iter().map(Duration::as_millis).collect()
}

#[test]
#[ignore]
fn compare_flaps() {
    // A request every half a second while the network comes and goes.
    let tasks: Vec<_> = (0..500).map(|n| (n * 500, 300)).collect();
    let breaks = [
        (Some(1_000), "flap"),
        (Some(3_000), "flap"),
        (Some(10_000), "flap"),
        (Some(1_000), "flap15"),
        (Some(3_000), "flap15"),
        (Some(10_000), "flap15"),
    ];
    print_table("flap", &tasks, &breaks, &[usize::MAX], 280, 5);
}

/// Many clients lose the network at once.
#[test]
#[ignore]
fn compare_herd() {
    let mut table = String::new();
    for (mode, transport) in MODES.into_iter().enumerate() {
        for away in [12_000, 30_000] {
            for seed in 0..200 {
                let mut tasks = vec![(0, 300); 3];
                tasks.extend([(2_000, 300); 2]);
                tasks.extend((3..45).map(|second| {
                    let shift = (seed * 7_919 + second * 104_729) % 1_000;
                    (second * 1_000 + shift, 300)
                }));
                let path = Path {
                    delay: Duration::from_millis(30),
                    ..Path::default()
                };
                let mut world = world(seed, transport, path, &tasks);
                world.client.gives_up = true;

                world.client.lost = Some(Vec::new());
                let from = Duration::from_millis(2_050);
                world.client.pauses = vec![(from, from + Duration::from_millis(away))];
                world.run(Duration::from_secs(60));
                let lost = world.client.lost.as_ref().map_or(0, Vec::len);
                table += &format!(
                    "HERD {mode} {away} {seed} {lost} {:?} {:?}\n",
                    millis(&world.client.dials),
                    millis(&world.client.opens)
                );
            }
        }
    }
    panic!("\n{table}");
}

/// One connection falls silent in the middle of an upload or a download; new ones work.
#[test]
#[ignore]
fn compare_silent() {
    // Bytes, bytes a second, whether the answer waits for the whole request, the silence.
    let phases = [
        ("up", 60_000, 40_000, true, 800),
        ("down", 60_000, 40_000, true, 2_600),
        ("fastdown", 60_000, 100_000, true, 1_150),
        ("fastboth", 1_000_000, 200_000, false, 2_000),
    ];
    let news: [(&str, Vec<u64>); 5] = [
        ("nobody", vec![]),
        ("at100", vec![100]),
        ("at3000", vec![3_000]),
        ("at20000", vec![20_000]),
        ("every1000", (0..90).map(|n| 500 + n * 1_000).collect()),
    ];
    let mut table = String::new();
    for (mode, transport) in MODES.into_iter().enumerate() {
        for (phase, size, rate, is_held, silence) in phases {
            for (name, after) in &news {
                for seed in 0..5 {
                    let mut tasks = vec![(0, size)];
                    tasks.extend(after.iter().map(|at| (silence + at, 300)));
                    let mut world = World::new(seed, Phone::new(transport, &tasks));
                    world.client.gives_up = true;
                    let path = Path {
                        delay: Duration::from_millis(30),
                        rate: Some(rate),
                        ..Path::default()
                    };
                    let server = world.add_server(path);
                    let is_first = std::cell::Cell::new(true);
                    world.listen(server, move || {
                        let mut echo = Echo::new();
                        echo.holds = if is_first.replace(false) && is_held {
                            size
                        } else {
                            0
                        };
                        Box::new(echo)
                    });
                    world.client.lost = Some(Vec::new());
                    world.client.silence_at = Duration::from_millis(silence);
                    world.run(Duration::from_millis(silence + 1));
                    let one = &world.client.tasks[0];
                    let moved = (one.sent, one.received);
                    world.run(Duration::from_secs(400));
                    let ends: Vec<_> = world
                        .client
                        .tasks
                        .iter()
                        .enumerate()
                        .map(|(n, one)| {
                            let lost = world.client.ends.iter().find(|(number, _)| *number == n);
                            let done = one
                                .done
                                .map(|at| (one.at.as_millis(), at.as_millis(), true));
                            done.or(lost.map(|(_, at)| (one.at.as_millis(), at.as_millis(), false)))
                        })
                        .collect();
                    table += &format!(
                        "SILENT {mode} {phase} {name} {seed} {moved:?} | {ends:?} | {:?}\n",
                        millis(&world.client.dials)
                    );
                }
            }
        }
    }
    panic!("\n{table}");
}

/// A server that is well but slow: it thinks before it answers, or says nothing at all for a while.
#[derive(Default)]
struct Slow {
    echo: Option<Echo>,
    start: Option<Instant>,
    thinks: Duration,
    /// From the first moment to the second it neither reads nor writes.
    sleeps: Option<(Duration, Duration)>,
}

impl Service for Slow {
    fn wake_at(&self) -> Option<Instant> {
        let start = self.start?;
        let later = self.echo.as_ref()?.later.first().map(|one| one.0);
        later
            .into_iter()
            .chain(self.sleeps.map(|(_, to)| start + to))
            .min()
    }

    fn advance(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        let start = *self.start.get_or_insert(env.now);
        if let Some((from, to)) = self.sleeps {
            if env.now >= start + to {
                self.sleeps = None;
            } else if env.now >= start + from {
                return Ok(());
            }
        }
        let echo = self.echo.get_or_insert_with(Echo::new);
        // The first requests are answered at once.
        let is_warm = env.now >= start + Duration::from_millis(2_500);
        echo.answers_at = is_warm.then(|| env.now + self.thinks);
        while echo.later.first().is_some_and(|one| one.0 <= env.now) {
            let (_, to, payload) = echo.later.remove(0);
            frame(&mut echo.out, 0, 0, to, &payload);
        }
        echo.advance(env, wire)
    }
}

#[test]
#[ignore]
fn compare_healthy() {
    let mut table = String::new();
    for (mode, transport) in MODES.into_iter().enumerate() {
        for how in ["think", "sleep"] {
            for seconds in [10, 20] {
                for (name, long) in [
                    ("one", vec![3_000]),
                    ("two", vec![3_000, 3_010]),
                    ("apart", vec![3_000, 40_000, 80_000, 120_000]),
                    ("row", (0..20).map(|n| 3_000 + n * 1_000).collect()),
                ] {
                    for seed in 0..5 {
                        let mut tasks = vec![(0, 60_000)];
                        tasks.extend(long.iter().map(|at: &u64| (*at, 300)));
                        let mut world = World::new(seed, Phone::new(transport, &tasks));
                        world.client.gives_up = true;
                        let path = Path {
                            delay: Duration::from_millis(30),
                            rate: Some(200_000),
                            ..Path::default()
                        };
                        let server = world.add_server(path);
                        let time = Duration::from_secs(seconds);
                        let is_first = std::cell::Cell::new(true);
                        world.listen(server, move || {
                            let mut slow = Slow::default();
                            if how == "think" {
                                slow.thinks = time;
                            } else if is_first.replace(false) {
                                let from = Duration::from_millis(2_950);
                                slow.sleeps = Some((from, from + time));
                            }
                            Box::new(slow)
                        });
                        world.client.lost = Some(Vec::new());
                        world.run(Duration::from_secs(200));
                        let took: Vec<_> = world.client.tasks[1..]
                            .iter()
                            .map(|one| one.done.map(|at| (at - one.at).as_millis()))
                            .collect();
                        let lost = world.client.lost.as_ref().map_or(0, Vec::len);
                        table += &format!(
                            "HEALTH {mode} {how} {seconds} {name} {seed} | {took:?} | {lost} | {:?}\n",
                            millis(&world.client.dials)
                        );
                    }
                }
            }
        }
    }
    panic!("\n{table}");
}

/// The whole server stands still for a while, old connections and new ones: it takes TCP
/// connections, but neither reads nor writes, not even an answer to `PING`.
struct Stalled {
    echo: Option<Echo>,
    from: Instant,
    to: Instant,
    is_over: bool,
}

impl Service for Stalled {
    fn wake_at(&self) -> Option<Instant> {
        (!self.is_over).then_some(self.to)
    }

    fn advance(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        self.is_over = env.now >= self.to;
        if env.now >= self.from && !self.is_over {
            return Ok(());
        }
        self.echo.get_or_insert_with(Echo::new).advance(env, wire)
    }
}

#[test]
#[ignore]
fn compare_stalled() {
    // The server stops at 3 s. The first of these is on its way then.
    let loads: [(&str, Vec<u64>); 5] = [
        ("one", vec![2_960]),
        ("late", vec![2_960, 8_000]),
        ("row", (0..40).map(|n| 2_960 + n * 1_000).collect()),
        (
            "crowd",
            (0..20)
                .map(|_| 2_960)
                .chain((0..20).map(|n| 6_000 + n * 5))
                .collect(),
        ),
        ("idle", vec![4_000]),
    ];
    let mut table = String::new();
    for variant in ["main"] {
        for (mode, transport) in MODES.into_iter().enumerate() {
            for rate in [40_000, 200_000] {
                for seconds in [5, 10, 15, 20, 30] {
                    for (name, load) in &loads {
                        for seed in 0..5 {
                            let mut tasks = vec![(0, 60_000), (2_700, 300)];
                            tasks.extend(load.iter().map(|at: &u64| (*at, 300)));
                            tasks.push((80_000, 300));
                            let mut world = World::new(seed, Phone::new(transport, &tasks));
                            world.client.gives_up = true;
                            let path = Path {
                                delay: Duration::from_millis(30),
                                rate: Some(rate),
                                ..Path::default()
                            };
                            let server = world.add_server(path);
                            let from = world.net().now() + Duration::from_secs(3);
                            let to = from + Duration::from_secs(seconds);
                            world.listen(server, move || {
                                Box::new(Stalled {
                                    echo: None,
                                    from,
                                    to,
                                    is_over: false,
                                })
                            });
                            world.client.lost = Some(Vec::new());
                            world.run(Duration::from_secs(200));
                            let took: Vec<_> = world.client.tasks[2..]
                                .iter()
                                .map(|one| one.done.map(|at| (at - one.at).as_millis()))
                                .collect();
                            let lost = world.client.lost.as_ref().map_or(0, Vec::len);
                            table += &format!(
                                "STALL {variant} {mode} {rate} {seconds} {name} {seed} | {took:?} | {lost} | {:?}\n",
                                millis(&world.client.dials)
                            );
                        }
                    }
                }
            }
        }
    }
    panic!("\n{table}");
}

/// The requests of `lost_in_a_pause`, as the common pool has them.
#[test]
fn compare_pauses() {
    let mut table = String::new();
    for (mode, transport) in MODES.into_iter().enumerate() {
        for pause in [5, 10, 12, 15, 20, 30] {
            for seed in 0..5 {
                let mut tasks = vec![(0, 1_000)];
                tasks.extend((0..8).map(|number| (9_900 + number * 10, 40_000)));
                tasks.extend((0..pause.min(20)).map(|number| (10_500 + number * 1_000, 500)));
                let path = Path {
                    rate: Some(400_000),
                    ..Path::default()
                };
                let mut world = world(seed, transport, path, &tasks);
                world.client.gives_up = true;
                world.client.lost = Some(Vec::new());
                world.run(Duration::from_secs(10));
                world.net().set_offline(true);
                world.run(Duration::from_secs(10 + pause));
                world.net().set_offline(false);
                world.run(Duration::from_secs(10 + pause * 3 + 60));
                let lost = world
                    .client
                    .tasks
                    .iter()
                    .filter(|task| task.done.is_none())
                    .count();
                table += &format!(
                    "STALL pause {mode} {pause} {seed} | {lost} of {} | {}\n",
                    tasks.len(),
                    world.usage().connections
                );
            }
        }
    }
    panic!("\n{table}");
}
