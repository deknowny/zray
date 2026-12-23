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
}

impl Echo {
    fn new() -> Self {
        Self {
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
                    if !payload.is_empty() {
                        frame(&mut self.out, 0, 0, to, payload);
                        let more = (length as u32).to_be_bytes();
                        frame(&mut self.out, 8, 0, 0, &more);
                        frame(&mut self.out, 8, 0, id, &more);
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
    start: Option<Instant>,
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
            start: None,
        }
    }

    /// Applications read and write what they can.
    fn work(&mut self, now: Duration) {
        for (number, task) in self.tasks.iter_mut().enumerate() {
            if now < task.at || task.done.is_some() {
                continue;
            }
            let id = *task.stream.get_or_insert_with(|| self.streams.add());
            let entry = self.streams.get_mut(id).unwrap();
            if let StreamState::Failed(error) = &entry.state {
                panic!("task {number} at {now:?}: {error}");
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
        loop {
            self.work(host.elapsed());
            self.machine
                .advance(&mut host.env(), &mut self.streams, &mut self.links);
            let mut moved = false;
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
                }
                let connection = *self
                    .connections
                    .entry(id)
                    .or_insert_with(|| host.connect(ServerId(0)));
                let before = entry.pipes.version();
                match host.pump(connection, &mut entry.pipes) {
                    Ok(TcpState::Open) if entry.state == LinkState::Connecting => {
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
        next.chain(self.machine.wake_at()).min()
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
                assert_eq!(world.usage().connections, 1, "{transport}, seed {seed}");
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
        assert!(took < Duration::from_millis(3_500), "{transport}: {took:?}");
        assert_eq!(world.usage().connections, 2, "{transport}");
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
