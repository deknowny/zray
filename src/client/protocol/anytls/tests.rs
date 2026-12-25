use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zray_machine::{Host, Packet, PacketDuplex, PacketLayer, Pipe, SeededRandom, Stack, Upload};
use zray_outbound::{Opening, SystemDialer};
use zray_simnet::hostile::{End, play_shared};
use zray_simnet::messenger::{SESSION, Simple, Target as Messenger};
use zray_simnet::{Path, ServerId, Service, World};

use super::session::{PATIENCE, PAUSE};
use super::*;
use crate::client::driver::{LayerStream, Shared, SharedStream};
use crate::client::parting::Parting;
use crate::client::security::Connector;
use crate::client::{Limits, Platform};

/// `printf password | openssl dgst -sha256`.
const TOKEN: &str = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8";

fn target() -> Target {
    Target::new(Host::parse("chat.example"), 443)
}

fn sessions() -> Box<dyn Multiplexer> {
    let link = "anytls://password@192.0.2.1/?sni=front.test";
    let link = crate::link::Link::parse(link).unwrap();
    let crate::client::ServerSettings::Stream(server) = link.settings else {
        panic!("not a stream server");
    };
    match crate::client::transport::plan(&server, &Limits::default()).unwrap() {
        Plan::Multiplexer { machine, .. } => machine,
        _ => panic!("not shared"),
    }
}

/// Settings may come without a link.
#[test]
fn nothing_is_sent_without_tls() {
    let link = crate::link::Link::parse("anytls://password@192.0.2.1/?sni=front.test").unwrap();
    let crate::client::ServerSettings::Stream(mut server) = link.settings else {
        panic!("not a stream server");
    };
    server.security = Security::None;
    let Err(error) = crate::client::transport::plan(&server, &Limits::default()) else {
        panic!("a plan without TLS");
    };
    assert_eq!(error.reason, Reason::Unsupported);
}

fn frame(command: u8, stream: u32, data: &[u8]) -> Vec<u8> {
    let mut out = BytesMut::new();
    put_header(&mut out, command, stream, data.len());
    out.extend_from_slice(data);
    out.to_vec()
}

/// The other side, from the description.
struct Server {
    version: u32,
    /// Offered to clients with another one.
    scheme: Option<&'static str>,
    is_known: bool,
    /// Every frame but padding: the command, the stream, the length.
    seen: Vec<(u8, u32, usize)>,
    settings: String,
    stream: Option<u32>,
    has_target: bool,
    inner: Duplex,
    target: Messenger,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            version: 2,
            scheme: None,
            is_known: false,
            seen: Vec::new(),
            settings: String::new(),
            stream: None,
            has_target: false,
            inner: Duplex::new(usize::MAX),
            target: Messenger::default(),
        }
    }
}

impl Server {
    fn read(&mut self, wire: &mut Duplex) {
        if !self.is_known {
            let Some(head) = wire.up.peek(34) else {
                return;
            };
            assert_eq!(hex::encode(&head[..32]), TOKEN);
            let padding = usize::from(u16::from_be_bytes([head[32], head[33]]));
            if wire.up.take(34 + padding).is_none() {
                return;
            }
            self.is_known = true;
        }
        while let Some(&[command, a, b, c, d, high, low]) = wire.up.peek(HEADER) {
            let length = usize::from(u16::from_be_bytes([high, low]));
            let Some(whole) = wire.up.take(HEADER + length) else {
                break;
            };
            let stream = u32::from_be_bytes([a, b, c, d]);
            let data = &whole[HEADER..];
            if command != WASTE {
                self.seen.push((command, stream, length));
            }
            let mut answer = |command, data: &[u8]| {
                wire.down.push_slice(&frame(command, stream, data));
            };
            match command {
                0 => assert!(data.iter().all(|byte| *byte == 0)),
                1 => {
                    assert!(!self.settings.is_empty(), "a stream before the settings");
                    self.stream = Some(stream);
                    self.has_target = false;
                    self.inner = Duplex::new(usize::MAX);
                    self.target = Messenger::default();
                    if self.version >= 2 {
                        answer(7, b"");
                    }
                }
                2 => {
                    assert_eq!(self.stream, Some(stream));
                    if self.has_target {
                        self.inner.up.push_slice(data);
                    } else {
                        assert_eq!(address::read(data), Some((target(), length)));
                        self.has_target = true;
                    }
                }
                3 => self.stream = None,
                4 => {
                    self.settings = String::from_utf8(data.to_vec()).unwrap();
                    if self.version >= 2 {
                        answer(10, b"v=2");
                    }
                    if let Some(scheme) = self.scheme {
                        answer(6, scheme.as_bytes());
                    }
                }
                8 => answer(9, b""),
                9 => {}
                other => panic!("command {other}"),
            }
        }
    }
}

impl Service for Server {
    fn advance(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        self.read(wire);
        if let Some(stream) = self.stream {
            self.target.advance(env, &mut self.inner)?;
            while wire.down.room() > 0
                && let Some(data) = self.inner.down.pop_up_to(65_535)
            {
                wire.down.push_slice(&frame(2, stream, &data));
            }
        }
        Ok(())
    }
}

/// One stream on one connection as a layer, for the simulated network.
struct Alone {
    machine: Box<dyn Multiplexer>,
    streams: Streams,
    links: Links,
    id: StreamId,
}

impl Alone {
    fn new() -> Self {
        let mut streams = Streams::default();
        Self {
            machine: sessions(),
            id: streams.add(),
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
        if self.links.is_empty() {
            self.machine
                .advance(env, &mut self.streams, &mut self.links);
            for (_, link) in self.links.iter_mut() {
                link.state = LinkState::Open { alpn: None };
            }
        }
        let entry = self.streams.get_mut(self.id).unwrap();
        std::mem::swap(&mut entry.pipes, app);
        for (_, link) in self.links.iter_mut() {
            std::mem::swap(&mut link.pipes, wire);
        }
        self.machine
            .advance(env, &mut self.streams, &mut self.links);
        for (_, link) in self.links.iter_mut() {
            std::mem::swap(&mut link.pipes, wire);
        }
        let entry = self.streams.get_mut(self.id).unwrap();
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

fn simulated(seed: u64, path: Path) -> World<Simple> {
    let layer = || -> Box<dyn Layer> {
        let upper = AnyTls.tcp(&target()).unwrap();
        Box::new(Stack::new(upper, Box::new(Alone::new()) as Box<dyn Layer>))
    };
    let mut world = World::new(seed, Simple::new(ServerId(0), &[], layer));
    let id = world.add_server(path);
    world.listen(id, || Box::new(Server::default()));
    world.client.ask(Duration::ZERO, &SESSION);
    world
}

#[test]
fn anytls_adds_no_round_trip() {
    let mut world = simulated(1, Path::default());
    world.run(Duration::from_secs(30));
    assert!(world.client.is_done());
    let first = &world.client.timings()[0];
    assert_eq!(
        first.done.unwrap() - first.asked,
        Duration::from_millis(160)
    );
}

#[test]
fn lossy_networks_change_nothing_but_time() {
    for seed in 0..30 {
        let run = || {
            let path = Path {
                loss: 30,
                loss_run: 300,
                reorder: 20,
                jitter: Duration::from_millis(30),
                rate: Some(400_000),
                ..Path::default()
            };
            let mut world = simulated(seed, path);
            world.run(Duration::from_secs(300));
            assert!(world.client.is_done(), "seed {seed}");
            assert!(world.client.failures.is_empty(), "seed {seed}");
            world.net().trace().digest()
        };
        assert_eq!(run(), run(), "seed {seed}");
    }
}

/// Many streams, every connection to a server of its own, no network in between.
struct Bed {
    machine: Box<dyn Multiplexer>,
    streams: Streams,
    links: Links,
    servers: BTreeMap<LinkId, Server>,
    new_server: fn() -> Server,
    /// Nothing gets through any more.
    is_cut: bool,
    now: Instant,
}

impl Bed {
    fn new(new_server: fn() -> Server) -> Self {
        Self {
            machine: sessions(),
            streams: Streams::default(),
            links: Links::default(),
            servers: BTreeMap::new(),
            new_server,
            is_cut: false,
            now: Instant::now(),
        }
    }

    fn run(&mut self, time: Duration) {
        let end = self.now + time;
        loop {
            for _ in 0..50 {
                let mut random = SeededRandom(9);
                let mut env = Env {
                    now: self.now,
                    unix_time: Duration::ZERO,
                    random: &mut random,
                };
                self.machine
                    .advance(&mut env, &mut self.streams, &mut self.links);
                for (id, link) in self.links.iter_mut() {
                    link.state = LinkState::Open { alpn: None };
                    if !self.is_cut {
                        let server = self.servers.entry(id).or_insert_with(self.new_server);
                        server.advance(&mut env, &mut link.pipes).unwrap();
                    }
                }
            }
            let wake = self.machine.wake_at();
            assert!(wake.is_none_or(|at| at > self.now), "wakes in the past");
            match wake.filter(|at| *at <= end) {
                Some(at) => self.now = at,
                None => break,
            }
        }
        self.now = end;
    }

    /// Opens a stream and asks the messenger's target for `size` bytes.
    fn ask(&mut self, size: u32) -> StreamId {
        let id = self.streams.add();
        let up = &mut self.streams.get_mut(id).unwrap().pipes.up;
        let mut head = Vec::new();
        address::put(&mut head, &target()).unwrap();
        up.push_slice(&head);
        up.push_slice(&[size.to_be_bytes(), [0; 4]].concat());
        self.run(Duration::ZERO);
        id
    }

    /// These bytes come on the first connection.
    fn deliver(&mut self, data: &[u8]) {
        let (_, link) = self.links.iter_mut().next().unwrap();
        link.pipes.down.push_slice(data);
        self.run(Duration::ZERO);
    }

    fn received(&mut self, id: StreamId) -> usize {
        let down = &mut self.streams.get_mut(id).unwrap().pipes.down;
        std::iter::from_fn(|| down.pop())
            .map(|data| data.len())
            .sum()
    }

    fn error(&mut self, id: StreamId) -> Option<DialError> {
        match &self.streams.get_mut(id).unwrap().state {
            StreamState::Failed(error) => Some(error.clone()),
            _ => None,
        }
    }

    fn abandon(&mut self, id: StreamId) {
        self.streams.get_mut(id).unwrap().abandoned = true;
    }
}

#[test]
fn a_session_is_used_again_after_its_stream_and_not_before() {
    let mut bed = Bed::new(Server::default);
    let one = bed.ask(10);
    assert_eq!(bed.received(one), 14);
    // Busy: the next one gets its own.
    let two = bed.ask(20);
    assert_eq!((bed.received(two), bed.servers.len()), (24, 2));
    // Dropped in the middle of a big answer: none of it comes to the next stream.
    let big = bed.ask(1_000_000);
    assert_eq!(bed.servers.len(), 3);
    for id in [one, two, big] {
        bed.abandon(id);
    }
    bed.run(Duration::from_secs(1));
    let next = bed.ask(30);
    assert_eq!((bed.received(next), bed.servers.len()), (34, 3));
    // The newest one, for the second time.
    let newest = bed.servers.values().next_back().unwrap();
    let begun: Vec<_> = newest.seen.iter().filter(|seen| seen.0 == 1).collect();
    assert_eq!(begun, [&(1, 1, 0), &(1, 2, 0)]);
}

/// The server ends a stream that still uploads. What it did not take is lost, and the driver has to know.
#[test]
fn an_upload_ends_with_its_stream() {
    let fin = |bed: &mut Bed| {
        let (_, link) = bed.links.iter_mut().next().unwrap();
        link.pipes.down.push_slice(&frame(3, 1, b""));
        bed.run(Duration::ZERO);
    };
    let mut bed = Bed::new(Server::default);
    let id = bed.ask(10);
    fin(&mut bed);
    let entry = bed.streams.get_mut(id).unwrap();
    assert!(entry.pipes.down.is_ended() && matches!(entry.state, StreamState::Open));
    assert_eq!(entry.upload, Upload::Taken);
    // Nobody takes this any more.
    entry.pipes.up.push_slice(b"more");
    bed.run(Duration::ZERO);
    let entry = bed.streams.get_mut(id).unwrap();
    assert_eq!((entry.upload, entry.pipes.up.len()), (Upload::Cut, 0));

    let mut bed = Bed::new(Server::default);
    let id = bed.ask(10);
    bed.is_cut = true;
    let up = &mut bed.streams.get_mut(id).unwrap().pipes.up;
    up.push_slice(&[7; 200_000]);
    bed.run(Duration::ZERO);
    fin(&mut bed);
    let entry = bed.streams.get_mut(id).unwrap();
    assert_eq!((entry.upload, entry.pipes.up.len()), (Upload::Cut, 0));
}

/// Answers after `takes` bytes and ends the stream. Reads on: the connection is for others, too.
async fn answer_and_end(listener: &TcpListener, takes: usize, answer: &[u8]) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let (mut server, mut wire) = (Server::default(), Duplex::new(usize::MAX));
    let mut buffer = vec![0; 16 * 1024];
    let mut has_ended = false;
    loop {
        let count = stream.read(&mut buffer).await.unwrap_or(0);
        if count == 0 {
            return std::future::pending().await;
        }
        wire.up.push_slice(&buffer[..count]);
        server.read(&mut wire);
        if server.inner.up.len() >= takes && !std::mem::replace(&mut has_ended, true) {
            for part in answer.chunks(16_000) {
                wire.down.push_slice(&frame(2, 1, part));
            }
            wire.down.push_slice(&frame(3, 1, b""));
        }
        while let Some(part) = wire.down.pop() {
            stream.write_all(&part).await.unwrap();
        }
    }
}

/// A stream over AnyTLS to the server at `listener`.
async fn stream_to(listener: &TcpListener) -> LayerStream<SharedStream> {
    let server = listener.local_addr().unwrap().into();
    let platform = Platform::new(Arc::new(SystemDialer));
    let connector = Arc::new(Connector::new(server, &Security::None, &platform).unwrap());
    let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
    let shared = Shared::new(sessions());
    let stream = shared.open(&connector, Alpn::DefaultOrNone, &opening).await;
    LayerStream::new(AnyTls.tcp(&target()).unwrap(), stream.unwrap())
        .parting(Parting::new(true, true))
}

/// The server has ended the stream, and most of the answer waits with an application that reads slowly.
/// Its goodbye costs neither the answer nor its ordinary end. An upload that was cut costs only that.
#[tokio::test]
async fn a_slow_reader_gets_the_whole_answer() {
    let answer: Vec<u8> = (0..=250).cycle().take(1 << 20).collect();
    for (size, is_ordinary) in [(100, true), (3_000_000, false)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let application = async {
            let mut stream = stream_to(&listener).await;
            let (mut near, far) = tokio::io::duplex(1_000);
            let copying =
                async move { tokio::io::copy_bidirectional(&mut near, &mut stream).await };
            let using = async {
                let (mut reader, mut writer) = tokio::io::split(far);
                let mut got = vec![0; answer.len() - 20_000];
                let reading = async {
                    reader.read_exact(&mut got).await.unwrap();
                    // The end is here by now, behind what nobody has read.
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    reader.read_to_end(&mut got).await.unwrap();
                };
                let writing = async {
                    let _ = writer.write_all(&vec![7; size]).await;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    let _ = writer.write_all(&[21; 24]).await;
                    let _ = writer.shutdown().await;
                };
                tokio::join!(reading, writing);
                got
            };
            let (copied, got) = tokio::join!(copying, using);
            assert_eq!(got.len(), answer.len(), "{size}");
            assert!(got == answer, "{size}: other bytes");
            assert_eq!(copied.is_ok(), is_ordinary, "{size}: {copied:?}");
        };
        let serving = async {
            answer_and_end(&listener, size.min(100_000), &answer).await;
        };
        tokio::select! {
            () = serving => unreachable!("it serves until the end"),
            result = tokio::time::timeout(Duration::from_secs(20), application) => {
                result.unwrap_or_else(|_| panic!("{size}: hangs"));
            }
        }
    }
}

/// The application has the whole answer either way, and one of its halves hears of the loss. A write
/// into a stream that is over does not wait for ever.
#[tokio::test]
async fn an_upload_cut_by_the_target_is_an_error_for_somebody() {
    for (size, is_whole) in [(1_000, true), (3_000_000, false)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let application = async {
            let stream = stream_to(&listener).await;
            let (mut reader, mut writer) = tokio::io::split(stream);
            let mut got = Vec::new();
            let writing = async {
                writer.write_all(&vec![7; size]).await?;
                writer.flush().await
            };
            let (read, written) = tokio::join!(reader.read_to_end(&mut got), writing);
            assert_eq!(got, b"answer", "{size}");
            let shut = writer.shutdown().await;
            let is_told = read.is_err() || written.is_err() || shut.is_err();
            assert_eq!(
                is_told, !is_whole,
                "{size}: {read:?}, {written:?}, {shut:?}"
            );
        };
        tokio::select! {
            () = answer_and_end(&listener, size.min(100_000), b"answer") => {
                unreachable!("it serves until the end");
            }
            result = tokio::time::timeout(Duration::from_secs(10), application) => {
                result.unwrap_or_else(|_| panic!("{size}: hangs"));
            }
        }
    }
}

#[test]
fn the_rest_of_a_frame_is_not_for_the_next_stream() {
    let mut bed = Bed::new(|| Server {
        version: 1,
        ..Server::default()
    });
    let one = bed.ask(10);
    assert_eq!(bed.received(one), 14);
    let whole = frame(2, 1, &[7; 100]);
    let (begin, rest) = whole.split_at(HEADER + 60);
    bed.deliver(begin);
    assert_eq!(bed.received(one), 60);
    bed.abandon(one);
    bed.run(Duration::ZERO);
    // The server's answer comes after the rest of the frame.
    bed.is_cut = true;
    let two = bed.ask(30);
    bed.deliver(rest);
    assert_eq!(bed.received(two), 0);
    bed.is_cut = false;
    bed.run(Duration::ZERO);
    assert_eq!((bed.received(two), bed.servers.len()), (34, 1));
}

/// Data after our end does not make the connection free: only the answer to the end does.
#[test]
fn late_data_does_not_free_the_connection() {
    let mut bed = Bed::new(Server::default);
    let one = bed.ask(10);
    assert_eq!(bed.received(one), 14);
    bed.streams.get_mut(one).unwrap().pipes.up.finish();
    bed.is_cut = true;
    bed.run(PAUSE);
    let whole = frame(2, 1, &[7; 100]);
    let (begin, rest) = whole.split_at(HEADER + 60);
    // The data gives the answer more time.
    bed.run(PATIENCE - Duration::from_secs(1));
    bed.deliver(begin);
    assert_eq!(bed.received(one), 60);
    bed.run(PATIENCE - Duration::from_secs(1));
    assert_eq!(bed.error(one), None);
    bed.abandon(one);
    let two = bed.ask(30);
    bed.deliver(rest);
    assert_eq!(bed.received(two), 0);
    bed.is_cut = false;
    bed.run(Duration::ZERO);
    assert_eq!((bed.received(two), bed.servers.len()), (34, 2));
    // The answer has come by now: the first connection serves again.
    let three = bed.ask(20);
    assert_eq!((bed.received(three), bed.servers.len()), (24, 2));
}

/// The network stood still, so the answer to a question about the silence comes after our end. What the
/// server sent behind it still counts.
#[test]
fn an_answer_to_an_earlier_question_is_not_the_end() {
    let told = || {
        let mut bed = Bed::new(Server::default);
        let id = bed.ask(10);
        assert_eq!(bed.received(id), 14);
        bed.is_cut = true;
        bed.run(Duration::from_secs(46));
        bed.streams.get_mut(id).unwrap().pipes.up.finish();
        bed.run(PAUSE);
        bed.deliver(&[frame(9, 0, b""), frame(2, 1, &[7; 100])].concat());
        assert_eq!(bed.received(id), 100);
        assert!(!bed.streams.get_mut(id).unwrap().pipes.down.is_ended());
        (bed, id)
    };
    let (mut bed, id) = told();
    bed.deliver(&frame(9, 0, b""));
    assert!(bed.streams.get_mut(id).unwrap().pipes.down.is_finished());
    assert_eq!(bed.error(id), None);

    // This server has answered both at once.
    let (mut bed, id) = told();
    let take_all = |bed: &mut Bed| {
        let up = &mut bed.links.iter_mut().next().unwrap().1.pipes.up;
        let count = up.skip(usize::MAX);
        bed.run(Duration::ZERO);
        count
    };
    assert!(take_all(&mut bed) > 0);
    bed.run(PATIENCE - Duration::from_secs(1));
    assert!(!bed.streams.get_mut(id).unwrap().pipes.down.is_ended());
    // Its own question is no answer, and our answer to that is no sign of one.
    bed.deliver(&frame(8, 0, b""));
    assert!(take_all(&mut bed) > 0);
    bed.run(Duration::from_secs(1));
    assert!(bed.streams.get_mut(id).unwrap().pipes.down.is_finished());
    // An answer that comes after all must find no other stream here.
    assert_eq!((bed.error(id), bed.links.iter_mut().count()), (None, 0));
}

#[test]
fn an_unused_session_is_closed() {
    let mut bed = Bed::new(Server::default);
    let id = bed.ask(10);
    bed.abandon(id);
    bed.run(Duration::from_secs(59));
    assert!(!bed.links.is_empty());
    bed.run(Duration::from_secs(2));
    assert!(bed.links.is_empty());
    assert_eq!(bed.machine.wake_at(), None);
}

#[test]
fn the_servers_scheme_is_for_the_next_sessions() {
    let mut bed = Bed::new(|| Server {
        scheme: Some("stop=2\n0=5-5\n1=600-600"),
        ..Server::default()
    });
    bed.ask(10);
    bed.ask(10);
    let md5 = |server: &Server| server.settings.rsplit_once('=').unwrap().1.to_owned();
    let used: Vec<_> = bed.servers.values().map(md5).collect();
    assert_eq!(used[0], Scheme::default().md5);
    assert_eq!(
        used[1],
        hex::encode(rock::md5::md5(b"stop=2\n0=5-5\n1=600-600"))
    );
}

#[test]
fn questions_get_one_answer_when_there_is_room() {
    let env = &mut Env {
        now: Instant::now(),
        unix_time: Duration::ZERO,
        random: &mut SeededRandom(1),
    };
    let mut wire = Duplex::new(1000);
    let mut session = Session::new(env, &[0; 32], Arc::default(), &mut wire.up);
    wire.up.push_slice(&[0; 1000]);
    for _ in 0..3 {
        wire.down.push_slice(&frame(8, 5, b"").repeat(1000));
        session.receive(env, &mut wire, None).unwrap();
        session.send(env, &mut wire.up, None);
    }
    assert!(wire.up.len() < 1100, "{}", wire.up.len());
    wire.up.skip(usize::MAX);
    session.send(env, &mut wire.up, None);
    assert_eq!(wire.up.pop().unwrap()[..HEADER], frame(9, 5, b"")[..]);
    wire.up.skip(usize::MAX);
    session.send(env, &mut wire.up, None);
    assert!(wire.up.is_empty());
}

#[test]
fn servers_of_the_first_version_work_too() {
    let mut bed = Bed::new(|| Server {
        version: 1,
        ..Server::default()
    });
    let one = bed.ask(10);
    assert_eq!(bed.received(one), 14);
    // Nothing to ask it with: it stays silent and the stream stays open.
    bed.run(Duration::from_secs(600));
    assert_eq!(bed.error(one), None);
    bed.abandon(one);
    let two = bed.ask(10);
    assert_eq!((bed.received(two), bed.servers.len()), (14, 1));
    assert!(
        bed.servers
            .values()
            .all(|server| { server.seen.iter().all(|(command, ..)| *command != 8) })
    );
}

#[test]
fn a_dead_connection_is_noticed_and_a_quiet_one_kept() {
    let mut bed = Bed::new(Server::default);
    let id = bed.ask(10);
    bed.run(Duration::from_secs(600));
    assert_eq!(bed.error(id), None);
    bed.is_cut = true;
    bed.run(Duration::from_secs(70));
    assert_eq!(bed.error(id).unwrap().reason, Reason::Timeout);
}

#[test]
fn after_a_change_of_network_new_streams_get_new_connections() {
    let mut bed = Bed::new(Server::default);
    let busy = bed.ask(10);
    let unused = bed.ask(10);
    bed.abandon(unused);
    bed.run(Duration::from_secs(1));
    bed.machine.network_changed(bed.now);
    let next = bed.ask(10);
    assert_eq!((bed.received(next), bed.servers.len()), (14, 3));
    // The old one answered: it may go on, but takes no one else.
    assert_eq!(bed.error(busy), None);
    bed.abandon(busy);
    bed.run(Duration::from_secs(1));
    assert_eq!(bed.links.iter_mut().count(), 1);
}

/// The end closes the whole stream for the server: first the answer.
#[test]
fn the_end_of_the_question_waits_for_the_answer() {
    let mut bed = Bed::new(Server::default);
    let id = bed.ask(500_000);
    bed.streams.get_mut(id).unwrap().pipes.up.finish();
    let mut received = 0;
    for _ in 0..40 {
        bed.run(Duration::from_millis(500));
        received += bed.received(id);
        let is_told = bed
            .servers
            .values()
            .any(|one| one.seen.contains(&(3, 1, 0)));
        assert!(!is_told || received == 500_004, "told after {received}");
    }
    assert_eq!(received, 500_004);
    assert!(PAUSE < Duration::from_secs(20));
    assert!(bed.streams.get_mut(id).unwrap().pipes.down.is_finished());
    assert_eq!(bed.error(id), None);
}

/// Pieces with pauses between them, and then nothing: the end is made after the last one.
#[test]
fn a_pause_in_the_answer_is_not_its_end() {
    let mut bed = Bed::new(Server::default);
    let id = bed.ask(10);
    bed.streams.get_mut(id).unwrap().pipes.up.finish();
    assert_eq!(bed.received(id), 14);
    for _ in 0..5 {
        bed.run(Duration::from_secs(6));
        let server = bed.servers.values_mut().next().unwrap();
        server.inner.down.push_slice(b"piece");
        bed.run(Duration::ZERO);
        assert_eq!(bed.received(id), 5);
    }
    bed.run(PAUSE - Duration::from_millis(1));
    assert!(!bed.streams.get_mut(id).unwrap().pipes.down.is_ended());
    bed.run(Duration::from_millis(1));
    assert!(bed.streams.get_mut(id).unwrap().pipes.down.is_finished());
    assert_eq!(bed.error(id), None);
}

/// Nothing at all is no whole answer.
#[test]
fn a_target_that_never_answers_is_a_failure() {
    for version in [1, 2] {
        let new_server: fn() -> Server = match version {
            1 => || Server {
                version: 1,
                ..Server::default()
            },
            _ => Server::default,
        };
        let mut bed = Bed::new(new_server);
        let id = bed.streams.add();
        let up = &mut bed.streams.get_mut(id).unwrap().pipes.up;
        let mut head = Vec::new();
        address::put(&mut head, &target()).unwrap();
        up.push_slice(&head);
        up.finish();
        bed.run(Duration::from_millis(29_999));
        assert_eq!(bed.error(id), None);
        bed.run(Duration::from_millis(1));
        let error = bed.error(id).unwrap();
        assert_eq!((error.stage, error.reason), (Stage::Proxy, Reason::Timeout));
        assert!(!bed.streams.get_mut(id).unwrap().pipes.down.is_ended());
    }
}

/// Plays `answer` as the server's whole answer to one stream.
fn end_of(answer: &[u8]) -> End {
    play_shared(0, &mut *sessions(), None, b"question", answer)
}

#[test]
fn every_end_has_its_reason() {
    let failed = |answer: &[u8]| match end_of(answer) {
        End::Failed(error) => error,
        End::Finished(count) => panic!("finished after {count}"),
    };
    let error = failed(b"");
    assert_eq!((error.stage, error.reason), (Stage::Proxy, Reason::Closed));
    assert!(error.detail.contains("password"), "{error}");
    let error = failed(b"HTTP/1.1 400 Bad Request\r\n\r\n");
    assert_eq!(error.reason, Reason::Protocol);
    let error = failed(&frame(5, 0, b"too\nold"));
    assert_eq!(error.reason, Reason::Refused);
    assert!(error.detail.ends_with("too old"), "{error}");
    let refused = [frame(10, 0, b"v=2"), frame(7, 1, b"no route")].concat();
    let error = failed(&refused);
    assert_eq!(
        (error.stage, error.reason),
        (Stage::Target, Reason::Refused)
    );
    // Cut in the middle is not the end.
    let cut = [frame(2, 1, b"hello"), frame(2, 1, b"world")[..9].to_vec()].concat();
    assert_eq!(failed(&cut).reason, Reason::Closed);
    let whole = [frame(2, 1, b"hello"), frame(3, 1, b"")].concat();
    assert_eq!(end_of(&whole), End::Finished(5));
}

#[test]
fn a_damaged_answer_never_hangs_or_panics() {
    let answer = [
        frame(10, 0, b"v=2"),
        frame(6, 0, b"stop=3\n0=30-30\n1=100-400"),
        frame(7, 1, b""),
        frame(2, 1, &[b'x'; 700]),
        frame(0, 0, &[0; 300]),
        frame(8, 0, b""),
        frame(2, 1, &[b'x'; 40_000]),
        frame(3, 1, b""),
    ]
    .concat();
    assert_eq!(end_of(&answer), End::Finished(40_700));
    for seed in 1..10_000 {
        play_shared(seed, &mut *sessions(), None, b"question", &answer);
    }
}

fn datagrams(first: &Target) -> datagrams::Datagrams {
    datagrams::Datagrams::new(first).unwrap()
}

#[test]
fn datagrams_carry_their_peers() {
    let peers =
        ["192.0.2.1", "2001:db8::1", "chat.example"].map(|host| Target::new(Host::parse(host), 53));
    let mut layer = datagrams(&peers[0]);
    let (mut app, mut wire) = (PacketDuplex::default(), Duplex::default());
    // A name that does not fit costs only its own datagram, also as the first and between others.
    let endless = Target::new(Host::Domain("x".repeat(256)), 53);
    for peer in [&endless, &peers[0], &endless, &peers[1], &peers[2]] {
        app.up.push(Packet {
            payload: b"hi".as_slice().into(),
            peer: peer.clone(),
        });
    }
    let env = &mut Env {
        now: Instant::now(),
        unix_time: Duration::ZERO,
        random: &mut SeededRandom(1),
    };
    layer.advance(env, &mut app, &mut wire).unwrap();
    let stream = b"\x03\x17sp.v2.udp-over-tcp.arpa\x01\xbb";
    assert_eq!(wire.up.pop().as_deref(), Some(&stream[..]));
    // The request has SOCKS5's types, the datagrams have their own.
    let first = b"\x00\x01\xc0\x00\x02\x01\x00\x35\x00\xc0\x00\x02\x01\x00\x35\x00\x02hi";
    assert_eq!(wire.up.pop().as_deref(), Some(&first[..]));
    let mut back = Vec::new();
    back.extend_from_slice(&first[8..]);
    while let Some(datagram) = wire.up.pop() {
        back.extend_from_slice(&datagram);
    }
    // Byte by byte, the same come back.
    let mut got = Vec::new();
    for byte in back {
        wire.down.push_slice(&[byte]);
        layer.advance(env, &mut app, &mut wire).unwrap();
        while let Some(packet) = app.down.pop() {
            assert_eq!(&packet.payload[..], b"hi");
            got.push(packet.peer);
        }
    }
    assert_eq!(got, peers);
}

#[test]
fn damaged_datagrams_never_hang_or_panic() {
    let mut answer = Vec::new();
    for size in [1_u16, 164, 1_200] {
        answer.extend_from_slice(&[0, 192, 0, 2, 1, 0, 53]);
        answer.extend_from_slice(&size.to_be_bytes());
        answer.extend(std::iter::repeat_n(b'x', size.into()));
    }
    let peer = Target::new(Host::parse("192.0.2.1"), 53);
    let play = |seed| {
        let layer = &mut datagrams(&peer);
        zray_simnet::hostile::play_packets(seed, layer, &peer, b"question", &answer)
    };
    assert_eq!(play(0), End::Finished(1_365));
    for seed in 1..10_000 {
        play(seed);
    }
    let mut pipe = Pipe::default();
    pipe.push_slice(b"\x07");
    let mut wire = Duplex {
        down: pipe,
        ..Duplex::default()
    };
    let env = &mut Env {
        now: Instant::now(),
        unix_time: Duration::ZERO,
        random: &mut SeededRandom(1),
    };
    let result = datagrams(&peer).advance(env, &mut PacketDuplex::default(), &mut wire);
    assert_eq!(result.unwrap_err().reason, Reason::Protocol);
}
