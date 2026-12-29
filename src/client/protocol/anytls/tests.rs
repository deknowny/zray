use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::oneshot;
use zray_machine::{
    Host, Packet, PacketDuplex, PacketLayer, Pipe, SeededRandom, Stack, StreamEntry, Transparent,
};
use zray_outbound::{BoxFuture, Dialer, Opening, SystemDialer};
use zray_simnet::hostile::{End, play_shared};
use zray_simnet::messenger::{SESSION, Simple, Target as Messenger};
use zray_simnet::{Path, ServerId, Service, World};

use super::session::{PATIENCE, PAUSE};
use super::*;
use crate::client::driver::{Below, LayerStream, Recorded, Shared, SharedStream, Wire, is_cut};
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
                        // Late writes of a session are joined: the first data may stand behind it.
                        let (to, end) = address::read(data).expect("a whole address");
                        assert_eq!(to, target());
                        self.has_target = true;
                        self.inner.up.push_slice(&data[end..]);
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

/// The application's end of a stream of the bed.
struct OnBed(Arc<Mutex<Bed>>, StreamId);

impl OnBed {
    fn with<T>(&self, what: impl FnOnce(&mut StreamEntry) -> T) -> T {
        let mut bed = self.0.lock().unwrap();
        let result = what(bed.streams.get_mut(self.1).unwrap());
        bed.run(Duration::ZERO);
        result
    }
}

impl AsyncRead for OnBed {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.with(|entry| {
            let down = &mut entry.pipes.down;
            if let Some(data) = down.pop_up_to(buf.remaining()) {
                buf.put_slice(&data);
            } else if !down.is_finished() {
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        })
    }
}

impl AsyncWrite for OnBed {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.with(|entry| {
            let count = data.len().min(entry.pipes.up.room());
            entry.pipes.up.push_slice(&data[..count]);
            if count == 0 && !data.is_empty() {
                return Poll::Pending;
            }
            Poll::Ready(Ok(count))
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(|entry| entry.pipes.up.finish());
        Poll::Ready(Ok(()))
    }
}

impl Below for OnBed {
    fn has_arrived(&self) -> bool {
        self.with(|entry| entry.pipes.up.is_empty() && !entry.is_sending)
    }

    fn moves(&self) -> u64 {
        self.with(|entry| entry.pipes.up.version() + entry.moves)
    }

    fn poll_upload(&self, _cx: &mut Context<'_>) -> Poll<Upload> {
        let known = self.with(|entry| entry.known_upload());
        known.map_or(Poll::Pending, Poll::Ready)
    }
}

/// The rest of an upload stands in the connection's queue when the server answers and ends the stream, or only
/// the last piece does not find room in the network and waits in the driver or in TLS. If the network has not
/// taken it by then, nobody will: the answer is whole, and then somebody hears of it. TLS's goodbye after a
/// whole upload costs nothing.
#[tokio::test(start_paused = true)]
async fn what_waits_in_the_connections_queue_is_lost_with_the_servers_end() {
    /// How much of the queue the network does not take. `None`: it takes nothing.
    const STAYS: [Option<usize>; 4] = [None, Some(1), Some(1_000), Some(0)];
    let cases = (0..16).map(|case| (STAYS[case / 4], case & 1 != 0, case & 2 != 0));
    for (stays, ends_first, is_tls) in cases {
        let has_left = stays == Some(0);
        let what = format!(
            "{stays:?} bytes stay, TLS: {is_tls}, the application ends first: {ends_first}"
        );
        let mut bed = Bed::new(Server::default);
        let id = bed.ask(10);
        assert_eq!(bed.received(id), 14);
        bed.is_cut = true;
        let bed = Arc::new(Mutex::new(bed));
        let mut stream = LayerStream::new(Box::new(Transparent), OnBed(bed.clone(), id));
        stream.write_all(&[7; 20_000]).await.unwrap();
        if ends_first {
            stream.shutdown().await.unwrap();
        }
        // Whoever has a part of a piece keeps the rest of it.
        let mut network = None;
        {
            let mut bed = bed.lock().unwrap();
            assert!(bed.streams.get(id).unwrap().pipes.up.is_empty(), "{what}");
            let (_, link) = bed.links.iter_mut().next().unwrap();
            assert!(link.pipes.up.len() > 20_000, "{what}");
            if let Some(stays) = stays {
                let (near, far) = tokio::io::duplex(link.pipes.up.len() - stays);
                let near = Recorded::new(near, is_tls);
                let (wire, _) = network.insert((Wire::new(near), far));
                let mut cx = Context::from_waker(Waker::noop());
                wire.pump_shared(&mut link.pipes, &mut cx).unwrap();
                assert!(link.pipes.up.is_empty(), "{what}: more than a piece");
            }
            bed.deliver(&[frame(2, 1, b"answer"), frame(3, 1, b"")].concat());
        }
        let goodbye = async {
            if !ends_first {
                stream.write_all(&[21; 24]).await?;
                stream.shutdown().await?;
            }
            Ok::<_, io::Error>(())
        };
        let written = goodbye.await;
        let mut got = Vec::new();
        let read = stream.read_to_end(&mut got).await;
        assert_eq!(got, b"answer", "{what}");
        let end = written.and(read);
        assert_eq!(end.is_ok(), has_left, "{what}: {end:?}");
        assert!(end.is_ok() || is_cut(&end.unwrap_err()), "{what}");
    }
}

/// A stream with an answer behind it that has asked about a silence. The network stands still, the
/// application ends after `size` more bytes, and our end is told. Then the answer to the question comes.
fn ended_after_a_question(size: usize) -> (Bed, StreamId) {
    let mut bed = Bed::new(Server::default);
    let id = bed.ask(10);
    assert_eq!(bed.received(id), 14);
    bed.is_cut = true;
    bed.run(Duration::from_secs(46));
    let up = &mut bed.streams.get_mut(id).unwrap().pipes.up;
    up.push_slice(&vec![0; size]);
    up.finish();
    bed.run(PAUSE);
    bed.deliver(&frame(9, 0, b""));
    (bed, id)
}

/// After an answer to an earlier question the stream ends by itself when nothing moves any more. What has
/// not even gone out by then is lost.
#[test]
fn an_end_that_nobody_confirms_tells_what_did_not_leave() {
    let (mut bed, id) = ended_after_a_question(20_000);
    bed.run(PATIENCE - Duration::from_secs(1));
    assert!(!bed.streams.get(id).unwrap().pipes.down.is_ended());
    bed.run(Duration::from_secs(1));
    assert_eq!(bed.error(id), None);
    let entry = bed.streams.get(id).unwrap();
    assert!(entry.pipes.down.is_finished());
    assert_eq!(entry.upload, Upload::Cut);
}

/// The server cannot have answered an end that is still on its way.
#[test]
fn the_time_for_an_answer_begins_when_our_end_has_left() {
    let (mut bed, id) = ended_after_a_question(50_000);
    let mut pieces = 0;
    loop {
        bed.run(PATIENCE - Duration::from_secs(1));
        let entry = bed.streams.get(id).unwrap();
        assert!(!entry.pipes.down.is_ended(), "after {pieces} pieces");
        let (_, link) = bed.links.iter_mut().next().unwrap();
        if link.pipes.up.pop().is_none() {
            break;
        }
        pieces += 1;
        bed.run(Duration::ZERO);
    }
    assert!(pieces > 2);
    bed.run(Duration::from_secs(1));
    assert_eq!(bed.error(id), None);
    let entry = bed.streams.get(id).unwrap();
    assert!(entry.pipes.down.is_finished());
    assert_eq!(entry.upload, Upload::Taken);
}

/// The server has answered a question, and after that the connection died: our end is not confirmed.
#[test]
fn an_answer_from_before_our_end_does_not_confirm_it() {
    let mut bed = Bed::new(Server::default);
    let id = bed.ask(10);
    assert_eq!(bed.received(id), 14);
    bed.run(Duration::from_secs(46));
    let server = bed.servers.values().next().unwrap();
    assert!(server.seen.ends_with(&[(8, 0, 0)]));
    bed.is_cut = true;
    bed.streams.get_mut(id).unwrap().pipes.up.finish();
    bed.run(PAUSE);
    bed.run(PATIENCE);
    let reason = bed.error(id).map(|error| error.reason);
    assert_eq!(reason, Some(Reason::Timeout));
    assert!(!bed.streams.get(id).unwrap().pipes.down.is_ended());
}

/// The application has gone, and the server has answered two questions at once. What it asks itself does not
/// make our connection wait for another answer for ever.
#[test]
fn a_connection_whose_end_is_not_confirmed_is_given_up() {
    let mut bed = Bed::new(Server::default);
    let id = bed.ask(10);
    bed.is_cut = true;
    bed.run(Duration::from_secs(46));
    bed.abandon(id);
    bed.run(Duration::ZERO);
    bed.deliver(&frame(9, 0, b""));
    let take_all = |bed: &mut Bed| {
        let up = &mut bed.links.iter_mut().next().unwrap().1.pipes.up;
        let count = up.skip(usize::MAX);
        bed.run(Duration::ZERO);
        count
    };
    assert!(take_all(&mut bed) > 0);
    bed.run(PATIENCE - Duration::from_secs(1));
    bed.deliver(&frame(8, 0, b""));
    assert!(take_all(&mut bed) > 0);
    assert!(!bed.links.is_empty());
    bed.run(Duration::from_secs(1));
    assert!(bed.links.is_empty());
}

fn first_version() -> Server {
    Server {
        version: 1,
        ..Server::default()
    }
}

/// The server has answered, and the network stands still. The application has ended after `size` more bytes,
/// and our end is in the queue behind them.
fn ended_on(new_server: fn() -> Server, size: usize) -> (Bed, StreamId) {
    let mut bed = Bed::new(new_server);
    let id = bed.ask(10);
    assert_eq!(bed.received(id), 14);
    bed.is_cut = true;
    let up = &mut bed.streams.get_mut(id).unwrap().pipes.up;
    up.push_slice(&vec![0; size]);
    up.finish();
    bed.run(PAUSE);
    (bed, id)
}

/// It confirms no end, so the stream ends when that has gone out. Until then the answer goes on, and the
/// connection is for nobody else.
#[test]
fn the_first_version_ends_a_stream_when_the_rest_has_gone_out() {
    let (mut bed, id) = ended_on(first_version, 20_000);
    let before = uploaded(&bed);
    assert!(!bed.streams.get(id).unwrap().pipes.down.is_ended());
    bed.deliver(&frame(2, 1, &[7; 100]));
    assert_eq!(bed.received(id), 100);
    let other = bed.ask(20);
    assert_eq!(bed.links.iter_mut().count(), 2);
    assert!(!bed.streams.get(id).unwrap().pipes.down.is_ended());
    bed.is_cut = false;
    bed.run(Duration::ZERO);
    assert_eq!(bed.error(id), None);
    let entry = bed.streams.get(id).unwrap();
    assert!(entry.pipes.down.is_finished());
    assert_eq!(entry.upload, Upload::Taken);
    assert_eq!(uploaded(&bed) - before, 20_000);
    assert_eq!(bed.received(other), 24);
    // Now it is.
    let next = bed.ask(30);
    assert_eq!((bed.received(next), bed.servers.len()), (34, 2));
}

/// However long that takes: longer than an unused connection is kept.
#[test]
fn the_first_version_has_time_while_the_rest_moves() {
    let (mut bed, id) = ended_on(first_version, 60_000);
    let started = bed.now;
    loop {
        let (_, link) = bed.links.iter_mut().next().unwrap();
        if link.pipes.up.is_empty() {
            break;
        }
        bed.run(PATIENCE - Duration::from_secs(1));
        assert!(!bed.streams.get(id).unwrap().pipes.down.is_ended());
        let (_, link) = bed.links.iter_mut().next().unwrap();
        link.pipes.up.pop();
        bed.run(Duration::ZERO);
    }
    assert!(bed.now - started > Duration::from_secs(60));
    assert_eq!(bed.error(id), None);
    let entry = bed.streams.get(id).unwrap();
    assert!(entry.pipes.down.is_finished());
    assert_eq!(entry.upload, Upload::Taken);
}

/// The answer that came is whole, and then the application hears of the loss.
#[test]
fn the_first_version_ends_a_stream_before_the_rest_has_gone_out() {
    let (mut bed, id) = ended_on(first_version, 20_000);
    bed.deliver(&[frame(2, 1, &[7; 100]), frame(3, 1, b"")].concat());
    assert_eq!(bed.received(id), 100);
    let entry = bed.streams.get(id).unwrap();
    assert!(entry.pipes.down.is_finished());
    assert_eq!(entry.upload, Upload::Cut);
}

/// Whoever waits for the end of the answer hears of what was still here.
#[test]
fn a_connection_that_breaks_before_the_rest_has_gone_out_is_an_error() {
    for new_server in [first_version, Server::default] {
        let (mut bed, id) = ended_on(new_server, 20_000);
        let (_, link) = bed.links.iter_mut().next().unwrap();
        link.pipes.down.push_slice(&frame(2, 1, &[7; 100]));
        link.state = LinkState::Failed(DialError::new(Stage::Transport, Reason::Closed, "cut"));
        bed.run(Duration::ZERO);
        assert_eq!(bed.received(id), 100);
        let reason = bed.error(id).map(|error| error.reason);
        assert_eq!(reason, Some(Reason::Closed));
        assert!(!bed.streams.get(id).unwrap().pipes.down.is_ended());
    }
}

/// The network takes one piece after another until the answer ends: never while something waits here.
fn ended_well(new_server: fn() -> Server) -> (Bed, StreamId) {
    let (mut bed, id) = ended_on(new_server, 50_000);
    let is_ended = |bed: &Bed| bed.streams.get(id).unwrap().pipes.down.is_ended();
    while !bed.links.iter_mut().next().unwrap().1.pipes.up.is_empty() {
        assert!(!is_ended(&bed), "the rest still waits");
        let (_, link) = bed.links.iter_mut().next().unwrap();
        link.pipes.up.pop();
        bed.run(Duration::ZERO);
    }
    // The second version says that it has everything.
    assert_eq!(is_ended(&bed), new_server().version == 1);
    if !is_ended(&bed) {
        bed.deliver(&frame(9, 0, b""));
    }
    assert!(is_ended(&bed));
    (bed, id)
}

/// Nobody would hear of it any more, so there is nothing left to lose.
#[test]
fn a_connection_that_breaks_after_the_end_costs_nothing() {
    for new_server in [first_version, Server::default] {
        let (mut bed, id) = ended_well(new_server);
        let (_, link) = bed.links.iter_mut().next().unwrap();
        assert!(link.pipes.up.is_empty());
        link.state = LinkState::Failed(DialError::new(Stage::Transport, Reason::Closed, "cut"));
        bed.run(Duration::ZERO);
        assert!(bed.links.is_empty());
        assert_eq!(bed.error(id), None);
        assert_eq!(bed.streams.get(id).unwrap().upload, Upload::Taken);
    }
}

/// A closed client stops as soon as it has no streams, and its connections with it.
#[test]
fn a_client_that_is_closed_after_the_end_takes_nothing_along() {
    for new_server in [first_version, Server::default] {
        let (mut bed, id) = ended_well(new_server);
        bed.abandon(id);
        bed.run(Duration::ZERO);
        assert!(bed.streams.is_empty());
        let (_, link) = bed.links.iter_mut().next().unwrap();
        assert!(link.pipes.up.is_empty());
    }
}

/// Nobody waits for ever, and nobody else gets such a connection.
#[test]
fn the_first_version_does_not_wait_for_a_network_that_stands_still() {
    let (mut bed, id) = ended_on(first_version, 20_000);
    bed.run(PATIENCE - Duration::from_secs(1));
    assert!(!bed.streams.get(id).unwrap().pipes.down.is_ended());
    bed.run(Duration::from_secs(1));
    assert_eq!(bed.error(id), None);
    let entry = bed.streams.get(id).unwrap();
    assert!(entry.pipes.down.is_finished());
    assert_eq!(entry.upload, Upload::Cut);
    bed.ask(20);
    assert_eq!(bed.links.iter_mut().count(), 2);
}

/// The application goes while its end is on its way. A closed client runs on for as long as there are
/// streams, so this one has to stay until the rest has gone out, and no longer.
#[test]
fn a_closed_client_stays_until_the_rest_has_gone_out() {
    for new_server in [first_version, Server::default] {
        let (mut bed, id) = ended_on(new_server, 20_000);
        let before = uploaded(&bed);
        bed.abandon(id);
        bed.run(Duration::from_secs(9));
        assert!(!bed.streams.is_empty());
        bed.is_cut = false;
        bed.run(Duration::ZERO);
        assert_eq!(uploaded(&bed) - before, 20_000);
        assert!(bed.streams.is_empty(), "nothing is on its way");

        let (mut bed, id) = ended_on(new_server, 20_000);
        bed.abandon(id);
        bed.run(LINGER);
        assert!(bed.streams.is_empty());
    }
}

/// No question stands behind the end, so there will be no answer to it from the second version either.
#[test]
fn a_version_that_shows_after_our_end_changes_nothing() {
    let (mut bed, id) = ended_on(first_version, 20_000);
    bed.deliver(&frame(10, 0, b"v=2"));
    assert!(!bed.streams.get(id).unwrap().pipes.down.is_ended());
    bed.is_cut = false;
    bed.run(Duration::ZERO);
    let entry = bed.streams.get(id).unwrap();
    assert!(entry.pipes.down.is_finished());
    assert_eq!(entry.upload, Upload::Taken);
    let next = bed.ask(20);
    assert_eq!((bed.received(next), bed.servers.len()), (24, 1));
}

/// How long a silent server gets in the tests below.
const SOON: Duration = Duration::from_secs(1);

/// The application sends and ends, and the network takes one piece after another, for longer than a silent
/// server gets. Nobody hears an error meanwhile.
async fn sent_slowly(bed: &Arc<Mutex<Bed>>, id: StreamId) -> LayerStream<OnBed> {
    let mut stream = LayerStream::new(Box::new(Transparent), OnBed(bed.clone(), id))
        .parting(Parting::new(true, true).patient_for(SOON));
    stream.write_all(&[7; 60_000]).await.unwrap();
    stream.shutdown().await.unwrap();
    let (started, before) = (Instant::now(), bed.lock().unwrap().now);
    let all = {
        let mut bed = bed.lock().unwrap();
        bed.run(PAUSE);
        bed.links.iter_mut().next().unwrap().1.pipes.up.added()
    };
    loop {
        let waited = tokio::time::timeout(SOON * 3 / 10, stream.read(&mut [0; 10])).await;
        assert!(waited.is_err(), "the rest still waits: {waited:?}");
        let mut bed = bed.lock().unwrap();
        bed.run(Duration::from_secs(10));
        let (_, link) = bed.links.iter_mut().next().unwrap();
        link.pipes.up.pop();
        // Our questions may follow.
        let is_out = link.pipes.up.removed() >= all;
        bed.run(Duration::ZERO);
        if is_out {
            break;
        }
    }
    assert!(started.elapsed() > SOON);
    assert!(bed.lock().unwrap().now - before > Duration::from_secs(30));
    stream
}

#[tokio::test]
async fn a_whole_answer_ends_well_on_a_slow_line() {
    let mut bed = Bed::new(first_version);
    let id = bed.ask(10);
    assert_eq!(bed.received(id), 14);
    bed.is_cut = true;
    let mut stream = sent_slowly(&Arc::new(Mutex::new(bed)), id).await;
    assert_eq!(stream.read(&mut [0; 10]).await.unwrap(), 0);
}

/// The server has reached the target, and the network takes nothing more by itself.
fn unanswered() -> (Arc<Mutex<Bed>>, StreamId) {
    let mut bed = Bed::new(Server::default);
    bed.is_cut = true;
    let id = bed.ask(10);
    bed.deliver(&[frame(10, 0, b"v=2"), frame(7, 1, b"")].concat());
    (Arc::new(Mutex::new(bed)), id)
}

#[tokio::test]
async fn an_answer_may_begin_after_a_slow_upload() {
    let (bed, id) = unanswered();
    let mut stream = sent_slowly(&bed, id).await;
    let answer = [frame(2, 1, b"answer"), frame(3, 1, b"")].concat();
    bed.lock().unwrap().deliver(&answer);
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"answer");
}

#[tokio::test]
async fn a_server_that_is_silent_after_a_slow_upload_is_given_up() {
    let (bed, id) = unanswered();
    let mut stream = sent_slowly(&bed, id).await;
    let end = tokio::time::timeout(SOON * 10, stream.read(&mut [0; 10])).await;
    assert!(end.is_ok(), "nobody gives up");
    let error = end.unwrap().unwrap_err().to_string();
    assert!(error.contains("silent after our end"), "{error}");
}

/// The application's end waits while the connection's queue moves, be it by a byte, and 2 s longer.
#[tokio::test(start_paused = true)]
async fn an_end_waits_for_the_connections_queue_while_that_moves() {
    let (bed, id) = unanswered();
    let mut stream = LayerStream::new(Box::new(Transparent), OnBed(bed.clone(), id));
    stream.write_all(&[7; 200_000]).await.unwrap();
    for _ in 0..3 {
        let pause = Duration::from_millis(1_500);
        let waited = tokio::time::timeout(pause, stream.shutdown()).await;
        assert!(waited.is_err(), "it still moves: {waited:?}");
        let mut bed = bed.lock().unwrap();
        let (_, link) = bed.links.iter_mut().next().unwrap();
        assert_eq!(link.pipes.up.skip(1), 1);
        bed.run(Duration::ZERO);
    }
    let started = tokio::time::Instant::now();
    stream.shutdown().await.unwrap();
    let took = started.elapsed().as_millis();
    assert!(took.abs_diff(2_000) < 100, "{took} ms");
}

/// Whether some of a stream still waits in the connection's queue, and how often that has moved.
fn on_its_way(bed: &Bed, id: StreamId) -> (bool, u64) {
    let entry = bed.streams.get(id).unwrap();
    (entry.is_sending, entry.moves)
}

/// The network takes all but the last `rest` bytes.
fn take_but(bed: &mut Bed, rest: usize) {
    let (_, link) = bed.links.iter_mut().next().unwrap();
    let size = link.pipes.up.len() - rest;
    assert!(size > 0);
    link.pipes.up.skip(size);
    bed.run(Duration::ZERO);
}

#[test]
fn a_stream_is_on_its_way_until_its_end_has_gone_out_or_it_is_over() {
    let (mut bed, id) = ended_on(first_version, 20_000);
    let (is_sending, before) = on_its_way(&bed, id);
    assert!(is_sending);
    take_but(&mut bed, 1);
    let last = on_its_way(&bed, id);
    assert_eq!(last, (true, before + 1), "a byte of our end");
    bed.deliver(&frame(3, 1, b""));
    assert!(bed.streams.get(id).unwrap().pipes.down.is_ended());
    assert!(!on_its_way(&bed, id).0, "the server has ended it");

    let (mut bed, id) = ended_on(Server::default, 20_000);
    assert!(on_its_way(&bed, id).0);
    let (_, link) = bed.links.iter_mut().next().unwrap();
    link.state = LinkState::Failed(DialError::new(Stage::Transport, Reason::Closed, "cut"));
    bed.run(Duration::ZERO);
    assert!(bed.error(id).is_some());
    assert!(!on_its_way(&bed, id).0, "the connection broke");
}

/// Neither our answers to the server nor the rest of the stream before count.
#[test]
fn only_a_streams_own_data_is_on_its_way() {
    let mut bed = Bed::new(Server::default);
    let id = bed.ask(10);
    bed.is_cut = true;
    let before = on_its_way(&bed, id);
    assert!(!before.0);
    bed.deliver(&frame(8, 0, b""));
    take_but(&mut bed, 0);
    assert_eq!(on_its_way(&bed, id), before, "an answer to the server");

    let (mut bed, id) = ended_on(first_version, 20_000);
    bed.abandon(id);
    let next = bed.streams.add();
    bed.run(Duration::ZERO);
    assert_eq!(bed.links.iter_mut().count(), 1);
    assert!(!on_its_way(&bed, next).0, "it has sent nothing");
    let up = &mut bed.streams.get_mut(next).unwrap().pipes.up;
    up.push_slice(b"data");
    bed.run(Duration::ZERO);
    assert!(on_its_way(&bed, next).0);
}

/// The target has answered something before the upload, as in a handshake. Its answer to the upload gets its
/// time from the moment when the last of that has gone out. If there is none, the end is an ordinary one.
#[test]
fn the_pause_before_our_end_begins_when_the_upload_has_left() {
    for new_server in [first_version, Server::default] {
        let mut bed = Bed::new(new_server);
        let id = bed.ask(10);
        assert_eq!(bed.received(id), 14);
        bed.is_cut = true;
        let up = &mut bed.streams.get_mut(id).unwrap().pipes.up;
        up.push_slice(&[7; 60_000]);
        up.finish();
        bed.run(Duration::ZERO);
        for rest in [50_000, 40_000, 30_000, 20_000, 10_000, 0] {
            bed.run(Duration::from_secs(5));
            take_but(&mut bed, rest);
        }
        bed.run(PAUSE - Duration::from_secs(1));
        let is_ended = |bed: &Bed| bed.streams.get(id).unwrap().pipes.down.is_ended();
        assert!(!is_ended(&bed), "our end went out with the data");
        let is_quiet = |bed: &mut Bed| bed.links.iter_mut().all(|(_, one)| one.pipes.up.is_empty());
        assert!(is_quiet(&mut bed));
        bed.run(Duration::from_secs(1));
        assert!(!is_quiet(&mut bed));
        take_but(&mut bed, 0);
        if new_server().version == 2 {
            bed.deliver(&frame(9, 0, b""));
        }
        assert!(is_ended(&bed));
        assert_eq!(bed.error(id), None);
        assert_eq!(bed.streams.get(id).unwrap().upload, Upload::Taken);
    }
}

/// Everything had gone out, and the wait for the server's end began. When our end follows, the driver has a
/// reason to look again.
#[test]
fn our_end_on_its_way_is_news() {
    let mut bed = Bed::new(Server::default);
    let id = bed.ask(10);
    assert_eq!(bed.received(id), 14);
    bed.is_cut = true;
    let up = &mut bed.streams.get_mut(id).unwrap().pipes.up;
    up.push_slice(&[7; 100]);
    up.finish();
    bed.run(Duration::ZERO);
    take_but(&mut bed, 0);
    assert!(!on_its_way(&bed, id).0);
    let before = bed.streams.get(id).unwrap().version();
    bed.run(PAUSE);
    assert!(on_its_way(&bed, id).0);
    let after = bed.streams.get(id).unwrap().version();
    assert_ne!(after, before, "nobody looks again");
}

/// A target without an answer is given its time from the moment when the last of the upload has gone out.
#[test]
fn the_time_for_a_first_answer_begins_when_the_upload_has_left() {
    let mut bed = Bed::new(first_version);
    bed.is_cut = true;
    let id = bed.ask(10);
    let up = &mut bed.streams.get_mut(id).unwrap().pipes.up;
    up.push_slice(&[7; 60_000]);
    up.finish();
    let started = bed.now;
    loop {
        bed.run(Duration::from_secs(10));
        let (_, link) = bed.links.iter_mut().next().unwrap();
        link.pipes.up.pop();
        if link.pipes.up.is_empty() {
            break;
        }
        bed.run(Duration::ZERO);
    }
    assert!(bed.now - started > Duration::from_secs(30));
    bed.run(Duration::from_secs(29));
    assert!(bed.error(id).is_none(), "our end went out too early");
    let has_end = |bed: &mut Bed| !bed.links.iter_mut().next().unwrap().1.pipes.up.is_empty();
    assert!(!has_end(&mut bed));
    bed.run(Duration::from_secs(1));
    assert!(has_end(&mut bed));
    take_but(&mut bed, 0);
    let reason = bed.error(id).map(|error| error.reason);
    assert_eq!(reason, Some(Reason::Timeout));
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
    stream_over(Arc::new(SystemDialer), listener).await
}

async fn stream_over(dialer: Arc<dyn Dialer>, listener: &TcpListener) -> LayerStream<SharedStream> {
    let server = listener.local_addr().unwrap().into();
    let platform = Platform::new(dialer);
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

/// What a target that has read nothing does after the application's end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Then {
    /// Reads everything, answers and ends the stream.
    Reads,
    /// The same, but the application left right after its end.
    ReadsAlone,
    /// Answers and ends the stream without having read a byte.
    Ends,
    /// The whole connection breaks.
    Breaks,
}

/// Takes nothing until it is told how much the application has sent. Gives back what it took.
async fn answer_late(
    listener: &TcpListener,
    size: oneshot::Receiver<usize>,
    then: Then,
) -> Vec<u8> {
    let (mut stream, _) = listener.accept().await.unwrap();
    let size = size.await.unwrap();
    if then == Then::Breaks {
        return Vec::new();
    }
    let (mut server, mut wire) = (Server::default(), Duplex::new(usize::MAX));
    let mut buffer = vec![0; 64 * 1024];
    while then != Then::Ends && server.inner.up.len() < size {
        let count = stream.read(&mut buffer).await.unwrap();
        assert!(count > 0, "ended after {}", server.inner.up.len());
        wire.up.push_slice(&buffer[..count]);
        server.read(&mut wire);
        while let Some(part) = wire.down.pop() {
            stream.write_all(&part).await.unwrap();
        }
    }
    let end = [frame(2, 1, b"answer"), frame(3, 1, b"")].concat();
    stream.write_all(&end).await.unwrap();
    let mut taken = Vec::new();
    while let Some(part) = server.inner.up.pop() {
        taken.extend_from_slice(&part);
    }
    // The connection is for others, too.
    while let Ok(count @ 1..) = stream.read(&mut buffer).await {
        wire.up.push_slice(&buffer[..count]);
        server.read(&mut wire);
        while let Some(part) = wire.down.pop() {
            let _ = stream.write_all(&part).await;
        }
    }
    taken
}

/// How much the system holds of what nobody reads.
const HELD: u32 = 64 * 1024;

/// Its connections hold [`HELD`].
#[derive(Debug)]
struct NarrowDialer;

impl Dialer for NarrowDialer {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<std::net::IpAddr>>> {
        SystemDialer.resolve(host)
    }

    fn connect(&self, address: std::net::SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
        Box::pin(async move {
            let socket = TcpSocket::new_v4()?;
            socket.set_send_buffer_size(HELD)?;
            let stream = socket.connect(address).await?;
            stream.set_nodelay(true)?;
            Ok(stream)
        })
    }

    fn bind_udp(&self, peer: std::net::IpAddr) -> io::Result<std::net::UdpSocket> {
        SystemDialer.bind_udp(peer)
    }
}

/// The same for the server's side.
fn narrow_listener() -> TcpListener {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(HELD).unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    socket.listen(1).unwrap()
}

/// The target takes no more, and the application reads only after its end: that end must not wait for ever.
/// What was still here arrives later, also without the application, or the reader hears that it did not.
#[tokio::test]
async fn an_end_behind_a_target_that_does_not_read_is_let_through() {
    // How much more than finds room is with the layer. Otherwise nothing may be there, and then there is
    // nothing to wait for.
    tokio::join!(
        ends_behind_a_full_connection(0),
        ends_behind_a_full_connection(100_000)
    );
}

async fn ends_behind_a_full_connection(more: usize) {
    // More than the system's buffers take.
    let data: Vec<u8> = (0..=250).cycle().take(32 << 20).collect();
    for then in [Then::Reads, Then::ReadsAlone, Then::Ends, Then::Breaks] {
        let listener = narrow_listener();
        let (tell, size) = oneshot::channel();
        let application = async {
            let mut stream = stream_over(Arc::new(NarrowDialer), &listener).await;
            let mut sent = 0;
            // Windows takes as much again 1 to 2.1 s after the connection stood still, also of a bare socket.
            // There it was once in 6 s; if it comes again, the pause begins anew.
            let pause = Duration::from_secs(3);
            while let Ok(count) = tokio::time::timeout(pause, stream.write(&data[sent..])).await {
                sent += count.unwrap();
                assert!(sent < data.len(), "everything finds room");
            }
            if more > 0 {
                stream.stuff(&data[sent..sent + more]);
                sent += more;
            }
            let before = stream.left();
            assert!(before[0] >= more, "the layer has less: {before:?}");
            let started = Instant::now();
            let ending = tokio::time::timeout(Duration::from_secs(10), stream.shutdown()).await;
            ending.expect("the end waits for ever").unwrap();
            let took = started.elapsed();
            let after = stream.left();
            let what =
                format!("{then:?}, {more} more: {took:?}, {sent} written, {before:?}, {after:?}");
            println!("{what}");
            // It waits for what the stream below has not got yet, and for nothing else.
            let limits = if before[0] > 0 { 2..9 } else { 0..2 };
            assert!(limits.contains(&took.as_secs()), "{what}");
            // Whoever is told that all is well while some of it is still here must hear of a loss later.
            assert!(after[1] + after[2] > 0, "the connection takes more: {what}");
            assert!(stream.is_in_doubt(), "nobody would hear of a loss: {what}");
            if then == Then::ReadsAlone {
                drop(stream);
                tell.send(sent).unwrap();
                return sent;
            }
            tell.send(sent).unwrap();
            let mut got = Vec::new();
            let end = stream.read_to_end(&mut got).await;
            match (then, end) {
                (Then::Reads, Ok(_)) => assert_eq!(got, b"answer"),
                (Then::Ends, Err(error)) => {
                    assert_eq!(got, b"answer");
                    assert!(is_cut(&error), "{error}");
                }
                (Then::Breaks, Err(_)) => assert_eq!(got, b""),
                (_, end) => panic!("{then:?}: {end:?}"),
            }
            sent
        };
        let both = async { tokio::join!(application, answer_late(&listener, size, then)) };
        let both = tokio::time::timeout(Duration::from_secs(60), both).await;
        let (sent, taken) = both.unwrap_or_else(|_| panic!("{then:?}: hangs"));
        assert!(
            matches!(then, Then::Ends | Then::Breaks) || taken == data[..sent],
            "{then:?}: {} bytes of {sent}",
            taken.len()
        );
    }
}

/// A stream with an answer behind it, `size` bytes of upload and its end. The network has just stopped, and
/// the application goes.
fn left_behind(new_server: fn() -> Server, size: usize) -> (Bed, StreamId) {
    let mut bed = Bed::new(new_server);
    let id = bed.ask(10);
    assert_eq!(bed.received(id), 14);
    bed.is_cut = true;
    let up = &mut bed.streams.get_mut(id).unwrap().pipes.up;
    up.push_slice(&vec![0; size]);
    up.finish();
    bed.run(Duration::ZERO);
    bed.abandon(id);
    bed.run(Duration::ZERO);
    (bed, id)
}

/// How much data the first server has got.
fn uploaded(bed: &Bed) -> usize {
    let seen = bed.servers.values().next().unwrap().seen.iter();
    seen.filter(|seen| seen.0 == 2).map(|seen| seen.2).sum()
}

/// The application has gone after its end. All it sent arrives, and then the end; nobody gets the answer,
/// neither does the next stream.
#[test]
fn an_upload_outlives_its_application() {
    // The second fits into the connection's queue.
    for size in [200_000, 20_000] {
        let (mut bed, id) = left_behind(Server::default, size);
        let before = uploaded(&bed);
        for _ in 0..3 {
            bed.deliver(&frame(2, 1, &[7; 60_000]));
        }
        let (_, link) = bed.links.iter_mut().next().unwrap();
        assert!(link.pipes.down.is_empty(), "{size}: the answer waits");
        assert_eq!(bed.received(id), 0, "{size}");
        bed.run(Duration::from_secs(9));
        // Its connection is not for others yet.
        let other = bed.ask(20);
        assert_eq!(bed.links.iter_mut().count(), 2, "{size}");
        bed.is_cut = false;
        bed.run(Duration::ZERO);
        assert_eq!(uploaded(&bed) - before, size);
        let server = bed.servers.values().next().unwrap();
        assert!(server.seen.ends_with(&[(3, 1, 0), (8, 0, 0)]), "{size}");
        assert!(bed.streams.get(id).is_none(), "{size}");
        assert_eq!(bed.received(other), 24, "{size}");
        let next = bed.ask(30);
        assert_eq!((bed.received(next), bed.servers.len()), (34, 2), "{size}");
    }
}

/// The first version confirms no end, so only the queue shows what is still here. Not even another network
/// may take that along.
#[test]
fn an_upload_outlives_its_application_with_the_first_version() {
    let first = || Server {
        version: 1,
        ..Server::default()
    };
    for (size, is_changed) in [
        (20_000, false),
        (20_000, true),
        (200_000, false),
        (200_000, true),
    ] {
        let what = format!("{size}, another network: {is_changed}");
        let (mut bed, _) = left_behind(first, size);
        let before = uploaded(&bed);
        if is_changed {
            bed.machine.network_changed(bed.now);
        }
        bed.run(Duration::from_secs(9));
        assert!(!bed.streams.is_empty(), "{what}");
        bed.is_cut = false;
        bed.run(Duration::ZERO);
        assert_eq!(uploaded(&bed) - before, size, "{what}");
        let server = bed.servers.values().next().unwrap();
        assert!(server.seen.ends_with(&[(3, 1, 0)]), "{what}");
        assert!(bed.streams.is_empty(), "{what}");
        // Of a connection from the old network nothing more is wanted.
        assert_eq!(bed.links.is_empty(), is_changed, "{what}");
    }
    // The network never takes it.
    let (mut bed, _) = left_behind(first, 20_000);
    bed.machine.network_changed(bed.now);
    bed.run(Duration::from_secs(10));
    assert!(bed.streams.is_empty() && !bed.links.is_empty());
    bed.run(Duration::from_secs(50));
    assert!(bed.links.is_empty());
}

/// The end stands behind all of the upload, so it says nothing wrong whenever it arrives: the stream goes
/// when its time is up, and the connection stays.
#[test]
fn an_end_that_is_told_costs_no_connection() {
    let (mut bed, _) = left_behind(Server::default, 20_000);
    let before = uploaded(&bed);
    bed.run(Duration::from_secs(10));
    assert!(bed.streams.is_empty() && !bed.links.is_empty());
    bed.is_cut = false;
    bed.run(Duration::ZERO);
    assert_eq!(uploaded(&bed) - before, 20_000);
    let next = bed.ask(30);
    assert_eq!((bed.received(next), bed.servers.len()), (34, 1));
}

/// What the queue has let go may still be on the way, and the last stream keeps the connection alive.
#[test]
fn an_upload_is_through_when_the_server_confirms_its_end() {
    let (mut bed, _) = left_behind(Server::default, 20_000);
    let (_, link) = bed.links.iter_mut().next().unwrap();
    assert!(link.pipes.up.skip(usize::MAX) > 20_000);
    bed.run(Duration::from_secs(1));
    assert!(!bed.streams.is_empty());
    bed.deliver(&frame(9, 0, b""));
    assert!(bed.streams.is_empty());
}

/// The target never reads again. The stream does not stay for ever, and no end says that this was all.
#[test]
fn an_upload_without_its_application_does_not_wait_for_ever() {
    for (moves, stays) in [(false, 10), (true, 30)] {
        let (mut bed, _) = left_behind(Server::default, 400_000);
        for second in 1..stays {
            bed.run(Duration::from_secs(1));
            assert!(!bed.streams.is_empty(), "{moves}: {second} s");
            let (_, link) = bed.links.iter_mut().next().unwrap();
            assert!(link.pipes.up.len() < 100_000);
            if moves && u32::is_multiple_of(second, 5) {
                link.pipes.up.pop();
            }
        }
        bed.run(Duration::from_secs(1));
        assert!(bed.streams.is_empty() && bed.links.is_empty(), "{moves}");
        assert_eq!(bed.machine.wake_at(), None);
        let server = bed.servers.values().next().unwrap();
        assert!(server.seen.iter().all(|seen| seen.0 != 3), "{moves}");
    }
}

/// Without an end there is nothing to see through, and neither is there after the server's word.
#[test]
fn an_upload_that_nobody_needs_does_not_stay() {
    let mut bed = Bed::new(Server::default);
    let id = bed.ask(10);
    bed.is_cut = true;
    let up = &mut bed.streams.get_mut(id).unwrap().pipes.up;
    up.push_slice(&[0; 200_000]);
    bed.run(Duration::ZERO);
    bed.abandon(id);
    bed.run(Duration::ZERO);
    assert!(bed.streams.is_empty());

    let (mut bed, _) = left_behind(Server::default, 200_000);
    assert!(!bed.streams.is_empty());
    bed.deliver(&frame(3, 1, b""));
    assert!(bed.streams.is_empty() && !bed.links.is_empty());

    let (mut bed, _) = left_behind(Server::default, 200_000);
    let (_, link) = bed.links.iter_mut().next().unwrap();
    link.state = LinkState::Failed(DialError::new(Stage::Transport, Reason::Closed, "cut"));
    bed.run(Duration::ZERO);
    assert!(bed.streams.is_empty() && bed.links.is_empty());
}

/// Uploads without an application are memory for nobody: the oldest go when there are too many of them, or
/// too many bytes.
#[test]
fn not_many_uploads_outlive_their_applications() {
    for (count, size) in [(MOST_LEAVING + 1, 90_000), (80, 300_000)] {
        let mut bed = Bed::new(Server::default);
        bed.is_cut = true;
        let ids: Vec<_> = (0..count).map(|_| bed.streams.add()).collect();
        for id in &ids {
            let up = &mut bed.streams.get_mut(*id).unwrap().pipes.up;
            up.push_slice(&vec![0; size]);
            up.finish();
        }
        bed.run(Duration::ZERO);
        for id in &ids {
            bed.abandon(*id);
        }
        bed.run(Duration::ZERO);
        let stay: Vec<_> = ids.iter().filter_map(|id| bed.streams.get(*id)).collect();
        let unsent: Vec<_> = stay.iter().map(|entry| entry.pipes.up.len()).collect();
        let all: usize = unsent.iter().sum();
        assert!(all <= MOST_UNSENT, "{all} bytes");
        assert!(stay.len() == MOST_LEAVING || all + size > MOST_UNSENT);
        assert!(bed.streams.get(ids[0]).is_none() && bed.streams.get(ids[count - 1]).is_some());
        assert_eq!(bed.links.iter_mut().count(), unsent.len());
    }
}

/// If there are too many, one whose end is told goes first: that costs nothing. If the bytes are too many, it
/// would free none of them.
#[test]
fn an_upload_with_its_end_told_goes_only_when_that_helps() {
    let many = [vec![90_000; MOST_LEAVING], vec![20_000]].concat();
    let large = [vec![20_000], vec![300_000; 80]].concat();
    for (sizes, goes) in [(many, MOST_LEAVING), (large, 1)] {
        let mut bed = Bed::new(Server::default);
        bed.is_cut = true;
        let ids: Vec<_> = sizes.iter().map(|_| bed.streams.add()).collect();
        for (id, size) in ids.iter().zip(&sizes) {
            let up = &mut bed.streams.get_mut(*id).unwrap().pipes.up;
            up.push_slice(&vec![0; *size]);
            up.finish();
        }
        bed.run(Duration::ZERO);
        for id in &ids {
            bed.abandon(*id);
        }
        bed.run(Duration::ZERO);
        assert!(bed.streams.get(ids[0]).is_some(), "{goes}");
        assert!(bed.streams.get(ids[goes]).is_none(), "{goes}");
    }
}

/// Nothing else may happen until then.
#[test]
fn the_machine_comes_back_when_the_time_of_an_upload_is_up() {
    // The first version leaves no question that would wake it before.
    let first = || Server {
        version: 1,
        ..Server::default()
    };
    let (bed, _) = left_behind(first, 20_000);
    assert_eq!(bed.machine.wake_at(), Some(bed.now + LINGER));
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

/// Several questions were open when our end was told. Every answer to one of them is a sign that the server is
/// there, so the time for the last one begins anew.
#[test]
fn every_answer_to_an_earlier_question_gives_more_time() {
    let mut bed = Bed::new(Server::default);
    let id = bed.ask(10);
    assert_eq!(bed.received(id), 14);
    bed.is_cut = true;
    bed.run(Duration::from_secs(46));
    // Late data makes the first question needless, but its answer still comes.
    bed.deliver(&frame(2, 1, &[7; 100]));
    assert_eq!(bed.received(id), 100);
    bed.run(Duration::from_secs(46));
    bed.streams.get_mut(id).unwrap().pipes.up.finish();
    bed.run(PAUSE);
    for number in 1..=2 {
        bed.deliver(&frame(9, 0, b""));
        bed.run(PATIENCE - Duration::from_secs(1));
        let is_ended = bed.streams.get(id).unwrap().pipes.down.is_ended();
        assert!(!is_ended, "after answer {number}");
    }
    bed.deliver(&frame(9, 0, b""));
    assert!(bed.streams.get(id).unwrap().pipes.down.is_finished());
    // It is not one that nobody confirmed: the connection stays.
    assert_eq!((bed.error(id), bed.links.iter_mut().count()), (None, 1));
}

/// More than an application's pipe takes.
const MUCH: usize = 5 * 60_000;

/// It comes for the first stream, and the application reads nothing for so long that a silent server would be
/// given up.
fn leave_unread(bed: &mut Bed) {
    bed.deliver(&frame(2, 1, &[7; MUCH / 5]).repeat(5));
    bed.run(Duration::from_secs(200));
}

/// Now it reads all.
fn read_all(bed: &mut Bed, id: StreamId) -> usize {
    let mut all = 0;
    loop {
        let count = bed.received(id);
        if count == 0 {
            return all;
        }
        all += count;
        bed.run(Duration::ZERO);
    }
}

/// What the server sends waits here, so its silence means nothing: no question, no end, and no waking up for
/// a time that has passed.
#[test]
fn a_server_is_not_silent_while_the_application_does_not_read() {
    let mut bed = Bed::new(Server::default);
    let id = bed.ask(10);
    assert_eq!(bed.received(id), 14);
    leave_unread(&mut bed);
    let server = bed.servers.values().next().unwrap();
    assert!(server.seen.iter().all(|(command, ..)| *command != 8));
    assert_eq!(bed.error(id), None);
    assert_eq!(read_all(&mut bed, id), MUCH);
    assert_eq!(bed.error(id), None);
}

/// The same after our end, when an answer to an earlier question has come: the stream does not end before the
/// application has read everything.
#[test]
fn an_end_that_nobody_confirms_waits_for_the_application() {
    let (mut bed, id) = ended_after_a_question(10);
    leave_unread(&mut bed);
    assert_eq!(bed.error(id), None);
    assert_eq!(read_all(&mut bed, id), MUCH);
    assert!(!bed.streams.get(id).unwrap().pipes.down.is_ended());
    bed.run(PATIENCE);
    assert!(bed.streams.get(id).unwrap().pipes.down.is_finished());
    assert_eq!(bed.error(id), None);
}

/// With the first version the stream ends when our end has gone out, but not in front of an answer that waits.
#[test]
fn the_first_version_waits_for_the_application_too() {
    let (mut bed, id) = ended_on(first_version, 20_000);
    leave_unread(&mut bed);
    let (_, link) = bed.links.iter_mut().next().unwrap();
    assert!(link.pipes.up.skip(usize::MAX) > 20_000);
    bed.run(Duration::ZERO);
    assert_eq!(read_all(&mut bed, id), MUCH);
    assert_eq!(bed.error(id), None);
    let entry = bed.streams.get(id).unwrap();
    assert!(entry.pipes.down.is_finished());
    assert_eq!(entry.upload, Upload::Taken);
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
    assert_eq!(bed.streams.get(id).unwrap().upload, Upload::Awaited);
    bed.is_cut = true;
    bed.run(Duration::from_secs(70));
    assert_eq!(bed.error(id).unwrap().reason, Reason::Timeout);
    // All had left, and nobody will tell any more.
    assert_eq!(bed.streams.get(id).unwrap().upload, Upload::Untold);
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
