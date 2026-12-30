//! Streams the application gives up, beside an upload that goes on, against our own servers in virtual
//! time.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use zray_machine::{DialError, Env, Host, Random, SeededRandom, StreamId, Streams, Target};
use zray_quic::testing::{Heard, Server};
use zray_quic::{Event, Quic};
use zray_tuic::client::{Client, UdpMode};
use zray_tuic::command;

/// There and back: 50 ms.
const ONE_WAY: Duration = Duration::from_millis(25);
const UPLOAD: usize = 2_000_000;

const fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

fn target() -> Target {
    Target::new(Host::parse("chat.example"), 443)
}

struct World {
    now: Instant,
    random: SeededRandom,
    quic: Quic,
    client: Client<zray_quic::StreamId>,
    streams: Streams,
    server: Server,
    /// Datagrams on their way, by arrival; whether to the server.
    way: BTreeMap<(Instant, u64), (bool, BytesMut)>,
    count: u64,
    /// Nothing gets through before that.
    away_until: Instant,
    /// Of 1000 datagrams, each way.
    loss: u32,
    /// Bytes a second to the server, and when the line is free again.
    line: Option<(u64, Instant)>,
    /// Datagrams of the client.
    sent: usize,
    /// When the server got more of the first stream, how much it had then, and the longest wait between two
    /// such moments.
    progress: (Instant, usize, Duration),
    over: Option<DialError>,
}

impl World {
    fn new(server: Server) -> Self {
        Self::with(server, Server::client)
    }

    fn with(server: Server, client: fn(&mut Env<'_>) -> Quic) -> Self {
        let now = Instant::now();
        let mut random = SeededRandom(1);
        let quic = client(&mut env(now, &mut random));
        let mut world = Self {
            now,
            random,
            quic,
            client: Client::new([7; 16], UdpMode::Datagrams),
            streams: Streams::default(),
            server,
            way: BTreeMap::new(),
            count: 0,
            away_until: now,
            loss: 0,
            line: None,
            sent: 0,
            progress: (now, 0, Duration::ZERO),
            over: None,
        };
        world.run_for(ms(300));
        assert!(world.client.is_logged_in());
        world
    }

    fn launch(&mut self, is_to_server: bool, datagram: BytesMut) {
        self.count += 1;
        let mut chance = [0; 2];
        self.random.fill(&mut chance);
        let is_lost = u32::from(u16::from_be_bytes(chance)) % 1000 < self.loss;
        if self.now < self.away_until || is_lost {
            return;
        }
        let mut leaves = self.now;
        if let Some((rate, free)) = self.line.as_mut().filter(|_| is_to_server) {
            leaves = leaves.max(*free);
            // The queue before the line is short.
            if leaves > self.now + ms(200) {
                return;
            }
            leaves += Duration::from_secs_f64(datagram.len() as f64 / *rate as f64);
            *free = leaves;
        }
        let at = (leaves + ONE_WAY, self.count);
        self.way.insert(at, (is_to_server, datagram));
    }

    fn settle(&mut self) {
        self.quic.advance(&mut env(self.now, &mut self.random));
        while let Some(event) = self.quic.poll_event() {
            match event {
                Event::Connected => self.client.log_in(&[9; 32]),
                Event::Closed(error) => self.over = Some(error),
                _ => {}
            }
        }
        let is_alive = !self.quic.is_silent();
        self.client.advance(
            &mut env(self.now, &mut self.random),
            &mut self.quic,
            &mut self.streams,
            is_alive,
        );
        while let Some(transmit) = self.quic.transmit(&mut env(self.now, &mut self.random)) {
            self.sent += 1;
            self.launch(true, transmit.datagram);
        }
        for datagram in self.server.run(self.now) {
            self.launch(false, datagram);
        }
        let first = self.server.heard().next().unwrap_or_default();
        let (at, bytes, longest) = &mut self.progress;
        if first.bytes > *bytes {
            *longest = (*longest).max(self.now - *at);
            (*at, *bytes) = (self.now, first.bytes);
        }
    }

    fn run_for(&mut self, time: Duration) {
        let limit = self.now + time;
        loop {
            self.settle();
            let first = self.way.keys().next().map(|key| key.0);
            let wakes = [
                self.quic.wake_at(),
                self.client.wake_at(),
                self.server.wake_at(),
                first,
            ];
            let Some(next) = wakes.into_iter().flatten().min().filter(|at| *at <= limit) else {
                self.now = limit;
                return self.settle();
            };
            self.now = next.max(self.now);
            while let Some(entry) = self.way.first_entry()
                && entry.key().0 <= self.now
            {
                let (is_to_server, datagram) = entry.remove();
                if is_to_server {
                    self.server.receive(self.now, datagram);
                } else {
                    self.quic
                        .receive(&mut env(self.now, &mut self.random), datagram);
                }
            }
        }
    }

    /// A stream with `len` bytes and no end yet.
    fn send(&mut self, len: usize) -> StreamId {
        let id = self.client.open_tcp(&mut self.streams, &target());
        let up = &mut self.streams.get_mut(id).unwrap().pipes.up;
        up.push(BytesMut::zeroed(len));
        id
    }

    fn give_up(&mut self, id: StreamId) {
        self.streams.get_mut(id).unwrap().abandoned = true;
    }
}

/// Past the harness, which keeps to itself what a test that passes prints.
fn report(line: &str) {
    let _ = std::io::Write::write_all(&mut std::io::stderr(), format!("{line}\n").as_bytes());
}

fn env(now: Instant, random: &mut SeededRandom) -> Env<'_> {
    Env {
        now,
        unix_time: Duration::ZERO,
        random,
    }
}

/// How a stream is given up.
#[derive(Clone, Copy, Debug)]
enum Case {
    /// In the same turn in which it was asked for.
    AtOnce,
    /// Its first packet was lost, and it has not been repeated yet.
    Lost,
    /// Its first packet and the end of it come together, one right after the other.
    Together,
    /// The server has read its command long ago.
    Known,
}

/// What the server has read of the neighbour's upload and of the stream given up (`None`: it never came),
/// and why the connection ended.
fn neighbour(server: Server, case: Case, len: usize) -> ([Option<Heard>; 2], Option<DialError>) {
    let mut world = World::new(server);
    let upload = world.send(UPLOAD);
    world.run_for(ms(200));
    if matches!(case, Case::Lost) {
        world.away_until = world.now + ms(20);
    }
    let given_up = world.send(len);
    match case {
        Case::AtOnce => {}
        Case::Lost => world.run_for(ms(20)),
        Case::Together => world.settle(),
        Case::Known => world.run_for(ms(500)),
    }
    world.give_up(given_up);
    if let Some(entry) = world.streams.get_mut(upload) {
        entry.pipes.up.finish();
    }
    world.run_for(Duration::from_secs(60));
    // In the order they were opened: the upload was first.
    let mut heard = world.server.heard();
    let heard = [heard.next(), heard.next()];
    (heard, world.over)
}

fn command_len() -> usize {
    command::connect(&target()).unwrap().len()
}

/// All the upload came, and nothing else ever looked like all of something.
fn assert_whole(world: &mut World, what: &str) {
    let heard: Vec<_> = world.server.heard().collect();
    let first = heard[0];
    assert!(
        world.over.is_none() && first.is_ended && first.bytes == UPLOAD + command_len(),
        "{what}: {first:?}, over: {:?}",
        world.over
    );
    let others = &heard[1..];
    assert!(
        others.iter().all(|other| !other.is_ended),
        "{what}: {others:?}"
    );
    // The server need not keep them any longer.
    assert!(
        others.iter().all(|other| other.is_given_up),
        "{what}: {others:?}"
    );
}

/// Our model of a strict server closes the connection if a reset comes before the command.
#[test]
fn a_stream_given_up_leaves_its_neighbour_alone() {
    for (name, needs) in [("ordinary", 0), ("strict", command_len())] {
        for case in [Case::AtOnce, Case::Lost, Case::Together, Case::Known] {
            for len in [0, 100, 100_000] {
                let ([upload, given_up], over) = neighbour(Server::strict(needs, 1000), case, len);
                let what =
                    format!("{name}, {case:?}, {len} bytes: {upload:?}, {given_up:?}, {over:?}");
                let upload = upload.unwrap();
                assert!(over.is_none() && upload.is_ended, "{what}");
                assert_eq!(upload.bytes, UPLOAD + command_len(), "{what}");
                // One given up in the turn in which it was asked for never leaves.
                assert_eq!(given_up.is_none(), matches!(case, Case::AtOnce), "{what}");
                let is_reset = |other: Heard| other.is_given_up && !other.is_ended;
                assert!(given_up.is_none_or(is_reset), "{what}");
                assert!(given_up.is_none_or(|other| other.bytes >= needs), "{what}");
            }
        }
    }
}

/// The network goes away right after the command has left, for a few times as long as we wait. What reminds the
/// server in the pause carries data too, and must not pass for the command.
#[test]
fn a_command_lost_in_a_pause_still_comes_first() {
    let clients: [fn(&mut Env<'_>) -> Quic; 2] = [Server::client, Server::insisting_client];
    let [quiet, insisting] = clients.map(|client| {
        let mut all = 0;
        for before in [0, 10, 40, 60, 500, 1100] {
            let mut world = World::with(Server::strict(command_len(), 1000), client);
            let upload = world.send(UPLOAD);
            world.run_for(ms(200));
            let given_up = world.send(100);
            world.settle();
            world.give_up(given_up);
            world.run_for(ms(before));
            world.away_until = world.now + ms(8000);
            world.streams.get_mut(upload).unwrap().pipes.up.finish();
            let sent = world.sent;
            world.run_for(ms(8000));
            all += world.sent - sent;
            world.run_for(Duration::from_secs(82));
            assert_whole(&mut world, &format!("a pause after {before} ms"));
        }
        all
    });
    // Or there were no reminders.
    assert!(insisting > quiet, "{quiet}, {insisting}");
}

/// Two hundred one after another, on good networks and on bad ones.
#[test]
fn many_streams_given_up_leave_an_upload_alone() {
    for loss in [0, 30, 100] {
        for apart in [0, 5, 50] {
            for seed in 0..4 {
                let mut world = World::new(Server::strict(command_len(), 1000));
                world.random = SeededRandom(seed);
                world.loss = loss;
                let upload = world.send(UPLOAD);
                for _ in 0..200 {
                    let given_up = world.send(1000);
                    world.settle();
                    world.give_up(given_up);
                    world.run_for(ms(apart));
                }
                world.streams.get_mut(upload).unwrap().pipes.up.finish();
                world.run_for(Duration::from_secs(120));
                let what = format!("loss {loss} of 1000, {apart} ms apart, seed {seed}");
                assert_whole(&mut world, &what);
            }
        }
    }
}

/// What sixteen streams with much to send, all given up, cost an upload over 10 Mbit/s.
#[test]
fn streams_given_up_hold_an_upload_back_for_a_second_at_most() {
    let longest = |others: usize| {
        let mut world = World::new(Server::strict(command_len(), 1000));
        world.line = Some((1_250_000, world.now));
        let upload = world.send(UPLOAD);
        world.run_for(ms(200));
        let others: Vec<_> = (0..others).map(|_| world.send(200_000)).collect();
        world.run_for(ms(20));
        others.into_iter().for_each(|other| world.give_up(other));
        world.streams.get_mut(upload).unwrap().pipes.up.finish();
        let start = world.now;
        while !world.server.heard().next().unwrap().is_ended {
            world.run_for(ms(10));
            assert!(world.now < start + Duration::from_secs(60), "never");
        }
        assert!(world.over.is_none());
        let sent: usize = world.server.heard().skip(1).map(|other| other.bytes).sum();
        (world.progress.2, world.now - start, sent)
    };
    let (alone, with) = (longest(0), longest(16));
    report(&format!(
        "the longest wait, all of it, bytes of the others: alone {alone:.2?}, with 16 given up {with:.2?}"
    ));
    assert!(
        with.0 <= alone.0 + Duration::from_secs(1),
        "{alone:?}, {with:?}"
    );
}

/// The streams given up hold what the server allows. Whoever comes then waits until they are reset.
#[test]
fn a_new_request_waits_two_seconds_at_most_after_many_given_up() {
    for loss in [0, 30] {
        for seed in 0..8 {
            let mut world = World::new(Server::strict(command_len(), 100));
            world.random = SeededRandom(seed);
            world.loss = loss;
            for _ in 0..200 {
                let given_up = world.send(100);
                world.settle();
                world.give_up(given_up);
            }
            world.settle();
            let start = world.now;
            world.send(5000);
            let is_new = |heard: Heard| heard.bytes == command_len() + 5000;
            while !world.server.heard().any(is_new) {
                world.run_for(ms(10));
                assert!(world.over.is_none(), "{:?}", world.over);
                assert!(world.now < start + Duration::from_secs(30), "never");
            }
            let took = world.now - start;
            report(&format!(
                "loss {loss} of 1000, seed {seed}: the new request came after {took:.2?}"
            ));
            assert!(
                took <= Duration::from_secs(2),
                "loss {loss}, seed {seed}: {took:?}"
            );
        }
    }
}

/// How many datagrams giving one stream up costs a connection where nothing else happens.
#[test]
fn one_stream_given_up_costs_a_quiet_connection_few_datagrams() {
    let sent = |is_known: bool| {
        let mut world = World::new(Server::strict(command_len(), 1000));
        world.run_for(ms(2000));
        let given_up = world.send(100);
        world.run_for(ms(if is_known { 100 } else { 0 }));
        if is_known {
            // As before the change, the reset goes at once: an answer of the server is proof enough, and
            // so is the time that has passed.
            world.run_for(ms(3000));
        }
        let before = world.sent;
        world.give_up(given_up);
        world.run_for(ms(3000));
        assert!(world.over.is_none());
        let first = world.server.heard().next().unwrap();
        assert!(first.is_given_up && !first.is_ended, "{first:?}");
        world.sent - before
    };
    let (at_once, late) = (sent(true), sent(false));
    report(&format!(
        "datagrams for one stream given up: known {at_once}, unknown {late}"
    ));
    assert!(late <= at_once + 8, "{at_once}, {late}");
}
