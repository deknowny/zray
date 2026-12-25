//! The messenger's steps over good and bad networks, and the promise all of it rests on: one
//! seed, one run.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use zray_machine::{DialError, Duplex, Env, Layer, Reason, Transparent};
use zray_simnet::messenger::{SESSION, Simple, Step, Target};
use zray_simnet::{
    Burst, Censor, Client, Cut, Fate, Freeze, HandshakeLimit, Host, PacketService, Path, Peer,
    ServerId, Service, Side, SocketId, What, World,
};

const SERVER: ServerId = ServerId(0);

const fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

/// A pretend TLS: a hello of some size, a short answer, then everything as it is.
struct Hello {
    size: usize,
    sent: bool,
    answered: bool,
}

impl Hello {
    const fn new(size: usize) -> Self {
        Self {
            size,
            sent: false,
            answered: false,
        }
    }
}

impl Layer for Hello {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        if !self.sent {
            self.sent = true;
            let mut hello = BytesMut::zeroed(5 + self.size);
            env.random.fill(&mut hello[5..]);
            hello[..3].copy_from_slice(&[0x16, 3, 1]);
            hello[3..5].copy_from_slice(&(self.size as u16).to_be_bytes());
            wire.up.push(hello);
        }
        self.answered = self.answered || wire.down.take(100).is_some();
        if self.answered {
            Transparent.advance(env, app, wire)?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct HelloServer {
    greeted: bool,
    target: Target,
}

impl Service for HelloServer {
    fn advance(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        if !self.greeted {
            let Some(head) = wire.up.peek(5) else {
                return Ok(());
            };
            let size = 5 + usize::from(u16::from_be_bytes([head[3], head[4]]));
            if wire.up.take(size).is_none() {
                return Ok(());
            }
            self.greeted = true;
            wire.down.push(BytesMut::zeroed(100));
        }
        self.target.advance(env, wire)
    }
}

fn plain(seed: u64, path: Path, steps: &[Step]) -> World<Simple> {
    let client = Simple::new(SERVER, steps, || Box::new(Transparent));
    let mut world = World::new(seed, client);
    world.add_server(path);
    world.listen(SERVER, || Box::new(Target::default()));
    world
}

fn hello(size: usize, path: Path, steps: &[Step]) -> World<Simple> {
    let client = Simple::new(SERVER, steps, move || Box::new(Hello::new(size)));
    let mut world = World::new(1, client);
    world.add_server(path);
    world.listen(SERVER, || Box::new(HelloServer::default()));
    world
}

fn rough() -> Path {
    Path {
        jitter: ms(15),
        loss: 20,
        loss_run: 300,
        reorder: 10,
        rate: Some(500_000),
        ..Path::default()
    }
}

fn count(world: &mut World<impl Client>, wanted: Cut) -> usize {
    let records = world.net().trace().records().iter();
    records
        .filter(|record| match &record.what {
            What::Tcp { fate, .. } | What::Datagram { fate, .. } => *fate == Fate::Cut(wanted),
            _ => false,
        })
        .count()
}

#[test]
fn one_seed_one_run_packet_by_packet() {
    let run = |seed| {
        let path = Path {
            censor: Censor {
                freeze: Some(Freeze::ServerPackets(300)),
                ..Censor::default()
            },
            ..rough()
        };
        let mut world = plain(seed, path, &SESSION);
        world.run(ms(5_000));
        world.sleep();
        world.run(ms(8_000));
        world.net().change_address();
        world.wake();
        world.run(ms(60_000));
        let usage = world.usage();
        let timings = world.client.timings().to_vec();
        (
            world.net().trace().to_string(),
            world.net().trace().digest(),
            usage,
            timings,
        )
    };
    let first = run(7);
    assert!(first.0.lines().count() > 300);
    assert!(first == run(7), "the same seed gave another run");
    assert_ne!(first.1, run(8).1);
    // Also in another process, another day, on another machine. Changes only with the
    // simulation itself.
    assert_eq!(first.1, 7_579_165_270_905_441_280);
}

#[test]
fn a_good_network_takes_the_round_trips_it_must() {
    let mut world = plain(1, Path::default(), &SESSION);
    world.run(ms(30_000));
    let took: Vec<u128> = world
        .client
        .timings()
        .iter()
        .map(|timing| (timing.done.expect("answered") - timing.asked).as_millis())
        .collect();
    // Opening and one question; 60 KB from a window of ten segments; one question; half a
    // megabyte down with the window the chats left, then up from ten segments. Both are held by
    // the 128 KB a sender keeps unacknowledged.
    assert_eq!(world.usage().connections, 1);
    let dial = world.net().dials().next().expect("one connection");
    assert_eq!((dial.at, dial.spoke), (ms(0), Some(ms(80))));
    assert_eq!(took, [160, 240, 80, 400, 560]);
}

/// The timer must not run out while the answer is on its way, however long the way is.
#[test]
fn nothing_is_sent_twice_on_an_even_network() {
    let packets = |delay| {
        let path = Path {
            delay: ms(delay),
            ..Path::default()
        };
        let mut world = plain(1, path, &SESSION);
        world.run(ms(60_000));
        assert!(world.client.is_done(), "{delay} ms");
        let records = world.net().trace().records().iter();
        let sent = records.filter_map(|record| match &record.what {
            What::Tcp {
                from, seq, bytes, ..
            } if *bytes > 0 => Some((*from, *seq)),
            _ => None,
        });
        let sent: Vec<_> = sent.collect();
        let twice = sent.iter().enumerate();
        let twice = twice.filter(|(place, one)| sent[..*place].contains(one));
        twice.count()
    };
    for delay in [40, 100, 150, 400] {
        assert_eq!(packets(delay), 0, "{delay} ms");
    }
}

#[test]
fn whatever_the_network_loses_the_stream_is_whole() {
    for seed in 0..200 {
        let path = Path {
            loss: (seed % 8) as u32 * 30,
            jitter: ms(seed % 50),
            reorder: (seed % 5) as u32 * 40,
            rate: (seed % 3 == 0).then_some(300_000),
            ..rough()
        };
        let mut world = plain(seed, path, &SESSION[..3]);
        world.run(Duration::from_secs(600));
        assert!(
            world.client.is_done(),
            "seed {seed}: {:?}",
            world.client.timings()
        );
        // With every fifth packet lost all openings of a minute may be lost too. That is a
        // timeout; anything else would be a mistake of the simulation.
        for failure in &world.client.failures {
            assert_eq!(failure.reason, Reason::Timeout, "seed {seed}");
        }
        assert!(
            seed % 8 > 3 || world.client.failures.is_empty(),
            "seed {seed}"
        );
    }
}

#[test]
fn a_frozen_connection_is_silent_and_says_nothing() {
    for (freeze, least, most) in [
        (Freeze::ServerPackets(25), 25, 25),
        (Freeze::AllPackets(25), 8, 24),
        (Freeze::ServerBytes(16_384), 10, 13),
    ] {
        let path = Path {
            censor: Censor {
                freeze: Some(freeze),
                ..Censor::default()
            },
            ..Path::default()
        };
        let mut world = plain(1, path, &SESSION);
        world.run(ms(60_000));
        assert_eq!(world.client.timings().len(), 2, "{freeze:?}");
        assert!(world.client.failures.is_empty());
        assert!(count(&mut world, Cut::Frozen) > 0);
        let passed = passed_down(&mut world);
        assert!((least..=most).contains(&passed), "{freeze:?}: {passed}");
    }
}

/// Packets with data that the phone got from the server.
fn passed_down(world: &mut World<impl Client>) -> usize {
    let (mut arrived, mut cut) = (0, 0);
    for record in world.net().trace().records() {
        if let What::Tcp {
            from: Side::Server,
            bytes: 1..,
            fate,
            ..
        } = record.what
        {
            arrived += usize::from(matches!(fate, Fate::Arrives(_)));
            cut += usize::from(matches!(fate, Fate::Cut(_)));
        }
    }
    arrived - cut
}

#[test]
fn only_a_hello_in_two_segments_is_cut() {
    let path = Path {
        censor: Censor {
            cuts_big_hello: true,
            ..Censor::default()
        },
        ..Path::default()
    };
    let mut small = hello(517, path.clone(), &SESSION);
    small.run(ms(20_000));
    assert!(small.client.is_done());
    let mut big = hello(1_700, path, &SESSION);
    big.run(ms(20_000));
    assert_eq!(big.client.timings()[0].first_byte, None);
    assert!(count(&mut big, Cut::BigHello) > 0);
    let mut open = hello(1_700, Path::default(), &SESSION);
    open.run(ms(20_000));
    assert!(open.client.is_done());
}

#[test]
fn a_rule_may_know_a_hello_by_sight() {
    fn old_browser(first: &[u8]) -> bool {
        first.len() == 605
    }
    let path = Path {
        censor: Censor {
            hello_rule: Some(old_browser),
            ..Censor::default()
        },
        ..Path::default()
    };
    let mut known = hello(600, path.clone(), &SESSION);
    known.run(ms(20_000));
    assert!(!known.client.is_done());
    let mut other = hello(601, path, &SESSION);
    other.run(ms(20_000));
    assert!(other.client.is_done());
}

/// Several plain clients on one phone, each started at its own time.
struct Crowd(Vec<(Duration, Simple)>);

impl Client for Crowd {
    fn advance(&mut self, host: &mut Host<'_>) {
        for (start, client) in &mut self.0 {
            if *start <= host.elapsed() {
                client.advance(host);
            }
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        None
    }
}

fn crowd(count: u64, gap: Duration, limit: HandshakeLimit) -> World<Crowd> {
    let clients = (0..count)
        .map(|place| {
            let new = || Box::new(Hello::new(517)) as Box<dyn Layer>;
            (gap * place as u32, Simple::new(SERVER, &SESSION[..1], new))
        })
        .collect();
    let mut world = World::new(1, Crowd(clients));
    world.add_server(Path {
        censor: Censor {
            handshakes: Some(limit),
            ..Censor::default()
        },
        ..Path::default()
    });
    world.listen(SERVER, || Box::new(HelloServer::default()));
    for place in 0..count {
        world.run(gap * place as u32);
        world.nudge();
    }
    world.run(ms(20_000));
    world
}

fn done(world: &World<Crowd>) -> usize {
    world
        .client
        .0
        .iter()
        .filter(|(_, client)| client.is_done())
        .count()
}

#[test]
fn a_burst_of_handshakes_closes_the_door_for_a_while() {
    let unfinished = HandshakeLimit {
        unfinished: Some(3),
        burst: None,
        ban: Duration::from_secs(120),
    };
    assert_eq!(done(&crowd(3, ms(0), unfinished)), 3);
    assert_eq!(done(&crowd(8, ms(0), unfinished)), 3);
    assert_eq!(done(&crowd(8, ms(500), unfinished)), 8);
    let burst = HandshakeLimit {
        unfinished: None,
        burst: Some(Burst {
            count: 3,
            gap: ms(400),
            window: Duration::from_secs(60),
        }),
        ban: Duration::from_secs(120),
    };
    assert_eq!(done(&crowd(8, ms(300), burst)), 3);
    assert_eq!(done(&crowd(8, ms(450), burst)), 8);
}

#[test]
fn a_closed_port_answers_and_a_blocked_address_does_not() {
    let closed = Path {
        port_closed: true,
        ..Path::default()
    };
    let mut world = plain(1, closed, &SESSION);
    world.run(ms(3_000));
    assert_eq!(world.client.failures[0].reason, Reason::Refused);
    let blocked = Path {
        censor: Censor {
            address_silent: true,
            ..Censor::default()
        },
        ..Path::default()
    };
    let mut world = plain(1, blocked, &SESSION);
    world.run(ms(60_000));
    assert!(world.client.failures.is_empty());
    world.run(ms(74_999));
    assert!(world.client.failures.is_empty());
    world.run(ms(75_000));
    assert_eq!(world.client.failures[0].reason, Reason::Timeout);
}

#[test]
fn sockets_lost_in_sleep_are_noticed_on_waking() {
    let mut world = plain(1, Path::default(), &SESSION[..3]);
    world.run(ms(5_000));
    assert!(world.client.is_done());
    let wakeups = world.usage().wakeups;
    world.sleep();
    world.run(ms(600_000));
    world.net().lose_client_sockets();
    world.run(ms(600_500));
    assert_eq!(world.usage().wakeups, wakeups);
    world.client.ask(ms(600_500), &SESSION[2..3]);
    world.wake();
    world.run(ms(610_000));
    let back = *world.client.timings().last().expect("asked");
    // A second of its own waiting, then opening and the question.
    assert_eq!(back.done, Some(ms(600_500 + 1_000 + 160)));
}

/// Sends numbered datagrams, as a call does, and remembers which came back.
struct Call {
    socket: Option<SocketId>,
    next: Option<Instant>,
    sent: u32,
    back: Vec<u32>,
}

impl Client for Call {
    fn advance(&mut self, host: &mut Host<'_>) {
        let socket = *self.socket.get_or_insert_with(|| host.open_socket(SERVER));
        while let Some(datagram) = host.receive(socket) {
            self.back.push(u32::from_be_bytes(
                datagram[..4].try_into().expect("four bytes"),
            ));
        }
        let now = host.now();
        if self.sent < 1_000 && self.next.is_none_or(|next| next <= now) {
            let mut datagram = vec![0; 164];
            datagram[..4].copy_from_slice(&self.sent.to_be_bytes());
            assert!(host.send(socket, Bytes::from(datagram)));
            self.sent += 1;
            self.next = Some(now + ms(20));
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        self.next.filter(|_| self.sent < 1_000)
    }
}

/// Answers every datagram and remembers the addresses, new ones once.
struct Echo(std::rc::Rc<std::cell::RefCell<Vec<Peer>>>);

impl PacketService for Echo {
    fn advance(
        &mut self,
        _env: &mut Env<'_>,
        inbox: &mut VecDeque<(Peer, Bytes)>,
        outbox: &mut Vec<(Peer, Bytes)>,
    ) {
        let mut seen = self.0.borrow_mut();
        for (peer, datagram) in inbox.drain(..) {
            if !seen.contains(&peer) {
                seen.push(peer);
            }
            outbox.push((peer, datagram));
        }
    }
}

#[test]
fn a_call_survives_another_network_and_the_server_sees_the_move() {
    let peers = std::rc::Rc::default();
    let client = Call {
        socket: None,
        next: None,
        sent: 0,
        back: Vec::new(),
    };
    let mut world = World::new(1, client);
    world.add_server(Path::default());
    world.listen_packets(SERVER, Echo(std::rc::Rc::clone(&peers)));
    world.run(ms(5_000));
    world.net().change_address();
    world.run(ms(30_000));
    let addresses: Vec<u64> = peers.borrow().iter().map(|peer| peer.address).collect();
    assert_eq!(addresses, [0, 1]);
    // Only what was on its way at that moment is lost: a round trip of 80 ms, one every 20.
    let lost = 1_000 - world.client.back.len();
    assert!((3..=5).contains(&lost), "{lost}");
}

#[test]
fn a_nat_forgets_the_idle() {
    let path = Path {
        censor: Censor {
            nat_idle: Some(Duration::from_secs(30)),
            ..Censor::default()
        },
        ..Path::default()
    };
    let mut world = plain(1, path, &SESSION[..3]);
    world.run(ms(20_000));
    world.client.ask(ms(20_000), &SESSION[2..3]);
    world.nudge();
    world.run(ms(100_000));
    assert!(world.client.is_done());
    world.client.ask(ms(100_000), &SESSION[2..3]);
    world.nudge();
    world.run(ms(130_000));
    assert!(!world.client.is_done());
    assert!(count(&mut world, Cut::NatForgot) > 0);
}
