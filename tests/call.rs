//! A call through a proxy, without sockets: a datagram every 20 ms, as voice sends them, over
//! networks that repeat from a seed. What a call needs is that nothing is late for long, and that
//! another network costs a moment and not the call.
//!
//! What this does not show: the stream is VLESS over TCP without TLS, and the server is a small one of
//! our own in memory. It is not a measurement of a real call.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use zray::client::ServerSettings;
use zray::client::protocol::{Udp, protocol};
use zray::link::Link;
use zray_machine::{
    DialError, Duplex, Env, Host as Name, Packet, PacketDuplex, PacketLayer, Reason, Stage, Target,
};
use zray_simnet::{Client, ConnectionId, Host, Path, ServerId, Service, World};

const SERVER: ServerId = ServerId(0);
const LINK: &str = "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@192.0.2.1:443\
                    ?encryption=none&type=tcp&security=none";
const RESUME: [u8; 8] = [7; 8];
const EVERY: Duration = Duration::from_millis(20);
const VOICE: usize = 160;

const fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

fn peer() -> Target {
    Target::new(Name::parse("192.0.2.9"), 3478)
}

fn datagrams() -> Box<dyn PacketLayer> {
    let ServerSettings::Stream(server) = Link::parse(LINK).unwrap().settings else {
        panic!("not a stream server");
    };
    match protocol(&server).unwrap().udp(&peer(), RESUME).unwrap() {
        Udp::Stream(layer) => layer,
        Udp::Datagrams(_) => panic!("VLESS carries datagrams in a stream"),
    }
}

/// Its number, then bytes made from the number.
fn voice(number: u32) -> Bytes {
    let mut out = BytesMut::with_capacity(VOICE);
    out.put_u32(number);
    out.extend((4..VOICE).map(|place| (place as u32 * 7 + number) as u8));
    out.freeze()
}

struct Line {
    id: ConnectionId,
    layer: Box<dyn PacketLayer>,
    app: PacketDuplex,
    wire: Duplex,
}

/// Speaks until `limit` datagrams are sent, and remembers when each came back.
struct Caller {
    limit: u32,
    sent: Vec<Duration>,
    back: Vec<(u32, Duration)>,
    next: Option<Instant>,
    line: Option<Line>,
    failures: Vec<DialError>,
}

impl Caller {
    const fn new(limit: u32) -> Self {
        Self {
            limit,
            sent: Vec::new(),
            back: Vec::new(),
            next: None,
            line: None,
            failures: Vec::new(),
        }
    }

    /// The longest time between two answers, from `since` on.
    fn longest_silence(&self, since: Duration) -> Duration {
        let times: Vec<_> = self.back.iter().map(|(_, at)| *at).collect();
        let pairs = times.windows(2).filter(|pair| pair[1] >= since);
        pairs.map(|pair| pair[1] - pair[0]).max().expect("answers")
    }

    fn slowest(&self) -> Duration {
        let took = |(number, at): &(u32, Duration)| *at - self.sent[*number as usize];
        self.back.iter().map(took).max().expect("answers")
    }

    fn advance_line(&mut self, host: &mut Host<'_>) -> Result<(), DialError> {
        let Some(line) = &mut self.line else {
            return Ok(());
        };
        loop {
            let before = line.app.version() + line.wire.version();
            host.pump(line.id, &mut line.wire)?;
            line.layer
                .advance(&mut host.env(), &mut line.app, &mut line.wire)?;
            while let Some(packet) = line.app.down.pop() {
                let number = u32::from_be_bytes(packet.payload[..4].try_into().unwrap());
                assert_eq!(packet.payload, voice(number), "a damaged datagram");
                assert_eq!(packet.peer, peer());
                self.back.push((number, host.elapsed()));
            }
            if line.app.version() + line.wire.version() == before {
                return Ok(());
            }
        }
    }
}

impl Client for Caller {
    fn advance(&mut self, host: &mut Host<'_>) {
        let line = self.line.get_or_insert_with(|| Line {
            id: host.connect(SERVER),
            layer: datagrams(),
            app: PacketDuplex::default(),
            wire: Duplex::default(),
        });
        let now = host.now();
        if (self.sent.len() as u32) < self.limit && self.next.is_none_or(|next| next <= now) {
            // Without room it is dropped, as a socket would do.
            if line.app.up.room() > 0 {
                line.app.up.push(Packet {
                    payload: voice(self.sent.len() as u32),
                    peer: peer(),
                });
            }
            self.sent.push(host.elapsed());
            self.next = Some(now + EVERY);
        }
        if let Err(error) = self.advance_line(host) {
            host.note(format!("failed {error}"));
            self.failures.push(error);
            self.line = None;
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        let voice = self
            .next
            .filter(|_| (self.sent.len() as u32) < self.limit)
            .or_else(|| self.line.is_none().then_some(self.next).flatten());
        let layer = self.line.as_ref().and_then(|line| line.layer.wake_at());
        voice.into_iter().chain(layer).min()
    }
}

/// A server for one user that sends every datagram back, written from the description at the top
/// of `client/protocol/vless.rs`. It remembers the resumption number of every session.
struct Echo {
    greeted: bool,
    opened: Rc<RefCell<Vec<[u8; 8]>>>,
}

fn unexpected(what: &str) -> DialError {
    DialError::new(Stage::Proxy, Reason::Protocol, what)
}

impl Service for Echo {
    fn advance(&mut self, _env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        if !self.greeted {
            // Version, user, no extras, Mux.
            let Some(head) = wire.up.take(19) else {
                return Ok(());
            };
            if head[0] != 0 || head[17..] != [0, 3] {
                return Err(unexpected("another request"));
            }
            self.greeted = true;
            wire.down.push(BytesMut::from(&[0, 0][..]));
        }
        while let Some(length) = wire.up.peek(2) {
            let description = 2 + usize::from(u16::from_be_bytes([length[0], length[1]]));
            let Some(head) = wire.up.peek(description + 2) else {
                break;
            };
            // Session 0, with data, UDP, 192.0.2.9:3478.
            if head[2..4] != [0, 0] || head[5..14] != [1, 2, 13, 150, 1, 192, 0, 2, 9] {
                return Err(unexpected("another frame"));
            }
            match (head[4], description) {
                (1, 22) => {
                    let resume = head[14..22].try_into().unwrap();
                    self.opened.borrow_mut().push(resume);
                }
                (2, 14) => {}
                _ => return Err(unexpected("another state")),
            }
            let size = u16::from_be_bytes([head[description], head[description + 1]]);
            let Some(frame) = wire.up.take(description + 2 + usize::from(size)) else {
                break;
            };
            let mut answer = BytesMut::from(&[0, 12, 0, 0, 2, 1][..]);
            answer.extend_from_slice(&frame[6..14]);
            answer.extend_from_slice(&frame[description..]);
            wire.down.push(answer);
        }
        if wire.up.is_finished() {
            wire.down.finish();
        }
        Ok(())
    }
}

type Opened = Rc<RefCell<Vec<[u8; 8]>>>;

fn call(seed: u64, path: Path, limit: u32) -> (World<Caller>, Opened) {
    let opened = Opened::default();
    let mut world = World::new(seed, Caller::new(limit));
    world.add_server(path);
    let seen = Rc::clone(&opened);
    world.listen(SERVER, move || {
        Box::new(Echo {
            greeted: false,
            opened: Rc::clone(&seen),
        })
    });
    (world, opened)
}

fn numbers(world: &World<Caller>) -> Vec<u32> {
    world
        .client
        .back
        .iter()
        .map(|(number, _)| *number)
        .collect()
}

/// On a good network the proxy adds its round trip and nothing else.
#[test]
fn a_call_loses_nothing_and_waits_for_nothing() {
    let (mut world, opened) = call(1, Path::default(), 1_000);
    world.run(ms(30_000));
    assert!(numbers(&world).into_iter().eq(0..1_000));
    assert_eq!(opened.borrow()[..], [RESUME]);
    // The first ones wait for the connection: two round trips of 80 ms.
    assert_eq!(world.client.slowest(), ms(160));
    assert_eq!(world.client.longest_silence(ms(200)), EVERY);
}

/// TCP repeats what is lost, so a call over it is late instead of broken; the same seed is late
/// by the same amount.
#[test]
fn a_call_over_a_bad_network_is_whole_and_repeats() {
    for seed in 0..40 {
        let run = || {
            let path = Path {
                loss: 20,
                loss_run: 300,
                reorder: 10,
                jitter: ms(15),
                rate: Some(100_000),
                ..Path::default()
            };
            let (mut world, _) = call(seed, path, 500);
            world.run(ms(120_000));
            assert!(world.client.failures.is_empty(), "seed {seed}");
            assert!(numbers(&world).into_iter().eq(0..500), "seed {seed}");
            (world.client.slowest(), world.net().trace().digest())
        };
        assert_eq!(run(), run(), "seed {seed}");
    }
}

/// The phone tells of another network, the caller connects anew at once. The session is the same
/// one to the server, and what was not on its way at that moment is not lost.
#[test]
fn a_call_goes_on_in_another_network() {
    let (mut world, opened) = call(1, Path::default(), 1_000);
    world.run(ms(5_010));
    world.net().change_address();
    world.client.line = None;
    world.nudge();
    world.run(ms(30_000));
    let back = numbers(&world);
    assert!(back.is_sorted_by(|one, next| one < next), "twice or late");
    // A round trip of 80 ms, one datagram every 20.
    let lost = 1_000 - back.len();
    assert!((3..=5).contains(&lost), "{lost}");
    assert_eq!(opened.borrow()[..], [RESUME; 2]);
    // A round trip to connect and one for the answer.
    let silence = world.client.longest_silence(ms(5_010));
    assert!(silence <= ms(180), "{silence:?}");
    assert_eq!(world.usage().connections, 2);
}

/// The phone slept and lost its sockets; a call comes in. The first answer takes the two round
/// trips of a new connection, whatever happened before.
#[test]
fn a_call_after_sleep_begins_at_once() {
    let (mut world, opened) = call(1, Path::default(), 50);
    world.run(ms(5_000));
    assert_eq!(world.client.back.len(), 50);
    world.sleep();
    world.net().lose_client_sockets();
    world.run(ms(600_000));
    world.client.limit = 100;
    world.wake();
    world.run(ms(610_000));
    let answered = world.client.back.iter().map(|(_, at)| *at);
    let first = answered.filter(|at| *at > ms(600_000)).min().unwrap();
    assert!(first <= ms(600_000) + EVERY + ms(160), "{first:?}");
    // At most the one that met the dead socket is gone.
    assert!(world.client.back.len() >= 99, "{}", world.client.back.len());
    assert_eq!(opened.borrow().len(), 2);
}
