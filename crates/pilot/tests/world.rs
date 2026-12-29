//! The pilot against pretend networks: no sockets, virtual time, every run repeats from its seed.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use zray_machine::{Env, Random, Reason, SeededRandom, Stage};
use zray_pilot::{Action, AttemptId, Cause, FlowId, Hello, Memory, Need, Pilot, Policy, Route};

const fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

/// How a server and the network in front of it behave.
#[derive(Clone, Debug)]
struct Path {
    rtt: Duration,
    tcp: Tcp,
    /// Hellos the network loses.
    loses_big: bool,
    loses_all: bool,
    /// The server takes only big hellos.
    needs_big: bool,
    wrong_key: bool,
    target_silent: bool,
    /// Silence after this much from the server.
    cap: Option<u64>,
    /// More handshakes than this at once, and the server is silent for two minutes.
    crowd: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Tcp {
    Answers,
    Silent,
    Refuses,
}

const GOOD: Path = Path {
    rtt: ms(80),
    tcp: Tcp::Answers,
    loses_big: false,
    loses_all: false,
    needs_big: false,
    wrong_key: false,
    target_silent: false,
    cap: None,
    crowd: None,
};

#[derive(Debug)]
enum Event {
    Connected(AttemptId),
    Secured(AttemptId),
    Proven(AttemptId),
    Failed(AttemptId, Stage, Reason),
    /// The application asks for this many bytes.
    Ask(AttemptId, u64),
    Bytes(AttemptId, u64, bool),
}

struct Conn {
    path: usize,
    big: bool,
    epoch: u32,
    down: u64,
    shaking: bool,
}

struct World {
    pilot: Pilot,
    random: SeededRandom,
    start: Instant,
    now: Instant,
    paths: Vec<Path>,
    queue: BTreeMap<(Instant, u64), Event>,
    sequence: u64,
    conns: BTreeMap<AttemptId, Conn>,
    epoch: u32,
    current: BTreeMap<FlowId, AttemptId>,
    uses: Vec<(Duration, usize)>,
    dials: Vec<(Duration, usize, bool)>,
    stuck: Vec<Cause>,
    expired: Vec<(Duration, Cause)>,
    /// By path: silent until then.
    banned: BTreeMap<usize, Instant>,
    peak: usize,
    /// So many hellos arrive, the next one is lost.
    lost: Option<usize>,
    /// Bytes each question asks for.
    answer: u64,
    delivered: u64,
}

impl World {
    fn new(paths: Vec<Path>, policy: Policy, memory: Memory, seed: u64) -> Self {
        let start = Instant::now();
        let mut pilot = Pilot::new(policy, memory, Some("wifi".into()), start, 1_800_000_000);
        let routes = (0..paths.len())
            .map(|index| Route {
                key: format!("r{index}"),
                door: format!("door{index}"),
                hellos: vec![
                    Hello {
                        name: "chrome".into(),
                        big: true,
                    },
                    Hello {
                        name: "qq".into(),
                        big: false,
                    },
                ],
                udp: true,
            })
            .collect();
        pilot.set_routes(start, routes);
        Self {
            pilot,
            random: SeededRandom(seed),
            start,
            now: start,
            paths,
            queue: BTreeMap::new(),
            sequence: 0,
            conns: BTreeMap::new(),
            epoch: 0,
            current: BTreeMap::new(),
            uses: Vec::new(),
            dials: Vec::new(),
            stuck: Vec::new(),
            expired: Vec::new(),
            banned: BTreeMap::new(),
            peak: 0,
            lost: None,
            answer: 1000,
            delivered: 0,
        }
    }

    fn at(&mut self, delay: Duration, event: Event) {
        self.sequence += 1;
        self.queue.insert((self.now + delay, self.sequence), event);
    }

    fn act(&mut self) {
        self.pilot.advance(&mut Env {
            now: self.now,
            unix_time: self.now - self.start,
            random: &mut self.random,
        });
        while let Some(action) = self.pilot.poll_action() {
            match action {
                Action::Dial {
                    attempt,
                    route,
                    hello,
                    ..
                } => {
                    self.dials.push((self.now - self.start, route, hello == 0));
                    self.dial(attempt, route, hello == 0);
                }
                Action::Use { flow, attempt, .. } => {
                    assert!(
                        self.conns.contains_key(&attempt),
                        "used a dropped connection"
                    );
                    self.uses
                        .push((self.now - self.start, self.conns[&attempt].path));
                    self.current.insert(flow, attempt);
                    self.at(ms(0), Event::Ask(attempt, self.answer));
                }
                Action::Check { attempt } => self.at(ms(0), Event::Ask(attempt, 100)),
                Action::Drop { attempt } => {
                    self.conns.remove(&attempt);
                    self.current.retain(|_, current| *current != attempt);
                }
                Action::Stuck { cause, .. } => self.stuck.push(cause),
                Action::Expired { cause, .. } => {
                    self.expired.push((self.now - self.start, cause));
                }
            }
        }
    }

    fn dial(&mut self, id: AttemptId, route: usize, big: bool) {
        let path = self.paths[route].clone();
        self.conns.insert(
            id,
            Conn {
                path: route,
                big,
                epoch: self.epoch,
                down: 0,
                shaking: false,
            },
        );
        match path.tcp {
            Tcp::Answers => self.at(path.rtt, Event::Connected(id)),
            Tcp::Refuses => self.at(path.rtt, Event::Failed(id, Stage::Connect, Reason::Refused)),
            Tcp::Silent => {}
        }
    }

    fn handle(&mut self, event: Event) {
        let (Event::Connected(id)
        | Event::Secured(id)
        | Event::Proven(id)
        | Event::Failed(id, ..)
        | Event::Ask(id, _)
        | Event::Bytes(id, ..)) = event;
        let Some(conn) = self.conns.get(&id) else {
            return;
        };
        let path = self.paths[conn.path].clone();
        let (big, silent) = (conn.big, conn.epoch != self.epoch);
        if let Event::Ask(_, bytes) = event {
            self.pilot.awaiting(self.now, id, true);
            if !silent && path.tcp == Tcp::Answers {
                self.at(path.rtt, Event::Bytes(id, bytes, true));
            }
            return;
        }
        if silent {
            return;
        }
        match event {
            Event::Connected(_) => {
                self.pilot.connected(self.now, id);
                if self.punishes(id) {
                    return;
                }
                self.lost = match self.lost {
                    Some(0) => {
                        self.lost = None;
                        return;
                    }
                    left => left.map(|left| left - 1),
                };
                if path.loses_all || (path.loses_big && big) {
                    return;
                }
                if path.wrong_key || (path.needs_big && !big) {
                    self.at(
                        path.rtt,
                        Event::Failed(id, Stage::Security, Reason::RealityRejected),
                    );
                } else {
                    self.at(path.rtt, Event::Secured(id));
                }
            }
            Event::Secured(_) => {
                self.conns.get_mut(&id).expect("checked above").shaking = false;
                self.pilot.secured(self.now, id);
                if !path.target_silent {
                    self.at(path.rtt, Event::Proven(id));
                }
            }
            Event::Proven(_) => self.pilot.proven(self.now, id),
            Event::Failed(_, stage, reason) => {
                self.conns.remove(&id);
                self.pilot.failed(self.now, id, stage, reason);
            }
            Event::Bytes(_, bytes, last) => {
                let conn = self.conns.get_mut(&id).expect("checked above");
                let room = path
                    .cap
                    .map_or(bytes, |cap| bytes.min(cap.saturating_sub(conn.down)));
                conn.down += room;
                if room > 0 {
                    self.pilot.received(self.now, id, room);
                    if self.current.values().any(|current| *current == id) {
                        self.delivered += room;
                    }
                }
                if last && room == bytes {
                    self.pilot.awaiting(self.now, id, false);
                    self.at(ms(500), Event::Ask(id, self.answer));
                }
            }
            Event::Ask(..) => unreachable!("handled above"),
        }
    }

    /// A hello goes out: is it one too many, or sent to a server silenced before?
    fn punishes(&mut self, id: AttemptId) -> bool {
        let conn = self.conns.get_mut(&id).expect("checked by the caller");
        conn.shaking = true;
        let path = conn.path;
        let shaking = self
            .conns
            .values()
            .filter(|conn| conn.path == path && conn.shaking)
            .count();
        self.peak = self.peak.max(shaking);
        if self.paths[path].crowd.is_some_and(|crowd| shaking > crowd) {
            self.banned.insert(path, self.now + ms(120_000));
        }
        self.banned
            .get(&path)
            .is_some_and(|until| self.now < *until)
    }

    fn run(&mut self, until: Duration) {
        let end = self.start + until;
        let mut steps = 0;
        loop {
            self.act();
            let event = self.queue.keys().next().copied();
            let next = event
                .map(|(at, _)| at)
                .into_iter()
                .chain(self.pilot.wake_at())
                .min();
            let Some(next) = next.filter(|next| *next <= end) else {
                break;
            };
            steps += 1;
            assert!(steps < 200_000, "the pilot spins");
            self.now = next.max(self.now);
            if let Some(key) = event.filter(|(at, _)| *at <= self.now) {
                let event = self.queue.remove(&key).expect("just seen");
                self.handle(event);
            }
        }
        self.now = end;
    }

    fn change_network(&mut self, key: &str) {
        self.epoch += 1;
        self.pilot.set_network(self.now, Some(key.into()));
    }
}

fn world(paths: &[Path]) -> World {
    World::new(paths.to_vec(), Policy::default(), Memory::default(), 1)
}

#[test]
fn a_good_link_works_in_three_round_trips() {
    let mut world = world(&[GOOD]);
    world
        .pilot
        .open(world.now, Need::Chat, world.now + ms(15_000));
    world.run(ms(60_000));
    assert_eq!(world.uses, [(ms(240), 0)]);
    assert_eq!(world.dials.len(), 1);
}

#[test]
fn a_network_that_loses_big_hellos_gets_the_small_one_and_is_remembered() {
    let path = Path {
        loses_big: true,
        ..GOOD
    };
    let mut first = world(std::slice::from_ref(&path));
    first
        .pilot
        .open(first.now, Need::Chat, first.now + ms(15_000));
    first.run(ms(20_000));
    assert!(first.uses[0].0 < ms(2_500), "{:?}", first.uses);
    let memory = first.pilot.memory().clone();
    let mut second = World::new(vec![path.clone(), path], Policy::default(), memory, 2);
    second
        .pilot
        .open(second.now, Need::Chat, second.now + ms(15_000));
    second.run(ms(20_000));
    assert_eq!(second.uses[0].0, ms(240));
    assert!(!second.dials[0].2);
}

/// The link changed under its old key, and the only hello it has now is a small one.
#[test]
fn a_route_without_a_big_hello_is_tried_whatever_is_remembered() {
    let memory = Memory {
        needs_big_hello: BTreeMap::from([("r0".into(), 1_800_000_000)]),
        ..Memory::default()
    };
    let mut world = World::new(vec![GOOD], Policy::default(), memory, 1);
    let route = Route {
        key: "r0".into(),
        door: "door0".into(),
        hellos: vec![Hello {
            name: "qq".into(),
            big: false,
        }],
        udp: true,
    };
    world.pilot.set_routes(world.now, vec![route]);
    world
        .pilot
        .open(world.now, Need::Chat, world.now + ms(15_000));
    world.run(ms(20_000));
    assert_eq!(world.uses, [(ms(240), 0)]);
}

#[test]
fn a_server_that_needs_a_big_hello_behind_a_network_that_loses_it_is_named() {
    let mut world = world(&[Path {
        loses_big: true,
        needs_big: true,
        ..GOOD
    }]);
    world
        .pilot
        .open(world.now, Need::Chat, world.now + ms(15_000));
    world.run(ms(20_000));
    assert!(world.uses.is_empty());
    assert_eq!(world.stuck.last(), Some(&Cause::BigHelloCut));
}

#[test]
fn causes_are_told_apart() {
    for (path, cause) in [
        (
            Path {
                tcp: Tcp::Silent,
                ..GOOD
            },
            Cause::AddressSilent,
        ),
        (
            Path {
                tcp: Tcp::Refuses,
                ..GOOD
            },
            Cause::PortClosed,
        ),
        (
            Path {
                loses_all: true,
                ..GOOD
            },
            Cause::HelloSilenced,
        ),
        (
            Path {
                wrong_key: true,
                ..GOOD
            },
            Cause::KeyRefused,
        ),
        (
            Path {
                target_silent: true,
                ..GOOD
            },
            Cause::TargetSilent,
        ),
    ] {
        let mut world = world(&[path]);
        world
            .pilot
            .open(world.now, Need::Chat, world.now + ms(15_000));
        world.run(ms(30_000));
        assert_eq!(world.stuck.last(), Some(&cause));
        assert!(world.uses.is_empty());
    }
}

#[test]
fn a_frozen_link_is_left_within_seconds_and_media_avoids_it() {
    let mut world = world(&[
        Path {
            cap: Some(16_384),
            rtt: ms(40),
            ..GOOD
        },
        GOOD,
    ]);
    world.answer = 6_000;
    world
        .pilot
        .open(world.now, Need::Media, world.now + ms(15_000));
    world.run(ms(60_000));
    let moved = world
        .uses
        .iter()
        .find(|(_, path)| *path == 1)
        .expect("never moved");
    assert!(moved.0 < ms(5_000), "{:?}", world.uses);
    assert_eq!(world.uses.last().map(|(_, path)| *path), Some(1));
}

#[test]
fn the_only_link_with_a_limit_is_renewed_before_it_goes_silent() {
    let mut world = world(&[Path {
        cap: Some(16_384),
        ..GOOD
    }]);
    world.answer = 2_000;
    let flow = world
        .pilot
        .open(world.now, Need::Chat, world.now + ms(15_000));
    world.run(ms(30_000));
    assert!(world.pilot.budget(world.now, flow).is_some());
    let learnt = world.delivered;
    let before = world.uses.len();
    world.run(ms(120_000));
    assert!(world.uses.len() > before + 5, "{:?}", world.uses);
    // 2000 bytes every 580 ms, less what the renewals cost.
    assert!(
        world.delivered - learnt > 250_000,
        "{}",
        world.delivered - learnt
    );
}

#[test]
fn a_network_change_costs_one_new_connection() {
    let mut world = world(&[GOOD]);
    world
        .pilot
        .open(world.now, Need::Chat, world.now + ms(15_000));
    world.run(ms(20_000));
    world.change_network("lte");
    world.run(ms(40_000));
    assert_eq!(world.uses.len(), 2);
    assert!(world.uses[1].0 - ms(20_000) <= ms(400), "{:?}", world.uses);
}

#[test]
fn the_background_never_wakes_the_phone_and_the_return_is_quick() {
    let mut world = world(&[GOOD]);
    world
        .pilot
        .open(world.now, Need::Chat, world.now + ms(15_000));
    world.run(ms(5_000));
    world.pilot.set_active(world.now, false);
    world.act();
    assert_eq!(world.pilot.wake_at(), None);
    world.queue.clear();
    world.epoch += 1; // the operator forgot the connection
    world.now += Duration::from_secs(600);
    let back = world.now - world.start;
    world.pilot.set_active(world.now, true);
    world.run(back + ms(5_000));
    assert!(world.uses[1].0 - back <= ms(400), "{:?}", world.uses);
}

#[test]
fn a_slow_answer_does_not_lose_the_connection() {
    let mut world = world(&[GOOD]);
    world
        .pilot
        .open(world.now, Need::Chat, world.now + ms(15_000));
    world.run(ms(5_000));
    world.paths[0].rtt = ms(1_800);
    world.run(ms(9_000));
    assert_eq!(world.uses.len(), 1, "{:?}", world.uses);
}

#[test]
fn a_spare_takes_over_without_a_handshake() {
    let policy = Policy {
        spare_after: Some(ms(3_000)),
        ..Policy::default()
    };
    let mut world = World::new(vec![GOOD, GOOD], policy, Memory::default(), 1);
    world
        .pilot
        .open(world.now, Need::Chat, world.now + ms(15_000));
    world.run(ms(10_000));
    let used = world.uses[0].1;
    world.paths[used].tcp = Tcp::Silent;
    let dials = world.dials.len();
    world.run(ms(10_000 + 2_100));
    assert_eq!(world.uses.len(), 2, "{:?}", world.uses);
    assert_eq!(world.dials.len(), dials);
}

fn media(world: &mut World, count: usize) {
    for _ in 0..count {
        let now = world.now;
        world.pilot.open(now, Need::Media, now + ms(15_000));
    }
}

#[test]
fn a_page_of_connections_opens_like_in_a_browser() {
    let mut world = world(&[GOOD]);
    media(&mut world, 12);
    // All in one wave: three round trips, like a single one.
    world.run(ms(300));
    assert_eq!((world.current.len(), world.peak), (12, 12));
}

#[test]
fn a_network_that_punishes_crowds_is_remembered() {
    let path = Path {
        crowd: Some(3),
        ..GOOD
    };
    let mut first = world(std::slice::from_ref(&path));
    media(&mut first, 12);
    first.run(ms(10_000));
    assert!(first.current.len() < 12, "the lesson costs the ban");
    // One of each connection: a ban is not argued with.
    assert_eq!(first.dials.len(), 12, "{:?}", first.dials);
    // Rare probes while it lasts, and all of them served after it.
    first.run(ms(110_000));
    assert!(first.dials.len() <= 16, "{:?}", first.dials);
    first.run(ms(140_000));
    assert_eq!(first.current.len(), 12);
    let memory = first.pilot.memory().clone();
    // Next time, the ban over.
    let mut again = World::new(vec![path], Policy::default(), memory, 1);
    media(&mut again, 12);
    again.run(ms(10_000));
    assert_eq!((again.current.len(), again.peak), (12, 3));
    assert!(again.banned.is_empty());
    check_doors(&again);
}

#[test]
fn one_loss_in_a_crowd_is_not_a_ban() {
    let mut world = world(&[GOOD]);
    media(&mut world, 12);
    world.lost = Some(5);
    world.run(ms(2_000));
    assert_eq!((world.current.len(), world.dials.len()), (12, 13));
}

#[test]
fn a_dead_address_is_named_by_the_deadline() {
    for (path, cause) in [
        (
            Path {
                tcp: Tcp::Silent,
                ..GOOD
            },
            Cause::AddressSilent,
        ),
        (
            Path {
                loses_all: true,
                ..GOOD
            },
            Cause::HelloSilenced,
        ),
        (
            Path {
                target_silent: true,
                ..GOOD
            },
            Cause::TargetSilent,
        ),
    ] {
        let mut world = world(&[path]);
        media(&mut world, 1);
        world.run(ms(60_000));
        assert_eq!(world.expired.len(), 1);
        assert_eq!(world.expired[0], (ms(15_000), cause));
    }
}

/// No more than three handshakes within any 400 ms at one door.
fn check_doors(world: &World) {
    for (index, (at, route, _)) in world.dials.iter().enumerate() {
        let close = world.dials[index..]
            .iter()
            .filter(|(other, door, _)| door == route && *other - *at < ms(400))
            .count();
        assert!(close <= 3, "{:?}", world.dials);
    }
}

/// Random networks: whatever can work is found and kept, whatever cannot is not hammered.
#[test]
fn random_worlds_keep_the_promises() {
    for seed in 0..3_000_u64 {
        let mut dice = SeededRandom(seed);
        let mut roll = |sides: u64| {
            let mut bytes = [0; 8];
            dice.fill(&mut bytes);
            u64::from_le_bytes(bytes) % sides
        };
        let count = 1 + roll(5) as usize;
        let paths: Vec<Path> = (0..count)
            .map(|_| Path {
                rtt: ms(20 + roll(400)),
                tcp: match roll(5) {
                    0 => Tcp::Silent,
                    1 => Tcp::Refuses,
                    _ => Tcp::Answers,
                },
                loses_big: roll(3) == 0,
                loses_all: roll(6) == 0,
                needs_big: roll(3) == 0,
                wrong_key: roll(6) == 0,
                target_silent: roll(6) == 0,
                cap: None,
                crowd: None,
            })
            .collect();
        let works = |path: &Path| {
            path.tcp == Tcp::Answers
                && !path.loses_all
                && !path.wrong_key
                && !path.target_silent
                && !(path.loses_big && path.needs_big)
        };
        let any = paths.iter().any(works);
        let mut world = World::new(paths, Policy::default(), Memory::default(), seed);
        let flow = world
            .pilot
            .open(world.now, Need::Chat, world.now + ms(15_000));
        world.run(ms(45_000));
        assert_eq!(
            world.current.contains_key(&flow),
            any,
            "seed {seed}: {:?}",
            world.paths
        );
        if any {
            world.change_network("lte");
            world.run(ms(90_000));
            assert!(world.current.contains_key(&flow), "seed {seed}");
        } else {
            assert!(!world.stuck.is_empty(), "seed {seed}: no reason given");
            assert_eq!(world.expired.len(), 1, "seed {seed}");
            assert!(world.expired[0].0 <= ms(15_000), "seed {seed}");
            assert!(
                world.dials.len() <= 12 * count + 12,
                "seed {seed}: {}",
                world.dials.len()
            );
        }
        check_doors(&world);
    }
}
