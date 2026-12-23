//! A link against pretend networks: no sockets, virtual time, every run repeats from its seed.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use zray_machine::{Random, Reason, SeededRandom, Stage};
use zray_opener::{
    AttemptId, Cause, Grant, Hello, Lesson, Link, LinkNotes, NetworkNotes, Output, Policy,
};

const fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

const UNIX: i64 = 1_800_000_000;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Tcp {
    Answers,
    Silent,
    Refuses,
}

/// How a server and the network in front of it behave.
#[derive(Clone, Debug)]
struct Path {
    rtt: Duration,
    tcp: Tcp,
    /// Every dial waits this long for its turn at the address.
    turn: Duration,
    loses_big: bool,
    loses_all: bool,
    /// The server takes only big hellos.
    needs_big: bool,
    /// Or only small ones.
    needs_small: bool,
    wrong_key: bool,
}

const GOOD: Path = Path {
    rtt: ms(80),
    tcp: Tcp::Answers,
    turn: ms(0),
    loses_big: false,
    loses_all: false,
    needs_big: false,
    needs_small: false,
    wrong_key: false,
};

#[derive(Clone, Copy)]
enum Event {
    Dialing,
    Connected,
    Secured,
    Failed(Stage, Reason),
}

#[derive(Default)]
struct Notes {
    network: NetworkNotes,
    link: LinkNotes,
}

struct Run {
    /// When `Ready` or `Failed` came.
    took: Duration,
    dials: Vec<usize>,
    /// Connections really begun.
    begun: u32,
    end: Output,
    link: Link,
    now: Instant,
}

impl Run {
    fn cause(&self) -> Option<Cause> {
        match self.end {
            Output::Failed { cause, .. } => Some(cause),
            _ => None,
        }
    }
}

fn hellos() -> Vec<Hello> {
    [("chrome", true), ("safari", true), ("qq", false)]
        .map(|(name, big)| Hello {
            name: name.into(),
            big,
        })
        .to_vec()
}

fn run(path: &Path, attempts: u32, limit: Duration, notes: &mut Notes) -> Run {
    let start = Instant::now();
    let hellos = hellos();
    let grant = Grant {
        attempts,
        deadline: start + limit,
    };
    let mut link = Link::new(
        Policy::default(),
        hellos.clone(),
        &notes.network,
        &notes.link,
        grant,
        UNIX,
    );
    let mut now = start;
    let mut queue: BTreeMap<(Instant, u32), (AttemptId, Event)> = BTreeMap::new();
    let (mut sequence, mut begun, mut steps) = (0, 0, 0);
    let mut dials: Vec<usize> = Vec::new();
    let mut open: Vec<AttemptId> = Vec::new();
    loop {
        link.advance(now);
        let mut end = None;
        while let Some(output) = link.poll_output() {
            assert!(end.is_none(), "{output:?} after the end");
            match output {
                Output::Dial { attempt, hello } => {
                    dials.push(hello);
                    open.push(attempt);
                    sequence += 1;
                    queue.insert((now + path.turn, sequence), (attempt, Event::Dialing));
                }
                Output::Drop { attempt } => open.retain(|id| *id != attempt),
                Output::Learnt(lesson) => {
                    notes.network.learn(&lesson, UNIX);
                    notes.link.learn(&lesson, UNIX);
                }
                Output::TcpUp => {}
                Output::Ready { .. } | Output::Failed { .. } => end = Some(output),
                Output::Silent { .. } | Output::Alive => panic!("{output:?} before Ready"),
            }
        }
        if let Some(end) = end {
            let kept = usize::from(matches!(end, Output::Ready { .. }));
            assert_eq!(open.len(), kept, "connections left behind");
            return Run {
                took: now - start,
                dials,
                begun,
                end,
                link,
                now,
            };
        }
        steps += 1;
        assert!(steps < 1000, "the link spins");
        let event = queue.keys().next().copied();
        let wake = link.wake_at().expect("trying, so there is a deadline");
        now = event.map_or(wake, |(at, _)| at.min(wake)).max(now);
        let Some(key) = event.filter(|(at, _)| *at <= now) else {
            continue;
        };
        let (id, event) = queue.remove(&key).expect("just seen");
        if !open.contains(&id) {
            continue;
        }
        let big = hellos[dials[id.0 as usize - 1]].big;
        let next = match event {
            Event::Dialing => {
                link.dialing(now, id);
                begun += 1;
                match path.tcp {
                    Tcp::Answers => Some(Event::Connected),
                    Tcp::Refuses => Some(Event::Failed(Stage::Connect, Reason::Refused)),
                    Tcp::Silent => None,
                }
            }
            Event::Connected => {
                link.connected(now, id);
                if path.loses_all || (path.loses_big && big) {
                    None
                } else if path.wrong_key || (path.needs_big && !big) || (path.needs_small && big) {
                    Some(Event::Failed(Stage::Security, Reason::RealityRejected))
                } else {
                    Some(Event::Secured)
                }
            }
            Event::Secured => {
                link.secured(now, id);
                None
            }
            Event::Failed(stage, reason) => {
                open.retain(|other| *other != id);
                link.failed(id, stage, reason);
                None
            }
        };
        if let Some(next) = next {
            sequence += 1;
            queue.insert((now + path.rtt, sequence), (id, next));
        }
    }
}

fn once(path: &Path) -> Run {
    run(path, 3, ms(8_000), &mut Notes::default())
}

#[test]
fn a_good_link_costs_one_handshake() {
    let run = once(&GOOD);
    assert_eq!(run.took, ms(160));
    assert!(matches!(run.end, Output::Ready { spent: 1, .. }));
    assert_eq!(run.dials, [0]);
}

#[test]
fn a_network_that_loses_big_hellos_is_remembered() {
    let path = Path {
        loses_big: true,
        ..GOOD
    };
    let mut notes = Notes::default();
    let first = run(&path, 3, ms(8_000), &mut notes);
    assert!(matches!(first.end, Output::Ready { spent: 3, .. }));
    assert!(first.took < ms(3_200), "{:?}", first.took);
    let second = run(&path, 3, ms(8_000), &mut notes);
    assert_eq!((second.took, second.dials), (ms(160), vec![2]));
}

#[test]
fn a_dead_server_says_nothing_about_the_network() {
    let silent = Path {
        loses_all: true,
        ..GOOD
    };
    let mut notes = Notes::default();
    for _ in 0..5 {
        notes.link = LinkNotes::default();
        run(&silent, 3, ms(8_000), &mut notes);
    }
    assert_eq!(notes.network, NetworkNotes::default());
}

#[test]
fn a_network_is_judged_by_two_cases() {
    let path = Path {
        loses_big: true,
        ..GOOD
    };
    let mut notes = Notes::default();
    let mut dials = Vec::new();
    for _ in 0..3 {
        notes.link = LinkNotes::default();
        dials.push(run(&path, 3, ms(8_000), &mut notes).dials);
    }
    // Every time another server: the third one gets the small hello first.
    assert_eq!(dials, [vec![0, 1, 2], vec![0, 1, 2], vec![2]]);
}

#[test]
fn one_handshake_at_a_time_still_finds_the_way() {
    let path = Path {
        loses_big: true,
        ..GOOD
    };
    let mut notes = Notes::default();
    let last = (0..3).map(|_| run(&path, 1, ms(8_000), &mut notes)).last();
    assert!(matches!(
        last.expect("three").end,
        Output::Ready { spent: 1, .. }
    ));
}

#[test]
fn a_server_that_needs_a_big_hello_is_remembered() {
    let path = Path {
        needs_big: true,
        ..GOOD
    };
    let mut notes = Notes::default();
    notes.network.learn(&Lesson::BigHellosCut, UNIX);
    notes.network.learn(&Lesson::BigHellosCut, UNIX);
    let first = run(&path, 3, ms(8_000), &mut notes);
    assert_eq!(first.dials, [2, 0]);
    notes.network.learn(&Lesson::BigHellosCut, UNIX);
    notes.network.learn(&Lesson::BigHellosCut, UNIX);
    assert_eq!(run(&path, 3, ms(8_000), &mut notes).dials, [0]);
}

#[test]
fn a_server_that_takes_only_small_hellos_is_remembered() {
    let path = Path {
        needs_small: true,
        ..GOOD
    };
    let mut notes = Notes::default();
    let first = run(&path, 3, ms(8_000), &mut notes);
    assert!(matches!(first.end, Output::Ready { spent: 2, .. }));
    assert_eq!(first.dials, [0, 2]);
    // Another network, the same server.
    notes.network = NetworkNotes::default();
    assert_eq!(run(&path, 3, ms(8_000), &mut notes).dials, [2]);
    // The server was updated since.
    let run = run(
        &Path {
            needs_big: true,
            ..GOOD
        },
        3,
        ms(8_000),
        &mut notes,
    );
    assert!(matches!(run.end, Output::Ready { spent: 2, .. }));
}

#[test]
fn causes_are_told_apart() {
    for (path, cause, spent) in [
        (
            Path {
                tcp: Tcp::Silent,
                ..GOOD
            },
            Cause::AddressSilent,
            1,
        ),
        (
            Path {
                tcp: Tcp::Refuses,
                ..GOOD
            },
            Cause::PortClosed,
            1,
        ),
        (
            Path {
                loses_all: true,
                ..GOOD
            },
            Cause::HelloSilenced,
            3,
        ),
        (
            Path {
                wrong_key: true,
                ..GOOD
            },
            Cause::KeyRefused,
            2,
        ),
        (
            Path {
                loses_big: true,
                needs_big: true,
                ..GOOD
            },
            Cause::BigHelloCut,
            3,
        ),
        (
            Path {
                turn: ms(60_000),
                ..GOOD
            },
            Cause::NoTurn,
            0,
        ),
    ] {
        let run = once(&path);
        assert_eq!((run.cause(), run.begun), (Some(cause), spent), "{path:?}");
    }
}

#[test]
fn silence_is_reported_once_and_taken_back() {
    let mut run = once(&GOOD);
    let (link, start) = (&mut run.link, run.now);
    assert_eq!(link.wake_at(), None);
    link.received(start, 16_000);
    link.awaiting(start, true);
    let due = link.wake_at().expect("an answer is owed");
    assert_eq!(due - start, ms(1_320));
    link.advance(due);
    assert_eq!(
        link.poll_output(),
        Some(Output::Silent {
            silent_for: ms(1_320),
            received: 16_000,
            looks_capped: true
        })
    );
    assert_eq!(link.wake_at(), None);
    link.received(due + ms(500), 100);
    assert_eq!(link.poll_output(), Some(Output::Alive));
    // The target is slow, so the next wait is longer.
    assert!(link.wake_at().expect("still owed") - due > ms(3_000));
}

/// Random networks: what can work within the grant works, and the grant is never exceeded.
#[test]
fn random_worlds_keep_the_promises() {
    for seed in 0..5_000_u64 {
        let mut dice = SeededRandom(seed);
        let mut roll = |sides: u64| {
            let mut bytes = [0; 8];
            dice.fill(&mut bytes);
            u64::from_le_bytes(bytes) % sides
        };
        let path = Path {
            rtt: ms(20 + roll(400)),
            tcp: match roll(6) {
                0 => Tcp::Silent,
                1 => Tcp::Refuses,
                _ => Tcp::Answers,
            },
            turn: ms(roll(600)),
            loses_big: roll(3) == 0,
            loses_all: roll(6) == 0,
            needs_big: roll(3) == 0,
            needs_small: roll(4) == 0,
            wrong_key: roll(6) == 0,
        };
        let works = path.tcp == Tcp::Answers
            && !path.loses_all
            && !path.wrong_key
            && !(path.loses_big && path.needs_big)
            && !(path.needs_big && path.needs_small);
        let mut notes = Notes::default();
        let full = run(&path, 3, ms(12_000), &mut notes);
        assert_eq!(full.cause().is_none(), works, "seed {seed}: {path:?}");
        if works {
            // What was learnt makes the next one direct.
            let next = run(&path, 3, ms(12_000), &mut notes);
            assert_eq!(next.begun, 1, "seed {seed}: {path:?}");
        }
        let attempts = u32::try_from(roll(4)).expect("small");
        let limit = ms(roll(6_000));
        let tight = run(&path, attempts, limit, &mut Notes::default());
        assert!(tight.took <= limit, "seed {seed}");
        assert!(tight.begun <= attempts, "seed {seed}");
        let (Output::Ready { spent, .. } | Output::Failed { spent, .. }) = tight.end else {
            unreachable!("run ends with one of them");
        };
        assert_eq!(spent, tight.begun, "seed {seed}");
    }
}

/// A link may ask to send the hello slowly: until it is out the server owes nothing.
#[test]
fn a_hello_in_pieces_is_not_silence() {
    let start = Instant::now();
    let deadline = start + ms(30_000);
    let begin = || {
        let grant = Grant {
            attempts: 3,
            deadline,
        };
        let (network, notes) = (NetworkNotes::default(), LinkNotes::default());
        let mut link = Link::new(Policy::default(), hellos(), &network, &notes, grant, UNIX);
        link.advance(start);
        let Some(Output::Dial { attempt, .. }) = link.poll_output() else {
            panic!("the first attempt");
        };
        link.dialing(start, attempt);
        link.connected(start + ms(50), attempt);
        assert_eq!(link.poll_output(), Some(Output::TcpUp));
        link.sending(attempt);
        link.advance(start + ms(20_000));
        assert_eq!(link.poll_output(), None);
        assert_eq!(link.wake_at(), Some(deadline));
        (link, attempt)
    };
    let (mut link, attempt) = begin();
    link.sent(start + ms(20_000), attempt);
    assert_eq!(link.wake_at(), Some(start + ms(21_200)));

    let (mut link, attempt) = begin();
    link.advance(deadline);
    assert_eq!(link.poll_output(), Some(Output::Drop { attempt }));
    let failed = link.poll_output();
    assert!(
        matches!(
            failed,
            Some(Output::Failed {
                stage: Stage::Security,
                reason: Reason::Timeout,
                spent: 1,
                ..
            })
        ),
        "{failed:?}"
    );
}
