//! The same packets for the ledger and for quinn: what the one counts as read, the other lets the server send
//! again. After the handshake the test takes the server's place and says what no server of ours would.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use bytes::BytesMut;
use quinn_proto::crypto::{HeaderKey as _, PacketKey as _};
use quinn_proto::{Dir, Side, StreamId, VarInt};
use zray_browser_tls::crypto::SecretBytes;
use zray_machine::{Random, SeededRandom};

use super::{Frame, Frames, Ledger, Numbers};
use crate::keys::{Header, Packet, next_secret};
use crate::testing::{SECRETS, SUITE, Setup, World};
use crate::{Event, Read, Write};

/// The client's, of the connection and of a stream alike.
const WINDOW: u64 = 64 * 1024;
const SECOND: Duration = Duration::from_secs(1);
/// Of a packet's first byte: which keys it is under (RFC 9001, 6).
const PHASE: u8 = 4;

fn below(random: &mut SeededRandom, limit: u64) -> u64 {
    let mut bytes = [0; 8];
    random.fill(&mut bytes);
    u64::from_le_bytes(bytes) % limit
}

fn put(out: &mut Vec<u8>, value: u64) {
    match value {
        0..0x40 => out.push(value as u8),
        0x40..0x4000 => out.extend((value as u16 | 0x4000).to_be_bytes()),
        0x4000..0x4000_0000 => out.extend((value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend((value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// The numbers one after another.
fn frame(numbers: &[u64]) -> Vec<u8> {
    let mut out = Vec::new();
    for number in numbers {
        put(&mut out, *number);
    }
    out
}

/// The last frame of a packet may go without its length.
fn stream(id: StreamId, offset: u64, len: u64, is_last: bool, has_len: bool) -> Vec<u8> {
    let kind = 8 + u64::from(offset > 0) * 4 + u64::from(has_len) * 2 + u64::from(is_last);
    let mut out = frame(&[kind, id.into()]);
    if offset > 0 {
        put(&mut out, offset);
    }
    if has_len {
        put(&mut out, len);
    }
    out.resize(out.len() + len as usize, 7);
    out
}

fn reset(id: StreamId, end: u64) -> Vec<u8> {
    frame(&[4, id.into(), 0, end])
}

struct Model {
    world: World,
    ours: (Packet, Header),
    theirs: (Packet, Header),
    /// The client's and ours. The client changes them after some hundred packets, and we follow.
    secrets: [SecretBytes; 2],
    /// The bit of the first byte that tells which are in use.
    phase: u8,
    /// The number of our next packet.
    next: u64,
    /// The numbers of the client's.
    heard: BTreeSet<u64>,
    /// How much the client has allowed us on the whole connection.
    allowed: u64,
    /// Why the client has ended the connection.
    closed: Option<String>,
}

impl Model {
    fn new(seed: u64) -> Self {
        let mut world = World::new(Setup {
            seed,
            holds: Some([WINDOW as u32; 2]),
            ..Setup::default()
        });
        world.connect();
        world.run_for(SECOND);
        let [client, server] = SECRETS.take().unwrap();
        let keys = |secret: &[u8]| (Packet::new(SUITE, secret, None), Header::new(SUITE, secret));
        Self {
            world,
            ours: keys(&server),
            theirs: keys(&client),
            secrets: [client, server],
            phase: 0,
            next: 1000,
            heard: BTreeSet::new(),
            allowed: WINDOW,
            closed: None,
        }
    }

    fn say(&mut self, frames: &[u8]) {
        self.next += 1;
        self.say_as(self.next - 1, frames);
    }

    fn say_as(&mut self, number: u64, frames: &[u8]) {
        // A short header with a number of four bytes: the client asks for no ID.
        let mut packet = vec![0x43 | self.phase];
        packet.extend((number as u32).to_be_bytes());
        packet.extend(frames);
        packet.extend([0; 16]);
        self.ours.0.encrypt(number, &mut packet, 5);
        self.ours.1.encrypt(1, &mut packet);
        let packet = BytesMut::from(&packet[..]);
        self.world
            .with_env(|client, env| client.receive(env, packet));
        self.turn();
    }

    fn turn(&mut self) {
        self.world.now += Duration::from_millis(1);
        self.world.with_env(|client, env| client.advance(env));
        while let Some(transmit) = self.world.with_env(|client, env| client.transmit(env)) {
            self.hear(&transmit.datagram);
        }
        while let Some(event) = self.world.client.poll_event() {
            if let Event::Closed(error) = event {
                self.closed = Some(error.to_string() + &error.detail);
            }
        }
    }

    fn hear(&mut self, datagram: &[u8]) {
        // The server's ID, which the client puts first, has 8 bytes.
        const START: usize = 9;
        let mut packet = datagram.to_vec();
        self.theirs.1.decrypt(START, &mut packet);
        if packet[0] & PHASE != self.phase {
            self.follow();
        }
        let end = START + usize::from(packet[0] & 3) + 1;
        let bytes = packet[START..end].iter();
        let low = bytes.fold(0, |all: u64, byte| (all << 8) | u64::from(*byte));
        // The nearest number to the next one that ends like this.
        let expected = self.heard.last().map_or(0, |last| last + 1);
        let span = 1 << (8 * (end - START));
        let around = expected / span * span + low;
        let number = [around.saturating_sub(span), around, around + span]
            .into_iter()
            .filter(|number| number % span == low)
            .min_by_key(|number| number.abs_diff(expected))
            .unwrap();
        let mut payload = BytesMut::from(&packet[end..]);
        let opened = self.theirs.0.decrypt(number, &packet[..end], &mut payload);
        assert!(opened.is_ok(), "packet {number}");
        self.heard.insert(number);
        let mut frames = Frames(&payload);
        while !frames.0.is_empty() {
            if let Frame::MaxData(most) = frames.next().expect("a frame that we know") {
                self.allowed = self.allowed.max(most);
            }
        }
    }

    /// The client has changed its keys, and ours change with them.
    fn follow(&mut self) {
        let [client, server] = &self.secrets;
        let next = |secret: &[u8]| next_secret(SUITE.hash(), secret);
        self.secrets = [next(client), next(server)];
        let [client, server] = &self.secrets;
        self.theirs.0 = Packet::new(SUITE, client, None);
        self.ours.0 = Packet::new(SUITE, server, None);
        self.phase ^= PHASE;
    }

    /// Confirms the newest of what was heard. Numbers that quinn left out must stay out.
    fn ack(&self) -> Vec<u8> {
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for number in self.heard.iter().rev() {
            let is_enough = ranges.len() == 5;
            match ranges.last_mut() {
                Some((low, _)) if *low == number + 1 => *low = *number,
                _ if is_enough => break,
                _ => ranges.push((*number, *number)),
            }
        }
        let Some((low, high)) = ranges.first().copied() else {
            return Vec::new();
        };
        let mut out = frame(&[2, high, 0, ranges.len() as u64 - 1, high - low]);
        for pair in ranges.windows(2) {
            let ((above, _), (low, high)) = (pair[0], pair[1]);
            out.extend(frame(&[above - high - 2, high - low]));
        }
        out
    }

    fn unread(&self) -> Option<u64> {
        self.world.client.unread(None)
    }

    fn credited(&self) -> u64 {
        self.world.client.credited()
    }
}

/// Any frame that says nothing of what was sent. `requests`: how many streams the client has opened.
fn other(random: &mut SeededRandom, requests: u64, step: u64) -> Vec<u8> {
    let number = below(random, 100_000);
    let request = 4 * below(random, requests.max(1));
    match below(random, 24) {
        0 => vec![0; 1 + number as usize % 100],
        1 => frame(&[0x01]),
        2 => frame(&[0x06, 0, 0]),
        3 => frame(&[0x07, 3, 1, 2, 3]),
        4 => frame(&[0x10, 1 << 30]),
        5 if requests > 0 => frame(&[0x11, request, 1 << 20]),
        6 => frame(&[0x12 + number % 2, 2000]),
        7 => frame(&[0x14, number]),
        8 if requests > 0 => frame(&[0x15, request, number]),
        9 => frame(&[0x16 + number % 2, number]),
        10 => [frame(&[0x18, 1, 0, 8]), vec![9; 8 + 16]].concat(),
        11 => [frame(&[0x1a]), vec![200; 8]].concat(),
        12 => [frame(&[0x1b]), vec![200; 8]].concat(),
        13 => frame(&[0x1e]),
        14 => frame(&[0x1f]),
        15 => frame(&[0x31, 3, 1, 2, 3]),
        16 => frame(&[0xaf, step, 1, 25_000, 1]),
        17 if requests > 0 => frame(&[0x05, request, 7]),
        _ => Vec::new(),
    }
}

/// A packet of the server: its number, its frames, and how far it brings which stream.
type Said = (u64, Vec<u8>, Option<(StreamId, u64)>);

/// Streams of both sides with holes, copies and packets that come late, ended in all ways by either side.
#[test]
fn quinn_counts_the_same_as_read() {
    for seed in 1..=4 {
        let random = &mut SeededRandom(seed);
        let mut model = Model::new(seed);
        // By stream: what the server has sent, what has come, what was read.
        let mut sent = BTreeMap::<StreamId, u64>::new();
        let mut came = BTreeMap::<StreamId, u64>::new();
        let mut read = BTreeMap::<StreamId, u64>::new();
        // Those without an end yet on the server's side, and on the application's.
        let (mut going, mut held) = (Vec::new(), Vec::new());
        let (mut requests, mut theirs) = (0, [0_u64; 2]);
        let mut late = Vec::<Said>::new();
        for step in 0..4000 {
            let mut frames = Vec::new();
            if below(random, 3) == 0 {
                frames = model.ack();
            }
            frames.extend(other(random, requests, step));
            let mut brings = None;
            let room = model.allowed - sent.values().sum::<u64>();
            let client = &mut model.world.client;
            let any = below(random, 1 << 32) as usize;
            match below(random, 12) {
                0 if held.len() < 30 => {
                    let id = client.open_bi().unwrap();
                    requests += 1;
                    sent.insert(id, 0);
                    going.push(id);
                    held.push(id);
                }
                1 => {
                    let dir = [Dir::Bi, Dir::Uni][any % 2];
                    // Two at once: the second opens the first too.
                    for _ in 0..=any / 2 % 2 {
                        let count = &mut theirs[dir as usize];
                        if *count < 90 {
                            let id = StreamId::new(Side::Server, dir, *count);
                            *count += 1;
                            sent.insert(id, 0);
                            going.insert(0, id);
                        }
                    }
                }
                2..=5 if !going.is_empty() => {
                    let index = any % going.len();
                    let id = going[index];
                    let hole = below(random, 2000) * u64::from(below(random, 3) == 0);
                    let (begin, len) = (sent[&id] + hole, below(random, 1000));
                    let is_last = below(random, 8) == 0;
                    if hole + len <= room && begin + len <= WINDOW {
                        frames.extend(stream(id, begin, len, is_last, below(random, 2) == 0));
                        brings = Some((id, begin + len));
                        sent.insert(id, begin + len);
                        if is_last {
                            going.remove(index);
                        }
                    }
                }
                // Again, also of what is long over.
                6 if !sent.is_empty() => {
                    let (id, end) = sent.iter().nth(any % sent.len()).unwrap();
                    let wanted = read.get(id).copied().unwrap_or(0);
                    let begin =
                        [wanted, below(random, end + 1)][usize::from(any.is_multiple_of(2))];
                    let len = (end - begin).min(1000);
                    frames.extend(stream(*id, begin, len, false, true));
                    brings = Some((*id, begin + len));
                }
                7 if !going.is_empty() => {
                    let id = going[any % going.len()];
                    let more = below(random, 2000);
                    if more <= room && sent[&id] + more <= WINDOW {
                        let end = sent[&id] + more;
                        frames.extend(reset(id, end));
                        brings = Some((id, end));
                        sent.insert(id, end);
                        going.retain(|one| *one != id);
                    }
                }
                8 | 9 if !held.is_empty() => {
                    let index = any % held.len();
                    let id = held[index];
                    for _ in 0..below(random, 30) {
                        match client.read(id, 1 + below(random, 3000) as usize) {
                            Read::Data(data) => {
                                *read.entry(id).or_default() += data.len() as u64;
                            }
                            Read::Blocked => break,
                            Read::End | Read::Reset => {
                                held.remove(index);
                                break;
                            }
                        }
                    }
                }
                10 if !held.is_empty() => {
                    client.stop(held.swap_remove(any % held.len()), 1_u32.into());
                }
                _ => {
                    for dir in [Dir::Bi, Dir::Uni] {
                        while let Some(id) = client.accept(dir) {
                            held.push(id);
                        }
                    }
                }
            }
            if frames.is_empty() {
                frames.push(1);
            }
            let packet = (model.next, frames, brings);
            model.next += 1;
            let mut now = Vec::new();
            match below(random, 8) {
                0 => late.push(packet),
                1 => {
                    late.push(packet.clone());
                    now.push(packet);
                }
                _ => now.push(packet),
            }
            let is_due = |one: &Said| model.next - one.0 > 100;
            if late.first().is_some_and(is_due) || !late.is_empty() && below(random, 6) == 0 {
                now.push(late.remove(0));
            }
            for (number, frames, brings) in now {
                model.say_as(number, &frames);
                assert_eq!(model.closed, None, "step {step} of seed {seed}");
                if let Some((id, end)) = brings {
                    let most = came.entry(id).or_default();
                    *most = end.max(*most);
                }
            }
            let (credited, all) = (model.credited(), came.values().sum::<u64>());
            assert_eq!(
                model.unread(),
                Some(all - credited),
                "step {step} of seed {seed}"
            );
            let most = credited + WINDOW;
            assert!(
                model.allowed <= most,
                "step {step} of seed {seed}: {} of {most}",
                model.allowed
            );
        }
        // Once the client has said all it has to say, no more than what is too little to be said is missing.
        for _ in 0..200 {
            let mut frames = vec![1];
            frames.extend(model.ack());
            model.say(&frames);
        }
        let credited = model.credited();
        println!(
            "seed {seed}: {credited} read of {:?}",
            came.values().sum::<u64>()
        );
        assert!(credited > 5 * WINDOW, "{credited}");
        // The ledger has to go on over a change of the keys.
        assert_eq!(model.phase, PHASE, "seed {seed}");
        assert!(
            model.allowed > credited + WINDOW - WINDOW / 8,
            "{}",
            model.allowed
        );
    }
}

/// Of a kind that quinn takes and we do not know, we would lose what follows it in the packet.
#[test]
fn every_kind_of_frame_that_quinn_takes_is_known() {
    let mut model = Model::new(1);
    let mut known = 0;
    for kind in 0..0x100 {
        if model.closed.is_some() {
            model = Model::new(kind);
        }
        let said = [frame(&[kind]), vec![0; 40]].concat();
        let mut frames = Frames(&said);
        let mut is_known = true;
        while is_known && !frames.0.is_empty() {
            is_known = frames.next().is_some();
        }
        model.say(&said);
        let why = model.closed.as_deref().unwrap_or_default();
        assert_eq!(
            !why.contains("invalid frame ID"),
            is_known,
            "{kind:#x}: {why}"
        );
        assert!(is_known || model.unread().is_none(), "{kind:#x}");
        known += usize::from(is_known);
    }
    // Those of RFC 9000, DATAGRAM, ACK_FREQUENCY and IMMEDIATE_ACK.
    assert_eq!(known, 35);
}

/// As if every number was kept.
#[test]
fn numbers_are_known_again() {
    let random = &mut SeededRandom(1);
    for _ in 0..200 {
        let (mut numbers, mut all) = (Numbers::default(), BTreeSet::<u64>::new());
        for _ in 0..2000 {
            let highest = all.last().copied().unwrap_or(0);
            let far = [2, 5, 131, 400][below(random, 4) as usize];
            let number = match below(random, 3) {
                0 => highest.saturating_sub(below(random, 131)),
                _ => highest + below(random, far),
            };
            let is_lower = number < highest && highest - number <= 128;
            let is_new = all.is_empty() || number > highest || is_lower && !all.contains(&number);
            assert_eq!(numbers.is_new(number), is_new, "{number} below {highest}");
            all.insert(number);
        }
    }
}

/// Quinn remembers the numbers of the last 128 packets and drops everything older, though it is no copy.
#[test]
fn what_comes_too_late_counts_for_neither() {
    for (age, is_taken) in [(128, true), (129, false)] {
        let mut model = Model::new(1);
        let id = model.world.client.open_bi().unwrap();
        let number = model.next;
        model.say_as(number + age, &[1]);
        model.say_as(number, &stream(id, 0, 100, false, true));
        let expected = if is_taken { 100 } else { 0 };
        assert_eq!(model.world.client.unread(Some(id)), Some(expected), "{age}");
        let read = model.world.client.read(id, 1000);
        assert_eq!(matches!(read, Read::Data(_)), is_taken, "{age}");
        assert_eq!(model.unread(), Some(0));
    }
}

/// A server may send a number again with other frames in it. Quinn does not look into it and goes on.
#[test]
fn a_number_counts_once_whatever_comes_under_it() {
    let mut model = Model::new(1);
    let id = model.world.client.open_bi().unwrap();
    let number = model.next;
    model.next += 200;
    let far = [frame(&[0x0e, id.into(), 1 << 47, 5]), vec![7; 5]].concat();
    for age in [0, 1, 128, 129, 130] {
        model.say_as(number + age, &[1]);
        model.say_as(number, &stream(id, 0, 100, false, true));
        model.say_as(number, &far);
        assert_eq!(model.unread(), Some(0), "{age}");
    }
    assert_eq!(model.closed, None);
    model.say(&stream(id, 0, 100, false, true));
    assert_eq!(model.unread(), Some(100));
}

/// What a server may not say is counted before quinn sees it. It ends the connection, and nothing of it stays.
#[test]
fn a_server_that_breaks_the_rules_tells_nothing() {
    let far = |id: StreamId| [frame(&[0x0e, id.into(), 1 << 47, 5]), vec![7; 5]].concat();
    let strangers = |_: StreamId| -> Vec<u8> {
        let one = |index| {
            stream(
                StreamId::new(Side::Server, Dir::Uni, index),
                0,
                1,
                false,
                true,
            )
        };
        (5000..5200).flat_map(one).collect()
    };
    let cases: [&dyn Fn(StreamId) -> Vec<u8>; 2] = [&far, &strangers];
    for (case, says) in cases.into_iter().enumerate() {
        let mut model = Model::new(1);
        let id = model.world.client.open_bi().unwrap();
        model.say(&stream(id, 0, 100, false, true));
        assert_eq!(model.unread(), Some(100));
        for _ in 0..3 {
            model.say(&says(id));
            assert!(model.closed.is_some(), "{case}");
            assert_eq!(model.unread(), None, "{case}");
            assert_eq!(model.world.client.unread(Some(id)), None, "{case}");
        }
    }
    let mut ledger = Ledger::default();
    ledger.packet(0, &strangers(StreamId::new(Side::Client, Dir::Bi, 0)));
    assert_eq!((ledger.streams.len(), ledger.unread), (200, 200));
    ledger.distrust();
    ledger.packet(1, &strangers(StreamId::new(Side::Client, Dir::Bi, 0)));
    ledger.accepted(StreamId::new(Side::Server, Dir::Uni, 0));
    assert_eq!((ledger.streams.len(), ledger.unread), (0, 0));
}

/// An application may read on after the end of the connection, and until then it lies there.
#[test]
fn what_has_come_counts_after_the_end() {
    let mut model = Model::new(1);
    let id = model.world.client.open_bi().unwrap();
    // Its last words come together with the end.
    model.say(&[stream(id, 0, 100, false, true), frame(&[0x1d, 0, 0])].concat());
    assert!(model.closed.is_some());
    assert_eq!(model.unread(), Some(100));
    model.say(&stream(id, 100, 100, false, true));
    assert_eq!(model.unread(), Some(100));
    let read = model.world.client.read(id, 1000);
    assert!(matches!(read, Read::Data(data) if data.len() == 100));
    assert_eq!(model.unread(), Some(0));
}

/// One answer stands still and another is read: each has a count of its own.
#[test]
fn streams_are_told_apart() {
    let mut model = Model::new(1);
    let [still, other] = [(); 2].map(|()| model.world.client.open_bi().unwrap());
    // With a hole at the start.
    model.say(&stream(still, 500, 300, false, true));
    for index in 0..100 {
        model.say(&stream(other, index * 400, 400, index == 99, true));
        assert_eq!(model.world.client.unread(Some(other)), Some(400));
        while let Read::Data(_) = model.world.client.read(other, 150) {}
    }
    let client = &model.world.client;
    assert_eq!(client.unread(Some(still)), Some(800));
    assert_eq!(client.unread(Some(other)), Some(0));
    assert_eq!(client.unread(None), Some(800));
}

#[test]
fn new_keys_tell_as_the_old_ones() {
    let mut world = World::new(Setup::default());
    world.connect();
    for round in 1..=4 {
        world.renew_keys();
        let id = world.client.open_bi().unwrap();
        let data = [7; 10_000];
        assert_eq!(world.client.write(id, &data), Write::Accepted(data.len()));
        world.run_for(3 * SECOND);
        assert_eq!(world.client.unread(Some(id)), Some(10_000), "{round}");
        assert_eq!(world.client.unread(None), Some(round * 10_000));
    }
}

/// See the target of the fuzzer. Low numbers, or hardly a frame would be one.
#[test]
fn nothing_makes_the_sums_wrong() {
    let random = &mut SeededRandom(1);
    for _ in 0..20_000 {
        let mut data = vec![0; below(random, 300) as usize];
        random.fill(&mut data);
        for byte in &mut data {
            *byte &= [0x1f, 0xff][usize::from(*byte > 0xf0)];
        }
        super::fuzz(&data);
    }
}

#[test]
fn numbers_of_every_length_are_read() {
    for value in [
        0,
        0x3f,
        0x40,
        0x3fff,
        0x4000,
        0x3fff_ffff,
        0x4000_0000,
        VarInt::MAX.into_inner(),
    ] {
        let bytes = frame(&[value]);
        let mut frames = Frames(&bytes);
        assert_eq!(frames.number(), Some(value));
        assert!(frames.0.is_empty());
        assert_eq!(Frames(&bytes[..bytes.len() - 1]).number(), None);
    }
}
