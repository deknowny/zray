//! Servers that lie: damaged answers in random pieces against one [`Layer`], [`PacketLayer`] or
//! [`Multiplexer`].
//!
//! Anybody can stand between a client and its server, so whatever arrives must end in an error
//! or in data, never in a panic, a busy loop or a silent stop. No network here, the bytes go
//! straight into the layer.

use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use zray_machine::{
    DialError, Duplex, Env, Layer, LinkId, LinkState, Links, Multiplexer, Packet, PacketDuplex,
    PacketLayer, Random, Reason, SeededRandom, Stage, StreamState, Streams, Target,
};

/// Bytes a layer may put above for every byte that came, besides a constant: more is a bomb.
const GROWTH: usize = 64;

/// Connections a multiplexer may ask for while its only stream fails.
const LINKS: usize = 32;

/// Moments, 50 ms each, a machine may stay silent once nothing more comes.
const PATIENCE: usize = 2_000;

/// How a damaged answer ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// The layer named an error.
    Failed(DialError),
    /// The application saw the end of the stream after this much data.
    Finished(usize),
}

/// Plays `answer`, damaged by `seed`, to a layer whose application first said `question`.
/// Seed 0 leaves the answer whole and only cuts it into pieces.
///
/// # Panics
///
/// When the layer breaks a promise of [`Layer`]: it asks to be woken in the past, changes
/// something when called without a reason, stops reading without an error, or does not pass the
/// end on. The message carries the seed.
pub fn play(seed: u64, layer: &mut dyn Layer, question: &[u8], answer: &[u8]) -> End {
    let mut random = SeededRandom(seed);
    let mut answer = answer.to_vec();
    if seed != 0 {
        damage(&mut random, &mut answer);
    }
    let sent = answer.len();
    let mut rest = BytesMut::from(&answer[..]);
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    if !question.is_empty() {
        app.up.push_slice(question);
    }
    let mut now = Instant::now();
    let mut got = 0;
    let mut idle = 0;
    loop {
        feed(&mut random, &mut rest, &mut wire);
        let waited = wire.down.len();
        if let Err(error) = settle(seed, layer, now, &mut app, &mut wire) {
            return End::Failed(error);
        }
        while let Some(data) = app.down.pop() {
            got += data.len();
        }
        while wire.up.pop().is_some() {}
        assert!(
            got <= sent * GROWTH + 65_536,
            "seed {seed}: {got} bytes out of {sent}"
        );
        if app.down.is_finished() {
            return End::Finished(got);
        }
        now += Duration::from_millis(50);
        // Nothing more comes, or nothing more fits: the layer has to say something.
        let stuck = wire.down.len() == waited && (rest.is_empty() || wire.down.room() == 0);
        idle = if stuck { idle + 1 } else { 0 };
        assert!(
            idle < PATIENCE,
            "seed {seed}: silent with {waited} bytes waiting, {got} passed on"
        );
    }
}

/// [`play`] for a session of datagrams: `question` is one datagram to `target`.
///
/// # Panics
///
/// As [`play`].
pub fn play_packets(
    seed: u64,
    layer: &mut dyn PacketLayer,
    target: &Target,
    question: &[u8],
    answer: &[u8],
) -> End {
    let mut random = SeededRandom(seed);
    let mut answer = answer.to_vec();
    if seed != 0 {
        damage(&mut random, &mut answer);
    }
    let sent = answer.len();
    let mut rest = BytesMut::from(&answer[..]);
    let (mut app, mut wire) = (PacketDuplex::default(), Duplex::default());
    app.up.push(Packet {
        payload: Bytes::copy_from_slice(question),
        peer: target.clone(),
    });
    let mut now = Instant::now();
    let (mut got, mut idle) = (0, 0);
    loop {
        feed(&mut random, &mut rest, &mut wire);
        let waited = wire.down.len();
        let mut chance = SeededRandom(seed ^ 1);
        let mut rounds = 0;
        loop {
            let before = app.version() + wire.version();
            let mut env = env(now, &mut chance);
            if let Err(error) = layer.advance(&mut env, &mut app, &mut wire) {
                return End::Failed(error);
            }
            if app.version() + wire.version() == before {
                break;
            }
            rounds += 1;
            assert!(rounds < 100_000, "seed {seed}: never comes to rest");
        }
        assert!(
            layer.wake_at().is_none_or(|at| at > now),
            "seed {seed}: asks to be woken in the past"
        );
        while let Some(packet) = app.down.pop() {
            got += packet.payload.len();
        }
        while wire.up.pop().is_some() {}
        assert!(
            got <= sent * GROWTH + 65_536,
            "seed {seed}: {got} bytes out of {sent}"
        );
        if app.down.is_finished() {
            return End::Finished(got);
        }
        now += Duration::from_millis(50);
        let stuck = wire.down.len() == waited && (rest.is_empty() || wire.down.room() == 0);
        idle = if stuck { idle + 1 } else { 0 };
        assert!(
            idle < PATIENCE,
            "seed {seed}: silent with {waited} bytes waiting, {got} passed on"
        );
    }
}

/// [`play`] for a multiplexer with one stream. Its first connection opens at once with `alpn`
/// and carries `answer`; all others are refused.
///
/// # Panics
///
/// As [`play`], and when it keeps asking for connections.
pub fn play_shared(
    seed: u64,
    machine: &mut dyn Multiplexer,
    alpn: Option<&str>,
    question: &[u8],
    answer: &[u8],
) -> End {
    let mut random = SeededRandom(seed);
    let mut answer = answer.to_vec();
    if seed != 0 {
        damage(&mut random, &mut answer);
    }
    let sent = answer.len();
    let mut rest = BytesMut::from(&answer[..]);
    let (mut streams, mut links) = (Streams::default(), Links::default());
    let stream = streams.add();
    if let Some(entry) = streams.get_mut(stream) {
        entry.pipes.up.push_slice(question);
    }
    let mut chance = SeededRandom(seed ^ 1);
    let mut first: Option<LinkId> = None;
    let mut now = Instant::now();
    let (mut got, mut idle, mut refused) = (0, 0, 0);
    loop {
        let mut rounds = 0;
        loop {
            let before = versions(&mut streams, &mut links);
            machine.advance(&mut env(now, &mut chance), &mut streams, &mut links);
            for (id, link) in links.iter_mut() {
                if link.state != LinkState::Connecting {
                    continue;
                }
                link.state = if *first.get_or_insert(id) == id {
                    LinkState::Open {
                        alpn: alpn.map(str::to_owned),
                    }
                } else {
                    refused += 1;
                    LinkState::Failed(DialError::new(Stage::Connect, Reason::Refused, ""))
                };
                rounds += 1;
            }
            assert!(refused < LINKS, "seed {seed}: connects again and again");
            if versions(&mut streams, &mut links) == before {
                break;
            }
            rounds += 1;
            assert!(rounds < 100_000, "seed {seed}: never comes to rest");
        }
        assert!(
            machine.wake_at().is_none_or(|at| at > now),
            "seed {seed}: asks to be woken in the past"
        );
        let Some(entry) = streams.get_mut(stream) else {
            return End::Finished(got);
        };
        while let Some(data) = entry.pipes.down.pop() {
            got += data.len();
        }
        assert!(
            got <= sent * GROWTH + 65_536,
            "seed {seed}: {got} bytes out of {sent}"
        );
        if let StreamState::Failed(error) = &entry.state {
            return End::Failed(error.clone());
        }
        if entry.pipes.down.is_finished() {
            return End::Finished(got);
        }
        let mut stuck = true;
        if let Some(link) = first.and_then(|id| links.get_mut(id)) {
            while link.pipes.up.pop().is_some() {}
            let before = link.pipes.down.version();
            feed(&mut random, &mut rest, &mut link.pipes);
            stuck = link.pipes.down.version() == before;
        }
        now += Duration::from_millis(50);
        idle = if stuck { idle + 1 } else { 0 };
        assert!(idle < PATIENCE, "seed {seed}: silent, {got} passed on");
    }
}

/// Changes whenever a stream or a connection does, or one comes or goes.
fn versions(streams: &mut Streams, links: &mut Links) -> (usize, usize, u64, usize) {
    let (mut count, mut bytes, mut states) = (0, 0, 0);
    for (_, entry) in streams.iter_mut() {
        count += 1;
        bytes += entry.pipes.version();
        states += usize::from(entry.state != StreamState::Opening);
    }
    let mut connections = 0;
    for (_, link) in links.iter_mut() {
        connections += 1;
        bytes += link.pipes.version();
        states += usize::from(link.state != LinkState::Connecting);
    }
    (count, connections, bytes, states)
}

/// The next piece of the answer, or its end.
fn feed(random: &mut SeededRandom, rest: &mut BytesMut, wire: &mut Duplex) {
    if wire.down.room() > 0 && !rest.is_empty() {
        let most = [1, 7, 1_400, 70_000][below(random, 4)];
        let size = 1 + below(random, most.min(rest.len()));
        wire.down.push(rest.split_to(size));
    } else if rest.is_empty() && !wire.down.is_ended() {
        wire.down.finish();
    }
}

fn env(now: Instant, random: &mut SeededRandom) -> Env<'_> {
    Env {
        now,
        unix_time: Duration::from_secs(1_800_000_000),
        random,
    }
}

/// Runs the layer until it has nothing to do, then once more for nothing.
fn settle(
    seed: u64,
    layer: &mut dyn Layer,
    now: Instant,
    app: &mut Duplex,
    wire: &mut Duplex,
) -> Result<(), DialError> {
    let mut random = SeededRandom(seed ^ 1);
    let mut rounds = 0;
    loop {
        let before = app.version() + wire.version();
        layer.advance(&mut env(now, &mut random), app, wire)?;
        if app.version() + wire.version() == before {
            break;
        }
        rounds += 1;
        assert!(rounds < 100_000, "seed {seed}: never comes to rest");
    }
    assert!(
        layer.wake_at().is_none_or(|at| at > now),
        "seed {seed}: asks to be woken in the past"
    );
    Ok(())
}

fn below(random: &mut dyn Random, sides: usize) -> usize {
    let mut bytes = [0; 8];
    random.fill(&mut bytes);
    (u64::from_le_bytes(bytes) % sides.max(1) as u64) as usize
}

/// One to four wounds: a changed byte, a length at its limit, a piece lost, repeated or made
/// up, an early end.
fn damage(random: &mut SeededRandom, bytes: &mut Vec<u8>) {
    for _ in 0..=below(random, 4) {
        let at = below(random, bytes.len());
        let to = (at + 1 + below(random, 40)).min(bytes.len());
        match below(random, 6) {
            _ if bytes.is_empty() => {}
            0 => bytes[at] ^= 1 << below(random, 8),
            1 => bytes[at..to.min(at + 2)].fill([0, 0x7f, 0xff][below(random, 3)]),
            2 => drop(bytes.drain(at..to)),
            3 => {
                let piece = bytes[at..to].to_vec();
                bytes.splice(at..at, piece);
            }
            4 => {
                let mut noise = vec![0; to - at];
                random.fill(&mut noise);
                bytes.splice(at..at, noise);
            }
            _ => bytes.truncate(at),
        }
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::{Reason, Stage, Transparent};

    use super::*;

    #[test]
    fn an_honest_layer_passes_everything_on() {
        let answer = vec![7; 200_000];
        assert_eq!(
            play(0, &mut Transparent, b"question", &answer),
            End::Finished(200_000)
        );
        for seed in 1..300 {
            assert!(matches!(
                play(seed, &mut Transparent, b"question", b"a short answer"),
                End::Finished(_)
            ));
        }
    }

    /// Waits for `[length][body]` and says nothing when the end comes first.
    struct Forgetful;

    impl Layer for Forgetful {
        fn advance(
            &mut self,
            _env: &mut Env<'_>,
            app: &mut Duplex,
            wire: &mut Duplex,
        ) -> Result<(), DialError> {
            let Some(&[size]) = wire.down.peek(1) else {
                return Ok(());
            };
            if size > 100 {
                return Err(DialError::new(Stage::Proxy, Reason::Protocol, "size"));
            }
            if let Some(body) = wire.down.take(1 + usize::from(size)) {
                app.down.push(body);
                app.down.finish();
            }
            Ok(())
        }
    }

    #[test]
    fn a_whole_answer_hides_what_a_damaged_one_shows() {
        let answer = [3, 1, 2, 3];
        assert_eq!(play(0, &mut Forgetful, b"", &answer), End::Finished(4));
        let found = std::panic::catch_unwind(|| {
            for seed in 1..200 {
                play(seed, &mut Forgetful, b"", &answer);
            }
        });
        assert!(found.is_err());
    }
}
