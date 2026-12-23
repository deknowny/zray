//! Servers that lie: damaged answers in random pieces against one [`Layer`].
//!
//! Anybody can stand between a client and its server, so whatever arrives must end in an error
//! or in data, never in a panic, a busy loop or a silent stop. No network here, the bytes go
//! straight into the layer.

use std::time::{Duration, Instant};

use bytes::BytesMut;
use zray_machine::{DialError, Duplex, Env, Layer, Random, SeededRandom};

/// Bytes a layer may put above for every byte that came, besides a constant: more is a bomb.
const GROWTH: usize = 64;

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
        if wire.down.room() > 0 && !rest.is_empty() {
            let most = [1, 7, 1_400, 70_000][below(&mut random, 4)];
            let size = 1 + below(&mut random, most.min(rest.len()));
            wire.down.push(rest.split_to(size));
        } else if rest.is_empty() {
            wire.down.finish();
        }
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
            idle < 2_000,
            "seed {seed}: silent with {waited} bytes waiting, {got} passed on"
        );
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
        layer.advance(
            &mut Env {
                now,
                unix_time: Duration::from_secs(1_800_000_000),
                random: &mut random,
            },
            app,
            wire,
        )?;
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
