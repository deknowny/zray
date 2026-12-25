//! The padding scheme: how large the first writes of a session are.
//!
//! ```text
//! stop=3               writes from this one on are left alone
//! 0=30-30              write 0, the password's: so much padding
//! 2=400-500,c,9-9      write 2: a piece of 400 to 500 bytes; if nothing is left, no more;
//!                      a piece of 9
//! ```
//!
//! Every client begins with the same scheme and takes the server's for its next sessions.
//!
//! The description leaves some sizes open. A client with sizes of its own stands out, so these are
//! what the official client 0.0.13 was seen to send: the upper bound is never reached, a piece that
//! lacks a header or less stays short, and one of padding alone has its header on top of the size.

use std::collections::BTreeMap;

use bytes::{BufMut, BytesMut};
use rock::md5::md5;
use zray_machine::{Env, Pipe};

use super::{HEADER, WASTE, put_header};

/// The protocol's first scheme.
const DEFAULT: &str = "stop=8\n0=30-30\n1=100-400\n\
    2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n\
    3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

/// More padding than this for one write is an attack, not a scheme.
const MAX_WRITE: u32 = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// A piece of a size between these, both inclusive.
    Piece(u32, u32),
    /// Go on only if there is something left to send.
    Check,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Scheme {
    /// What the server compares.
    pub md5: String,
    stop: u32,
    writes: BTreeMap<u32, Vec<Step>>,
}

impl Default for Scheme {
    fn default() -> Self {
        Self::parse(DEFAULT.as_bytes()).unwrap_or_else(|| Self {
            md5: String::new(),
            stop: 0,
            writes: BTreeMap::new(),
        })
    }
}

impl Scheme {
    /// `None`: not a scheme.
    pub fn parse(text: &[u8]) -> Option<Self> {
        let mut stop = None;
        let mut writes = BTreeMap::new();
        for line in std::str::from_utf8(text).ok()?.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (name, value) = line.split_once('=')?;
            if name == "stop" {
                stop = Some(value.parse().ok()?);
            } else {
                writes.insert(name.parse().ok()?, steps(value)?);
            }
        }
        Some(Self {
            md5: hex::encode(md5(text)),
            stop: stop?,
            writes,
        })
    }

    fn steps(&self, write: u32) -> &[Step] {
        match self.writes.get(&write) {
            Some(steps) if write < self.stop => steps,
            _ => &[],
        }
    }

    /// From this write on nothing is changed.
    pub const fn is_over(&self, write: u32) -> bool {
        write >= self.stop
    }

    /// The padding that goes with the password.
    pub fn first(&self, env: &mut Env<'_>) -> u16 {
        match self.steps(0).first() {
            Some(&Step::Piece(low, high)) => env.range(low, high) as u16,
            _ => 0,
        }
    }

    /// Sends `data` as write number `write`: every chunk becomes a TLS record. Returns where in the pipe the
    /// last chunk with some of it stops: only padding may follow.
    pub fn send(&self, env: &mut Env<'_>, write: u32, mut data: BytesMut, wire: &mut Pipe) -> u64 {
        let mut data_to = wire.added();
        for step in self.steps(write) {
            let size = match *step {
                Step::Check if data.is_empty() => return data_to,
                Step::Check => continue,
                Step::Piece(low, high) => env.range(low, high) as usize,
            };
            let mut piece = data.split_to(size.min(data.len()));
            let is_waste = piece.is_empty();
            let padding = if is_waste {
                size
            } else {
                size.saturating_sub(piece.len() + HEADER)
            };
            if padding > 0 {
                put_header(&mut piece, WASTE, 0, padding);
                piece.put_bytes(0, padding);
            }
            wire.push(piece);
            if !is_waste {
                data_to = wire.added();
            }
        }
        if !data.is_empty() {
            wire.push(data);
            data_to = wire.added();
        }
        data_to
    }
}

fn steps(text: &str) -> Option<Vec<Step>> {
    let mut total = 0_u32;
    text.split(',')
        .map(|step| {
            let step = step.trim();
            if step == "c" {
                return Some(Step::Check);
            }
            let (low, high) = step.split_once('-')?;
            let (low, high) = (low.parse::<u16>().ok()?, high.parse::<u16>().ok()?);
            let (low, high) = (low.min(high), low.max(high));
            total += u32::from(high);
            // The upper bound itself is left out, unless it is all there is.
            (total <= MAX_WRITE).then_some(Step::Piece(
                low.into(),
                low.max(high.saturating_sub(1)).into(),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant};

    use zray_machine::SeededRandom;

    use super::*;

    fn sizes(scheme: &Scheme, write: u32, length: usize) -> Vec<usize> {
        let mut wire = Pipe::new(usize::MAX);
        let mut env = Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(3),
        };
        scheme.send(&mut env, write, BytesMut::zeroed(length), &mut wire);
        std::iter::from_fn(|| wire.pop().map(|chunk| chunk.len())).collect()
    }

    /// Padding that waits behind the last data is no loss.
    #[test]
    fn it_tells_where_the_data_stops() {
        let scheme = Scheme::parse(b"stop=5\n3=9-9,30-30").unwrap();
        let mut env = Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(3),
        };
        for (length, waste) in [(9, HEADER + 30), (100, 0)] {
            let mut wire = Pipe::new(usize::MAX);
            wire.push_slice(b"before");
            let data_to = scheme.send(&mut env, 3, BytesMut::zeroed(length), &mut wire);
            assert_eq!(data_to, 6 + length as u64);
            assert_eq!(wire.added(), data_to + waste as u64);
        }
    }

    #[test]
    fn writes_are_cut_and_filled_as_told() {
        let scheme = Scheme::parse(b"stop=5\n1=100-100\n2=50-50,c,20-20\n3=9-9,30-30").unwrap();
        // Filled to the size; one that lacks no more than a header stays short; the rest follows.
        assert_eq!(sizes(&scheme, 1, 40), [100]);
        assert_eq!(sizes(&scheme, 1, 92), [100]);
        assert_eq!(sizes(&scheme, 1, 93), [93]);
        assert_eq!(sizes(&scheme, 1, 95), [95]);
        assert_eq!(sizes(&scheme, 1, 130), [100, 30]);
        assert_eq!(sizes(&scheme, 2, 50), [50]);
        assert_eq!(sizes(&scheme, 2, 51), [50, 20]);
        // Padding alone: the header is on top.
        assert_eq!(sizes(&scheme, 3, 9), [9, 37]);
        // Not described, and after the stop.
        assert_eq!(sizes(&scheme, 4, 40), [40]);
        assert_eq!(sizes(&scheme, 5, 40), [40]);
        assert!(scheme.is_over(5) && !scheme.is_over(4));
    }

    #[test]
    fn the_first_scheme_is_valid() {
        let scheme = Scheme::default();
        assert_eq!((scheme.stop, scheme.writes.len()), (8, 8));
        // The official server 0.0.13 has the same and sends no other.
        assert_eq!(scheme.md5, "75cff2ad89aadf5e257059ee571ebe11");
        for write in 1..8 {
            let first = sizes(&scheme, write, 60)[0];
            assert!((9..=1000).contains(&first), "{write}: {first}");
        }
    }

    #[test]
    fn the_upper_bound_is_never_reached() {
        let scheme = Scheme::parse(b"stop=2\n0=10-13\n1=300-303").unwrap();
        let mut random = SeededRandom(7);
        let mut env = Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut random,
        };
        let (mut first, mut second) = (BTreeSet::new(), BTreeSet::new());
        for _ in 0..200 {
            first.insert(scheme.first(&mut env));
            let mut wire = Pipe::new(usize::MAX);
            scheme.send(&mut env, 1, BytesMut::zeroed(50), &mut wire);
            second.insert(wire.pop().unwrap().len());
        }
        assert_eq!(first, BTreeSet::from([10, 11, 12]));
        assert_eq!(second, BTreeSet::from([300, 301, 302]));
    }

    #[test]
    fn nonsense_is_not_a_scheme() {
        for text in [
            "",
            "1=1-2",
            "stop=x",
            "stop=3\n1",
            "stop=3\n1=5",
            "stop=3\n1=5-x",
            "stop=3\n1=70000-70000",
            "stop=3\n1=65535-65535,65535-65535,65535-65535",
        ] {
            assert_eq!(Scheme::parse(text.as_bytes()), None, "{text}");
        }
        assert_eq!(Scheme::parse(&[0xff, 0xfe]), None);
    }
}
