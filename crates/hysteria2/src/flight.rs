//! The first flight as Chrome lays it out, over a QUIC machine that sends plain packets.
//!
//! Initial packets hide nothing: their keys follow from the connection ID (RFC 9001, 5.2). In
//! our captures Chrome puts the beginning and the end of the hello into the first datagram and
//! the middle into the second, both cut into CRYPTO frames of random sizes in random order
//! among PING and PADDING, 1250 bytes each.
//!
//! The machine below knows nothing of that and counts what was acknowledged by its own offsets.
//! So the bytes are exchanged by a fixed mapping: what the machine calls offset `x` always
//! leaves as offset `map(x)`. Then an acknowledgement or a loss means the same to both sides,
//! however the machine cuts a retransmission.
//!
//! What stays different from Chrome: packet numbers start at 0, not 1, and the first datagram
//! has less padding.

use std::ops::Range;

use bytes::BytesMut;
use quinn_proto::crypto::Keys;
use quinn_proto::{ConnectionId, Side};
use zray_machine::Env;
use zray_quic::{PacketMask, initial};

use crate::chrome::shuffle;
use crate::varint;

/// Chrome's datagram; the machine must keep its own to 1200, the rest is room for frames.
const DATAGRAM: usize = 1250;

const TAG: usize = 16;
const PADDING: u8 = 0;
const PING: u8 = 1;
const CRYPTO: u8 = 6;

/// A hello is never longer (the limit of a handshake message we would send at all).
const LONGEST_HELLO: usize = 16 * 1024;

/// If the whole hello has not come by this many packets, they leave as they are.
const MOST_HELD: usize = 4;

/// Rewrites Initial packets on their way out; everything else passes untouched.
#[derive(Default)]
pub struct ChromeFlight {
    keys: Option<Keys>,
    /// The hello, as far as it has been seen.
    hello: Vec<u8>,
    /// Waiting for the rest of the hello.
    held: Vec<Initial>,
    map: Option<Map>,
}

/// An Initial packet, opened, and what follows it in its datagram.
struct Initial {
    /// The header up to the length field, without header protection.
    head: Vec<u8>,
    number: Vec<u8>,
    /// ACK frames as they were.
    acks: Vec<u8>,
    crypto: Vec<(u64, Vec<u8>)>,
    rest: Vec<u8>,
}

/// Which bytes of the hello travel in place of which: the first packet's `[0, first)` carry
/// the `start` and the end, the others the middle.
#[derive(Clone, Copy, Debug)]
struct Map {
    start: u64,
    first: u64,
    total: u64,
}

impl Map {
    /// The ranges that travel in place of `range`, in order.
    fn ranges(self, range: Range<u64>) -> Vec<Range<u64>> {
        let Self {
            start,
            first,
            total,
        } = self;
        // Where a zone begins and ends, and where its first byte goes.
        [
            (0..start, 0),
            (start..first, total - (first - start)),
            (first..total, start),
            (total..u64::MAX, total),
        ]
        .into_iter()
        .filter_map(|(zone, to)| {
            let begin = range.start.max(zone.start);
            let end = range.end.min(zone.end);
            (begin < end).then(|| to + (begin - zone.start)..to + (end - zone.start))
        })
        .collect()
    }
}

impl PacketMask for ChromeFlight {
    fn wrap(&mut self, env: &mut Env<'_>, packet: &[u8], out: &mut Vec<BytesMut>) {
        let Some(initial) = self
            .open(packet)
            .filter(|initial| !initial.crypto.is_empty())
        else {
            out.push(BytesMut::from(packet));
            return;
        };
        if self.map.is_none() {
            self.collect(&initial.crypto);
            self.held.push(initial);
            let Some(map) = self.plan(env) else {
                return;
            };
            self.map = Some(map);
            for initial in std::mem::take(&mut self.held) {
                out.extend(self.rewrite(env, map, initial));
            }
        } else if let Some(map) = self.map {
            out.extend(self.rewrite(env, map, initial));
        }
    }

    fn unwrap(&mut self, _env: &mut Env<'_>, datagram: BytesMut) -> Option<BytesMut> {
        Some(datagram)
    }
}

impl ChromeFlight {
    fn collect(&mut self, crypto: &[(u64, Vec<u8>)]) {
        for (offset, data) in crypto {
            // The machine sends its hello in order; what it repeats is known already.
            let known = self.hello.len() as u64;
            if (*offset..=offset + data.len() as u64).contains(&known) {
                self.hello
                    .extend_from_slice(&data[(known - offset) as usize..]);
            }
        }
    }

    /// Decides once the whole hello is here, or it is time to give up.
    fn plan(&self, env: &mut Env<'_>) -> Option<Map> {
        let total = match self.hello[..] {
            [_, a, b, c, ..] => 4 + u32::from_be_bytes([0, a, b, c]) as usize,
            _ => usize::MAX,
        };
        let same = Map {
            start: 0,
            first: 0,
            total: 0,
        };
        if self.hello.len() < total {
            let give_up =
                self.held.len() >= MOST_HELD || (total > LONGEST_HELLO && self.hello.len() >= 4);
            return give_up.then_some(same);
        }
        let first: u64 = self.held[0]
            .crypto
            .iter()
            .map(|(_, data)| data.len() as u64)
            .sum();
        // The beginnings in 34 captured flights have 56 to 86 bytes, spread evenly.
        let start = u64::from(env.range(56, 86));
        if self.held.len() < 2 || start >= first || first >= total as u64 {
            return Some(same);
        }
        Some(Map {
            start,
            first,
            total: total as u64,
        })
    }

    fn rewrite(&self, env: &mut Env<'_>, map: Map, initial: Initial) -> Option<BytesMut> {
        let mut pieces = Vec::new();
        for (offset, data) in &initial.crypto {
            for range in map.ranges(*offset..offset + data.len() as u64) {
                let bytes = if range.start < map.total {
                    self.hello.get(range.start as usize..range.end as usize)?
                } else {
                    // Not the hello: it was not moved.
                    &data[(range.start - offset) as usize..(range.end - offset) as usize]
                };
                pieces.push((range.start, bytes));
            }
        }
        let head = initial.head.len() + 2 + initial.number.len();
        let room = DATAGRAM.saturating_sub(head + TAG + initial.acks.len() + initial.rest.len());
        let frames = arrange(env, pieces, room, initial.rest.is_empty());
        let payload = [initial.acks, frames].concat();
        Some(seal(
            self.keys.as_ref()?,
            &initial.head,
            &initial.number,
            &payload,
            &initial.rest,
        ))
    }

    /// Takes a client's Initial packet apart; `None`: it is something else.
    fn open(&mut self, datagram: &[u8]) -> Option<Initial> {
        let (version, mut rest) = datagram.split_at_checked(5)?;
        if version[0] & 0xf0 != 0xc0 || version[1..] != [0, 0, 0, 1] {
            return None;
        }
        let destination = take_id(&mut rest)?;
        take_id(&mut rest)?;
        let token = varint::take(&mut rest)?;
        rest = rest.get(usize::try_from(token).ok()?..)?;
        let head = datagram.len() - rest.len();
        let length = usize::try_from(varint::take(&mut rest)?).ok()?;
        let number_at = datagram.len() - rest.len();
        let end = number_at.checked_add(length)?;
        // The header protection's sample must be there.
        if length < 4 + 16 || end > datagram.len() {
            return None;
        }
        // The keys are the first packet's; only a Retry brings new ones.
        if let Some(keys) = &self.keys
            && let Some(initial) = open_with(keys, datagram, head, number_at, end)
        {
            return Some(initial);
        }
        let keys = initial(&ConnectionId::new(destination), Side::Client);
        let opened = open_with(&keys, datagram, head, number_at, end)?;
        self.keys = Some(keys);
        Some(opened)
    }
}

fn take_id<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = input.split_first()?;
    let (id, rest) = rest.split_at_checked(usize::from(*length))?;
    *input = rest;
    (id.len() <= 20).then_some(id)
}

fn open_with(
    keys: &Keys,
    datagram: &[u8],
    head: usize,
    number_at: usize,
    end: usize,
) -> Option<Initial> {
    let mut packet = datagram[..end].to_vec();
    keys.header.local.decrypt(number_at, &mut packet);
    let body_at = number_at + usize::from(packet[0] & 3) + 1;
    let number = packet[number_at..body_at].to_vec();
    let mut body = BytesMut::from(&packet[body_at..]);
    keys.packet
        .local
        .decrypt(full_number(&number), &packet[..body_at], &mut body)
        .ok()?;
    packet.truncate(head);

    let mut initial = Initial {
        head: packet,
        number,
        acks: Vec::new(),
        crypto: Vec::new(),
        rest: datagram[end..].to_vec(),
    };
    let mut input = &body[..];
    while let Some((&kind, rest)) = input.split_first() {
        let frame = input;
        input = rest;
        match kind {
            PADDING | PING => {}
            2 | 3 => {
                varint::take(&mut input)?;
                varint::take(&mut input)?;
                let ranges = varint::take(&mut input)?;
                // The first range, then pairs, then the ECN counts.
                let numbers = 1 + ranges.checked_mul(2)? + if kind == 3 { 3 } else { 0 };
                for _ in 0..numbers {
                    varint::take(&mut input)?;
                }
                initial
                    .acks
                    .extend_from_slice(&frame[..frame.len() - input.len()]);
            }
            CRYPTO => {
                let offset = varint::take(&mut input)?;
                let length = usize::try_from(varint::take(&mut input)?).ok()?;
                let (data, rest) = input.split_at_checked(length)?;
                input = rest;
                initial.crypto.push((offset, data.to_vec()));
            }
            // CONNECTION_CLOSE: goes as it is.
            _ => return None,
        }
    }
    Some(initial)
}

/// The machine's Initial packets are few: their numbers are never shortened.
fn full_number(number: &[u8]) -> u64 {
    number
        .iter()
        .fold(0, |value, byte| value << 8 | u64::from(*byte))
}

fn seal(keys: &Keys, head: &[u8], number: &[u8], payload: &[u8], rest: &[u8]) -> BytesMut {
    let mut out = BytesMut::with_capacity(DATAGRAM.max(head.len() + payload.len() + 32));
    out.extend_from_slice(head);
    // Always two bytes, as Chrome's and quinn's.
    let length = (number.len() + payload.len() + TAG) as u16;
    out.extend_from_slice(&(length | 0x4000).to_be_bytes());
    let number_at = out.len();
    out.extend_from_slice(number);
    let body_at = out.len();
    out.extend_from_slice(payload);
    out.resize(out.len() + TAG, 0);
    keys.packet
        .local
        .encrypt(full_number(number), &mut out, body_at);
    keys.header.local.encrypt(number_at, &mut out);
    out.extend_from_slice(rest);
    out
}

/// What 34 first flights of Chrome 159 look like (`tools/chrome_initial.py`, the first four
/// packets of each, 136 in all). A packet that carries `n` stretches of the hello has `n + 2` to
/// `n + 10` CRYPTO frames, about equally often each; the extra ones fall on every stretch alike,
/// however short it is.
const EXTRA_CRYPTO: (u32, u32) = (2, 10);
/// PING frames in a packet: 2 to 10.
const PINGS: (u32, u32) = (2, 10);
/// Stretches of PADDING before the frames are mixed; those that meet look like one, which gives
/// the 1 to 8 seen.
const PADDINGS: (u32, u32) = (3, 8);
/// Lengths are far from equal: a quarter of the CRYPTO frames has 8 bytes or less, while the
/// largest of five holds 0.6 of its stretch. Random numbers raised to a power, taken as shares,
/// come closest with these exponents (Kolmogorov-Smirnov distance of the lengths 0.07 and 0.06;
/// even cuts: 0.21).
const CRYPTO_POWER: f64 = 3.5;
const PADDING_POWER: f64 = 5.0;

/// Lays the pieces out as Chrome does, in at most `room` bytes; `fill`: in exactly that many.
/// Every order of the frames is equally likely: in the captures too, no kind keeps to a side
/// and offsets go up as often as down.
fn arrange(env: &mut Env<'_>, pieces: Vec<(u64, &[u8])>, room: usize, fill: bool) -> Vec<u8> {
    let size = |frames: &[Vec<u8>]| frames.iter().map(Vec::len).sum::<usize>();
    let mut extra = env.range(EXTRA_CRYPTO.0, EXTRA_CRYPTO.1);
    let mut frames = crypto_frames(env, &pieces, extra);
    while size(&frames) > room && extra > 0 {
        extra -= 1;
        frames = crypto_frames(env, &pieces, extra);
    }
    let mut left = room.saturating_sub(size(&frames));
    let pings = left.min(env.range(PINGS.0, PINGS.1) as usize);
    frames.extend(std::iter::repeat_n(vec![PING], pings));
    left -= pings;
    if fill && left > 0 {
        let count = left.min(env.range(PADDINGS.0, PADDINGS.1) as usize);
        let runs = shares(env, left, count, PADDING_POWER);
        frames.extend(runs.into_iter().map(|run| vec![PADDING; run]));
    }
    shuffle(env, &mut frames);
    frames.concat()
}

/// The pieces as CRYPTO frames, `extra` more than there are pieces.
fn crypto_frames(env: &mut Env<'_>, pieces: &[(u64, &[u8])], extra: u32) -> Vec<Vec<u8>> {
    let mut counts = vec![1; pieces.len()];
    if let Some(last) = pieces.len().checked_sub(1) {
        for _ in 0..extra {
            counts[env.range(0, last as u32) as usize] += 1;
        }
    }
    let mut frames = Vec::new();
    for (&(mut offset, mut data), count) in pieces.iter().zip(counts) {
        let count = data.len().clamp(1, count);
        for length in shares(env, data.len(), count, CRYPTO_POWER) {
            let (part, rest) = data.split_at(length);
            let mut frame = vec![CRYPTO];
            varint::put(&mut frame, offset);
            varint::put(&mut frame, length as u64);
            frame.extend_from_slice(part);
            frames.push(frame);
            offset += length as u64;
            data = rest;
        }
    }
    frames
}

/// Divides `total` into `count` parts of at least 1 (for a `total` that allows it).
fn shares(env: &mut Env<'_>, total: usize, count: usize, power: f64) -> Vec<usize> {
    const STEPS: u32 = 1 << 20;
    let weights: Vec<f64> = (0..count)
        .map(|_| (f64::from(env.range(1, STEPS)) / f64::from(STEPS)).powf(power))
        .collect();
    let sum: f64 = weights.iter().sum();
    let free = total.saturating_sub(count);
    let mut left = total;
    let mut parts = Vec::with_capacity(count);
    for (index, weight) in weights.iter().enumerate() {
        let part = if index + 1 == count {
            left
        } else {
            (1 + (free as f64 * weight / sum) as usize).min(left)
        };
        left -= part;
        parts.push(part);
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};
    use zray_machine::SeededRandom;

    const ID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    fn keys() -> Keys {
        initial(&ConnectionId::new(&ID), Side::Client)
    }

    fn hello(length: usize) -> Vec<u8> {
        let mut hello: Vec<u8> = (0..length).map(|at| (at * 31 / 7) as u8).collect();
        hello[..4].copy_from_slice(&[&[1], &((length - 4) as u32).to_be_bytes()[1..]].concat());
        hello
    }

    /// A packet as the machine sends it: one CRYPTO frame, padded to 1200.
    fn plain(number: u8, hello: &[u8], range: Range<usize>, rest: &[u8]) -> Vec<u8> {
        let mut head = vec![0xc0, 0, 0, 0, 1, 8];
        head.extend_from_slice(&ID);
        head.extend_from_slice(&[0, 0]);
        let mut payload = vec![CRYPTO];
        varint::put(&mut payload, range.start as u64);
        varint::put(&mut payload, range.len() as u64);
        payload.extend_from_slice(&hello[range]);
        payload.resize(payload.len().max(1200 - 35), PADDING);
        seal(&keys(), &head, &[number], &payload, rest).to_vec()
    }

    struct Run {
        flight: ChromeFlight,
        random: SeededRandom,
    }

    impl Run {
        fn new(seed: u64) -> Self {
            Self {
                flight: ChromeFlight::default(),
                random: SeededRandom(seed),
            }
        }

        fn wrap(&mut self, packet: &[u8]) -> Vec<BytesMut> {
            let mut out = Vec::new();
            let mut env = Env {
                now: Instant::now(),
                unix_time: Duration::ZERO,
                random: &mut self.random,
            };
            self.flight.wrap(&mut env, packet, &mut out);
            out
        }
    }

    fn opened(datagram: &[u8]) -> Initial {
        ChromeFlight::default().open(datagram).unwrap()
    }

    fn assembled(datagrams: &[&BytesMut]) -> BTreeMap<u64, u8> {
        let mut bytes = BTreeMap::new();
        for datagram in datagrams {
            for (offset, data) in opened(datagram).crypto {
                bytes.extend((offset..).zip(data));
            }
        }
        bytes
    }

    #[test]
    fn two_datagrams_carry_the_ends_and_the_middle() {
        let hello = hello(1950);
        for seed in 0..200 {
            let mut run = Run::new(seed);
            assert!(run.wrap(&plain(0, &hello, 0..1158, &[])).is_empty());
            let flight = run.wrap(&plain(1, &hello, 1158..1950, &[]));
            assert_eq!(flight.len(), 2);
            for (number, datagram) in flight.iter().enumerate() {
                assert_eq!(datagram.len(), DATAGRAM);
                let packet = opened(datagram);
                assert_eq!(packet.number, [number as u8]);
                assert!(packet.crypto.len() > 2, "{seed}");
            }
            let whole: Vec<u8> = assembled(&[&flight[0], &flight[1]]).into_values().collect();
            assert_eq!(whole, hello);
            let first = assembled(&[&flight[0]]);
            assert!(first.contains_key(&0) && first.contains_key(&1949));
            assert_eq!(first.len(), 1158);
        }
    }

    /// Whatever the machine believes delivered must have been: one of the two is lost, and only
    /// its range is sent again, cut otherwise.
    #[test]
    fn a_retransmission_carries_what_was_lost() {
        let hello = hello(1950);
        for (lost, again) in [(0, [0..700, 700..1158]), (1, [1158..1159, 1159..1950])] {
            let mut run = Run::new(3);
            run.wrap(&plain(0, &hello, 0..1158, &[]));
            let flight = run.wrap(&plain(1, &hello, 1158..1950, &[]));
            let mut received = vec![flight[1 - lost].clone()];
            for (number, range) in (2..).zip(again) {
                received.extend(run.wrap(&plain(number, &hello, range, &[])));
            }
            let received: Vec<_> = received.iter().collect();
            let whole: Vec<u8> = assembled(&received).into_values().collect();
            assert_eq!(whole, hello);
        }
    }

    #[test]
    fn a_short_hello_and_later_data_keep_their_offsets() {
        let mut stream = hello(500);
        stream.extend_from_slice(b"a second hello after HelloRetryRequest");
        let mut run = Run::new(1);
        let first = run.wrap(&plain(0, &stream, 0..500, &[]));
        let second = run.wrap(&plain(1, &stream, 500..538, b"another packet"));
        assert_eq!((first.len(), second.len()), (1, 1));
        assert!(second[0].ends_with(b"another packet"));
        let whole: Vec<u8> = assembled(&[&first[0], &second[0]]).into_values().collect();
        assert_eq!(whole, stream);
    }

    #[test]
    fn other_packets_pass_and_a_broken_hello_does_not_wait_forever() {
        let mut run = Run::new(1);
        for packet in [
            &[0x40; 50][..],
            &[],
            &[0xc0, 0, 0, 0, 1, 200],
            &[0xe0; 1200],
        ] {
            assert_eq!(run.wrap(packet), [BytesMut::from(packet)]);
        }
        let hello = hello(9000);
        let sent: usize = (0..4u8)
            .map(|number| {
                let start = usize::from(number) * 1000;
                run.wrap(&plain(number, &hello, start..start + 1000, &[]))
                    .len()
            })
            .sum();
        assert_eq!(sent, 4);
    }

    #[test]
    fn a_packet_looks_like_a_captured_one() {
        let data = hello(960);
        let mut random = SeededRandom(5);
        let mut largest = 0.0;
        const PACKETS: usize = 500;
        for _ in 0..PACKETS {
            let mut env = Env {
                now: Instant::now(),
                unix_time: Duration::ZERO,
                random: &mut random,
            };
            let payload = arrange(
                &mut env,
                vec![(0, &data[..70]), (1100, &data[70..])],
                1214,
                true,
            );
            assert_eq!(payload.len(), 1214);
            let (mut crypto, mut pings, mut tail, mut input) = (0, 0, Vec::new(), &payload[..]);
            let mut bytes = BTreeMap::new();
            while let Some((&kind, rest)) = input.split_first() {
                input = rest;
                match kind {
                    PADDING => {}
                    PING => pings += 1,
                    _ => {
                        let offset = varint::take(&mut input).unwrap();
                        let length = varint::take(&mut input).unwrap() as usize;
                        let (part, rest) = input.split_at(length);
                        input = rest;
                        crypto += 1;
                        if offset >= 1100 {
                            tail.push(length);
                        }
                        bytes.extend((offset..).zip(part.iter().copied()));
                    }
                }
            }
            assert!((4..=12).contains(&crypto) && (2..=10).contains(&pings));
            assert_eq!(bytes.into_values().collect::<Vec<_>>(), data);
            largest += *tail.iter().max().unwrap() as f64 / 890.0;
        }
        // 0.67 in the captures.
        let largest = largest / PACKETS as f64;
        assert!((0.57..0.77).contains(&largest), "{largest}");
    }
}
