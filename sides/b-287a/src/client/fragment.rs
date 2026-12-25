//! Cuts what goes into the socket the way a link asks for (`fm`, masks of type `fragment`).
//!
//! No socket and no clock: writes go in, the next piece or a pause comes out, one at a time. The
//! meaning of the settings was measured on the reference client; see `docs/transports.md`.

use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use zray_machine::Env;

use super::settings::{Fragment, Packets, Span};

/// Type, version, length.
const RECORD_HEADER: usize = 5;
const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;

/// What to do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// One write to the socket.
    Write(Bytes),
    /// Nothing may be written for this long.
    Wait(Duration),
    /// Everything given is out and every pause is over.
    Idle,
}

/// All masks of a link on one connection. The first gets the application's writes, each next one
/// the writes of the one before it.
#[derive(Debug)]
pub struct Cutter {
    masks: Vec<Mask>,
    input: Option<Bytes>,
}

impl Cutter {
    #[must_use]
    pub fn new(fragments: &[Fragment]) -> Self {
        Self {
            masks: fragments.iter().cloned().map(Mask::new).collect(),
            input: None,
        }
    }

    /// Gives the next write. Only after [`Step::Idle`].
    pub fn put(&mut self, write: Bytes) {
        debug_assert!(self.is_drained());
        self.input = Some(write);
    }

    pub fn next(&mut self, env: &mut Env<'_>) -> Step {
        let mut pause = loop {
            match pull(&mut self.masks, &mut self.input, env) {
                // Only the masks count empty writes, the socket gets none.
                Step::Write(write) if write.is_empty() => {}
                Step::Wait(pause) => break pause,
                step => return step,
            }
        };
        // After the last piece the pauses of all masks run from the same moment.
        while self.is_drained()
            && let Step::Wait(more) = pull(&mut self.masks, &mut self.input, env)
        {
            pause = pause.saturating_add(more);
        }
        Step::Wait(pause)
    }

    /// Every byte given has come out; a pause may be left.
    #[must_use]
    pub fn is_drained(&self) -> bool {
        self.input.is_none() && self.masks.iter().all(Mask::is_drained)
    }

    /// Nothing will be cut any more: writes may go past the machine.
    #[must_use]
    pub fn is_spent(&self) -> bool {
        self.is_drained() && self.masks.iter().all(Mask::is_spent)
    }
}

/// The next step of the last mask, which is fed by those before it.
fn pull(masks: &mut [Mask], input: &mut Option<Bytes>, env: &mut Env<'_>) -> Step {
    let Some((last, before)) = masks.split_last_mut() else {
        return input.take().map_or(Step::Idle, Step::Write);
    };
    loop {
        if let Some(step) = last.step(env) {
            return step;
        }
        match pull(before, input, env) {
            Step::Write(write) => last.put(write, env),
            other => return other,
        }
    }
}

/// How the present write is cut.
#[derive(Clone, Copy, Debug)]
enum Cut {
    /// Into writes.
    Stream,
    /// Into TLS records with this version.
    Records {
        version: [u8; 2],
        in_one_write: bool,
    },
}

#[derive(Debug)]
struct Mask {
    fragment: Fragment,
    /// How many writes came.
    writes: u32,
    /// A write that is not cut, or what followed the hello in its write.
    whole: Option<Bytes>,
    /// Until the last piece is taken.
    cut: Option<Cut>,
    /// Not cut yet.
    rest: Bytes,
    /// Pieces of the present write so far, and how many there may be; 0: any number.
    piece: usize,
    most: u32,
    pause: Duration,
}

impl Mask {
    const fn new(fragment: Fragment) -> Self {
        Self {
            fragment,
            writes: 0,
            whole: None,
            cut: None,
            rest: Bytes::new(),
            piece: 0,
            most: 0,
            pause: Duration::ZERO,
        }
    }

    const fn is_drained(&self) -> bool {
        self.cut.is_none() && self.whole.is_none()
    }

    fn is_spent(&self) -> bool {
        let last = match self.fragment.packets {
            Packets::Hello { .. } => 1,
            Packets::Writes { last, .. } => last,
        };
        self.pause.is_zero() && self.writes >= last
    }

    fn put(&mut self, mut write: Bytes, env: &mut Env<'_>) {
        self.writes = self.writes.saturating_add(1);
        let hello = hello_len(&write).filter(|_| self.writes == 1);
        self.cut = match (self.fragment.packets, hello) {
            // Only the first: the hello after a HelloRetryRequest stays whole.
            (Packets::Hello { in_one_write }, Some(len)) => {
                let after = write.split_off(RECORD_HEADER + len);
                self.whole = Some(after).filter(|after| !after.is_empty());
                let version = [write[1], write[2]];
                write.advance(RECORD_HEADER);
                Some(Cut::Records {
                    version,
                    in_one_write,
                })
            }
            (Packets::Writes { first, last }, _) if (first..=last).contains(&self.writes) => {
                Some(Cut::Stream)
            }
            _ => None,
        };
        if self.cut.is_none() {
            self.whole = Some(write);
            return;
        }
        self.rest = write;
        self.piece = 0;
        self.most = draw(self.fragment.max_split, env);
    }

    fn step(&mut self, env: &mut Env<'_>) -> Option<Step> {
        if !self.pause.is_zero() {
            return Some(Step::Wait(std::mem::take(&mut self.pause)));
        }
        match self.cut {
            None => self.whole.take().map(Step::Write),
            // An empty piece has its pause, and the next mask counts it as a write.
            Some(Cut::Stream) => Some(Step::Write(self.next_piece(env))),
            Some(Cut::Records {
                version,
                in_one_write,
            }) => {
                let mut write = BytesMut::new();
                loop {
                    let piece = self.next_piece(env);
                    write.put_u8(HANDSHAKE);
                    write.put_slice(&version);
                    write.put_u16(u16::try_from(piece.len()).expect("a part of a record"));
                    write.put_slice(&piece);
                    if self.cut.is_none() || !in_one_write {
                        break;
                    }
                }
                Some(Step::Write(write.freeze()))
            }
        }
    }

    /// Takes the next piece off and sets the pause after it.
    fn next_piece(&mut self, env: &mut Env<'_>) -> Bytes {
        let at = self.piece;
        self.piece += 1;
        self.pause = Duration::from_millis(pick(&self.fragment.delays, at, env).into());
        let len = if self.most != 0 && self.piece >= self.most as usize {
            // The last piece allowed takes all that is left.
            self.rest.len()
        } else {
            (pick(&self.fragment.lengths, at, env) as usize).min(self.rest.len())
        };
        let piece = self.rest.split_to(len);
        if self.rest.is_empty() {
            self.cut = None;
        }
        piece
    }
}

/// The entry for this piece; the last one is for all further pieces.
fn pick(spans: &[Span], at: usize, env: &mut Env<'_>) -> u32 {
    spans
        .get(at)
        .or(spans.last())
        .map_or(0, |span| draw(*span, env))
}

fn draw(span: Span, env: &mut Env<'_>) -> u32 {
    if span.low == span.high {
        span.low
    } else {
        env.range(span.low, span.high)
    }
}

/// The length of the record's content if the write begins with a whole record of a ClientHello.
fn hello_len(write: &[u8]) -> Option<usize> {
    let &[HANDSHAKE, _, _, high, low, CLIENT_HELLO, ..] = write else {
        return None;
    };
    let len = usize::from(u16::from_be_bytes([high, low]));
    (write.len() >= RECORD_HEADER + len).then_some(len)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use zray_machine::SeededRandom;

    use super::*;

    const fn span(low: u32, high: u32) -> Span {
        Span { low, high }
    }

    fn mask(packets: Packets, lengths: &[u32], delays: &[u32], most: u32) -> Fragment {
        let fixed = |values: &[u32]| values.iter().map(|&value| span(value, value)).collect();
        Fragment {
            packets,
            lengths: fixed(lengths),
            delays: fixed(delays),
            max_split: span(most, most),
        }
    }

    const JOINED: Packets = Packets::Hello { in_one_write: true };
    const APART: Packets = Packets::Hello {
        in_one_write: false,
    };
    const FIRST: Packets = Packets::Writes { first: 1, last: 1 };

    /// A record of a ClientHello with this much inside.
    fn hello(len: u16) -> Bytes {
        let mut write = BytesMut::from(&[HANDSHAKE, 3, 1][..]);
        write.put_u16(len);
        write.put_u8(CLIENT_HELLO);
        write.extend((1..len).map(|place| place as u8));
        write.freeze()
    }

    /// Gives the writes one after another: sizes of the pieces and the pauses after them.
    fn cut(fragments: &[Fragment], writes: &[Bytes], seed: u64) -> (Vec<(usize, u64)>, Vec<u8>) {
        let mut random = SeededRandom(seed);
        let env = &mut Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut random,
        };
        let mut cutter = Cutter::new(fragments);
        let (mut pieces, mut bytes) = (Vec::new(), Vec::new());
        for write in writes {
            cutter.put(write.clone());
            loop {
                match cutter.next(env) {
                    Step::Write(piece) => {
                        assert!(!piece.is_empty());
                        pieces.push((piece.len(), 0));
                        bytes.extend_from_slice(&piece);
                    }
                    Step::Wait(pause) => match pieces.last_mut() {
                        Some(last) => last.1 += pause.as_millis() as u64,
                        None => pieces.push((0, pause.as_millis() as u64)),
                    },
                    Step::Idle => break,
                }
            }
            assert!(cutter.is_drained());
        }
        (pieces, bytes)
    }

    /// Sizes of the records, and what is in them.
    fn records(mut bytes: &[u8]) -> (Vec<usize>, Vec<u8>) {
        let (mut sizes, mut inside) = (Vec::new(), Vec::new());
        while !bytes.is_empty() {
            assert_eq!(bytes[..3], [HANDSHAKE, 3, 1]);
            let len = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
            inside.extend_from_slice(&bytes[5..5 + len]);
            sizes.push(len);
            bytes = &bytes[5 + len..];
        }
        (sizes, inside)
    }

    /// Expected values: Xray 26.11.9 in front of a server that writes down sizes and times.
    #[test]
    fn a_write_is_cut_as_the_reference_does() {
        let write = Bytes::from(vec![9; 1950]);
        for (lengths, delays, most, expected) in [
            (&[300][..], &[20][..], 0, &[(300, 20); 6][..]),
            (&[0, 300], &[20], 0, &[(0, 20), (300, 20), (300, 20)]),
            // The empty piece has its pause and is counted.
            (&[300, 0, 300], &[20], 0, &[(300, 40), (300, 20)]),
            (&[300, 0, 300], &[20], 3, &[(300, 40), (1650, 20)]),
            (&[300], &[20], 1, &[(1950, 20)]),
            (&[300], &[20], 2, &[(300, 20), (1650, 20)]),
            (&[100, 300], &[30, 10], 0, &[(100, 30), (300, 10)]),
            (&[114, 1], &[1], 4, &[(114, 1), (1, 1), (1, 1), (1834, 1)]),
            (&[5000], &[300], 0, &[(1950, 300)]),
            (&[900], &[], 0, &[(900, 0), (900, 0), (150, 0)]),
        ] {
            let (pieces, bytes) = cut(
                &[mask(FIRST, lengths, delays, most)],
                std::slice::from_ref(&write),
                1,
            );
            assert_eq!(pieces[..expected.len()], *expected, "{lengths:?} {most}");
            assert_eq!(bytes, write);
        }
    }

    #[test]
    fn writes_are_counted_from_one() {
        let writes = [500, 501, 502, 503].map(|len| Bytes::from(vec![9; len]));
        for (first, last, expected) in [
            (1, 1, &[400, 100, 501, 502, 503][..]),
            (2, 3, &[500, 400, 101, 400, 102, 503]),
        ] {
            let packets = Packets::Writes { first, last };
            let (pieces, _) = cut(&[mask(packets, &[400], &[], 0)], &writes, 1);
            let sizes: Vec<usize> = pieces.iter().map(|piece| piece.0).collect();
            assert_eq!(sizes, expected);
        }
    }

    /// Expected values: the reference, as above.
    #[test]
    fn a_hello_is_cut_into_records() {
        let hello = hello(1945);
        let all = |sizes: &[usize]| sizes.to_vec();
        for (lengths, delays, most, sizes, pieces) in [
            // With the only delay 0 all records are one write.
            (
                &[700][..],
                &[0][..],
                0,
                all(&[700, 700, 545]),
                &[(1960, 0)][..],
            ),
            (
                &[700],
                &[20],
                0,
                all(&[700, 700, 545]),
                &[(705, 20), (705, 20), (550, 20)],
            ),
            (
                &[700],
                &[0, 20],
                0,
                all(&[700, 700, 545]),
                &[(705, 0), (705, 20), (550, 20)],
            ),
            (
                &[700],
                &[20, 0],
                0,
                all(&[700, 700, 545]),
                &[(705, 20), (705, 0), (550, 0)],
            ),
            (&[300, 0, 300], &[0], 3, all(&[300, 0, 1645]), &[(1960, 0)]),
            (&[5000], &[300], 0, all(&[1945]), &[(1950, 300)]),
        ] {
            let (found, bytes) = cut(
                &[mask(
                    if delays == [0] { JOINED } else { APART },
                    lengths,
                    delays,
                    most,
                )],
                std::slice::from_ref(&hello),
                1,
            );
            assert_eq!(found, pieces, "{lengths:?} {delays:?}");
            let (records, inside) = records(&bytes);
            assert_eq!(records, sizes);
            assert_eq!(inside, hello[5..], "the hello itself is the same");
        }
    }

    #[test]
    fn only_the_first_hello_is_cut_and_nothing_else() {
        let cutting = [mask(APART, &[100], &[5], 0)];
        let (pieces, bytes) = cut(&cutting, &[hello(150), hello(150)], 1);
        assert_eq!(pieces, [(105, 5), (55, 5), (155, 0)]);
        assert_eq!(records(&bytes).0, [100, 50, 150]);
        // No TLS, less than a record, no hello.
        for write in [
            &b"GET / HTTP/1.1\r\n"[..],
            &hello(150)[..100],
            &[22, 3, 1, 0, 1, 2],
        ] {
            let write = Bytes::copy_from_slice(write);
            let (pieces, bytes) = cut(&cutting, std::slice::from_ref(&write), 1);
            assert_eq!((pieces, &bytes[..]), (vec![(write.len(), 0)], &write[..]));
        }
    }

    /// Expected values: the reference, as above.
    #[test]
    fn the_next_mask_cuts_what_the_one_before_wrote() {
        let hello = hello(1945);
        let records_of = |delay| {
            let packets = if delay == 0 { JOINED } else { APART };
            mask(packets, &[300], &[delay], 0)
        };
        let writes = mask(FIRST, &[100], &[5], 0);
        // One write with all records, and then only the first record is the first write.
        let (pieces, _) = cut(
            &[records_of(0), writes.clone()],
            std::slice::from_ref(&hello),
            1,
        );
        assert_eq!((pieces.len(), pieces[0]), (20, (100, 5)));
        let (pieces, _) = cut(
            &[records_of(20), writes.clone()],
            std::slice::from_ref(&hello),
            1,
        );
        let expected = [(100, 5), (100, 5), (100, 5), (5, 25), (305, 20)];
        assert_eq!(pieces[..5], expected);
        // Also if the pause after it is 0.
        let apart = mask(APART, &[300], &[0, 20], 0);
        let (pieces, _) = cut(&[apart, writes.clone()], std::slice::from_ref(&hello), 1);
        let expected = [(100, 5), (100, 5), (100, 5), (5, 5), (305, 20)];
        assert_eq!(pieces[..5], expected);
        // The other way round there is no whole hello left to cut into records.
        let (pieces, bytes) = cut(&[writes, records_of(20)], std::slice::from_ref(&hello), 1);
        assert_eq!(pieces[..2], [(100, 5), (100, 5)]);
        assert_eq!(bytes, hello);
        // An empty piece is a write for the next mask, with a pause of its own there.
        let empty = mask(FIRST, &[300, 0, 5000], &[0], 0);
        let second = mask(Packets::Writes { first: 2, last: 2 }, &[100], &[20], 0);
        let (pieces, _) = cut(&[empty, second], std::slice::from_ref(&hello), 1);
        assert_eq!(pieces, [(300, 20), (1650, 0)]);
        let two = [mask(JOINED, &[700], &[0], 0), mask(JOINED, &[100], &[0], 0)];
        let (_, bytes) = cut(&two, std::slice::from_ref(&hello), 1);
        assert_eq!(
            records(&bytes).0,
            [100, 100, 100, 100, 100, 100, 100, 700, 545]
        );
    }

    #[test]
    fn random_lengths_keep_their_bounds() {
        let fragment = Fragment {
            packets: APART,
            lengths: vec![span(0, 1), span(20, 29)],
            delays: vec![span(1, 3)],
            max_split: span(3, 5),
        };
        let hello = hello(1000);
        let mut counts = std::collections::BTreeSet::new();
        for seed in 0..200 {
            let (pieces, bytes) = cut(
                std::slice::from_ref(&fragment),
                std::slice::from_ref(&hello),
                seed,
            );
            assert!(pieces.iter().all(|(_, pause)| (1..=3).contains(pause)));
            let (sizes, inside) = records(&bytes);
            assert_eq!(inside, hello[5..]);
            assert!(sizes[0] <= 1);
            assert!(
                sizes[1..sizes.len() - 1]
                    .iter()
                    .all(|size| (20..=29).contains(size))
            );
            counts.insert(sizes.len());
        }
        assert_eq!(Vec::from_iter(counts), [3, 4, 5]);
    }

    #[test]
    fn a_machine_that_is_done_says_so() {
        let mut random = SeededRandom(1);
        let env = &mut Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut random,
        };
        let mut cutter = Cutter::new(&[mask(FIRST, &[10], &[7], 2)]);
        assert!(cutter.is_drained() && !cutter.is_spent());
        cutter.put(Bytes::from_static(&[1; 30]));
        assert!(!cutter.is_drained());
        let mut steps = Vec::new();
        while !cutter.is_drained() {
            steps.push(cutter.next(env));
        }
        assert_eq!(steps.len(), 3);
        // The last piece is out; its pause is still due before the next write.
        assert!(!cutter.is_spent());
        assert_eq!(cutter.next(env), Step::Wait(Duration::from_millis(7)));
        assert_eq!(cutter.next(env), Step::Idle);
        assert!(cutter.is_spent());
    }
}
