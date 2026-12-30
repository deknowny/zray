//! How much of every stream has come and was not read, to the byte.
//!
//! Quinn does not tell. What the socket took in says little: there are copies and headers in it, and behind a
//! lost packet lies what nobody can read yet. But packets are opened with keys of ours, so every frame passes
//! here just before quinn takes it. Of a stream everything up to its highest offset counts, as in flow control
//! (RFC 9000 §4.1): a hole counts, a copy does not.
//!
//! What becomes of a stream that either side gives up follows quinn-proto 0.11.19. The tests compare both.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use quinn_proto::{Side, StreamId, VarInt};

/// No window allows an offset like this: quinn ends the connection, and sums stay far from their limit.
const TOO_FAR: u64 = 1 << 48;

/// Shared by the keys, which see the frames, and the machine, which reads.
#[derive(Clone, Debug, Default)]
pub(crate) struct Arrivals(Arc<Mutex<Ledger>>);

impl Arrivals {
    pub(crate) fn lock(&self) -> MutexGuard<'_, Ledger> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum State {
    #[default]
    Open,
    /// Given up by us. What still comes is thrown away.
    Stopped,
    /// Given up by the server, and nobody has asked for it since.
    Reset,
}

#[derive(Clone, Copy, Debug, Default)]
struct Stream {
    /// The highest offset.
    end: u64,
    read: u64,
    /// Nothing comes after `end`.
    is_last: bool,
    state: State,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Trust {
    #[default]
    Full,
    /// The connection is over: quinn takes nothing more, but what has come can still be read.
    Over,
    /// The server said what we do not know, or what it may not: quinn has not taken all that we have seen, or
    /// has taken more.
    Lost,
}

/// The numbers of the packets that have come. A server may use one again for something else, and quinn drops
/// that unread, like all that comes too late. So it must not count here either.
#[derive(Debug, Default)]
struct Numbers {
    highest: Option<u64>,
    /// Which of the [`Self::KNOWN`] numbers below the highest have come. Each has a bit of its own by its
    /// remainder, which passes to a later one when the highest has moved on.
    lower: u128,
}

impl Numbers {
    const KNOWN: u64 = 128;

    const fn bit(number: u64) -> u128 {
        1 << (number % Self::KNOWN)
    }

    /// Notes it, too.
    fn is_new(&mut self, number: u64) -> bool {
        let Some(highest) = self.highest.filter(|highest| number <= *highest) else {
            self.rise(number);
            return true;
        };
        if number == highest || highest - number > Self::KNOWN {
            return false;
        }
        let bit = Self::bit(number);
        let has_come = self.lower & bit != 0;
        self.lower |= bit;
        !has_come
    }

    /// There is a new highest one. The former is one of the lower ones now, and those between have not come.
    fn rise(&mut self, number: u64) {
        let Some(former) = self.highest.replace(number) else {
            return;
        };
        if number - former > Self::KNOWN {
            self.lower = 0;
            return;
        }
        self.lower |= Self::bit(former);
        for between in former + 1..number {
            self.lower &= !Self::bit(between);
        }
    }
}

/// The streams that quinn still knows. What comes for others it drops.
#[derive(Debug, Default)]
pub(crate) struct Ledger {
    streams: BTreeMap<StreamId, Stream>,
    /// How many of the server's streams were accepted, by direction.
    accepted: [u64; 2],
    numbers: Numbers,
    unread: u64,
    /// What quinn has counted as read, and the server may send again.
    credited: u64,
    trust: Trust,
}

impl Ledger {
    /// What a packet of the established connection carries.
    pub(crate) fn packet(&mut self, number: u64, payload: &[u8]) {
        if self.trust != Trust::Full || (!self.numbers.is_new(number) && number == u64::MAX) {
            return;
        }
        let mut frames = Frames(payload);
        while !frames.0.is_empty() {
            match frames.next() {
                Some(Frame::Stream { id, end, is_last }) if end < TOO_FAR => {
                    self.came(id, end, is_last);
                }
                Some(Frame::Reset { id, end }) if end < TOO_FAR => self.reset(id, end),
                None | Some(Frame::Stream { .. } | Frame::Reset { .. }) => {
                    self.distrust();
                    return;
                }
                Some(_) => {}
            }
        }
    }

    /// The connection is over.
    pub(crate) fn over(&mut self) {
        if self.trust == Trust::Full && self.numbers.highest == Some(u64::MAX) {
            self.trust = Trust::Over;
        }
    }

    /// Nothing is known from here on, and nothing is kept.
    pub(crate) fn distrust(&mut self) {
        self.trust = Trust::Lost;
        self.streams = BTreeMap::new();
        self.unread = 0;
    }

    /// A stream of the server is known from its first frame on, and one of ours once it is open.
    fn known(&mut self, id: StreamId) -> Option<&mut Stream> {
        if id.initiator() == Side::Server && id.index() >= self.accepted[id.dir() as usize] {
            Some(self.streams.entry(id).or_default())
        } else {
            self.streams.get_mut(&id)
        }
    }

    fn came(&mut self, id: StreamId, end: u64, is_last: bool) {
        let Some(stream) = self.known(id) else { return };
        if stream.state == State::Reset {
            return;
        }
        let more = end.saturating_sub(stream.end);
        stream.end += more;
        stream.is_last |= is_last;
        if stream.state == State::Open {
            self.unread += more;
            return;
        }
        stream.read = stream.end;
        self.credited += more;
        if is_last {
            self.streams.remove(&id);
        }
    }

    fn reset(&mut self, id: StreamId, end: u64) {
        let Some(stream) = self.known(id) else { return };
        let before = *stream;
        (stream.end, stream.read, stream.state) = (end, end, State::Reset);
        match before.state {
            State::Open => {
                self.unread -= before.end - before.read;
                self.credited += end.saturating_sub(before.read);
            }
            State::Stopped => {
                self.credited += end.saturating_sub(before.end);
                self.streams.remove(&id);
            }
            State::Reset => {}
        }
    }

    pub(crate) fn opened(&mut self, id: StreamId) {
        if self.trust != Trust::Lost {
            self.streams.insert(id, Stream::default());
        }
    }

    /// Nothing may have come of it yet: a stream opens all before it.
    pub(crate) fn accepted(&mut self, id: StreamId) {
        self.accepted[id.dir() as usize] = id.index() + 1;
        if self.trust != Trust::Lost {
            self.streams.entry(id).or_default();
        }
    }

    pub(crate) fn read(&mut self, id: StreamId, count: usize) {
        if let Some(stream) = self.streams.get_mut(&id) {
            let count = (count as u64).min(stream.end - stream.read);
            stream.read += count;
            self.unread -= count;
            self.credited += count;
        }
    }

    /// The reader has seen its end.
    pub(crate) fn ended(&mut self, id: StreamId) {
        if let Some(stream) = self.streams.remove(&id)
            && stream.state == State::Open
        {
            self.unread -= stream.end - stream.read;
        }
    }

    /// We gave it up.
    pub(crate) fn stopped(&mut self, id: StreamId) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if stream.state == State::Open {
            let rest = stream.end - stream.read;
            self.unread -= rest;
            self.credited += rest;
        }
        if stream.is_last || stream.state == State::Reset {
            self.streams.remove(&id);
        } else {
            (stream.read, stream.state) = (stream.end, State::Stopped);
        }
    }

    #[cfg(test)]
    pub(crate) const fn credited(&self) -> u64 {
        self.credited
    }

    pub(crate) fn unread(&self, id: Option<StreamId>) -> Option<u64> {
        if self.trust == Trust::Lost {
            return None;
        }
        let of = |id: StreamId| self.streams.get(&id).map_or(0, |one| one.end - one.read);
        Some(id.map_or(self.unread, of))
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Frame {
    Stream {
        id: StreamId,
        end: u64,
        is_last: bool,
    },
    Reset {
        id: StreamId,
        end: u64,
    },
    /// How much may be sent on the whole connection.
    #[cfg(test)]
    MaxData(u64),
    Other,
}

/// The rest of a packet (RFC 9000 §19).
struct Frames<'a>(&'a [u8]);

impl Frames<'_> {
    fn skip(&mut self, count: u64) -> Option<()> {
        self.0 = self.0.get(usize::try_from(count).ok()?..)?;
        Some(())
    }

    fn number(&mut self) -> Option<u64> {
        let first = *self.0.first()?;
        let (bytes, rest) = self.0.split_at_checked(1 << (first >> 6))?;
        self.0 = rest;
        let begin = u64::from(first & 0x3f);
        let add = |all: u64, byte: &u8| (all << 8) | u64::from(*byte);
        Some(bytes[1..].iter().fold(begin, add))
    }

    fn stream(&mut self) -> Option<StreamId> {
        Some(VarInt::from_u64(self.number()?).ok()?.into())
    }

    fn numbers(&mut self, count: u64) -> Option<()> {
        for _ in 0..count {
            self.number()?;
        }
        Some(())
    }

    /// Bytes after their length.
    fn bytes(&mut self) -> Option<u64> {
        let len = self.number()?;
        self.skip(len)?;
        Some(len)
    }

    /// `None`: a kind that we do not know, or not a whole frame.
    fn next(&mut self) -> Option<Frame> {
        let kind = self.number()?;
        match kind {
            // PADDING, which comes in long rows.
            0x00 => {
                let row = self.0.iter().position(|byte| *byte != 0);
                self.skip(row.unwrap_or(self.0.len()) as u64)?;
            }
            // PING, HANDSHAKE_DONE, IMMEDIATE_ACK.
            0x01 | 0x1e | 0x1f => {}
            // ACK, and with counts of marks.
            0x02 | 0x03 => {
                self.numbers(2)?;
                let more = self.number()?;
                self.numbers(more.saturating_mul(2).saturating_add(1))?;
                self.numbers(if kind == 0x03 { 3 } else { 0 })?;
            }
            0x04 => {
                let id = self.stream()?;
                self.number()?;
                let end = self.number()?;
                return Some(Frame::Reset { id, end });
            }
            // STOP_SENDING, MAX_STREAM_DATA, STREAM_DATA_BLOCKED.
            0x05 | 0x11 | 0x15 => self.numbers(2)?,
            // CRYPTO.
            0x06 => {
                self.number()?;
                self.bytes()?;
            }
            // NEW_TOKEN, DATAGRAM with a length.
            0x07 | 0x31 => {
                self.bytes()?;
            }
            0x08..=0x0f => {
                let id = self.stream()?;
                let offset = if kind & 4 == 0 { 0 } else { self.number()? };
                let len = if kind & 2 == 0 {
                    std::mem::take(&mut self.0).len() as u64
                } else {
                    self.bytes()?
                };
                let is_last = kind & 1 != 0;
                let end = offset + len;
                return Some(Frame::Stream { id, end, is_last });
            }
            #[cfg(test)]
            0x10 => return Some(Frame::MaxData(self.number()?)),
            #[cfg(not(test))]
            0x10 => self.numbers(1)?,
            // MAX_STREAMS, DATA_BLOCKED, STREAMS_BLOCKED, RETIRE_CONNECTION_ID.
            0x12..=0x14 | 0x16 | 0x17 | 0x19 => self.numbers(1)?,
            // NEW_CONNECTION_ID: the ID after its length, and a token of 16 bytes.
            0x18 => {
                self.numbers(2)?;
                let len = *self.0.first()?;
                self.skip(1 + u64::from(len) + 16)?;
            }
            // PATH_CHALLENGE, PATH_RESPONSE.
            0x1a | 0x1b => self.skip(8)?,
            // CONNECTION_CLOSE, by the transport and by the application.
            0x1c | 0x1d => {
                self.numbers(if kind == 0x1c { 2 } else { 1 })?;
                self.bytes()?;
            }
            // DATAGRAM up to the end.
            0x30 => self.0 = &[],
            // ACK_FREQUENCY.
            0xaf => self.numbers(4)?,
            _ => return None,
        }
        Some(Frame::Other)
    }
}

/// Packets and calls in any order: neither a panic nor a sum that is wrong.
#[cfg(any(test, feature = "fuzzing"))]
pub fn fuzz(mut data: &[u8]) {
    let mut ledger = Ledger::default();
    let mut number = 0;
    while let [step, len, rest @ ..] = data {
        let (part, rest) = rest.split_at(rest.len().min(usize::from(*len)));
        data = rest;
        let (side, dir) = match (step >> 3) & 3 {
            0 | 1 => (Side::Client, quinn_proto::Dir::Bi),
            2 => (Side::Server, quinn_proto::Dir::Bi),
            _ => (Side::Server, quinn_proto::Dir::Uni),
        };
        let id = StreamId::new(side, dir, u64::from(step >> 5));
        let before = ledger.credited;
        match step & 7 {
            0..=2 => {
                // Every other one is left for those that come late.
                number += 2;
                ledger.packet(number, part);
            }
            3 => ledger.packet(number.saturating_sub((*len).into()), part),
            4 if side == Side::Client => {
                // Quinn never gives the same one again.
                if !ledger.streams.contains_key(&id) {
                    ledger.opened(id);
                }
            }
            4 => {
                let index = ledger.accepted[dir as usize];
                ledger.accepted(StreamId::new(side, dir, index));
            }
            5 => ledger.read(id, usize::from(*len) * 64),
            6 => ledger.ended(id),
            _ => ledger.stopped(id),
        }
        assert!(ledger.credited >= before);
        let all = ledger.streams.values().map(|one| one.end - one.read);
        assert_eq!(all.sum::<u64>(), ledger.unread);
    }
}

#[cfg(test)]
mod tests;
