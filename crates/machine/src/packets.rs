//! Datagrams on their way between two neighbouring machines.

use std::collections::VecDeque;

use bytes::Bytes;

use crate::Target;

/// A UDP session of a protocol that carries many of them.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SessionId(pub u32);

/// A datagram and its peer: where it goes, or where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub payload: Bytes,
    pub peer: Target,
}

/// The most bytes of datagrams that wait in one [`PacketPipe`], in whole datagrams: usual ones of up to
/// 8 KiB never come near it, the largest would otherwise add up to 4 MiB.
pub const MOST_WAITING: usize = 512 * 1024;

/// One direction of datagrams. Like a socket buffer it is bounded: by count and by bytes.
#[derive(Debug)]
pub struct PacketPipe {
    packets: VecDeque<Packet>,
    capacity: usize,
    /// In the payloads of `packets`.
    bytes: usize,
    dropped: u64,
    ended: bool,
    version: u64,
}

impl Default for PacketPipe {
    fn default() -> Self {
        Self::new(64)
    }
}

impl PacketPipe {
    #[must_use]
    pub const fn new(capacity: usize) -> Self {
        Self {
            packets: VecDeque::new(),
            capacity,
            bytes: 0,
            dropped: 0,
            ended: false,
            version: 0,
        }
    }

    /// For how many more. The last one that goes in may overshoot the limit in bytes.
    #[must_use]
    pub fn room(&self) -> usize {
        if self.ended || self.bytes >= MOST_WAITING {
            0
        } else {
            self.capacity.saturating_sub(self.packets.len())
        }
    }

    pub fn push(&mut self, packet: Packet) {
        if !self.ended {
            self.bytes += packet.payload.len();
            self.packets.push_back(packet);
            self.version += 1;
        }
    }

    /// For a writer that cannot wait: without room the oldest are dropped and counted. Whoever reads
    /// late wants the newest.
    pub fn push_newest(&mut self, packet: Packet) {
        if self.ended {
            return;
        }
        let size = packet.payload.len();
        while !self.packets.is_empty()
            && (self.packets.len() >= self.capacity || self.bytes + size > MOST_WAITING)
        {
            self.pop();
            self.dropped += 1;
        }
        self.push(packet);
    }

    /// How many [`PacketPipe::push_newest`] has dropped.
    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn pop(&mut self) -> Option<Packet> {
        let packet = self.packets.pop_front()?;
        self.bytes -= packet.payload.len();
        self.version += 1;
        Some(packet)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    pub fn finish(&mut self) {
        if !self.ended {
            self.ended = true;
            self.version += 1;
        }
    }

    /// The writer is done; packets may still wait.
    #[must_use]
    pub const fn is_ended(&self) -> bool {
        self.ended
    }

    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.ended && self.packets.is_empty()
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }
}

/// Both directions of datagrams.
#[derive(Debug, Default)]
pub struct PacketDuplex {
    pub up: PacketPipe,
    pub down: PacketPipe,
}

impl PacketDuplex {
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.up.version() + self.down.version()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Host;

    /// Its first byte is its number.
    fn packet(number: u8, size: usize) -> Packet {
        let mut payload = vec![0; size];
        payload[0] = number;
        Packet {
            payload: payload.into(),
            peer: Target::new(Host::parse("192.0.2.1"), 53),
        }
    }

    fn numbers(pipe: &mut PacketPipe) -> Vec<u8> {
        std::iter::from_fn(|| pipe.pop())
            .map(|packet| packet.payload[0])
            .collect()
    }

    #[test]
    fn the_oldest_make_way_and_are_counted() {
        let mut pipe = PacketPipe::default();
        for number in 0..70 {
            pipe.push_newest(packet(number, 1_200));
        }
        assert_eq!((pipe.dropped(), pipe.room()), (6, 0));
        assert_eq!(numbers(&mut pipe), (6..70).collect::<Vec<_>>());
        // Large ones fill the bytes first: eight of 64 KiB.
        for number in 0..10 {
            pipe.push_newest(packet(number, 65_536));
        }
        assert_eq!((pipe.dropped(), pipe.room()), (8, 0));
        // One that is a little larger than what one leaves takes the place of two.
        pipe.pop();
        pipe.push_newest(packet(10, 65_537));
        assert_eq!(pipe.dropped(), 9);
        assert_eq!(numbers(&mut pipe), (4..=10).collect::<Vec<_>>());
        assert_eq!(pipe.room(), 64);
        // Nothing comes after the end, and that is nobody's loss.
        pipe.finish();
        pipe.push_newest(packet(11, 1));
        assert!(pipe.is_finished());
        assert_eq!(pipe.dropped(), 9);
    }

    /// Whoever does not receive holds no more than that, and all that is missing is counted.
    #[test]
    fn the_largest_stay_within_the_bytes() {
        let mut pipe = PacketPipe::default();
        for number in 0..70 {
            pipe.push_newest(packet(number, 65_000));
        }
        let dropped = pipe.dropped();
        let kept = numbers(&mut pipe);
        let bytes = kept.len() * 65_000;
        assert!(
            bytes <= MOST_WAITING && dropped == 70 - kept.len() as u64 && kept.ends_with(&[69]),
            "{bytes} bytes in {kept:?} wait, {dropped} of 70 are counted as dropped"
        );
    }

    #[test]
    fn a_writer_that_waits_loses_nothing() {
        let mut pipe = PacketPipe::default();
        let mut count = 0;
        while pipe.room() > 0 {
            pipe.push(packet(count, 60_000));
            count += 1;
        }
        assert_eq!((count, pipe.dropped()), (9, 0));
        assert_eq!(numbers(&mut pipe), (0..9).collect::<Vec<_>>());
    }
}
