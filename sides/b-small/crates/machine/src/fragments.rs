//! Packets that come in pieces, in any order, some never.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Packets waiting for their pieces, over all sessions.
pub const MAX_WAITING: usize = 32;

/// Bytes in all the pieces that wait; room for several of the largest packets.
pub const MAX_BYTES: usize = 512 * 1024;

/// A lost piece is never sent again: after so long the rest of the packet is dead.
pub const PATIENCE: Duration = Duration::from_secs(10);

/// A piece of a packet.
#[derive(Clone, Debug)]
pub struct Fragment<T> {
    /// The session and the packet's number in it.
    pub packet: (u32, u16),
    pub index: u8,
    pub count: u8,
    /// How many bytes it holds.
    pub size: usize,
    /// The bytes and whatever came along with them.
    pub content: T,
}

/// Collects the pieces of packets, within limits: the oldest packets go first.
#[derive(Debug)]
pub struct Fragments<T> {
    /// In the order they began.
    waiting: VecDeque<Waiting<T>>,
    bytes: usize,
}

#[derive(Debug)]
struct Waiting<T> {
    packet: (u32, u16),
    since: Instant,
    bytes: usize,
    pieces: Vec<Option<T>>,
}

impl<T> Default for Fragments<T> {
    fn default() -> Self {
        Self {
            waiting: VecDeque::new(),
            bytes: 0,
        }
    }
}

impl<T> Fragments<T> {
    /// Takes a piece; all of them, in order, when it was the last to come. A repeated piece and
    /// one with a wrong index are dropped.
    pub fn push(&mut self, now: Instant, fragment: Fragment<T>) -> Option<Vec<T>> {
        self.forget_old(now);
        let Fragment {
            packet,
            index,
            count,
            size,
            content,
        } = fragment;
        if index >= count {
            return None;
        }
        if count == 1 {
            return Some(vec![content]);
        }
        let mut known = self.waiting.iter().position(|one| one.packet == packet);
        // Numbers come around again: another count means another packet, and the old one is dead.
        if let Some(place) = known
            && self.waiting[place].pieces.len() != usize::from(count)
        {
            self.remove(place);
            known = None;
        }
        let place = known.unwrap_or_else(|| {
            self.waiting.push_back(Waiting {
                packet,
                since: now,
                bytes: 0,
                pieces: (0..count).map(|_| None).collect(),
            });
            self.waiting.len() - 1
        });
        let one = &mut self.waiting[place];
        let slot = &mut one.pieces[usize::from(index)];
        if slot.is_some() {
            return None;
        }
        *slot = Some(content);
        one.bytes += size;
        self.bytes += size;
        if one.pieces.iter().all(Option::is_some) {
            return self.remove(place)?.pieces.into_iter().collect();
        }
        while self.waiting.len() > MAX_WAITING || self.bytes > MAX_BYTES {
            self.remove(0)?;
        }
        None
    }

    /// Packets that wait, and the bytes in their pieces.
    #[must_use]
    pub fn held(&self) -> (usize, usize) {
        (self.waiting.len(), self.bytes)
    }

    fn forget_old(&mut self, now: Instant) {
        while let Some(oldest) = self.waiting.front()
            && now.saturating_duration_since(oldest.since) >= PATIENCE
        {
            self.remove(0);
        }
    }

    fn remove(&mut self, place: usize) -> Option<Waiting<T>> {
        let one = self.waiting.remove(place)?;
        self.bytes -= one.bytes;
        Some(one)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn piece<T>(packet: (u32, u16), index: u8, count: u8, content: T) -> Fragment<T> {
        Fragment {
            packet,
            index,
            count,
            size: 100,
            content,
        }
    }

    #[test]
    fn pieces_come_back_in_order_whatever_the_order_they_came_in() {
        let now = Instant::now();
        let mut all = Fragments::default();
        assert_eq!(all.push(now, piece((1, 1), 0, 1, 'x')), Some(vec!['x']));
        for (index, content) in [(2, 'c'), (0, 'a'), (2, 'z'), (3, 'd')] {
            assert_eq!(all.push(now, piece((1, 7), index, 4, content)), None);
            // The same number in another session is another packet.
            assert_eq!(all.push(now, piece((2, 7), 0, 2, 'y')), None);
        }
        assert_eq!(all.held(), (2, 400));
        let whole = Some(vec!['a', 'b', 'c', 'd']);
        assert_eq!(all.push(now, piece((1, 7), 1, 4, 'b')), whole);
        let whole = Some(vec!['y', 'z']);
        assert_eq!(all.push(now, piece((2, 7), 1, 2, 'z')), whole);
        assert_eq!(all.held(), (0, 0));
    }

    #[test]
    fn nonsense_and_lost_pieces_do_not_pile_up() {
        let now = Instant::now();
        let mut all = Fragments::default();
        assert_eq!(all.push(now, piece((1, 1), 0, 0, ())), None);
        assert_eq!(all.push(now, piece((1, 1), 3, 3, ())), None);
        assert_eq!(all.held(), (0, 0));
        for packet in 0..1000 {
            assert_eq!(all.push(now, piece((1, packet), 0, 2, ())), None);
        }
        assert_eq!(all.held(), (MAX_WAITING, MAX_WAITING * 100));
        // The number came around with another count.
        assert_eq!(all.push(now, piece((1, 999), 1, 3, ())), None);
        assert_eq!(all.push(now, piece((1, 999), 0, 3, ())), None);
        let whole = Some(vec![(); 3]);
        assert_eq!(all.push(now, piece((1, 999), 2, 3, ())), whole);
    }

    #[test]
    fn large_pieces_push_the_oldest_packets_out() {
        let now = Instant::now();
        let mut all = Fragments::default();
        for packet in 0..20 {
            let large = Fragment {
                size: 60_000,
                ..piece((1, packet), 0, 2, packet)
            };
            assert_eq!(all.push(now, large), None);
            assert!(all.held().1 <= MAX_BYTES);
        }
        assert_eq!(all.held(), (8, 480_000));
        assert_eq!(all.push(now, piece((1, 12), 1, 2, 0)), Some(vec![12, 0]));
        assert_eq!(all.push(now, piece((1, 11), 1, 2, 0)), None);
    }

    #[test]
    fn what_waits_too_long_is_dead() {
        let start = Instant::now();
        let mut all = Fragments::default();
        assert_eq!(all.push(start, piece((1, 1), 0, 2, 'a')), None);
        let late = start + PATIENCE - Duration::from_millis(1);
        assert_eq!(all.push(late, piece((1, 2), 0, 2, 'b')), None);
        assert_eq!(all.held().0, 2);
        let end = start + PATIENCE;
        assert_eq!(all.push(end, piece((1, 1), 1, 2, 'c')), None);
        let whole = Some(vec!['b', 'd']);
        assert_eq!(all.push(end, piece((1, 2), 1, 2, 'd')), whole);
    }
}
