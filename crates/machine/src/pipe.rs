//! Bytes on their way between two neighbouring machines.

use std::collections::VecDeque;

use bytes::{Buf, BytesMut};

/// How much a pipe holds before its writer must wait.
const DEFAULT_CAPACITY: usize = 64 * 1024;

/// See [`Pipe::push_joined`].
const JOINED: usize = 2 * 1024;

/// A smaller chunk does not wait in the buffer it was cut from. A read of the network mostly brings up
/// to 16 KiB in one buffer, so what waits keeps at most four times its length. Without TLS it may bring
/// 64 KiB, and then it is sixteen times.
const OWN_BELOW: usize = 4 * 1024;

/// One direction between two neighbours: a queue of chunks.
///
/// Chunk boundaries mean "written together": TLS seals a chunk into a record of its own, a
/// driver writes it in one call. A reader is free to ignore them.
///
/// Backpressure: a writer pushes only while [`Pipe::room`] is not zero. One push may overshoot
/// the capacity, so a protocol unit never has to be split for it.
#[derive(Debug)]
pub struct Pipe {
    chunks: VecDeque<BytesMut>,
    len: usize,
    /// Bytes ever added.
    added: u64,
    /// Of those taken with [`Pipe::pop_held`]: what the reader still has.
    held: u64,
    capacity: usize,
    ended: bool,
    one_at_a_time: bool,
    /// Chunks still to be taken before the bytes go around the layer below.
    direct_after: Option<usize>,
    version: u64,
}

impl Default for Pipe {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

impl Pipe {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            chunks: VecDeque::new(),
            len: 0,
            added: 0,
            held: 0,
            capacity,
            ended: false,
            one_at_a_time: false,
            direct_after: None,
            version: 0,
        }
    }

    /// The writer adds no more than this from now on. What is there stays.
    pub const fn limit(&mut self, capacity: usize) {
        self.capacity = capacity;
    }

    /// Bytes waiting.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Bytes ever added: the place of the next one.
    #[must_use]
    pub const fn added(&self) -> u64 {
        self.added
    }

    /// Bytes ever taken: what was added before that place is no longer here, nor with a reader that has
    /// yet to pass it on, see [`Pipe::pop_held`].
    #[must_use]
    pub const fn removed(&self) -> u64 {
        self.added - self.len as u64 - self.held
    }

    /// Chunks waiting: what was written together and not taken yet.
    #[must_use]
    pub fn chunks(&self) -> usize {
        self.chunks.len()
    }

    /// How much the writer may still add; zero: wait until the reader takes some.
    #[must_use]
    pub const fn room(&self) -> usize {
        if self.ended || (self.one_at_a_time && self.len > 0) {
            0
        } else {
            self.capacity.saturating_sub(self.len)
        }
    }

    /// Adds a chunk. Empty chunks vanish. After [`Pipe::finish`] nothing may follow; a late
    /// chunk is dropped.
    ///
    /// A little chunk behind others is copied: it may be the last piece of a large buffer, which
    /// would stay for as long as it waits. A reader that keeps up leaves nothing to wait behind.
    pub fn push(&mut self, chunk: BytesMut) {
        if self.chunks.is_empty() || chunk.len() >= OWN_BELOW {
            self.add(chunk);
        } else {
            self.push_slice(&chunk);
        }
    }

    fn add(&mut self, chunk: BytesMut) {
        debug_assert!(!self.ended, "a chunk after the end");
        if chunk.is_empty() || self.ended {
            return;
        }
        self.len += chunk.len();
        self.added += chunk.len() as u64;
        self.chunks.push_back(chunk);
        self.version += 1;
    }

    /// Adds bytes whose boundaries mean nothing. Little ones join the chunk before: a chunk costs
    /// memory of its own, and whoever sends byte by byte would make a full pipe many times larger.
    pub fn push_joined(&mut self, chunk: BytesMut) {
        match self.chunks.back_mut() {
            Some(last)
                if !self.ended
                    && self.direct_after.is_none()
                    && !chunk.is_empty()
                    && last.len() + chunk.len() <= JOINED =>
            {
                if last.capacity() > JOINED || last.capacity() - last.len() < chunk.len() {
                    // It is a large buffer, or would grow to the size of the one it was cut from.
                    let mut own = BytesMut::with_capacity(JOINED);
                    own.extend_from_slice(last);
                    *last = own;
                }
                last.extend_from_slice(&chunk);
                self.len += chunk.len();
                self.added += chunk.len() as u64;
                self.version += 1;
            }
            _ => self.push(chunk),
        }
    }

    /// The same for a pipe that may hold much for long. A chunk behind `near` bytes waits, and gets memory
    /// of its own, exactly as much as it is long: the buffer it came in may be nearly empty, or stay for
    /// this chunk alone. What is nearer is about to be taken, and a copy would only cost time.
    pub fn push_waiting(&mut self, chunk: BytesMut, near: usize) {
        if self.len < near || chunk.len() < OWN_BELOW {
            self.push_joined(chunk);
        } else {
            self.push_slice(&chunk);
        }
    }

    /// Adds a copy of `data` as one chunk.
    pub fn push_slice(&mut self, data: &[u8]) {
        self.add(BytesMut::from(data));
    }

    /// The writer is done: the reader sees the end after the remaining bytes.
    pub fn finish(&mut self) {
        if !self.ended {
            self.ended = true;
            self.version += 1;
        }
    }

    /// The writer is done and everything was taken.
    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.ended && self.len == 0
    }

    /// The writer is done; bytes may still wait.
    #[must_use]
    pub const fn is_ended(&self) -> bool {
        self.ended
    }

    /// The next chunk, whole.
    pub fn pop(&mut self) -> Option<BytesMut> {
        let chunk = self.chunks.pop_front()?;
        self.taken(chunk.len(), true);
        Some(chunk)
    }

    /// The same for a reader that may not get rid of the chunk at once. It makes room here, but does not
    /// count as removed until [`Pipe::passed_on`]. What the reader never gets rid of never counts.
    pub fn pop_held(&mut self) -> Option<BytesMut> {
        let chunk = self.pop()?;
        self.held += chunk.len() as u64;
        Some(chunk)
    }

    /// The next `count` bytes of what [`Pipe::pop_held`] gave out have gone on.
    pub const fn passed_on(&mut self, count: u64) {
        debug_assert!(count <= self.held, "more than was taken");
        self.held = self.held.saturating_sub(count);
        self.version += 1;
    }

    /// Up to `limit` bytes from the front, without copying.
    pub fn pop_up_to(&mut self, limit: usize) -> Option<BytesMut> {
        if limit == 0 {
            return None;
        }
        let front = self.chunks.front_mut()?;
        if front.len() <= limit {
            return self.pop();
        }
        let part = front.split_to(limit);
        self.taken(part.len(), false);
        Some(part)
    }

    /// The first `count` bytes in one piece, not taken yet; `None` until they are there.
    pub fn peek(&mut self, count: usize) -> Option<&[u8]> {
        if self.len < count {
            return None;
        }
        if count == 0 {
            return Some(&[]);
        }
        if self.chunks[0].len() < count {
            // Joining costs a copy, but only units split across chunks pay it, and no more than they
            // are long. The buffer the first piece was cut from would grow to twice its size.
            let mut unit = BytesMut::with_capacity(count);
            while let Some(next) = self.chunks.front_mut() {
                let need = count - unit.len();
                if next.len() > need {
                    unit.extend_from_slice(&next[..need]);
                    next.advance(need);
                    break;
                }
                unit.extend_from_slice(next);
                self.chunks.pop_front();
                if let Some(after) = &mut self.direct_after {
                    *after = after.saturating_sub(1);
                }
            }
            self.chunks.push_front(unit);
            if let Some(after) = &mut self.direct_after {
                *after += 1;
            }
        }
        Some(&self.chunks[0][..count])
    }

    /// What waits, chunk by chunk from the front, not taken yet: for a writer that hands over many at
    /// once, and then tells with [`Pipe::skip`] how much was accepted.
    pub fn pieces(&self) -> impl Iterator<Item = &[u8]> {
        self.chunks.iter().map(|chunk| &chunk[..])
    }

    /// Exactly `count` bytes in one piece; `None` (and nothing taken) until they are there.
    pub fn take(&mut self, count: usize) -> Option<BytesMut> {
        self.peek(count)?;
        self.pop_up_to(count).or_else(|| Some(BytesMut::new()))
    }

    /// Drops up to `count` bytes from the front; returns how many.
    pub fn skip(&mut self, count: usize) -> usize {
        let mut left = count;
        while left > 0 {
            let Some(front) = self.chunks.front_mut() else {
                break;
            };
            if front.len() > left {
                front.advance(left);
                self.taken(left, false);
                return count;
            }
            left -= front.len();
            self.pop();
        }
        count - left
    }

    /// Moves everything `to` has room for, and the end.
    pub fn forward(&mut self, to: &mut Self) {
        // What waited behind the first has a buffer of its own already.
        let mut is_first = true;
        while to.room() > 0 {
            let Some(chunk) = self.pop() else {
                break;
            };
            if std::mem::take(&mut is_first) {
                to.push(chunk);
            } else {
                to.add(chunk);
            }
        }
        if self.is_finished() {
            to.finish();
        }
    }

    /// From here on the writer adds a chunk only when the reader took the last one. For a
    /// reader that may have to call [`Pipe::go_direct`] between two chunks.
    pub fn set_one_at_a_time(&mut self, enabled: bool) {
        self.one_at_a_time = enabled;
        self.version += 1;
    }

    /// Whatever is pushed after what is queued now goes around the layer below (XTLS Vision:
    /// below TLS). On the way up the writer calls it; on the way down the reader does, with the
    /// pipe empty, to say it wants the rest as it is on the wire.
    pub fn go_direct(&mut self) {
        if self.direct_after.is_none() {
            self.direct_after = Some(self.chunks.len());
            self.version += 1;
        }
    }

    /// The bytes at the front (or, in an empty pipe, the next ones) go around the layer below.
    #[must_use]
    pub fn is_direct(&self) -> bool {
        self.direct_after == Some(0)
    }

    /// Changes whenever something happened to the pipe: how a driver knows to go on.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    fn taken(&mut self, count: usize, whole: bool) {
        self.len -= count;
        self.version += 1;
        if whole && let Some(after) = &mut self.direct_after {
            *after = after.saturating_sub(1);
        }
    }
}

/// Both directions between two neighbours. `up`: from the application to the server, `down`:
/// back.
#[derive(Debug, Default)]
pub struct Duplex {
    pub up: Pipe,
    pub down: Pipe,
}

impl Duplex {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            up: Pipe::new(capacity),
            down: Pipe::new(capacity),
        }
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        self.up.version() + self.down.version()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_come_out_whole_whatever_the_chunks() {
        let mut pipe = Pipe::new(100);
        for part in [&b"ab"[..], b"c", b"", b"defg"] {
            pipe.push_slice(part);
        }
        assert_eq!(pipe.peek(8), None);
        assert_eq!(pipe.peek(4), Some(&b"abcd"[..]));
        assert_eq!(pipe.take(4).as_deref(), Some(&b"abcd"[..]));
        assert_eq!(pipe.take(0).as_deref(), Some(&b""[..]));
        assert_eq!(pipe.skip(2), 2);
        assert_eq!(pipe.pop().as_deref(), Some(&b"g"[..]));
        assert_eq!(pipe.skip(1), 0);
        assert!(pipe.is_empty() && !pipe.is_finished());
    }

    /// Whoever looks at the pipe sees no gap between the two: what is not removed is here or on its way.
    #[test]
    fn what_a_reader_holds_is_not_removed_yet() {
        let mut pipe = Pipe::new(10);
        pipe.push_slice(b"first");
        pipe.push_slice(b"second");
        assert_eq!((pipe.room(), pipe.removed()), (0, 0));
        assert_eq!(pipe.pop_held().as_deref(), Some(&b"first"[..]));
        assert_eq!((pipe.len(), pipe.room(), pipe.removed()), (6, 4, 0));
        let version = pipe.version();
        pipe.passed_on(2);
        assert_eq!(pipe.removed(), 2);
        assert_ne!(pipe.version(), version);
        pipe.passed_on(3);
        assert_eq!(pipe.removed(), 5);
        // The end is behind the rest, whoever has it.
        pipe.finish();
        assert_eq!(pipe.pop_held().as_deref(), Some(&b"second"[..]));
        assert!(pipe.is_finished() && pipe.removed() < pipe.added());
        pipe.passed_on(6);
        assert_eq!(pipe.removed(), pipe.added());
    }

    #[test]
    fn little_chunks_are_joined_and_large_ones_stay() {
        let mut pipe = Pipe::new(1_000_000);
        let data: Vec<u8> = (0..100_000u32).map(|place| place as u8).collect();
        // Cut from large buffers, as they come from the network.
        for part in data.chunks(16_384) {
            let mut buffer = BytesMut::from(part);
            while !buffer.is_empty() {
                pipe.push_joined(buffer.split_to(1));
            }
        }
        let kept: usize = pipe.chunks.iter().map(BytesMut::capacity).sum();
        assert!(kept <= data.len() + JOINED, "{kept}");
        assert!(
            pipe.chunks() <= data.len() / JOINED + 1,
            "{}",
            pipe.chunks()
        );
        assert_eq!(pipe.take(data.len()).as_deref(), Some(&data[..]));
        // Or each in a large buffer of its own.
        for byte in data.chunks(1).take(10_000) {
            let mut buffer = BytesMut::with_capacity(16_384);
            buffer.extend_from_slice(byte);
            pipe.push_joined(buffer);
        }
        let kept: usize = pipe.chunks.iter().map(BytesMut::capacity).sum();
        assert!(kept <= 10_000 + JOINED + 16_384, "{kept}");
        pipe.skip(10_000);
        for size in [JOINED, 1, JOINED] {
            pipe.push_joined(BytesMut::zeroed(size));
        }
        assert_eq!((pipe.chunks(), pipe.len()), (3, 2 * JOINED + 1));
    }

    /// The memory behind a chunk cut from a buffer of `whole` bytes. Its own capacity does not
    /// tell; but the only owner of a buffer may have the rest of it back without allocating.
    fn kept(mut chunk: BytesMut, whole: usize) -> usize {
        if chunk.try_reclaim(whole / 2) {
            whole
        } else {
            chunk.capacity()
        }
    }

    #[test]
    fn waiting_chunks_do_not_keep_the_buffers_they_were_cut_from() {
        const READ: usize = 16 * 1024;
        type Push = fn(&mut Pipe, BytesMut);
        let ways: [(&str, Push); 3] = [
            ("push", Pipe::push),
            ("push_joined", Pipe::push_joined),
            ("forward", |to, chunk| {
                let mut from = Pipe::default();
                from.push(chunk);
                from.forward(to);
            }),
        ];
        // The measure itself: the rest of the buffer has to be gone.
        let cut = BytesMut::zeroed(READ).split_to(1);
        assert_eq!(kept(cut, READ), READ);
        for (way, push) in ways {
            for size in [1, JOINED / 2 + 1, OWN_BELOW - 1, OWN_BELOW] {
                let mut pipe = Pipe::new(usize::MAX);
                for _ in 0..100 {
                    push(&mut pipe, BytesMut::zeroed(READ).split_to(size));
                }
                let len = pipe.len();
                assert_eq!(len, 100 * size);
                let mut sum = 0;
                while let Some(chunk) = pipe.pop() {
                    sum += kept(chunk, READ);
                }
                // The first one had nothing to wait behind.
                assert!(sum <= 4 * len + READ + JOINED, "{way}, {size}: {sum}");
            }
        }
    }

    /// However the server cuts what it sends, a chunk far behind keeps no more than its length.
    #[test]
    fn what_waits_for_long_keeps_no_buffers() {
        const READ: usize = 16 * 1024;
        const NEAR: usize = 64 * 1024;
        for size in [1, JOINED, OWN_BELOW - 1, OWN_BELOW, 12_000, READ - 9, READ] {
            let mut pipe = Pipe::new(usize::MAX);
            let count = 4 * NEAR / size + 100;
            for _ in 0..count {
                let mut chunk = BytesMut::with_capacity(READ);
                chunk.resize(size, 7);
                pipe.push_waiting(chunk, NEAR);
            }
            assert_eq!(pipe.len(), count * size);
            let (mut near, mut far, mut length) = (0, 0, 0);
            while let Some(chunk) = pipe.pop() {
                if near < NEAR + READ {
                    near += chunk.len();
                } else {
                    length += chunk.len();
                    far += kept(chunk, READ);
                }
            }
            assert!(
                length > NEAR && far <= length + JOINED,
                "{size}: {far} of {length}"
            );
        }
    }

    #[test]
    fn what_is_near_is_not_copied() {
        let mut pipe = Pipe::new(usize::MAX);
        for is_copied in [false, false, true, true] {
            let chunk = BytesMut::zeroed(16 * 1024).split_to(OWN_BELOW);
            let place = chunk.as_ptr();
            pipe.push_waiting(chunk, 2 * OWN_BELOW);
            let last = pipe.chunks.back().map(|last| last.as_ptr());
            assert_eq!(last != Some(place), is_copied);
        }
    }

    #[test]
    fn large_chunks_and_those_that_do_not_wait_are_not_copied() {
        let mut pipe = Pipe::default();
        for size in [1, OWN_BELOW, 16 * 1024] {
            let chunk = BytesMut::zeroed(16 * 1024).split_to(size);
            let place = chunk.as_ptr();
            pipe.push(chunk);
            assert_eq!(pipe.chunks.back().map(|last| last.as_ptr()), Some(place));
        }
    }

    #[test]
    fn pieces_are_shown_as_they_are_and_stay() {
        let mut pipe = Pipe::new(100);
        assert_eq!(pipe.pieces().count(), 0);
        for part in [&b"ab"[..], b"cde", b"f"] {
            pipe.push_slice(part);
        }
        pipe.skip(3);
        let version = pipe.version();
        let shown: Vec<_> = pipe.pieces().collect();
        assert_eq!(shown, [&b"de"[..], b"f"]);
        assert_eq!((pipe.len(), pipe.version()), (3, version));
    }

    /// A unit may begin at the end of one read and go on in the next.
    #[test]
    fn a_split_unit_does_not_double_the_buffer() {
        const READ: usize = 16 * 1024;
        let mut pipe = Pipe::default();
        for unit in [9, READ] {
            pipe.push(BytesMut::zeroed(READ).split_off(READ - 1));
            pipe.push(BytesMut::zeroed(READ));
            assert_eq!(pipe.peek(unit).map(<[u8]>::len), Some(unit));
            assert_eq!((pipe.chunks(), pipe.len()), (2, READ + 1));
            // What is cut from it keeps no more than the unit itself.
            let piece = pipe.pop().unwrap().split_to(1);
            assert_eq!(kept(piece, 3 * READ), 1);
            assert_eq!(pipe.pop().map(|rest| rest.len()), Some(READ + 1 - unit));
        }
    }

    #[test]
    fn chunks_with_buffers_of_their_own_are_forwarded_without_a_copy() {
        let (mut from, mut to) = (Pipe::default(), Pipe::default());
        for _ in 0..3 {
            from.push_slice(b"little");
        }
        let places: Vec<_> = from.chunks.iter().map(|one| one.as_ptr()).collect();
        from.forward(&mut to);
        let moved: Vec<_> = to.chunks.iter().map(|one| one.as_ptr()).collect();
        assert_eq!(moved, places);
    }

    #[test]
    fn backpressure_and_the_end_travel_with_forward() {
        let (mut from, mut to) = (Pipe::new(100), Pipe::new(4));
        from.push_slice(b"12345");
        from.push_slice(b"6");
        from.finish();
        from.forward(&mut to);
        assert_eq!((to.len(), to.is_ended()), (5, false));
        assert_eq!(to.pop().as_deref(), Some(&b"12345"[..]));
        from.forward(&mut to);
        assert_eq!(to.pop().as_deref(), Some(&b"6"[..]));
        assert!(to.is_finished());
    }

    #[test]
    fn the_direct_mark_keeps_its_place_among_the_chunks() {
        let mut pipe = Pipe::default();
        pipe.push_slice(b"sealed");
        pipe.push_slice(b"sealed too");
        pipe.go_direct();
        pipe.push_slice(b"raw");
        assert!(!pipe.is_direct());
        pipe.pop();
        pipe.pop_up_to(3);
        assert!(!pipe.is_direct());
        pipe.pop();
        assert!(pipe.is_direct());
        assert_eq!(pipe.pop().as_deref(), Some(&b"raw"[..]));
        assert!(pipe.is_direct());
    }

    #[test]
    fn one_at_a_time_leaves_no_room_behind_a_chunk() {
        let mut pipe = Pipe::default();
        pipe.set_one_at_a_time(true);
        assert!(pipe.room() > 0);
        pipe.push_slice(b"x");
        assert_eq!(pipe.room(), 0);
        pipe.pop();
        assert!(pipe.room() > 0);
    }
}
