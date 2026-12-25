//! The end of the application's side, told late.
//!
//! QUIC can say "I am done, but still listening", but the official server takes it for the end
//! of everything and drops the part of the answer it has not sent yet. So the end waits until
//! the answer has been quiet for a while. The price: a target that answers only after the end
//! hears of it later. The same is done for Trojan and Shadowsocks. A protocol whose servers keep
//! to QUIC's meaning says so, and its end goes at once.

use std::time::{Duration, Instant};

use zray_machine::{Pipe, StreamEntry, StreamState};

/// Longer than a mobile network usually pauses in the middle of an answer.
const QUIET: Duration = Duration::from_secs(2);
/// How long a stream that nobody reads any more is kept for what was written to leave.
const LINGER: Duration = Duration::from_secs(10);

/// A stream whose application has said its last.
#[derive(Debug)]
pub(crate) struct Ending {
    /// When something moved last.
    since: Instant,
    /// The pipes as they were left the last time.
    versions: (u64, u64),
    /// What the protocol had taken by then and QUIC had not.
    unsent: usize,
    /// The server knows of the end already. What is left is to let what was written leave if the
    /// application drops the stream.
    told: bool,
    /// The application has dropped the stream.
    dropped: bool,
}

impl Ending {
    pub(crate) const fn new(now: Instant) -> Self {
        Self {
            since: now,
            versions: (0, 0),
            unsent: 0,
            told: false,
            dropped: false,
        }
    }

    /// The end goes right after what was written.
    pub(crate) fn at_once(now: Instant, entry: &mut StreamEntry) -> Self {
        entry.pipes.up.finish();
        Self {
            told: true,
            ..Self::new(now)
        }
    }

    /// Nobody waits for the answer: the end goes at once, after what was written.
    pub(crate) fn drop_stream(&mut self, now: Instant, entry: &mut StreamEntry) {
        self.dropped = true;
        self.since = now;
        entry.pipes.up.finish();
    }

    /// The application has dropped the stream.
    pub(crate) const fn is_dropped(&self) -> bool {
        self.dropped
    }

    /// `unsent`: bytes that the protocol has taken and QUIC has not. True: nothing is left to do
    /// here.
    pub(crate) fn advance(&mut self, now: Instant, entry: &mut StreamEntry, unsent: usize) -> bool {
        if matches!(entry.state, StreamState::Failed(_)) {
            return true;
        }
        let pipes = &mut entry.pipes;
        let old = self.versions;
        let answers = pipes.down.version() != old.1 || !pipes.down.is_empty();
        // On a slow network the last piece alone may take longer than we linger.
        let moves = pipes.up.version() != old.0 || unsent != self.unsent || answers;
        self.unsent = unsent;
        if self.dropped {
            while pipes.down.pop().is_some() {}
        }
        self.versions = (pipes.up.version(), pipes.down.version());
        // Until QUIC has all of it, a dropped stream would take the rest along.
        let has_left = |up: &Pipe| up.is_finished() && unsent == 0;
        if self.dropped {
            if moves {
                self.since = now;
            }
            // An answer that goes on would only be thrown away.
            let is_over = has_left(&pipes.up) && (answers || pipes.down.is_ended());
            entry.abandoned = is_over || now >= self.since + LINGER;
            return entry.abandoned;
        }
        if self.told {
            return pipes.down.is_ended() && has_left(&pipes.up);
        }
        // An application that reads slowly holds the rest of the answer back, and a server that
        // has not reached the target yet has not begun with it.
        let is_ours_left = pipes.up.is_empty() && unsent == 0;
        let is_busy = moves || !is_ours_left || entry.state == StreamState::Opening;
        if pipes.down.is_ended() || (!is_busy && now >= self.since + QUIET) {
            pipes.up.finish();
            self.told = true;
            return has_left(&pipes.up);
        }
        if is_busy {
            self.since = now;
        }
        false
    }

    pub(crate) fn wake_at(&self) -> Option<Instant> {
        match (self.dropped, self.told) {
            (true, _) => Some(self.since + LINGER),
            (false, true) => None,
            (false, false) => Some(self.since + QUIET),
        }
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::Streams;

    use super::*;

    const fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    #[test]
    fn the_end_waits_for_a_quiet_answer() {
        let mut streams = Streams::default();
        let id = streams.add();
        let entry = streams.get_mut(id).unwrap();
        let start = Instant::now();
        let mut ending = Ending::new(start);
        entry.pipes.up.push_slice(b"question");
        // Not sent, then the target not reached yet.
        assert!(!ending.advance(start + ms(5_000), entry, 0));
        while entry.pipes.up.pop().is_some() {}
        assert!(!ending.advance(start + ms(8_000), entry, 0));
        entry.state = StreamState::Open;
        assert!(!ending.advance(start + ms(9_000), entry, 0));
        // The answer comes, waits for the application, and is read.
        entry.pipes.down.push_slice(b"more");
        assert!(!ending.advance(start + ms(9_900), entry, 0));
        assert!(!ending.advance(start + ms(20_000), entry, 0));
        entry.pipes.down.pop();
        assert!(!ending.advance(start + ms(21_000), entry, 0));
        assert_eq!(ending.wake_at(), Some(start + ms(23_000)));
        assert!(!ending.advance(start + ms(22_999), entry, 0));
        assert!(!entry.pipes.up.is_ended());
        assert!(ending.advance(start + ms(23_000), entry, 0));
        assert!(entry.pipes.up.is_ended() && !entry.abandoned);
    }

    #[test]
    fn an_end_at_once_waits_for_nothing_and_still_lets_everything_leave() {
        let start = Instant::now();
        let mut streams = Streams::default();
        let id = streams.add();
        let entry = streams.get_mut(id).unwrap();
        entry.state = StreamState::Open;
        entry.pipes.up.push_slice(b"question");
        let mut ending = Ending::at_once(start, entry);
        assert!(entry.pipes.up.is_ended() && !entry.pipes.up.is_finished());
        assert_eq!(ending.wake_at(), None);
        // The answer may take its time.
        assert!(!ending.advance(start + ms(60_000), entry, 0) && !entry.abandoned);
        // Dropped before the question has left.
        ending.drop_stream(start + ms(60_000), entry);
        assert!(!ending.advance(start + ms(60_001), entry, 0) && !entry.abandoned);
        assert!(ending.wake_at().is_some());
        while entry.pipes.up.pop().is_some() {}
        entry.pipes.down.finish();
        assert!(ending.advance(start + ms(60_100), entry, 0) && entry.abandoned);
    }

    /// The server has ended its side, ours still has something to say, and is dropped.
    #[test]
    fn what_was_written_after_the_servers_end_still_leaves() {
        let start = Instant::now();
        for is_at_once in [true, false] {
            let mut streams = Streams::default();
            let id = streams.add();
            let entry = streams.get_mut(id).unwrap();
            entry.state = StreamState::Open;
            entry.pipes.down.finish();
            entry.pipes.up.push_slice(b"last words");
            let mut ending = if is_at_once {
                Ending::at_once(start, entry)
            } else {
                Ending::new(start)
            };
            assert!(!ending.advance(start, entry, 0));
            assert!(entry.pipes.up.is_ended());
            // Nothing to wait for but the connection.
            assert_eq!(ending.wake_at(), None);
            ending.drop_stream(start, entry);
            assert!(!ending.advance(start, entry, 0) && !entry.abandoned);
            // Taken, but not with QUIC yet.
            entry.pipes.up.pop();
            assert!(!ending.advance(start, entry, 10) && !entry.abandoned);
            // Slowly, but it leaves.
            assert!(!ending.advance(start + ms(9_000), entry, 5) && !entry.abandoned);
            assert_eq!(ending.wake_at(), Some(start + ms(19_000)));
            assert!(!ending.advance(start + ms(18_000), entry, 1) && !entry.abandoned);
            assert!(ending.advance(start + ms(18_100), entry, 0) && entry.abandoned);
        }
    }

    #[test]
    fn the_servers_end_is_answered_at_once() {
        let mut streams = Streams::default();
        let id = streams.add();
        let entry = streams.get_mut(id).unwrap();
        entry.state = StreamState::Open;
        entry.pipes.down.finish();
        let now = Instant::now();
        assert!(Ending::new(now).advance(now, entry, 0));
        assert!(entry.pipes.up.is_ended());
    }

    #[test]
    fn a_dropped_stream_still_sends_what_was_written() {
        let start = Instant::now();
        let dropped = |streams: &mut Streams| {
            let id = streams.add();
            let entry = streams.get_mut(id).unwrap();
            entry.state = StreamState::Open;
            entry.pipes.up.push_slice(b"last words");
            let mut ending = Ending::new(start);
            ending.drop_stream(start, entry);
            assert!(entry.pipes.up.is_ended());
            assert!(!ending.advance(start, entry, 0) && !entry.abandoned);
            (id, ending)
        };
        // The server ends too.
        let mut streams = Streams::default();
        let (id, mut ending) = dropped(&mut streams);
        let entry = streams.get_mut(id).unwrap();
        while entry.pipes.up.pop().is_some() {}
        assert!(!ending.advance(start + ms(100), entry, 0));
        entry.pipes.down.finish();
        assert!(ending.advance(start + ms(200), entry, 0) && entry.abandoned);
        // It never does.
        let (id, mut ending) = dropped(&mut streams);
        let entry = streams.get_mut(id).unwrap();
        while entry.pipes.up.pop().is_some() {}
        assert!(!ending.advance(start + ms(100), entry, 0));
        assert!(!ending.advance(start + ms(10_099), entry, 0));
        assert!(ending.advance(start + ms(10_100), entry, 0) && entry.abandoned);
        // It answers at length: before everything has left that stops nothing.
        let (id, mut ending) = dropped(&mut streams);
        let entry = streams.get_mut(id).unwrap();
        entry.pipes.down.push_slice(b"answer");
        assert!(!ending.advance(start + ms(100), entry, 0));
        assert!(entry.pipes.down.is_empty());
        while entry.pipes.up.pop().is_some() {}
        entry.pipes.down.push_slice(b"answer");
        assert!(ending.advance(start + ms(200), entry, 0) && entry.abandoned);
    }
}
