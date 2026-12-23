//! The end of the application's side, told late.
//!
//! QUIC can say "I am done, but still listening", but the official server takes it for the end
//! of everything and drops the part of the answer it has not sent yet. So the end waits until
//! the answer has been quiet for a while. The price: a target that answers only after the end
//! hears of it later. The same is done for Trojan and Shadowsocks.

use std::time::{Duration, Instant};

use zray_machine::{StreamEntry, StreamState};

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
    /// The application has dropped the stream.
    dropped: bool,
}

impl Ending {
    pub(crate) const fn new(now: Instant) -> Self {
        Self {
            since: now,
            versions: (0, 0),
            dropped: false,
        }
    }

    /// Nobody waits for the answer: the end goes at once, after what was written.
    pub(crate) fn drop_stream(&mut self, now: Instant, entry: &mut StreamEntry) {
        self.dropped = true;
        self.since = now;
        entry.pipes.up.finish();
    }

    /// True: nothing is left to do here. The client has to look at the stream then.
    pub(crate) fn advance(&mut self, now: Instant, entry: &mut StreamEntry) -> bool {
        if matches!(entry.state, StreamState::Failed(_)) {
            return true;
        }
        let pipes = &mut entry.pipes;
        let old = self.versions;
        let answers = pipes.down.version() != old.1 || !pipes.down.is_empty();
        let moves = pipes.up.version() != old.0 || answers;
        if self.dropped {
            while pipes.down.pop().is_some() {}
        }
        self.versions = (pipes.up.version(), pipes.down.version());
        if self.dropped {
            if moves {
                self.since = now;
            }
            // An answer that goes on would only be thrown away.
            let is_over = pipes.up.is_finished() && (answers || pipes.down.is_ended());
            entry.abandoned = is_over || now >= self.since + LINGER;
            return entry.abandoned;
        }
        // An application that reads slowly holds the rest of the answer back, and a server that
        // has not reached the target yet has not begun with it.
        let is_busy = moves || !pipes.up.is_empty() || entry.state == StreamState::Opening;
        if pipes.down.is_ended() || (!is_busy && now >= self.since + QUIET) {
            pipes.up.finish();
            return true;
        }
        if is_busy {
            self.since = now;
        }
        false
    }

    pub(crate) const fn is_dropped(&self) -> bool {
        self.dropped
    }

    pub(crate) fn wake_at(&self) -> Instant {
        self.since + if self.dropped { LINGER } else { QUIET }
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
        assert!(!ending.advance(start + ms(5_000), entry));
        while entry.pipes.up.pop().is_some() {}
        assert!(!ending.advance(start + ms(8_000), entry));
        entry.state = StreamState::Open;
        assert!(!ending.advance(start + ms(9_000), entry));
        // The answer comes, waits for the application, and is read.
        entry.pipes.down.push_slice(b"more");
        assert!(!ending.advance(start + ms(9_900), entry));
        assert!(!ending.advance(start + ms(20_000), entry));
        entry.pipes.down.pop();
        assert!(!ending.advance(start + ms(21_000), entry));
        assert_eq!(ending.wake_at(), start + ms(23_000));
        assert!(!ending.advance(start + ms(22_999), entry));
        assert!(!entry.pipes.up.is_ended());
        assert!(ending.advance(start + ms(23_000), entry));
        assert!(entry.pipes.up.is_ended() && !entry.abandoned);
    }

    #[test]
    fn the_servers_end_is_answered_at_once() {
        let mut streams = Streams::default();
        let id = streams.add();
        let entry = streams.get_mut(id).unwrap();
        entry.state = StreamState::Open;
        entry.pipes.down.finish();
        let now = Instant::now();
        assert!(Ending::new(now).advance(now, entry));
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
            assert!(!ending.advance(start, entry) && !entry.abandoned);
            (id, ending)
        };
        // The server ends too.
        let mut streams = Streams::default();
        let (id, mut ending) = dropped(&mut streams);
        let entry = streams.get_mut(id).unwrap();
        while entry.pipes.up.pop().is_some() {}
        assert!(!ending.advance(start + ms(100), entry));
        entry.pipes.down.finish();
        assert!(ending.advance(start + ms(200), entry) && entry.abandoned);
        // It never does.
        let (id, mut ending) = dropped(&mut streams);
        let entry = streams.get_mut(id).unwrap();
        while entry.pipes.up.pop().is_some() {}
        assert!(!ending.advance(start + ms(100), entry));
        assert!(!ending.advance(start + ms(10_099), entry));
        assert!(ending.advance(start + ms(10_100), entry) && entry.abandoned);
        // It answers at length: before everything has left that stops nothing.
        let (id, mut ending) = dropped(&mut streams);
        let entry = streams.get_mut(id).unwrap();
        entry.pipes.down.push_slice(b"answer");
        assert!(!ending.advance(start + ms(100), entry));
        assert!(entry.pipes.down.is_empty());
        while entry.pipes.up.pop().is_some() {}
        entry.pipes.down.push_slice(b"answer");
        assert!(ending.advance(start + ms(200), entry) && entry.abandoned);
    }
}
