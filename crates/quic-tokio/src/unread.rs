//! Which answers the application does not read, or not as fast as they come.
//!
//! In its turn the protocol moves what QUIC holds of a stream until the pipe to the application is
//! full or nothing is left. So a pipe that is full after the turn has more behind it, or may have,
//! and one that is not has nothing. How much it is QUIC does not say, and nobody needs to know.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use zray_machine::StreamId;

/// It takes so long until a full pipe counts, and until one that is not full any more stops to count:
/// a lost packet leaves a hole, and behind it more may lie.
const AFTER: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct Mark {
    is_full: bool,
    since: Instant,
    counts: bool,
}

/// The streams with a full pipe, and those that had one lately.
#[derive(Debug, Default)]
pub(crate) struct Unread(BTreeMap<StreamId, Mark>);

impl Unread {
    /// After every turn. `all`: the streams on which more may come, and whether the pipe of each is
    /// full. How many answers count as unread.
    pub(crate) fn turn(
        &mut self,
        now: Instant,
        all: impl Iterator<Item = (StreamId, bool)>,
    ) -> usize {
        let mut before = std::mem::take(&mut self.0);
        for (id, is_full) in all {
            let mut mark = match before.remove(&id) {
                Some(mark) => mark,
                None if is_full => Mark {
                    is_full,
                    since: now,
                    counts: false,
                },
                None => continue,
            };
            if mark.is_full != is_full {
                mark.is_full = is_full;
                mark.since = now;
            }
            if now >= mark.since + AFTER {
                mark.counts = is_full;
            }
            if is_full || mark.counts {
                self.0.insert(id, mark);
            }
        }
        self.count()
    }

    /// Before a turn: streams that are over do not count any more. How many still do; `None`: as many
    /// as before.
    pub(crate) fn keep(&mut self, is_there: impl Fn(&StreamId) -> bool) -> Option<usize> {
        let before = self.count();
        self.0.retain(|id, _| is_there(id));
        let count = self.count();
        (count < before).then_some(count)
    }

    fn count(&self) -> usize {
        self.0.values().filter(|mark| mark.counts).count()
    }

    /// When the count changes although nothing else happens.
    pub(crate) fn wake_at(&self) -> Option<Instant> {
        let changing = self.0.values().filter(|mark| mark.counts != mark.is_full);
        changing.map(|mark| mark.since + AFTER).min()
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::Streams;

    use super::*;

    #[test]
    fn an_answer_counts_after_a_second_and_until_it_is_read_to_the_end() {
        let id = Streams::default().add();
        let mut unread = Unread::default();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut turn = |ms, is_full| {
            let count = unread.turn(at(ms), std::iter::once((id, is_full)));
            (count, unread.wake_at())
        };
        assert_eq!(turn(0, false), (0, None));
        assert_eq!(turn(100, true), (0, Some(at(1100))));
        // Somebody read a little, and the pipe was filled again.
        assert_eq!(turn(1099, true), (0, Some(at(1100))));
        assert_eq!(turn(1100, true), (1, None));
        assert_eq!(turn(60_000, true), (1, None));
        // A hole: what lies behind it still counts.
        assert_eq!(turn(60_100, false), (1, Some(at(61_100))));
        assert_eq!(turn(61_000, true), (1, None));
        // Everything is read.
        assert_eq!(turn(70_000, false), (1, Some(at(71_000))));
        assert_eq!(turn(71_000, false), (0, None));
        // One that is read as fast as it comes never counts.
        for ms in (80_000..90_000).step_by(100) {
            assert_eq!(turn(ms, ms % 500 == 0).0, 0);
        }
    }

    #[test]
    fn an_answer_that_is_over_does_not_count_any_more() {
        let mut streams = Streams::default();
        let ids = [(); 3].map(|()| streams.add());
        let mut unread = Unread::default();
        let start = Instant::now();
        assert_eq!(unread.turn(start, ids.iter().map(|id| (*id, true))), 0);
        let later = start + AFTER;
        assert_eq!(unread.turn(later, ids.iter().map(|id| (*id, true))), 3);
        assert_eq!(unread.keep(|_| true), None);
        assert_eq!(unread.keep(|id| *id != ids[0]), Some(2));
        assert_eq!(unread.turn(later, ids[1..].iter().map(|id| (*id, true))), 2);
        assert_eq!(unread.turn(later, std::iter::empty()), 0);
        assert_eq!(unread.wake_at(), None);
    }
}
