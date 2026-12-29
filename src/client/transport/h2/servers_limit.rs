//! How many requests the server takes over one connection, as it has shown itself.

use std::time::{Duration, Instant};

/// Fewer are no limit but a server that restarts, for one. Else a single early `GOAWAY` would make us
/// open one connection after another.
const LEAST: u32 = 64;
/// So much sooner the next connection opens. The old one carries on up to the limit, so none is wasted.
const WHILE_OPENING: u32 = 32;
/// How many `POST`s an upload has on its way at most, so a probe sees the answer to the first of them.
const ON_THE_WAY: u32 = 16;
/// After so many connections one may find out if the limit still holds, see [`Bounds::probe`].
const PROBE_AFTER: u32 = 3;
const PROBE_AFTER_AT_MOST: u32 = 63;

/// Without a word from the server about its limit for so long it is forgotten: where nothing can go out
/// again, nobody finds out.
const MEMORY: Duration = Duration::from_secs(3600);

/// Known only while the program runs, and only for this server.
#[derive(Debug)]
pub(super) struct ServersLimit {
    known: Option<u32>,
    /// When the server showed it last.
    shown_at: Option<Instant>,
    /// Connections until the next one that may find out. Zero until one has.
    left: u32,
    /// What `left` begins with. Longer every time the limit turns out to be the same.
    pause: u32,
}

/// What one connection may carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Bounds {
    /// Then it is time for another one.
    pub share: u32,
    /// Uploads that are there already go on up to this. We count requests as the server does, so none of these is
    /// refused. Then, without another connection, one at a time: before the next goes the server has said that it
    /// takes no more.
    pub spare: u32,
    /// Only for a connection that finds out. It carries all that the server is known to take, and up to
    /// here `POST`s that can go out again if they are refused, but nothing else: so nobody loses anything.
    pub probe: Option<u32>,
}

impl ServersLimit {
    pub(super) const fn new() -> Self {
        Self {
            known: None,
            shown_at: None,
            left: 0,
            pause: 0,
        }
    }

    /// The server has ended a connection in use after it took so many requests. `is_probe`: one that was
    /// to find out. Others that end at the same number were opened before, or used up what they had.
    pub(super) fn learn(&mut self, now: Instant, taken: u32, is_probe: bool) {
        if taken < LEAST {
            return;
        }
        if self.known != Some(taken) {
            self.known = Some(taken);
            self.pause = PROBE_AFTER;
            self.left = self.pause;
        } else if is_probe && self.left == 0 {
            // The first of several that were to find out at the same time.
            self.pause = (self.pause * 2 + 1).min(PROBE_AFTER_AT_MOST);
            self.left = self.pause;
        }
        self.shown_at = Some(now);
    }

    /// The server has answered so many over one connection.
    pub(super) fn exceeded(&mut self, answered: u32) {
        if self.known.is_some_and(|known| answered > known) {
            self.known = None;
        }
    }

    pub(super) fn bounds(&self) -> Option<Bounds> {
        let known = self.known?;
        Some(Bounds {
            share: known - WHILE_OPENING,
            spare: known,
            probe: None,
        })
    }

    /// The same for a new connection.
    pub(super) fn for_next(&mut self, now: Instant) -> Option<Bounds> {
        if self.shown_at.is_some_and(|at| now >= at + MEMORY) {
            self.known = None;
        }
        let known = self.known?;
        if self.left == 0 {
            return Some(Bounds {
                share: known,
                spare: known,
                probe: Some(known + ON_THE_WAY),
            });
        }
        self.left -= 1;
        self.bounds()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Which of the next connections find out, always the same.
    fn probes(limit: &mut ServersLimit, now: Instant, connections: usize) -> Vec<usize> {
        let mut found = Vec::new();
        for number in 0..connections {
            if limit.for_next(now).unwrap().probe.is_some() {
                found.push(number);
                limit.learn(now, 100, true);
            }
        }
        found
    }

    #[test]
    fn a_limit_that_holds_is_tried_ever_more_rarely() {
        let (mut limit, now) = (ServersLimit::new(), Instant::now());
        assert_eq!(limit.for_next(now), None);
        limit.learn(now, 100, false);
        let bounds = Bounds {
            share: 68,
            spare: 100,
            probe: None,
        };
        assert_eq!(limit.bounds(), Some(bounds));
        let found = probes(&mut limit, now, 200);
        assert_eq!(found, [3, 11, 27, 59, 123, 187]);
    }

    /// Four connections that were open together end at the same number, and later two that find out.
    #[test]
    fn connections_that_end_together_count_once() {
        let (mut limit, now) = (ServersLimit::new(), Instant::now());
        for _ in 0..4 {
            limit.learn(now, 100, false);
        }
        let mut next = || limit.for_next(now).unwrap().probe.is_some();
        assert_eq!(
            [next(), next(), next(), next(), next()],
            [false, false, false, true, true]
        );
        limit.learn(now, 100, true);
        limit.learn(now, 100, true);
        assert_eq!(probes(&mut limit, now, 10), [7]);
    }

    /// Whoever could find out had nothing to do it with: then it is up to the next one, for an hour.
    #[test]
    fn a_probe_that_did_not_happen_is_put_off() {
        let (mut limit, now) = (ServersLimit::new(), Instant::now());
        limit.learn(now, 100, false);
        let probes: Vec<_> = (0..6).map(|_| limit.for_next(now).unwrap().probe).collect();
        assert_eq!(probes, [None, None, None, Some(116), Some(116), Some(116)]);
        limit.learn(now + MEMORY / 2, 100, true);
        assert!(limit.for_next(now + MEMORY).is_some());
        assert!(limit.for_next(now + MEMORY * 3 / 2).is_none());
        assert!(limit.bounds().is_none());
    }

    #[test]
    fn the_last_word_counts() {
        let (mut limit, now) = (ServersLimit::new(), Instant::now());
        for taken in [100, 1000, 200, 64] {
            limit.learn(now, taken, false);
            assert_eq!(limit.bounds().unwrap().share, taken - 32);
        }
        limit.exceeded(64);
        assert!(limit.bounds().is_some());
        limit.exceeded(65);
        assert!(limit.bounds().is_none());
    }

    #[test]
    fn too_few_are_no_limit() {
        let (mut limit, now) = (ServersLimit::new(), Instant::now());
        for taken in 0..64 {
            limit.learn(now, taken, false);
            assert_eq!(limit.bounds(), None);
        }
        limit.learn(now, 100, false);
        limit.learn(now, 5, false);
        assert_eq!(limit.bounds().unwrap().spare, 100);
    }
}
