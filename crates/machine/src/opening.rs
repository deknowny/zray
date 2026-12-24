//! What one opening of a connection may cost, and what it tells on the way.
//!
//! The caller chooses between servers and routes; an outbound only chooses how to speak to its
//! own server. So the caller sets the bounds ([`Opening`]) and hears every step ([`Progress`])
//! instead of waiting for the final error.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use crate::{DialError, Reason, Stage};

/// A step of an opening, or of the connection it made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Progress {
    /// A connection to the server begins; one handshake of the budget is spent. The number
    /// counts from 1 within the opening. An opening that fits into an existing connection
    /// has no attempts.
    Attempt { number: u32 },
    /// The server's socket answered (TCP connect, QUIC's first packet).
    Connected,
    /// TLS, REALITY or QUIC is set up.
    Secured,
    /// The first bytes from the target: the whole path works.
    Answered,
    /// Data stopped although more was due; the connection looks frozen after `received` bytes.
    /// It is not closed: the caller decides.
    Stalled { received: u64, silent: Duration },
    /// The attempt failed. Every failed attempt is reported here exactly once, the last one
    /// too; the error an opening returns is its result, not one more failure.
    AttemptFailed(DialError),
}

/// Hears [`Progress`]. Called from inside the driver: it must return at once.
pub trait Observer: Send + Sync {
    fn progress(&self, step: Progress);
}

impl<F: Fn(Progress) + Send + Sync> Observer for F {
    fn progress(&self, step: Progress) {
        self(step);
    }
}

/// The bounds of one opening. Clones share the budget.
#[derive(Clone)]
pub struct Opening {
    /// The opening is over by then, whatever is left of the budget.
    pub deadline: Instant,
    allowed: u32,
    spent: Arc<AtomicU32>,
    observer: Arc<dyn Observer>,
    has_replayable_start: bool,
}

impl fmt::Debug for Opening {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Opening")
            .field("deadline", &self.deadline)
            .field("allowed", &self.allowed)
            .field("spent", &self.spent())
            .finish_non_exhaustive()
    }
}

impl Opening {
    /// `handshakes`: how many connections to the server may be started. Trying several
    /// addresses of its name in parallel is one over TCP, where only the first that answers gets a
    /// handshake. Over QUIC an attempt is a handshake, so each address counts.
    #[must_use]
    pub fn new(deadline: Instant, handshakes: u32, observer: Arc<dyn Observer>) -> Self {
        Self {
            deadline,
            allowed: handshakes,
            spent: Arc::default(),
            observer,
            has_replayable_start: false,
        }
    }

    /// The target may get the application's first write twice, on two connections of which one
    /// is dropped, and nothing bad comes of it: the application says so. Then a transport that
    /// shares connections may send it again when the connection that took it falls silent. As
    /// with TCP Fast Open (RFC 7413, section 6), only the application can know.
    #[must_use]
    pub fn with_replayable_start(mut self) -> Self {
        self.has_replayable_start = true;
        self
    }

    /// See [`Opening::with_replayable_start`].
    #[must_use]
    pub const fn has_replayable_start(&self) -> bool {
        self.has_replayable_start
    }

    /// An opening nobody listens to.
    #[must_use]
    pub fn silent(deadline: Instant, handshakes: u32) -> Self {
        Self::new(deadline, handshakes, Arc::new(|_: Progress| ()))
    }

    /// Takes one handshake from the budget and reports the attempt.
    pub fn begin(&self, now: Instant) -> Result<(), DialError> {
        if now >= self.deadline {
            return Err(DialError::new(
                Stage::Connect,
                Reason::Timeout,
                "the opening's deadline has passed",
            ));
        }
        let mut before = self.spent();
        loop {
            if before >= self.allowed {
                return Err(DialError::new(
                    Stage::Connect,
                    Reason::BudgetSpent,
                    format!("all {} handshakes are used", self.allowed),
                ));
            }
            match self.spent.compare_exchange_weak(
                before,
                before + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(now) => before = now,
            }
        }
        self.report(Progress::Attempt { number: before + 1 });
        Ok(())
    }

    pub fn report(&self, step: Progress) {
        self.observer.progress(step);
    }

    /// Handshakes spent so far.
    #[must_use]
    pub fn spent(&self) -> u32 {
        self.spent.load(Ordering::Relaxed)
    }

    /// Handshakes that may still be started.
    #[must_use]
    pub fn left(&self) -> u32 {
        self.allowed.saturating_sub(self.spent())
    }

    /// The time left, at most `limit`.
    #[must_use]
    pub fn remaining(&self, now: Instant, limit: Duration) -> Duration {
        self.deadline.saturating_duration_since(now).min(limit)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn the_budget_is_shared_and_ends() {
        let now = Instant::now();
        let steps = Arc::new(Mutex::new(Vec::new()));
        let heard = steps.clone();
        let observer = Arc::new(move |step: Progress| heard.lock().unwrap().push(step));
        let opening = Opening::new(now + Duration::from_secs(5), 2, observer);
        opening.begin(now).unwrap();
        opening.clone().begin(now).unwrap();
        assert_eq!(opening.begin(now).unwrap_err().reason, Reason::BudgetSpent);
        assert_eq!(opening.spent(), 2);
        assert_eq!(
            *steps.lock().unwrap(),
            [
                Progress::Attempt { number: 1 },
                Progress::Attempt { number: 2 }
            ]
        );
    }

    #[test]
    fn nothing_begins_after_the_deadline() {
        let now = Instant::now();
        let opening = Opening::silent(now, 2);
        assert_eq!(opening.begin(now).unwrap_err().reason, Reason::Timeout);
        assert_eq!(opening.spent(), 0);
        assert_eq!(
            opening.remaining(now, Duration::from_secs(1)),
            Duration::ZERO
        );
    }
}
