//! A token bucket for a fixed sending rate.
//!
//! quinn-proto derives its pace from the congestion window, and a controller that wants an
//! exact rate also wants a window larger than that rate needs. So the rate is held here.

use std::time::{Duration, Instant};

/// How much may leave at once after a pause: a few milliseconds of the rate, because timers
/// are not exact, and never less than a few packets.
const BURST: Duration = Duration::from_millis(5);
const MIN_BURST: f64 = 4.0 * 1500.0;

#[derive(Debug)]
pub(crate) struct Pace {
    /// May go below zero by one packet.
    tokens: f64,
    counted: Instant,
}

impl Pace {
    pub(crate) const fn new(now: Instant) -> Self {
        Self {
            tokens: MIN_BURST,
            counted: now,
        }
    }

    /// Whether a packet may leave now at `rate` bytes per second; otherwise when.
    pub(crate) fn check(&mut self, rate: u64, now: Instant) -> Result<(), Instant> {
        let rate = rate as f64;
        let passed = now.saturating_duration_since(self.counted).as_secs_f64();
        let burst = (rate * BURST.as_secs_f64()).max(MIN_BURST);
        self.tokens = (self.tokens + rate * passed).min(burst);
        self.counted = now;
        if self.tokens > 0.0 {
            return Ok(());
        }
        // Rounded up, so that the wait is never zero.
        let wait = Duration::from_secs_f64(-self.tokens / rate) + Duration::from_micros(1);
        Err(now + wait)
    }

    pub(crate) fn spend(&mut self, bytes: usize) {
        self.tokens -= bytes as f64;
    }
}
