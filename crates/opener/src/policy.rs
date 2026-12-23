//! The numbers, chosen on our own test bench (`lab/bench.py`).

use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// An address gets this long to accept a connection.
    pub connect: Duration,
    /// Silence limits follow the measured round trip: `rtt * silence_rtts + silence_base`,
    /// within `silence_min..=silence_max`. After that much silence an unanswered hello gets
    /// company, and a live connection that owes an answer is reported.
    pub silence_rtts: u32,
    pub silence_base: Duration,
    pub silence_min: Duration,
    /// An unanswered hello is given up after this.
    pub silence_max: Duration,
    /// A fixed limit for a live connection instead: a call cannot wait for seconds.
    pub live_silence: Option<Duration>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(3),
            silence_rtts: 4,
            silence_base: Duration::from_millis(1000),
            silence_min: Duration::from_millis(1200),
            silence_max: Duration::from_secs(4),
            live_silence: None,
        }
    }
}

impl Policy {
    /// For the datagrams of a call.
    #[must_use]
    pub fn call() -> Self {
        Self {
            live_silence: Some(Duration::from_millis(700)),
            ..Self::default()
        }
    }

    pub(crate) fn silence(&self, rtt: Duration) -> Duration {
        (rtt * self.silence_rtts + self.silence_base).clamp(self.silence_min, self.silence_max)
    }
}
