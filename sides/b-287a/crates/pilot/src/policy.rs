//! The numbers, chosen on our own test bench (`lab/bench.py`).

use std::time::Duration;

#[derive(Clone, Debug, PartialEq)]
pub struct Policy {
    /// An address gets this long to accept a connection.
    pub connect: Duration,
    /// Silence limits follow the measured round trip: `rtt * silence_rtts + silence_base`,
    /// within `silence_min..=silence_max`. They bound an unanswered hello, an unanswered first
    /// request and a live connection that owes an answer.
    pub silence_rtts: u32,
    pub silence_base: Duration,
    pub silence_min: Duration,
    pub silence_max: Duration,
    /// A call cannot wait that long: silence of an open call.
    pub call_silence: Duration,
    /// The next way starts this long after the previous one while that is still trying.
    pub head_start: Duration,
    /// Ways tried at once for one flow.
    pub racers: usize,
    /// Unfinished handshakes at one door (address, port and name), as a browser would have.
    pub door_free: usize,
    /// The rest is for a network that was seen to punish a crowd of handshakes. So many may
    /// start close together within `door_window`; the ones after keep `door_gap` between them.
    pub door_burst: usize,
    pub door_gap: Duration,
    pub door_window: Duration,
    /// Unfinished handshakes at one door there. More of them is a crowd.
    pub door_open: usize,
    /// A door that has just silenced several of a crowd is left alone for so long: more
    /// handshakes help nobody and may prolong it. Then one at a time, each twice as long after
    /// the last, up to `door_probe_max`, until it answers.
    pub door_probe: Duration,
    pub door_probe_max: Duration,
    /// Pause after every way was tried, by the number of such rounds.
    pub backoff: Vec<Duration>,
    /// Back from the background after at least this long, connections are not trusted.
    pub nap: Duration,
    /// Keep one proven connection through another door for a chat, once the current one has
    /// been fine for this long. `None`: no spare.
    pub spare_after: Option<Duration>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(3),
            silence_rtts: 4,
            silence_base: Duration::from_millis(1000),
            silence_min: Duration::from_millis(1200),
            silence_max: Duration::from_secs(4),
            call_silence: Duration::from_millis(700),
            head_start: Duration::from_millis(1200),
            racers: 2,
            door_free: 12,
            door_burst: 3,
            door_gap: Duration::from_millis(450),
            door_window: Duration::from_secs(60),
            door_open: 3,
            door_probe: Duration::from_secs(15),
            door_probe_max: Duration::from_secs(30),
            backoff: [1, 2, 4, 8, 15, 30].map(Duration::from_secs).to_vec(),
            nap: Duration::from_secs(10),
            spare_after: None,
        }
    }
}
