//! A congestion window that nobody fills must not grow (RFC 9002, section 7.8).
//!
//! quinn-proto tells its controllers whether there was too little to send, but only by the last packet
//! it was asked for. If that one was held back, be it only by the pacing, or if an acknowledgement
//! comes between two packets, the window counts as full. On a fast path it then grows without an end,
//! here from 0.3 MB in flight to 18 MB: it no longer limits anything, and when the path becomes slow
//! everything that may be sent goes into its queue at once.
//!
//! Where the pacing is what holds packets back, though, the window has to grow: what may leave at one time
//! is a part of it. Whoever wakes up late, because the timer is coarse or the processor busy, sends no
//! more than that, and less than half a window would be in flight for ever. So [`Bucket`] follows quinn's
//! pacing, and what was missed that way counts as in flight. An application that sends a little at a time
//! and is held back for a moment has missed nothing. Nor has one whose queue is ever found empty: a single
//! acknowledgement then wipes out what was missed, and a whole round trip has to pass before anything counts
//! again. So where data comes in portions that last less than one, the window stops growing as soon as each has left
//! before the next one comes.
//!
//! Where the end of a portion often still waits when the next one comes, it goes on for longer. The worst that was
//! measured are 75 packets every 85 ms with a timer that is 10 ms late: 1.05 MB with 0.23 MB in flight, where 0.31 MB
//! would do. Without all this it is 3.6 MB.
//!
//! When the acknowledgements of one portion all come while the next one leaves, quinn never tells us that the
//! queue was empty. But it asks for the window only when there is something to send. So [`Queue`] sees which one
//! it is each time quinn has no packet for us, and after a silence with nothing to send the same holds. The
//! server may take no more, too: then a larger window would not help, and it stays at twice what the server takes.
//!
//! All that is known to make [`Bucket`] and quinn's own differ is reckoned: the probes, and the round trip as soon
//! as quinn tells it.
//!
//! A window of a few packets grows as quinn says. One packet is a large part of it, so what is reckoned here
//! is too coarse, and what is lost in the first round trips is missing in all that follow. It is also too
//! small to fill anybody's queue.
//!
//! The limit: the time without growth is not taken from Cubic's own clock, which starts at the last loss.
//! Some 20 s after it a window that fills again grows nearly twofold in a round trip, as it did before.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics, CubicConfig};

use crate::recovery::Recovering;

/// The window grows while it is at most so many times what was in flight: in slow start it doubles in a
/// round trip, and what is in flight follows a round trip later.
const AHEAD: u64 = 2;
/// Up to so many initial windows it always grows.
const FREE: u64 = 4;
/// A round trip nobody has measured yet (RFC 9002, section 6.2.2).
const UNKNOWN: Duration = Duration::from_millis(333);
/// Smaller packets are taken for acknowledgements, which do not count as in flight. Those with many gaps
/// are larger and count until the next ones from the server put it right.
const SMALL: u64 = 100;
/// How quinn-proto 0.11 paces: what leaves at one time is as much of the window as this time is of a round
/// trip, but so many packets at least and at most, and it comes back a little faster than the window says.
const BURST: Duration = Duration::from_millis(2);
const BURST_PACKETS: (u64, u64) = (10, 256);
const REFILL: f64 = 1.25;
/// Who had nothing to send while the bucket could be filled so many times begins a new portion. An application that
/// fills the queue a moment too late does not.
const DRY: u64 = 4;
/// What one of quinn-proto's probes of the packet size takes at most. It tells no controller of them.
const PROBE: u64 = 1_500;

/// Lets the window of a congestion control grow only while it is used. For one that goes by losses, as
/// Cubic does. One that measures the path, as BBR does, means something else by too little to send.
struct GrowsWithUse(Arc<dyn ControllerFactory + Send + Sync>);

/// quinn's Cubic with a window that grows only while it is used, and with [`Recovering`].
#[must_use]
pub fn cubic() -> Arc<dyn ControllerFactory + Send + Sync> {
    let cubic = GrowsWithUse(Arc::new(CubicConfig::default()));
    Arc::new(Recovering(Arc::new(cubic)))
}

impl ControllerFactory for GrowsWithUse {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Watched {
            inner: self.0.clone().build(now, current_mtu),
            usage: Usage::new(now),
            bucket: Bucket::new(now, current_mtu),
            queue: Arc::default(),
        })
    }
}

/// Whether anything waited when quinn-proto had no packet for us. Seen by the machine and by its controller.
#[derive(Debug, Default)]
pub(crate) struct Queue {
    /// quinn-proto asked for the window: it does so only when there is something to send.
    is_asked: AtomicBool,
    /// Nothing waited then. No longer known once a packet leaves.
    is_idle: AtomicBool,
}

impl Queue {
    /// To be called before quinn-proto is asked for a packet.
    pub(crate) fn ask(&self) {
        self.is_asked.store(false, Ordering::Relaxed);
    }

    /// It had none.
    pub(crate) fn had_none(&self) {
        let is_asked = self.is_asked.load(Ordering::Relaxed);
        self.is_idle.store(!is_asked, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn is_idle(&self) -> bool {
        self.is_idle.load(Ordering::Relaxed)
    }
}

/// The one of [`cubic`], if this is such a controller, whatever is around it.
pub(crate) fn queue_of(controller: Box<dyn Controller>) -> Option<Arc<Queue>> {
    let watched = controller.into_any().downcast::<Watched>().ok()?;
    Some(watched.queue)
}

/// The most that was in flight lately.
#[derive(Clone, Debug)]
struct Usage {
    in_flight: u64,
    /// In this round trip and in the one before.
    most: [u64; 2],
    /// What could have left since `busy_since`, had the machine woken up in time.
    missed: u64,
    /// The most that would have been in flight then, as in `most`. It counts only once there was something to
    /// send for a whole round trip: how much waited nobody tells us, and an application that had only a little
    /// more has missed no more than that.
    wished: [u64; 2],
    /// Here a round trip of `wished` begins: when the one before is over, and when there was nothing to send.
    busy_since: Instant,
    since: Instant,
    round_trip: Duration,
}

impl Usage {
    const fn new(now: Instant) -> Self {
        Self {
            in_flight: 0,
            most: [0; 2],
            missed: 0,
            wished: [0; 2],
            busy_since: now,
            since: now,
            round_trip: UNKNOWN,
        }
    }

    /// From now on so much is in flight.
    fn set(&mut self, now: Instant, in_flight: u64) {
        let passed = now.saturating_duration_since(self.since);
        if passed >= self.round_trip {
            // Nothing has changed since the last call: that is what was in flight all the time.
            let before = if passed < self.round_trip * 2 {
                self.most[0]
            } else {
                self.in_flight
            };
            self.most = [self.in_flight, before];
            self.since = now;
        }
        let passed = now.saturating_duration_since(self.busy_since);
        if passed >= self.round_trip {
            let wished = if passed < self.round_trip * 2 {
                self.wished[0]
            } else {
                0
            };
            self.wished = [0, wished];
            self.missed = 0;
            self.busy_since = now;
        }
        self.in_flight = in_flight;
        self.most[0] = self.most[0].max(in_flight);
    }

    /// So much more would be in flight, but not more than the window.
    fn miss(&mut self, bytes: u64, window: u64) {
        self.missed = self.missed.saturating_add(bytes);
        let all = self.in_flight.saturating_add(self.missed);
        self.wished[0] = self.wished[0].max(all.min(window));
    }

    /// The application has nothing more to send.
    const fn ran_dry(&mut self, now: Instant) {
        self.missed = 0;
        self.wished = [0; 2];
        self.busy_since = now;
    }

    fn most(&self) -> u64 {
        self.most[0].max(self.most[1]).max(self.wished[1])
    }

    fn fills(&self, window: u64) -> bool {
        window <= self.most().saturating_mul(AHEAD)
    }
}

/// What the pacing still lets out, as quinn-proto reckons it and tells nobody.
#[derive(Clone, Debug)]
struct Bucket {
    tokens: u64,
    /// As quinn-proto does, only another window or size of packets changes it, not another round trip.
    capacity: u64,
    /// The window and the size of packets it is for.
    capacity_for: (u64, u64),
    filled_at: Instant,
    packet: u64,
    round_trip: Duration,
    /// How long the last acknowledged packet took, and whether one was acknowledged before.
    sample: Option<Duration>,
    is_measured: bool,
    /// The capacity was reckoned with a round trip that quinn-proto has not told yet.
    is_guess: bool,
    /// The highest number of an acknowledged packet. The handshake numbers its own, so the first ones of the
    /// connection may be passed over, while the window is small and grows freely.
    largest: Option<u64>,
    /// The number of the last packet that left.
    number: u64,
    /// So much `round_trip` has changed with the last acknowledgement. As much of it may be wrong.
    shift: Duration,
    /// When the last packet left.
    last_at: Instant,
    /// What the burst it belongs to has left of a full bucket.
    left: u64,
    /// The next packet has to wait, if there is one.
    is_empty: bool,
    /// Before the last packet there was nothing to send, see [`DRY`].
    was_dry: bool,
}

impl Bucket {
    fn new(now: Instant, packet: u16) -> Self {
        Self {
            tokens: u64::MAX,
            capacity: u64::MAX,
            capacity_for: (0, 0),
            filled_at: now,
            packet: packet.into(),
            round_trip: UNKNOWN,
            sample: None,
            is_measured: false,
            is_guess: false,
            largest: None,
            number: 0,
            shift: Duration::ZERO,
            last_at: now,
            left: u64::MAX,
            is_empty: false,
            was_dry: false,
        }
    }

    /// So much comes back in this time.
    fn refill(&self, passed: Duration, window: u64) -> u64 {
        let round_trip = self.round_trip.as_secs_f64().max(1e-9);
        (window as f64 * REFILL * passed.as_secs_f64() / round_trip) as u64
    }

    /// What is in it now, without its limit.
    fn refilled(&self, now: Instant, window: u64) -> u64 {
        let passed = now.saturating_duration_since(self.filled_at);
        self.tokens.saturating_add(self.refill(passed, window))
    }

    /// The last of the packets in this datagram has this number. Where numbers are missing, quinn-proto has sent
    /// a probe of the packet size, which it takes out of its bucket, or has left one out. One packet too few in
    /// here is made good as soon as the bucket is empty, one too many would stay. Packets are reckoned by the
    /// size of the datagram: two short ones in one would seem to hide another, but only the handshake does that.
    fn count(&mut self, number: u64, bytes: u64) -> u64 {
        let packets = bytes.div_ceil(self.packet).max(1);
        let hidden = number.saturating_sub(self.number).saturating_sub(packets);
        self.number = number;
        let taken = hidden.saturating_mul(PROBE);
        self.tokens = self.tokens.saturating_sub(taken);
        self.left = self.left.saturating_sub(taken);
        hidden
    }

    /// A packet was acknowledged. quinn-proto tells its round trip as it was before this.
    fn heard(&mut self, now: Instant, sent: Instant, round_trip: Duration) {
        self.round_trip = round_trip;
        if std::mem::take(&mut self.is_guess) {
            // This is the one quinn-proto has reckoned its capacity with, and it keeps that until the window
            // changes.
            let guess = self.capacity;
            self.capacity = self.right_capacity(self.capacity_for.0);
            let less = guess.saturating_sub(self.capacity);
            self.tokens = self.tokens.saturating_sub(less);
            self.left = self.left.saturating_sub(less);
        }
        self.sample = Some(now.saturating_duration_since(sent));
    }

    /// All of them were. Now quinn-proto takes the last one into its round trip, and paces by that until the next
    /// acknowledgement tells us. So the same is done here, but for the delay of the server: quinn-proto subtracts
    /// it, and nobody tells us of it. The round trip is a little too long here, and what was missed a little less.
    fn heard_all(&mut self, largest: Option<u64>) {
        let sample = self.sample.take();
        // A packet that was late or thought lost tells quinn-proto nothing.
        let Some(sample) = sample.filter(|_| largest > self.largest) else {
            return;
        };
        self.largest = largest;
        let new = if self.is_measured {
            (self.round_trip * 7 + sample) / 8
        } else {
            sample
        };
        self.shift = if self.is_measured {
            new.abs_diff(self.round_trip)
        } else {
            Duration::ZERO
        };
        self.is_measured = true;
        self.round_trip = new;
    }

    /// As quinn-proto reckons it for this window.
    fn right_capacity(&self, window: u64) -> u64 {
        let (least, most) = BURST_PACKETS;
        let round_trip = self.round_trip.as_secs_f64().max(1e-9);
        let share = window as f64 * BURST.as_secs_f64() / round_trip;
        (share as u64).clamp(least * self.packet, most * self.packet)
    }

    /// So much of what it holds is uncertain.
    fn slack(&self) -> u64 {
        let part = self.shift.as_secs_f64() / self.round_trip.as_secs_f64().max(1e-9);
        (self.capacity as f64 * part.min(1.0)) as u64
    }

    /// As many packets as fit into it have left in this burst.
    fn has_left_whole(&self) -> bool {
        self.left < self.packet.saturating_add(self.slack())
    }

    /// Takes a packet out. If it had to wait, and longer than it takes to fill the bucket: how much more
    /// would have left until now. Nothing if with a larger window no more could leave at one time, or if there was
    /// nothing to send (`was_idle`).
    fn spend(&mut self, now: Instant, bytes: u64, window: u64, was_idle: bool) -> u64 {
        let passed = now.saturating_duration_since(self.last_at);
        self.last_at = now;
        let back = self.refill(passed, window);
        // Batches of a slow processor follow each other sooner, or by little later, and then there is nothing to
        // put right in between.
        let is_over = back.saturating_mul(2) > self.capacity;
        self.was_dry = was_idle && back > self.capacity.saturating_mul(DRY);
        // The two buckets may still differ, by parts of packets and by small ones that quinn-proto counts, and
        // then every burst would seem to end with something left.
        let is_whole = self.left <= (self.packet * 2).saturating_add(self.slack());
        if is_over && is_whole && !was_idle {
            // quinn-proto drops the parts of bytes, too: of a bucket that holds whole packets exactly, one may
            // stay behind.
            self.tokens = self.left.min(self.packet.saturating_sub(SMALL));
        }
        if self.capacity_for != (window, self.packet) {
            self.capacity = self.right_capacity(window);
            self.capacity_for = (window, self.packet);
            self.is_guess = true;
            self.tokens = self.tokens.min(self.capacity);
        }
        // An acknowledgement may wake us before all is back.
        self.left = self.left.saturating_add(back).min(self.capacity);
        let mut missed = 0;
        // Only then does quinn-proto look at the clock.
        if self.tokens < self.packet {
            let all = self.refilled(now, window);
            self.tokens = all.min(self.capacity);
            self.filled_at = now;
            if self.is_empty && !was_idle && self.capacity < BURST_PACKETS.1 * self.packet {
                missed = all - self.tokens;
            }
        }
        self.tokens = self.tokens.saturating_sub(bytes);
        self.left = self.left.saturating_sub(bytes);
        self.is_empty = self.has_left_whole() || self.refilled(now, window) < self.packet;
        missed
    }
}

struct Watched {
    inner: Box<dyn Controller>,
    usage: Usage,
    bucket: Bucket,
    queue: Arc<Queue>,
}

impl Controller for Watched {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.bucket.count(last_packet_number, bytes);
        if bytes >= SMALL {
            self.usage.set(now, self.usage.in_flight + bytes);
            let window = self.inner.window();
            let was_idle = self.queue.is_idle.swap(false, Ordering::Relaxed);
            let missed = self.bucket.spend(now, bytes, window, was_idle);
            if self.bucket.was_dry {
                #[cfg(test)]
                DRY_TIMES.set(DRY_TIMES.get() + 1);
                self.usage.ran_dry(now);
            }
            self.usage.miss(missed, window);
        }
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.bucket.heard(now, sent, rtt.get());
        if app_limited {
            // Nothing waited when quinn looked last: what leaves next was not held back.
            self.bucket.is_empty = false;
            self.usage.ran_dry(now);
        }
        // A path that has just become slow counts at once.
        self.usage.round_trip = rtt.get().max(now.saturating_duration_since(sent));
        self.usage.set(now, self.usage.in_flight);
        let window = self.inner.window();
        let is_small = window <= FREE * self.inner.initial_window();
        let is_unused = !is_small && !self.usage.fills(window);
        self.inner
            .on_ack(now, sent, bytes, app_limited || is_unused, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.bucket.heard_all(largest_packet_num_acked);
        self.usage.set(now, in_flight);
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.usage
            .set(now, self.usage.in_flight.saturating_sub(lost_bytes));
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.bucket.packet = new_mtu.into();
        self.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        self.queue.is_asked.store(true, Ordering::Relaxed);
        self.inner.window()
    }

    fn metrics(&self) -> ControllerMetrics {
        self.inner.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            inner: self.inner.clone_box(),
            usage: self.usage.clone(),
            bucket: self.bucket.clone(),
            queue: self.queue.clone(),
        })
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
thread_local! {
    /// How many times a silence was taken for an empty queue.
    pub(crate) static DRY_TIMES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A constant window under quinn's own pacing, and what [`Bucket`] makes of the same packets.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct Steady {
    /// The window in packets.
    pub packets: Arc<std::sync::atomic::AtomicU64>,
    /// When each packet left, whether the next one has to wait, and how many before it no controller was told of.
    pub sent: Arc<std::sync::Mutex<Vec<(Instant, bool, u64)>>>,
    /// How many packets left that no controller was told of.
    pub hidden: Arc<std::sync::atomic::AtomicU64>,
    bucket: Bucket,
}

#[cfg(test)]
impl Steady {
    pub(crate) fn new(packets: u64) -> Self {
        Self {
            packets: Arc::new(packets.into()),
            sent: Arc::default(),
            hidden: Arc::default(),
            bucket: Bucket::new(Instant::now(), 1_200),
        }
    }
}

#[cfg(test)]
impl ControllerFactory for Steady {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let bucket = Bucket::new(now, current_mtu);
        Box::new(Self {
            bucket,
            ..(*self).clone()
        })
    }
}

#[cfg(test)]
impl Controller for Steady {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        // As `Watched` does.
        let hidden = self.bucket.count(last_packet_number, bytes);
        self.hidden
            .fetch_add(hidden, std::sync::atomic::Ordering::Relaxed);
        if bytes >= SMALL {
            self.bucket.spend(now, bytes, self.window(), false);
            let is_empty = self.bucket.is_empty;
            self.sent.lock().unwrap().push((now, is_empty, hidden));
        }
    }

    fn on_ack(&mut self, now: Instant, sent: Instant, _: u64, _: bool, rtt: &RttEstimator) {
        self.bucket.heard(now, sent, rtt.get());
    }

    fn on_end_acks(&mut self, _: Instant, _: u64, _: bool, largest: Option<u64>) {
        self.bucket.heard_all(largest);
    }

    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.bucket.packet = new_mtu.into();
    }

    fn window(&self) -> u64 {
        self.packets.load(std::sync::atomic::Ordering::Relaxed) * self.bucket.packet
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRIP: Duration = Duration::from_millis(100);

    fn usage(now: Instant) -> Usage {
        Usage {
            round_trip: TRIP,
            ..Usage::new(now)
        }
    }

    #[test]
    fn the_most_of_two_round_trips_counts() {
        let start = Instant::now();
        let mut usage = usage(start);
        usage.set(start, 50_000);
        // One burst of acknowledgements does not make the window unused.
        usage.set(start + TRIP / 2, 1_000);
        assert!(usage.fills(100_000));
        assert!(!usage.fills(100_001));
        usage.set(start + TRIP, 1_000);
        assert_eq!(usage.most(), 50_000);
        usage.set(start + TRIP * 2, 1_000);
        assert_eq!(usage.most(), 1_000);
    }

    #[test]
    fn what_the_pacing_loses_counts_as_in_flight() {
        const PACKET: u64 = 1_200;
        let start = Instant::now();
        let mut bucket = Bucket::new(start, 1_200);
        bucket.round_trip = TRIP;
        // 2 % of the window is 20 packets.
        let window = 1_000 * PACKET;
        // As many as leave at one time, and how many packets were missed before.
        let burst = |bucket: &mut Bucket, now, window| {
            let mut missed = 0;
            for count in 1..=300 {
                missed += bucket.spend(now, PACKET, window, false);
                if bucket.is_empty {
                    return (count, missed / PACKET);
                }
            }
            (300, missed / PACKET)
        };
        assert_eq!(burst(&mut bucket, start, window), (20, 0));
        // Too early there is less, and too late it is no more: ten times as much could have left.
        let mut now = start + Duration::from_micros(800);
        assert_eq!(burst(&mut bucket, now, window), (10, 0));
        now += Duration::from_micros(16_000);
        assert_eq!(burst(&mut bucket, now, window), (20, 180));
        // Nothing waited.
        bucket.is_empty = false;
        now += Duration::from_micros(16_000);
        assert_eq!(burst(&mut bucket, now, window), (20, 0));
        // The two buckets differ by four packets. It takes one burst to make that good, and no more.
        now += TRIP;
        bucket.spend(now, PACKET, window, false);
        bucket.tokens = 4 * PACKET;
        now += Duration::from_micros(16_000);
        for _ in 0..20 {
            bucket.spend(now, PACKET, window, false);
        }
        assert!(bucket.is_empty);
        now += Duration::from_micros(16_000);
        assert_eq!(burst(&mut bucket, now, window), (20, 180));
        // Another round trip alone changes nothing yet, only another window does.
        bucket.round_trip = TRIP / 2;
        now += TRIP;
        assert_eq!(burst(&mut bucket, now, window).0, 20);
        now += TRIP;
        assert_eq!(burst(&mut bucket, now, window + 1).0, 40);
        bucket.round_trip = TRIP;
        // More than 256 packets never leave at one time: a larger window would not help.
        now += TRIP;
        assert_eq!(burst(&mut bucket, now, window * 20), (256, 0));

        // quinn's holds 10 packets, and a byte is missing for the last one.
        let window = 100 * PACKET;
        now += TRIP;
        burst(&mut bucket, now, window);
        now += TRIP;
        for _ in 0..9 {
            bucket.spend(now, PACKET, window, false);
        }
        assert!(!bucket.is_empty);
        now += Duration::from_micros(7_200);
        assert_eq!(burst(&mut bucket, now, window), (9, 0));
        // 25 packets in 20 ms, and 10 of them leave.
        now += Duration::from_millis(20);
        assert_eq!(burst(&mut bucket, now, window), (10, 15));

        let mut usage = usage(start);
        usage.set(start, 100_000);
        usage.miss(50_000, 400_000);
        usage.miss(50_000, 400_000);
        // Not before the round trip is over: the application may have no more to send.
        assert_eq!(usage.most(), 100_000);
        usage.set(start + TRIP, 100_000);
        assert_eq!(usage.most(), 200_000);
        // Every round trip has its own, and it is never more than the window.
        usage.miss(500_000, 400_000);
        assert_eq!(usage.most(), 200_000);
        usage.set(start + TRIP * 2, 100_000);
        assert_eq!(usage.most(), 400_000);
        usage.set(start + TRIP * 3, 100_000);
        assert_eq!(usage.most(), 100_000);
        // There was nothing more to send: nothing was missed.
        usage.miss(50_000, 400_000);
        usage.ran_dry(start + TRIP * 3);
        usage.set(start + TRIP * 4, 100_000);
        assert_eq!(usage.most(), 100_000);
    }

    /// quinn-proto paces by the round trip that the last acknowledgement brought.
    #[test]
    fn the_round_trip_changes_with_the_acknowledgement() {
        let start = Instant::now();
        let mut bucket = Bucket::new(start, 1_200);
        bucket.sample = Some(TRIP);
        bucket.heard_all(Some(1));
        assert_eq!((bucket.round_trip, bucket.shift), (TRIP, Duration::ZERO));
        bucket.sample = Some(TRIP * 9);
        bucket.heard_all(Some(2));
        assert_eq!((bucket.round_trip, bucket.shift), (TRIP * 2, TRIP));
        // Of an old packet, and of none.
        bucket.sample = Some(TRIP);
        bucket.heard_all(Some(2));
        bucket.heard_all(Some(3));
        assert_eq!(bucket.round_trip, TRIP * 2);
    }

    /// A probe of the packet size is told to nobody, but its number is missing.
    #[test]
    fn a_missing_number_is_a_packet() {
        const PACKET: u64 = 1_200;
        let start = Instant::now();
        let window = 1_000 * PACKET;
        let mut bucket = Bucket::new(start, 1_200);
        bucket.round_trip = TRIP;
        assert_eq!(bucket.count(0, PACKET), 0);
        bucket.spend(start, PACKET, window, false);
        let tokens = bucket.tokens;
        // An acknowledgement has a number of its own, and so would two packets sent together.
        assert_eq!((bucket.count(1, 40), bucket.count(3, 2 * PACKET)), (0, 0));
        assert_eq!(bucket.tokens, tokens);
        assert_eq!(bucket.count(5, PACKET), 1);
        assert_eq!(bucket.tokens, tokens - PROBE);
        // Another space of numbers begins again.
        assert_eq!((bucket.count(0, PACKET), bucket.count(1, PACKET)), (0, 0));
    }

    /// The acknowledgements of one portion may all come while the next one leaves. Then quinn never says that
    /// there was nothing to send, but it has not asked for the window.
    #[test]
    fn a_long_silence_with_nothing_to_send_begins_a_portion() {
        const PACKET: u64 = 1_200;
        // 20 packets leave at one time, and come back in 1.6 ms.
        let window = 1_000 * PACKET;
        for (count, pause, was_idle, is_dry) in [
            (5, 50, true, true),
            // The last burst took the whole bucket: only quinn knows whether more waited.
            (18, 50, true, true),
            (20, 50, true, true),
            (20, 50, false, false),
            // The processor was away in the middle of a burst.
            (5, 50, false, false),
            // The application was a moment late.
            (5, 3, true, false),
            (20, 3, true, false),
        ] {
            let mut now = Instant::now();
            let mut bucket = Bucket::new(now, 1_200);
            bucket.round_trip = TRIP;
            for _ in 0..count {
                bucket.spend(now, PACKET, window, false);
                assert!(!bucket.was_dry);
            }
            now += Duration::from_millis(pause);
            let missed = bucket.spend(now, PACKET, window, was_idle);
            let case = format!("{count} packets, {pause} ms, {was_idle}");
            assert_eq!(bucket.was_dry, is_dry, "{case}");
            assert_eq!(missed > 0, count == 20 && !was_idle, "{case}");
            bucket.spend(now, PACKET, window, false);
            assert!(!bucket.was_dry);
        }
    }

    /// Such a silence may also mean that the window is full. Then it needs nothing that was missed.
    #[test]
    fn a_full_window_grows_without_what_was_missed() {
        let start = Instant::now();
        let mut usage = usage(start);
        // The next packet did not fit.
        usage.set(start, 400_000 - 1_199);
        usage.miss(50_000, 400_000);
        usage.ran_dry(start);
        assert!(usage.fills(400_000));
        usage.set(start + TRIP, 100_000);
        assert!(usage.fills(400_000));
    }

    /// After a silence the first packet may find the window full. Then the silence counts as missed, too, but never
    /// for more than the window, and no longer than what was in flight does.
    #[test]
    fn what_a_full_window_seems_to_miss_is_soon_forgotten() {
        let start = Instant::now();
        let mut usage = usage(start);
        usage.set(start, 399_000);
        usage.miss(5_000_000, 400_000);
        for (round_trips, most) in [(1, 400_000), (2, 399_000), (3, 100_000)] {
            usage.set(start + TRIP * round_trips, 100_000);
            assert_eq!(usage.most(), most, "{round_trips}");
        }
    }

    /// A portion that begins just before a round trip is over has not lasted for one.
    #[test]
    fn the_round_trip_of_what_was_missed_begins_with_the_portion() {
        let start = Instant::now();
        let at = |percent| start + TRIP * percent / 100;
        let mut usage = usage(start);
        usage.set(start, 100_000);
        usage.ran_dry(at(60));
        for percent in [80, 100, 120, 140, 159] {
            usage.set(at(percent), 100_000);
            usage.miss(50_000, 400_000);
            assert_eq!(usage.most(), 100_000, "{percent}");
        }
        usage.set(at(160), 100_000);
        assert_eq!(usage.most(), 350_000);
    }

    /// 32 packets take their time on a phone. The burst is over only when quinn waits for the bucket.
    #[test]
    fn a_breath_does_not_end_a_burst() {
        const PACKET: u64 = 1_200;
        for breath in [0, 300, 500] {
            let breath = Duration::from_micros(breath);
            let window = 4_000 * PACKET;
            let mut now = Instant::now();
            let mut bucket = Bucket::new(now, 1_200);
            bucket.round_trip = TRIP;
            let mut count = 0;
            while count < 80 || !bucket.is_empty {
                bucket.spend(now, PACKET, window, false);
                count += 1;
                if count % 32 == 0 {
                    now += breath;
                }
                // While 32 packets leave, 25 may come back.
                assert!(count < 500, "{breath:?}");
            }
            // The buckets differ by four packets. That is seen, whatever the breath, and what is missed counts.
            bucket.tokens = 4 * PACKET;
            now += Duration::from_millis(16);
            let missed = bucket.spend(now, PACKET, window, false) / PACKET;
            assert!(missed > 600, "{breath:?}: {missed}");
        }
    }

    /// When the window changes, quinn has a round trip that it tells only with the next acknowledgement.
    #[test]
    fn a_guess_is_put_right() {
        const PACKET: u64 = 1_200;
        let start = Instant::now();
        let mut bucket = Bucket::new(start, 1_200);
        bucket.heard(start, start - TRIP, TRIP);
        bucket.heard_all(Some(1));
        bucket.spend(start, PACKET, 4_000 * PACKET, false);
        assert_eq!((bucket.capacity, bucket.left), (80 * PACKET, 79 * PACKET));
        bucket.heard(start, start - TRIP, TRIP * 5 / 4);
        assert_eq!((bucket.capacity, bucket.left), (64 * PACKET, 63 * PACKET));
        // Only once: quinn keeps what it has until the window changes.
        bucket.heard(start, start - TRIP, TRIP * 2);
        assert_eq!(bucket.capacity, 64 * PACKET);
    }

    /// An acknowledgement wakes us when only a part is back.
    #[test]
    fn a_part_of_the_bucket_is_no_whole_one() {
        const PACKET: u64 = 1_200;
        let window = 4_000 * PACKET;
        let mut now = Instant::now();
        let mut bucket = Bucket::new(now, 1_200);
        bucket.round_trip = TRIP;
        for _ in 0..80 {
            bucket.spend(now, PACKET, window, false);
        }
        // Some more than 60 of 80 are back.
        now += Duration::from_micros(1_210);
        for count in 1..=60 {
            bucket.spend(now, PACKET, window, false);
            assert_eq!(bucket.left / PACKET, 60 - count);
            assert_eq!(bucket.is_empty, count == 60);
        }
    }

    #[test]
    fn what_waits_through_a_silence_is_in_flight_all_the_time() {
        let start = Instant::now();
        let mut usage = usage(start);
        usage.set(start, 90_000);
        usage.set(start + TRIP / 2, 30_000);
        // Nothing of what was before the silence is left, only what was in flight during it.
        usage.set(start + TRIP * 9, 0);
        assert_eq!(usage.most(), 30_000);
        usage.set(start + TRIP * 20, 0);
        assert_eq!(usage.most(), 0);
    }
}
