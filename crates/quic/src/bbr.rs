//! BBR: sending at the rate the path delivers, not until it loses.
//!
//! Follows the pseudocode of the IETF draft `draft-ietf-ccwg-bbr-04`, see `NOTICE` for its license.
//! The BBR of quinn-proto measures the rate between two neighbouring acknowledgements, never
//! forgets the largest one, and its pace is not applied, so it fills any queue and goes on.
//!
//! Where this differs from the draft, and why:
//! - Losses below [`TOLERATED`] change nothing. The draft gives way at 2 %, but radio loses more
//!   than that with an empty queue, and slowing down does not help there.
//! - A sender with little to send never drains the path to measure it: it has no queue of its
//!   own there, and a call must not stop for that every five seconds.
//! - quinn reports losses in sums, one for each acknowledgement, so they are judged that way.
//! - It does not probe more often to be fair to Reno on short paths.
//!
//! The pace goes out with the metrics of the controller, where [`crate::Quic`] takes it.

use std::any::Any;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics};

/// The share of losses in a round trip that is still taken for noise of the path.
const TOLERATED: f64 = 0.3;
/// A share of fewer lost packets is chance: with 10 % of losses a dozen packets in a row often
/// lose a third.
const ENOUGH_LOST: u64 = 8;
/// Losses are judged over a round trip, but over no fewer packets than this.
const ENOUGH_PACKETS: u64 = 32;
/// So many separate losses in a round trip end the start: a single run may be chance.
const LOSSES_TO_LEAVE_STARTUP: u32 = 6;
/// Packets sent before anything is known, as browsers do.
const INITIAL_PACKETS: u64 = 32;
/// The window never gets smaller: the other side acknowledges every second packet.
const LEAST_PACKETS: u64 = 4;
/// How much of its window a sender gives up at most for the losses of one round trip.
const BETA: f64 = 0.7;
/// The share of the known limit left to others while cruising.
const HEADROOM: f64 = 0.15;
/// The pace stays a little below the estimate, so that queues get shorter, not longer.
const PACE_MARGIN: f64 = 0.99;
/// The rate has to grow by this much in a round trip to count as growing.
const GROWTH: f64 = 1.25;
const ROUNDS_WITHOUT_GROWTH: u32 = 3;
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
const PROBE_RTT_INTERVAL: Duration = Duration::from_secs(5);
const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
/// Between two probes for more bandwidth; up to a second more, by chance.
const PROBE_INTERVAL: Duration = Duration::from_secs(2);
/// Acknowledgements that come in lumps are remembered for one to two times this many rounds.
const LUMP_ROUNDS: u64 = 5;
/// Smaller packets carry acknowledgements, which are not in flight, or next to nothing.
const SMALL: u64 = 100;

/// Room for so many [`Departure`]s is kept while nothing is on its way; a long upload takes thousands.
const FEW: usize = 64;

/// Builds the controller for every new path.
#[derive(Clone, Copy, Debug)]
pub struct BbrConfig {
    /// Any random number: connections that share a path must not probe it together.
    pub seed: u64,
}

impl ControllerFactory for BbrConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr::new(self.seed, now, current_mtu))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    /// Doubles the rate every round trip until it stops growing.
    Startup,
    /// Lets the queue of the start drain.
    Drain,
    /// Sends less than the path delivers.
    Down,
    /// Sends as much as the path delivers.
    Cruise,
    /// Fills the path before trying for more.
    Refill,
    /// Tries for more.
    Up,
    /// Sends little, to see the path without a queue.
    ProbeRtt,
}

impl State {
    const fn pacing_gain(self) -> f64 {
        match self {
            Self::Startup => 2.77,
            Self::Drain => 0.35,
            Self::Down => 0.9,
            Self::Up => 1.25,
            Self::Cruise | Self::Refill | Self::ProbeRtt => 1.0,
        }
    }

    const fn window_gain(self) -> f64 {
        match self {
            Self::Up => 2.25,
            Self::ProbeRtt => 0.5,
            _ => 2.0,
        }
    }

    const fn is_steady(self) -> bool {
        matches!(self, Self::Down | Self::Cruise | Self::Refill | Self::Up)
    }

    const fn is_accelerating(self) -> bool {
        matches!(self, Self::Startup | Self::Refill | Self::Up)
    }
}

/// What was known when packets left at `at`.
#[derive(Clone, Copy, Debug)]
struct Departure {
    at: Instant,
    /// Totals of the connection at that time.
    delivered: u64,
    lost: u64,
    /// When `delivered` last grew.
    delivered_at: Instant,
    /// When the packet left that made it grow.
    first_sent: Instant,
    /// With these packets.
    in_flight: u64,
    app_limited: bool,
}

/// What an acknowledgement says about the path.
#[derive(Clone, Copy, Debug)]
struct Sample {
    round_trip: Duration,
    departure: Departure,
    /// Bytes per second; zero: too short to tell.
    rate: f64,
    /// Bytes delivered while the packet was on its way.
    delivered: u64,
}

#[derive(Clone, Debug)]
struct Bbr {
    random: u64,
    mtu: u64,
    state: State,
    window: u64,
    /// The window before measuring the round-trip time.
    saved_window: u64,
    /// Bytes per second.
    pace: Option<f64>,

    departures: VecDeque<Departure>,
    delivered: u64,
    delivered_at: Instant,
    first_sent: Instant,
    lost: u64,
    in_flight: u64,
    /// Until so much is delivered, samples show what there was to send, not the path.
    app_limited_until: Option<u64>,
    smoothed_rtt: Duration,

    /// The acknowledgement being read: its newest packet, its bytes.
    newest: Option<(Instant, Departure)>,
    acked: u64,
    /// What was in flight before it.
    was_in_flight: u64,

    round_end: u64,
    round_start: bool,
    rounds: u64,

    /// The largest rate in this cycle of probing and in the one before.
    max_rate: [f64; 2],
    /// The limits after losses while not probing; infinite: none.
    short_rate: f64,
    short_in_flight: f64,
    /// The limit found by probing; infinite: none.
    long_in_flight: f64,

    /// The best of the last round trip.
    latest_rate: f64,
    latest_delivered: u64,
    loss_round_end: u64,
    round_lost: u64,
    round_losses: u32,

    full_rate: f64,
    rounds_without_growth: u32,
    is_full_now: bool,
    /// The path was full once: the start is over.
    is_full: bool,

    min_rtt: Option<Duration>,
    min_rtt_at: Instant,
    /// The least of a shorter time, which decides when to measure again.
    recent_rtt: Option<Duration>,
    recent_rtt_at: Instant,
    /// When enough was measured, once little is in flight.
    probe_rtt_until: Option<Instant>,
    probe_rtt_round_done: bool,
    after_idle: bool,

    cycle_at: Instant,
    cycle_wait: Duration,
    /// Samples of the last probe still come in; the next round starts a new cycle.
    is_probe_ending: bool,
    /// Losses may still lower the long limit, once in a probe.
    is_probe_judged: bool,
    up_rounds: u32,

    lump_from: Instant,
    lump: u64,
    /// The most bytes acknowledged ahead of the rate, now and in the rounds before.
    lumps: [u64; 2],
    lumps_from: u64,
}

impl Bbr {
    fn new(seed: u64, now: Instant, mtu: u16) -> Self {
        let mtu = u64::from(mtu);
        Self {
            // The generator below must not start at zero.
            random: seed | 1,
            mtu,
            state: State::Startup,
            window: INITIAL_PACKETS * mtu,
            saved_window: 0,
            pace: None,
            departures: VecDeque::new(),
            delivered: 0,
            delivered_at: now,
            first_sent: now,
            lost: 0,
            in_flight: 0,
            app_limited_until: None,
            smoothed_rtt: Duration::ZERO,
            newest: None,
            acked: 0,
            was_in_flight: 0,
            round_end: 0,
            round_start: false,
            rounds: 0,
            max_rate: [0.0; 2],
            short_rate: f64::INFINITY,
            short_in_flight: f64::INFINITY,
            long_in_flight: f64::INFINITY,
            latest_rate: 0.0,
            latest_delivered: 0,
            loss_round_end: 0,
            round_lost: 0,
            round_losses: 0,
            full_rate: 0.0,
            rounds_without_growth: 0,
            is_full_now: false,
            is_full: false,
            min_rtt: None,
            min_rtt_at: now,
            recent_rtt: None,
            recent_rtt_at: now,
            probe_rtt_until: None,
            probe_rtt_round_done: false,
            after_idle: false,
            cycle_at: now,
            cycle_wait: PROBE_INTERVAL,
            is_probe_ending: false,
            is_probe_judged: true,
            up_rounds: 0,
            lump_from: now,
            lump: 0,
            lumps: [0; 2],
            lumps_from: 0,
        }
    }

    fn least_window(&self) -> u64 {
        LEAST_PACKETS * self.mtu
    }

    fn initial_window(&self) -> u64 {
        INITIAL_PACKETS * self.mtu
    }

    fn max_rate(&self) -> f64 {
        self.max_rate[0].max(self.max_rate[1])
    }

    fn rate(&self) -> f64 {
        self.max_rate().min(self.short_rate)
    }

    /// The data in flight that keeps a path of this rate busy, `gain` times.
    fn volume(&self, rate: f64, gain: f64) -> u64 {
        match self.min_rtt {
            Some(rtt) if rate > 0.0 => (rate * rtt.as_secs_f64() * gain) as u64,
            _ => self.initial_window(),
        }
        .max(self.least_window())
    }

    /// The long limit less what is left to others.
    fn limit_with_headroom(&self) -> f64 {
        if self.long_in_flight.is_infinite() {
            return f64::INFINITY;
        }
        let room = (self.long_in_flight * HEADROOM).max(self.mtu as f64);
        (self.long_in_flight - room).max(self.least_window() as f64)
    }

    /// The packets that left at `at`, unless that was long ago.
    fn departure(&self, at: Instant) -> Option<Departure> {
        let after = self.departures.partition_point(|sent| sent.at <= at);
        self.departures.get(after.checked_sub(1)?).copied()
    }

    /// Whether more was lost since `departure` than the path loses by itself.
    fn is_too_much(&self, departure: &Departure) -> bool {
        let lost = self.lost - departure.lost;
        lost >= ENOUGH_LOST * self.mtu && lost as f64 > departure.in_flight as f64 * TOLERATED
    }

    fn start_round(&mut self) {
        self.round_end = self.delivered;
    }

    fn reset_growth(&mut self, rate: f64) {
        self.full_rate = rate;
        self.rounds_without_growth = 0;
        self.is_full_now = false;
    }

    fn reset_short_limits(&mut self) {
        self.short_rate = f64::INFINITY;
        self.short_in_flight = f64::INFINITY;
    }

    /// Between zero and one (xorshift64).
    fn chance(&mut self) -> f64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        (self.random >> 32) as f64 / f64::from(u32::MAX)
    }

    fn sample(&mut self, now: Instant) -> Option<Sample> {
        let (sent, departure) = self.newest.take()?;
        let sent_in = departure.at.saturating_duration_since(departure.first_sent);
        let acked_in = now.saturating_duration_since(departure.delivered_at);
        // The slower of the two: acknowledgements arrive in lumps, and so do packets.
        let interval = sent_in.max(acked_in);
        let delivered = self.delivered - departure.delivered;
        let is_long_enough =
            !interval.is_zero() && self.min_rtt.is_none_or(|least| interval >= least);
        Some(Sample {
            round_trip: now.saturating_duration_since(sent),
            departure,
            rate: if is_long_enough {
                delivered as f64 / interval.as_secs_f64()
            } else {
                0.0
            },
            delivered,
        })
    }

    fn update_model(&mut self, now: Instant, sample: &Sample) {
        let departure = &sample.departure;
        self.latest_rate = self.latest_rate.max(sample.rate);
        self.latest_delivered = self.latest_delivered.max(sample.delivered);

        self.round_start = departure.delivered >= self.round_end;
        if self.round_start {
            self.start_round();
            self.rounds += 1;
        }
        if sample.rate > 0.0 && (sample.rate >= self.max_rate() || !departure.app_limited) {
            self.max_rate[0] = self.max_rate[0].max(sample.rate);
        }

        let judged = self.round_lost + self.delivered - self.loss_round_end;
        let is_loss_round_over = departure.delivered >= self.loss_round_end
            && (self.round_lost == 0 || judged >= ENOUGH_PACKETS * self.mtu);
        if is_loss_round_over {
            self.judge_losses();
        }
        self.measure_lumps(now);
        self.check_growth(sample);
        if self.state == State::Startup && self.is_full {
            self.state = State::Drain;
        }
        if self.state == State::Drain && self.in_flight <= self.volume(self.rate(), 1.0) {
            self.go_down(now);
        }
        if self.is_full {
            self.advance_cycle(now, sample);
        }
        self.measure_rtt(now, sample);
        if is_loss_round_over {
            self.latest_rate = sample.rate;
            self.latest_delivered = sample.delivered;
        }
    }

    /// Once in a round trip.
    fn judge_losses(&mut self) {
        let delivered = self.delivered - self.loss_round_end;
        let is_lossy = self.round_lost >= ENOUGH_LOST * self.mtu
            && self.round_lost as f64 > (self.round_lost + delivered) as f64 * TOLERATED;
        if is_lossy && self.state == State::Startup {
            if self.round_losses >= LOSSES_TO_LEAVE_STARTUP {
                self.is_full = true;
                self.long_in_flight =
                    self.volume(self.rate(), 1.0).max(self.latest_delivered) as f64;
            }
        } else if is_lossy && !self.state.is_accelerating() {
            if self.short_rate.is_infinite() {
                self.short_rate = self.max_rate();
            }
            if self.short_in_flight.is_infinite() {
                self.short_in_flight = self.window as f64;
            }
            self.short_rate = self.latest_rate.max(self.short_rate * BETA);
            self.short_in_flight = (self.latest_delivered as f64).max(self.short_in_flight * BETA);
        }
        self.round_lost = 0;
        self.round_losses = 0;
        self.loss_round_end = self.delivered;
    }

    /// Radio and Wi-Fi hold acknowledgements back and give them out together; the window has to
    /// last until then.
    fn measure_lumps(&mut self, now: Instant) {
        let passed = now.saturating_duration_since(self.lump_from).as_secs_f64();
        let mut expected = (self.rate() * passed) as u64;
        if self.lump <= expected {
            self.lump = 0;
            self.lump_from = now;
            expected = 0;
        }
        self.lump += self.acked;
        let ahead = self.lump.saturating_sub(expected).min(self.window);
        if self.rounds >= self.lumps_from + LUMP_ROUNDS {
            self.lumps = [0, self.lumps[0]];
            self.lumps_from = self.rounds;
        }
        self.lumps[0] = self.lumps[0].max(ahead);
    }

    fn check_growth(&mut self, sample: &Sample) {
        if self.is_full_now
            || !self.round_start
            || sample.departure.app_limited
            || sample.rate == 0.0
        {
            return;
        }
        if sample.rate >= self.full_rate * GROWTH {
            self.reset_growth(sample.rate);
            return;
        }
        self.rounds_without_growth += 1;
        if self.rounds_without_growth >= ROUNDS_WITHOUT_GROWTH {
            self.is_full_now = true;
            self.is_full = true;
        }
    }

    fn advance_cycle(&mut self, now: Instant, sample: &Sample) {
        if self.is_probe_ending && self.round_start {
            self.is_probe_ending = false;
            self.is_probe_judged = true;
            if self.state.is_steady() && !sample.departure.app_limited {
                self.max_rate = [0.0, self.max_rate[0]];
            }
        }
        // The window held the sender back, not the path.
        let is_window_full = self.was_in_flight + 2 * self.mtu >= self.window;
        // The limit is not a whole number of bytes, the window is.
        let is_at_limit = is_window_full && (self.window + self.mtu) as f64 >= self.long_in_flight;
        if self.long_in_flight.is_finite() && !self.is_too_much(&sample.departure) {
            self.long_in_flight = self.long_in_flight.max(sample.departure.in_flight as f64);
            if self.state == State::Up && is_at_limit {
                // One packet more in the first round, then two, four and so on.
                let growth = (self.mtu << self.up_rounds.min(30)) as f64;
                let share = self.acked as f64 / self.window as f64;
                self.long_in_flight += (growth * share).min(self.acked as f64);
            }
        }
        match self.state {
            State::Down | State::Cruise
                if now.saturating_duration_since(self.cycle_at) > self.cycle_wait =>
            {
                self.reset_short_limits();
                self.start_round();
                self.state = State::Refill;
            }
            State::Down => {
                let is_drained = self.in_flight <= self.volume(self.max_rate(), 1.0);
                if is_drained && self.in_flight as f64 <= self.limit_with_headroom() {
                    self.state = State::Cruise;
                }
            }
            State::Refill if self.round_start => {
                self.is_probe_judged = false;
                self.up_rounds = 0;
                self.start_round();
                self.reset_growth(sample.rate);
                self.state = State::Up;
            }
            State::Up => {
                if self.round_start {
                    self.up_rounds += 1;
                }
                if is_at_limit {
                    self.reset_growth(sample.rate);
                } else if self.is_full_now {
                    self.go_down(now);
                }
            }
            _ => {}
        }
    }

    fn go_down(&mut self, now: Instant) {
        self.latest_rate = 0.0;
        self.latest_delivered = 0;
        self.round_lost = 0;
        self.round_losses = 0;
        self.loss_round_end = self.delivered;
        self.cycle_at = now;
        self.cycle_wait = PROBE_INTERVAL + Duration::from_secs(1).mul_f64(self.chance());
        self.is_probe_ending = true;
        self.start_round();
        self.state = State::Down;
    }

    fn measure_rtt(&mut self, now: Instant, sample: &Sample) {
        let rtt = sample.round_trip;
        let is_old = now.saturating_duration_since(self.recent_rtt_at) > PROBE_RTT_INTERVAL;
        if is_old || self.recent_rtt.is_none_or(|recent| rtt < recent) {
            self.recent_rtt = Some(rtt);
            self.recent_rtt_at = now;
        }
        let is_min_old = now.saturating_duration_since(self.min_rtt_at) > MIN_RTT_WINDOW;
        if is_min_old || self.min_rtt.is_none() || self.recent_rtt < self.min_rtt {
            self.min_rtt = self.recent_rtt;
            self.min_rtt_at = self.recent_rtt_at;
        }

        if self.state == State::ProbeRtt {
            self.advance_probe_rtt(now);
        } else if is_old
            && !self.after_idle
            && !sample.departure.app_limited
            && self.app_limited_until.is_none()
        {
            self.saved_window = self.window;
            self.probe_rtt_until = None;
            self.is_probe_ending = true;
            self.start_round();
            self.state = State::ProbeRtt;
        }
        self.after_idle = false;
    }

    fn advance_probe_rtt(&mut self, now: Instant) {
        // The rates measured meanwhile are low on purpose.
        self.app_limited_until = Some(self.delivered + self.in_flight);
        let Some(until) = self.probe_rtt_until else {
            if self.in_flight <= self.volume(self.rate(), State::ProbeRtt.window_gain()) {
                self.probe_rtt_until = Some(now + PROBE_RTT_DURATION);
                self.probe_rtt_round_done = false;
                self.start_round();
            }
            return;
        };
        self.probe_rtt_round_done |= self.round_start;
        if self.probe_rtt_round_done && now > until {
            self.leave_probe_rtt(now);
        }
    }

    fn leave_probe_rtt(&mut self, now: Instant) {
        self.recent_rtt_at = now;
        self.window = self.window.max(self.saved_window);
        self.reset_short_limits();
        if self.is_full {
            self.go_down(now);
            self.state = State::Cruise;
        } else {
            self.state = State::Startup;
        }
    }

    fn set_pace(&mut self, gain: f64) {
        let rate = self.rate() * gain * PACE_MARGIN;
        let rtt = self
            .smoothed_rtt
            .max(Duration::from_millis(1))
            .as_secs_f64();
        let pace = match self.pace {
            // quinn's estimate is still a guess here, the first round trip is measured.
            None => {
                let rtt = self
                    .min_rtt
                    .map_or(rtt, |least| least.as_secs_f64().max(0.001));
                State::Startup.pacing_gain() * self.initial_window() as f64 / rtt
            }
            Some(_) if self.is_full => rate,
            // Before the path was full a slow round only means that there was little to send.
            Some(pace) => pace.max(rate),
        };
        self.pace = Some(pace.max(self.least_window() as f64 / rtt));
    }

    fn set_window(&mut self) {
        let mut most = self.volume(self.rate(), self.state.window_gain());
        most += self.lumps[0].max(self.lumps[1]);
        if self.state == State::Up {
            most += 2 * self.mtu;
        }
        if self.is_full {
            self.window = most.min(self.window + self.acked);
        } else if self.window < most || self.delivered < self.initial_window() {
            self.window += self.acked;
        }
        if self.state == State::ProbeRtt {
            let least = self.volume(self.rate(), State::ProbeRtt.window_gain());
            self.window = self.window.min(least);
        }
        let limit = match self.state {
            State::Startup | State::Drain => f64::INFINITY,
            State::Down | State::Refill | State::Up => self.long_in_flight,
            State::Cruise | State::ProbeRtt => self.limit_with_headroom(),
        };
        // The cast keeps infinity at the largest number.
        let limit = limit.min(self.short_in_flight) as u64;
        self.window = self.window.min(limit).max(self.least_window());
    }
}

impl Controller for Bbr {
    fn on_sent(&mut self, now: Instant, bytes: u64, _last_packet_number: u64) {
        if bytes < SMALL {
            return;
        }
        if self.in_flight == 0 {
            self.first_sent = now;
            self.delivered_at = now;
            if self.app_limited_until.is_some() {
                self.after_idle = true;
                self.lump_from = now;
                self.lump = 0;
                if self.state.is_steady() {
                    self.set_pace(1.0);
                } else if self.state == State::ProbeRtt
                    && self.probe_rtt_until.is_some_and(|until| now > until)
                {
                    self.leave_probe_rtt(now);
                    self.set_pace(1.0);
                }
            }
        }
        self.in_flight += bytes;
        let departure = Departure {
            at: now,
            delivered: self.delivered,
            lost: self.lost,
            delivered_at: self.delivered_at,
            first_sent: self.first_sent,
            in_flight: self.in_flight,
            app_limited: self.app_limited_until.is_some(),
        };
        match self.departures.back_mut() {
            Some(last) if last.at >= now => last.in_flight = self.in_flight,
            _ => self.departures.push_back(departure),
        }
    }

    fn on_ack(
        &mut self,
        _now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        if self.acked == 0 {
            self.was_in_flight = self.in_flight;
            if app_limited {
                self.app_limited_until = Some(self.delivered + self.in_flight);
            }
        }
        self.delivered += bytes;
        self.acked += bytes;
        self.smoothed_rtt = rtt.get();
        // Of packets that overtook each other only the newest says something new.
        if let Some(departure) = self.departure(sent)
            && departure.at >= self.first_sent
        {
            self.first_sent = departure.at;
            self.newest = Some((sent, departure));
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        self.in_flight = in_flight;
        if self.acked == 0 {
            return;
        }
        self.delivered_at = now;
        if self
            .app_limited_until
            .is_some_and(|until| self.delivered > until)
        {
            self.app_limited_until = None;
        }
        self.round_start = false;
        if let Some(sample) = self.sample(now) {
            self.update_model(now, &sample);
        }
        self.set_pace(self.state.pacing_gain());
        self.set_window();
        self.acked = 0;

        // A loss is noticed a round trip or so after newer packets have arrived.
        let kept = 4 * self.smoothed_rtt + Duration::from_millis(100);
        while self
            .departures
            .front()
            .is_some_and(|sent| self.first_sent.saturating_duration_since(sent.at) > kept)
        {
            self.departures.pop_front();
        }
        if in_flight == 0 {
            // Nothing of it can arrive or get lost any more. The last one stays: small packets that
            // follow in the silence are measured by it.
            let before_last = self.departures.len().saturating_sub(1);
            self.departures.drain(..before_last);
            self.departures.shrink_to(FEW);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        // Zero stands for a mark of a router; our sockets do not ask for them.
        if lost_bytes == 0 {
            return;
        }
        self.lost += lost_bytes;
        self.in_flight = self.in_flight.saturating_sub(lost_bytes);
        if self.round_lost == 0 {
            self.loss_round_end = self.delivered;
        }
        self.round_lost += lost_bytes;
        self.round_losses += 1;
        if is_persistent_congestion {
            self.window = self.least_window();
        }

        let Some(departure) = self.departure(sent) else {
            return;
        };
        if self.is_probe_judged || !self.is_too_much(&departure) {
            return;
        }
        self.is_probe_judged = true;
        if !departure.app_limited {
            // What was in flight when the losses crossed the line.
            let lost = self.lost - departure.lost;
            let before = departure.in_flight.saturating_sub(lost_bytes) as f64;
            let earlier = lost.saturating_sub(lost_bytes) as f64;
            let more = (TOLERATED * before - earlier) / (1.0 - TOLERATED);
            let target = self.volume(self.rate(), 1.0).min(self.window);
            self.long_in_flight = (before + more.max(0.0)).max(target as f64 * BETA);
        }
        if self.state == State::Up {
            self.go_down(now);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
        self.window = self.window.max(self.least_window());
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window;
        metrics.pacing_rate = self.pace.map(|pace| (pace * 8.0) as u64);
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        Self::initial_window(self)
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_upload_leaves_no_large_queue() {
        const PACKETS: u32 = 3_000;
        let start = Instant::now();
        let at = |number: u32| start + Duration::from_micros(10) * number;
        let built = Arc::new(BbrConfig { seed: 1 }).build(start, 1_200);
        let mut bbr = built.into_any().downcast::<Bbr>().unwrap();
        for number in 1..=PACKETS {
            bbr.on_sent(at(number), 1_200, number.into());
        }
        // Something is still on its way: all of it is needed.
        bbr.acked = 1_200;
        bbr.on_end_acks(at(PACKETS + 1), 1_200, false, None);
        assert_eq!(bbr.departures.len(), PACKETS as usize);

        bbr.acked = 1_200;
        bbr.on_end_acks(at(PACKETS + 2), 0, false, None);
        assert!(bbr.departures.capacity() <= 2 * FEW);
        let last = bbr.departure(at(PACKETS + 3)).unwrap();
        assert_eq!(last.at, at(PACKETS));
    }
}
