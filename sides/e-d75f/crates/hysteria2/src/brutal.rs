//! Sending at a rate the two sides agreed on, whatever the path loses.
//!
//! The public description says two things: the rate is fixed, and with losses the sender goes
//! somewhat faster so that the agreed rate still arrives. How much faster is measured here from
//! the last seconds of acknowledgements and losses, and bounded: past the bound the path is
//! full, and pushing harder only loses more.
//!
//! Until the server has answered there is no rate; an ordinary controller works then, and stays
//! if none is agreed.

use std::any::Any;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics};

/// With fewer bytes than this the share of losses is noise.
const ENOUGH: u64 = 64 * 1024;

/// The numbers of the controller. Chosen by our own measurements.
#[derive(Clone, Copy, Debug)]
pub struct Tuning {
    /// Losses are judged over `slots` slots of this length.
    pub slot: Duration,
    pub slots: u32,
    /// The share that must arrive for full compensation; it bounds how much more is sent.
    pub least_delivered: f64,
    /// The window holds this many round trips of data. One would be exact on a perfect path;
    /// late acknowledgements must not stop the sender, the pace holds the rate.
    pub round_trips: f64,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            slot: Duration::from_millis(500),
            slots: 6,
            least_delivered: 0.75,
            round_trips: 1.5,
        }
    }
}

/// The window never gets smaller than this many packets.
const LEAST_PACKETS: u64 = 10;

/// The rate, shared by the client (which learns it), the controller and the pacer. Bytes per
/// second; zero: none.
#[derive(Clone, Debug, Default)]
pub struct Rate {
    agreed: Arc<AtomicU64>,
    pace: Arc<AtomicU64>,
}

impl Rate {
    /// Sets what [`crate::auth::Accepted::send_rate`] returned.
    pub fn agree(&self, rate: Option<u64>) {
        let rate = rate.unwrap_or(0);
        self.agreed.store(rate, Ordering::Relaxed);
        self.pace.store(rate, Ordering::Relaxed);
    }

    /// How fast to put packets on the wire now, losses included; for the pacer of the QUIC
    /// machine.
    #[must_use]
    pub fn pace(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.pace)
    }
}

/// Builds [`Brutal`] over an ordinary controller.
pub struct BrutalConfig {
    pub rate: Rate,
    pub ordinary: Arc<dyn ControllerFactory + Send + Sync>,
    pub tuning: Tuning,
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal {
            rate: self.rate.clone(),
            tuning: self.tuning,
            ordinary: Arc::clone(&self.ordinary).build(now, current_mtu),
            mtu: u64::from(current_mtu),
            round_trip: None,
            slots: VecDeque::new(),
        })
    }
}

pub struct Brutal {
    rate: Rate,
    tuning: Tuning,
    ordinary: Box<dyn Controller>,
    mtu: u64,
    round_trip: Option<Duration>,
    slots: VecDeque<Slot>,
}

#[derive(Clone, Copy)]
struct Slot {
    start: Instant,
    delivered: u64,
    lost: u64,
}

impl Brutal {
    fn count(&mut self, now: Instant, delivered: u64, lost: u64) {
        if self
            .slots
            .back()
            .is_none_or(|slot| now.saturating_duration_since(slot.start) >= self.tuning.slot)
        {
            self.slots.push_back(Slot {
                start: now,
                delivered: 0,
                lost: 0,
            });
        }
        if let Some(slot) = self.slots.back_mut() {
            slot.delivered += delivered;
            slot.lost += lost;
        }
        let window = self.tuning.slot * self.tuning.slots;
        while self
            .slots
            .front()
            .is_some_and(|slot| now.saturating_duration_since(slot.start) >= window)
        {
            self.slots.pop_front();
        }
        let agreed = self.rate.agreed.load(Ordering::Relaxed);
        let pace = (agreed as f64 / self.delivered_share()) as u64;
        self.rate.pace.store(pace, Ordering::Relaxed);
    }

    fn delivered_share(&self) -> f64 {
        let (delivered, lost) = self.slots.iter().fold((0, 0), |(delivered, lost), slot| {
            (delivered + slot.delivered, lost + slot.lost)
        });
        let sent = delivered + lost;
        if sent < ENOUGH {
            return 1.0;
        }
        (delivered as f64 / sent as f64).max(self.tuning.least_delivered)
    }
}

impl Controller for Brutal {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.ordinary.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.round_trip = Some(rtt.get());
        self.count(now, bytes, 0);
        self.ordinary.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.ordinary
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.count(now, 0, lost_bytes);
        self.ordinary
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
        self.ordinary.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let agreed = self.rate.agreed.load(Ordering::Relaxed);
        let (Some(round_trip), 1..) = (self.round_trip, agreed) else {
            return self.ordinary.window();
        };
        let pace = agreed as f64 / self.delivered_share();
        let window = pace * round_trip.as_secs_f64() * self.tuning.round_trips;
        (window as u64).max(LEAST_PACKETS * self.mtu)
    }

    fn metrics(&self) -> ControllerMetrics {
        if self.rate.agreed.load(Ordering::Relaxed) == 0 {
            return self.ordinary.metrics();
        }
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            rate: self.rate.clone(),
            tuning: self.tuning,
            ordinary: self.ordinary.clone_box(),
            mtu: self.mtu,
            round_trip: self.round_trip,
            slots: self.slots.clone(),
        })
    }

    fn initial_window(&self) -> u64 {
        self.ordinary.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn_proto::congestion::NewRenoConfig;

    /// Round numbers for the arithmetic below.
    const TUNING: Tuning = Tuning {
        slot: Duration::from_secs(2),
        slots: 2,
        least_delivered: 0.5,
        round_trips: 2.0,
    };

    fn brutal(rate: &Rate, now: Instant) -> Brutal {
        Brutal {
            rate: rate.clone(),
            tuning: TUNING,
            ordinary: Arc::new(NewRenoConfig::default()).build(now, 1200),
            mtu: 1200,
            round_trip: Some(Duration::from_millis(100)),
            slots: VecDeque::new(),
        }
    }

    #[test]
    fn without_a_rate_the_ordinary_controller_decides() {
        let rate = Rate::default();
        let controller = brutal(&rate, Instant::now());
        assert_eq!(controller.window(), controller.ordinary.window());
        rate.agree(Some(1_000_000));
        assert_eq!(controller.window(), 200_000);
        rate.agree(None);
        assert_eq!(controller.window(), controller.ordinary.window());
    }

    #[test]
    fn losses_are_compensated_within_bounds_and_forgotten() {
        let start = Instant::now();
        let rate = Rate::default();
        rate.agree(Some(900_000));
        let mut controller = brutal(&rate, start);
        let pace = || rate.pace().load(Ordering::Relaxed);

        controller.count(start, 0, 10_000);
        assert_eq!(pace(), 900_000, "too little to judge");
        controller.count(start, 90_000, 0);
        assert_eq!(pace(), 1_000_000, "a tenth is lost");
        controller.count(start, 0, 900_000);
        assert_eq!(pace(), 1_800_000, "the bound");
        controller.count(start + TUNING.slot * TUNING.slots, 100_000, 0);
        assert_eq!(pace(), 900_000, "forgotten");
    }
}
