//! What a pause of the network leaves behind, and how a connection gets over it.
//!
//! While nothing comes through, probes go on filling what counts as in flight. The first word of
//! the server afterwards then finds the congestion window full, and quinn-proto holds back even
//! the acknowledgement of it as long as there is data to send (RFC 9002, section 7, exempts
//! acknowledgements). That word may also acknowledge a packet from before the pause: the whole
//! pause counts as a round trip, and the next probe leaves so late that the server has given up.
//!
//! So after a silence the machine starts the path afresh, and [`Recovering`] lets a few packets
//! leave above the window. An answer to one of them tells what was lost and how long a round trip
//! really is.
//!
//! The probes themselves come ever more rarely, each after twice the time of the last. Some servers
//! give a client up after ten seconds of silence, and that may be over before the first probe that
//! would reach them. So one more packet leaves shortly before (RFC 9000, section 10.1.2). More of them,
//! every two seconds, brought nothing sooner: the server waits for a probe of its own. A
//! connection lives for twice the server's idle timeout for the same reason, see `with_time_for_a_probe` in
//! `tls.rs`.
//!
//! The limit: a silence counts from ten usual round trips on. Where a full queue has stretched them
//! to a second, a pause of less than ten seconds is not noticed and all goes as without this. That
//! is on purpose: to miss a short pause costs less than to start a living, slow connection afresh.

use std::any::Any;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::{Connection, RttEstimator};

/// A server that acknowledged nothing for this long, although there was something, was away. A
/// probe leaves after three round trips at first (RFC 9002, section 6.2) and the next after twice
/// that: on a slow path both must have had the time for an answer.
const SILENCE: Duration = Duration::from_secs(1);
const SILENCE_RTTS: u32 = 10;
/// What may leave above the window then, once for a silence: four packets of the largest size.
const ROOM: u64 = 4 * 1500;
/// A server that owes an acknowledgement is reminded once, so many milliseconds after its last word.
/// The shortest idle timeout servers are known to have is 10 s, and a full queue may take one of them.
/// By chance, so that connections that broke off together do not come back together.
const REMIND: (u64, u64) = (7500, 8500);
/// But not before it had this time for the acknowledgement.
const REMIND_LEAST: Duration = Duration::from_secs(2);
/// What may leave above the window for it: two packets, as for a probe (RFC 9002, section 6.2.4).
const REMINDER: u64 = 2 * 1500;
/// A round trip nobody has measured yet (RFC 9002, section 6.2.2).
const UNKNOWN: Duration = Duration::from_millis(333);
/// Smaller packets are acknowledgements and do not count as in flight.
const SMALL: u64 = 100;

/// Seen by the machine and by its controller.
#[derive(Clone, Copy, Debug)]
struct Flight {
    bytes: u64,
    /// When the first packet left that nothing has been acknowledged after. `None`: there is
    /// nothing to acknowledge.
    unanswered_since: Option<Instant>,
    /// The usual round trip, measured here: quinn's own may still be the one assumed at the start.
    /// It grows at once and shrinks slowly.
    round_trip: Duration,
    /// So much may still leave although the window is full.
    room: u64,
    /// So much has.
    #[cfg(test)]
    above: u64,
}

impl Default for Flight {
    fn default() -> Self {
        Self {
            bytes: 0,
            unanswered_since: None,
            round_trip: UNKNOWN,
            room: 0,
            #[cfg(test)]
            above: 0,
        }
    }
}

type Shared = Arc<Mutex<Flight>>;

fn with<T>(shared: &Shared, act: impl FnOnce(&mut Flight) -> T) -> T {
    act(&mut shared.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Adds the way out of a full window to any congestion control.
pub struct Recovering(pub Arc<dyn ControllerFactory + Send + Sync>);

impl ControllerFactory for Recovering {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Guarded {
            inner: self.0.clone().build(now, current_mtu),
            flight: Shared::default(),
            trace: std::env::var_os("CC_TRACE").map(|_| Trace::new(now)),
        })
    }
}

struct Guarded {
    inner: Box<dyn Controller>,
    flight: Shared,
    trace: Option<Trace>,
}

/// For the lab: one line in 200 ms while acknowledgements come, and one for every loss that makes the
/// window smaller.
#[derive(Clone)]
struct Trace {
    began: Instant,
    last: Option<Instant>,
    acked: u64,
    lost: u64,
    losses: u64,
    round_trip: Duration,
    usual: Duration,
    least: Duration,
}

impl Trace {
    fn new(now: Instant) -> Self {
        Self {
            began: now,
            last: None,
            acked: 0,
            lost: 0,
            losses: 0,
            round_trip: Duration::ZERO,
            usual: Duration::ZERO,
            least: Duration::ZERO,
        }
    }

    #[allow(clippy::print_stderr)]
    fn print(&mut self, now: Instant, why: &str, inner: &dyn Controller, flight: &Shared) {
        self.last = Some(now);
        let metrics = inner.metrics();
        eprintln!(
            "CC {:p} at_ms={} {why} window={} in_flight={} ssthresh={:?} rtt={:?} srtt={:?} min_rtt={:?} \
             acked={} lost={} losses={}",
            Arc::as_ptr(flight),
            now.saturating_duration_since(self.began).as_millis(),
            inner.window(),
            with(flight, |flight| flight.bytes),
            metrics.ssthresh,
            self.round_trip,
            self.usual,
            self.least,
            self.acked,
            self.lost,
            self.losses,
        );
    }
}

impl Controller for Guarded {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        if bytes >= SMALL {
            let window = self.inner.window();
            with(&self.flight, |flight| {
                flight.bytes += bytes;
                if flight.bytes >= window && flight.room > 0 {
                    flight.room = flight.room.saturating_sub(bytes);
                    #[cfg(test)]
                    {
                        flight.above += bytes;
                    }
                }
                flight.unanswered_since.get_or_insert(now);
            });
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
        let measured = now.saturating_duration_since(sent);
        with(&self.flight, |flight| {
            flight.round_trip = measured.max((flight.round_trip * 7 + measured) / 8);
        });
        if let Some(trace) = &mut self.trace {
            trace.acked += bytes;
            trace.round_trip = measured;
            trace.usual = rtt.get();
            trace.least = rtt.min();
        }
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        with(&self.flight, |flight| {
            flight.bytes = in_flight;
            // If more is unanswered, the next probe says so. What is in flight does not: it may be
            // a lost probe of the packet size, which quinn does not report.
            flight.unanswered_since = None;
        });
        if let Some(trace) = &mut self.trace
            && trace
                .last
                .is_none_or(|last| now >= last + Duration::from_millis(200))
        {
            let why = if app_limited { "ack,limited" } else { "ack" };
            trace.print(now, why, &*self.inner, &self.flight);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        let before = self.inner.window();
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        let window = self.inner.window();
        with(&self.flight, |flight| {
            flight.bytes = flight.bytes.saturating_sub(lost_bytes);
            // What was lost no longer stands in the way.
            if flight.bytes < window {
                flight.room = 0;
            }
        });
        if let Some(trace) = &mut self.trace {
            trace.lost += lost_bytes;
            trace.losses += 1;
            if window < before {
                let why = if is_persistent_congestion {
                    "persistent"
                } else {
                    "loss"
                };
                trace.print(now, why, &*self.inner, &self.flight);
            }
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let least = with(&self.flight, |flight| match flight.room {
            0 => 0,
            room => flight.bytes + room,
        });
        self.inner.window().max(least)
    }

    fn metrics(&self) -> ControllerMetrics {
        self.inner.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            inner: self.inner.clone_box(),
            flight: self.flight.clone(),
            trace: self.trace.clone(),
        })
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// The machine's side.
pub(crate) struct Recovery {
    /// `None`: the connection has another controller, and only its path is started afresh.
    flight: Option<Shared>,
    /// When the path was started afresh and the round trip assumed then, until one is measured.
    afresh: Option<(Instant, Duration)>,
    /// The usual round trip before the last silence.
    usual: Duration,
    /// Since the server was heard.
    is_reminded: bool,
    /// One of [`REMIND`].
    remind_after: Duration,
    /// To see what the reminders are worth.
    #[cfg(test)]
    pub(crate) never_reminds: bool,
    #[cfg(test)]
    pub(crate) reminders: u64,
    /// How often the path was started afresh, and forgotten again because of an old packet.
    #[cfg(test)]
    pub(crate) resets: (u64, u64),
}

impl Recovery {
    pub(crate) fn new(connection: &Connection, chance: u64) -> Self {
        Self {
            flight: flight_of(connection),
            afresh: None,
            usual: UNKNOWN,
            is_reminded: false,
            remind_after: Duration::from_millis(REMIND.0 + chance % (REMIND.1 - REMIND.0)),
            #[cfg(test)]
            never_reminds: false,
            #[cfg(test)]
            reminders: 0,
            #[cfg(test)]
            resets: (0, 0),
        }
    }

    /// When to call [`Recovery::remind`] and send a ping, unless the server, `heard_at` last, is
    /// heard before.
    pub(crate) fn remind_at(&self, heard_at: Option<Instant>) -> Option<Instant> {
        #[cfg(test)]
        if self.never_reminds {
            return None;
        }
        let flight = with(self.flight.as_ref()?, |flight| *flight);
        let least = flight.unanswered_since? + REMIND_LEAST;
        let at = heard_at? + self.remind_after;
        (!self.is_reminded).then(|| at.max(least))
    }

    /// Lets a reminder leave whatever is in flight.
    pub(crate) fn remind(&mut self) {
        self.is_reminded = true;
        #[cfg(test)]
        {
            self.reminders += 1;
        }
        if let Some(flight) = &self.flight {
            with(flight, |flight| flight.room = flight.room.max(REMINDER));
        }
    }

    /// Whether the server has been silent for long, although it had something to acknowledge. To
    /// be asked before a packet is handled.
    pub(crate) fn was_silent(&mut self, now: Instant) -> bool {
        let Some(flight) = &self.flight else {
            return false;
        };
        let flight = with(flight, |flight| *flight);
        let limit = SILENCE.max(flight.round_trip * SILENCE_RTTS);
        self.usual = flight.round_trip;
        flight
            .unanswered_since
            .is_some_and(|since| now.saturating_duration_since(since) >= limit)
    }

    /// After a packet of the server.
    pub(crate) fn heard(&mut self, now: Instant, was_silent: bool, connection: &mut Connection) {
        self.is_reminded = false;
        if was_silent {
            self.start_afresh(now, connection);
            self.keep_usual();
            return;
        }
        let rtt = connection.rtt();
        let Some((at, _)) = self.afresh.filter(|(_, assumed)| *assumed != rtt) else {
            return;
        };
        self.afresh = None;
        // Only a packet from before can have taken longer. If the next one has, too, that is how
        // long the path is now: once is enough.
        if rtt > now.saturating_duration_since(at) {
            self.forget_path(now, connection);
            self.keep_usual();
            #[cfg(test)]
            {
                self.resets.1 += 1;
            }
        }
    }

    /// The silence is no round trip: what the last packet of the server said about it does not
    /// count. If the path has really become that slow, the next one says so again.
    fn keep_usual(&self) {
        if let Some(flight) = &self.flight {
            with(flight, |flight| flight.round_trip = self.usual);
        }
    }

    /// Forgets what is known about the path, and lets a few packets leave whatever is in flight.
    pub(crate) fn start_afresh(&mut self, now: Instant, connection: &mut Connection) {
        self.forget_path(now, connection);
        self.afresh = Some((now, connection.rtt()));
        #[cfg(test)]
        {
            self.resets.0 += 1;
        }
        if let Some(flight) = &self.flight {
            with(flight, |flight| {
                flight.room = ROOM;
                // This silence is over, even if what was heard acknowledges nothing.
                flight.unanswered_since = flight.unanswered_since.map(|_| now);
            });
        }
    }

    /// Round trip, window and the size of packets are learned anew. Neither the address nor the
    /// connection IDs change, and the path is not validated again: for the server it is the same.
    fn forget_path(&mut self, now: Instant, connection: &mut Connection) {
        let old = self.flight.as_ref();
        let old = old.map_or_else(Flight::default, |flight| with(flight, |flight| *flight));
        connection.path_changed(now);
        self.flight = flight_of(connection);
        if let Some(flight) = &self.flight {
            with(flight, |flight| *flight = old);
        }
    }

    #[cfg(test)]
    pub(crate) fn round_trip(&self) -> Duration {
        let flight = self.flight.as_ref();
        flight.map_or(UNKNOWN, |flight| with(flight, |flight| flight.round_trip))
    }

    #[cfg(test)]
    pub(crate) fn above(&self) -> u64 {
        let flight = self.flight.as_ref();
        flight.map_or(0, |flight| with(flight, |flight| flight.above))
    }
}

fn flight_of(connection: &Connection) -> Option<Shared> {
    let controller = connection.congestion_state().clone_box().into_any();
    let guarded = controller.downcast::<Guarded>().ok()?;
    Some(guarded.flight)
}
