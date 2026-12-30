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
//! would reach them. So one more packet leaves shortly before (RFC 9000, section 10.1.2). A
//! connection lives for twice the server's idle timeout for the same reason, see `with_time_for_a_probe` in
//! `tls.rs`.
//!
//! That one packet may be lost with the network, too, and then the server gives the connection up with all
//! that is on it. Whoever sets `Config::insists` has more of them leave wherever nothing else would for more than
//! two seconds, as long as something waits for its acknowledgement and the server's idle timeout is not over by
//! what we have heard. RFC 9002, section 6.2.1, wants the time between probes to double, so as not to press on a
//! network that is overfull. We leave that on purpose: a packet in a second or two presses on nobody, and there are
//! 20 of them at most in one silence.
//!
//! quinn counts the time to its next probe from the last packet that wants an answer, so each of ours puts that
//! probe off. We remember when it was due and have it leave then, see [`Step::Probe`]: whatever left without ours
//! still leaves, at the same moment.
//!
//! The limit: a silence counts from ten usual round trips on. Where a full queue has stretched them
//! to a second, a pause of less than ten seconds is not noticed and all goes as without this. That
//! is on purpose: to miss a short pause costs less than to start a living, slow connection afresh.

use std::any::Any;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::{Connection, RttEstimator};
use zray_machine::Env;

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
/// With `Config::insists` nothing longer than this passes without a packet.
const INSIST: Duration = Duration::from_secs(2);
/// A longer time is divided into parts, about equal: by chance up to so many hundredths shorter or longer, or the
/// packets would have a beat.
const UNEVEN: u32 = 15;
/// Two reminders are at least so far apart, unless the second is the one that everybody sends.
const APART: Duration = Duration::from_millis(1300);
/// So shortly before a packet that leaves anyway another one is worth nothing.
const SOON: Duration = Duration::from_millis(300);
/// So often in one silence at most: enough for 30 s, the longest a connection lives without a word.
const INSISTS: u32 = 20;
const INSIST_FOR: Duration = Duration::from_secs(30);
/// How far the window opens for it, until one packet has left. Much more than a packet: quinn also counts
/// small ones and those that try a larger size, and we do not see all of them.
const INSISTENCE: u64 = 64 * 1024;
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
    /// The last packet that counts, until it or a later one is acknowledged, and when it left.
    last: Option<(u64, Instant)>,
    /// When the last packet that counts left and when the last of any size did, acknowledged or not.
    left: [Option<Instant>; 2],
    /// The usual round trip, measured here: quinn's own may still be the one assumed at the start.
    /// It grows at once and shrinks slowly.
    round_trip: Duration,
    /// See [`zray_machine::quic::Sending`].
    idle_at: Option<Instant>,
    /// So much may still leave although the window is full.
    room: u64,
    /// One packet may, however full it is.
    is_reminding: bool,
    /// So much has.
    #[cfg(test)]
    above: u64,
}

impl Default for Flight {
    fn default() -> Self {
        Self {
            bytes: 0,
            unanswered_since: None,
            last: None,
            left: [None; 2],
            round_trip: UNKNOWN,
            idle_at: None,
            room: 0,
            is_reminding: false,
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
        })
    }
}

struct Guarded {
    inner: Box<dyn Controller>,
    flight: Shared,
}

impl Controller for Guarded {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        let window = (bytes >= SMALL).then(|| self.inner.window());
        with(&self.flight, |flight| {
            flight.is_reminding = false;
            flight.left[1] = Some(now);
            if let Some(window) = window {
                flight.bytes += bytes;
                if flight.bytes >= window && flight.room > 0 {
                    flight.room = flight.room.saturating_sub(bytes);
                    #[cfg(test)]
                    {
                        flight.above += bytes;
                    }
                }
                flight.unanswered_since.get_or_insert(now);
                flight.last = Some((last_packet_number, now));
                flight.left[0] = Some(now);
            }
        });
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
            // By time as well: the handshake counts its packets apart.
            flight.last = flight.last.filter(|last| sent <= last.1);
        });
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
            if app_limited {
                flight.idle_at = Some(now);
            }
            // If more is unanswered, the next probe says so, unless it is a small one. What is in flight does
            // not: it may be a lost probe of the packet size, which quinn does not report.
            flight.unanswered_since = None;
            // The handshake counts its packets apart, so an acknowledgement of it may settle early data by mistake.
            // That is over after the first round trips, and the next packet that counts sets both again.
            flight.last = (flight.last).filter(|last| largest_packet_num_acked < Some(last.0));
        });
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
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
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let least = with(&self.flight, |flight| match flight.room {
            _ if flight.is_reminding => flight.bytes + INSISTENCE,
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
        })
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// What is to be done for a server that owes an acknowledgement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// The one reminder that everybody sends.
    Once,
    /// One more, because nothing else leaves for long.
    Again,
    /// The probe of quinn that ours have put off.
    Probe,
}

/// A probe that ours have put off.
#[derive(Clone, Copy)]
struct Owed {
    /// When it would have left.
    at: Instant,
    /// What quinn may have counted from then, see [`Flight::left`].
    since: [Option<Instant>; 2],
    /// Set if that is not the probe but a keep-alive, which comes first: when the probe would have left. In a full
    /// window quinn keeps the keep-alive back until then, so both moments count.
    then: Option<Instant>,
}

/// The machine's side.
pub(crate) struct Recovery {
    /// `None`: the connection has another controller, and only its path is started afresh.
    flight: Option<Shared>,
    /// When the path was started afresh and the round trip assumed then, until one is measured.
    afresh: Option<(Instant, Duration)>,
    /// The usual round trip before the last silence.
    usual: Duration,
    /// Whether [`Step::Once`] was, since the server was heard; the last [`Step::Again`], and how many there were.
    is_reminded: bool,
    again_at: Option<Instant>,
    again: u32,
    owed: Option<Owed>,
    /// How long after the last packet quinn's next probe comes: twice as long as before the last one.
    probe_after: Option<Duration>,
    /// One of [`REMIND`].
    remind_after: Duration,
    /// The last of both.
    ours_at: Option<Instant>,
    /// See [`crate::Config::insists`]; and which moment the next one takes of those it may, in thousandths.
    insists: bool,
    chance: u32,
    /// To see what the reminders are worth.
    #[cfg(test)]
    pub(crate) never_reminds: bool,
    #[cfg(test)]
    pub(crate) reminders: u64,
    #[cfg(test)]
    pub(crate) last_step: Option<Step>,
    /// Probes that left when they were due, and what quinn's timer said then.
    #[cfg(test)]
    pub(crate) hurried: Vec<(Instant, Instant)>,
    /// Those for which a mere ping left: when quinn would have sent the probe, and what its timer said.
    #[cfg(test)]
    pub(crate) pinged: Vec<(Instant, Instant)>,
    /// How often the path was started afresh, and forgotten again because of an old packet.
    #[cfg(test)]
    pub(crate) resets: (u64, u64),
}

impl Recovery {
    pub(crate) fn new(connection: &Connection, chance: u64, insists: bool) -> Self {
        Self {
            flight: flight_of(connection),
            afresh: None,
            usual: UNKNOWN,
            is_reminded: false,
            again_at: None,
            again: 0,
            owed: None,
            probe_after: None,
            remind_after: Duration::from_millis(REMIND.0 + chance % (REMIND.1 - REMIND.0)),
            insists,
            ours_at: None,
            chance: u32::try_from(chance % 1000).unwrap_or_default(),
            #[cfg(test)]
            never_reminds: false,
            #[cfg(test)]
            reminders: 0,
            #[cfg(test)]
            last_step: None,
            #[cfg(test)]
            hurried: Vec::new(),
            #[cfg(test)]
            pinged: Vec::new(),
            #[cfg(test)]
            resets: (0, 0),
        }
    }

    /// Whether [`Recovery::next_step`] can be due by then, or at all. Nothing is before the server was silent for
    /// [`REMIND_LEAST`]: so while it talks, a packet costs no more than this question.
    pub(crate) fn may_act(heard_at: Option<Instant>, by: Option<Instant>) -> bool {
        heard_at.is_some_and(|at| by.is_none_or(|by| by >= at + REMIND_LEAST))
    }

    /// What to do next and when, unless the server, `heard_at` last, is heard before: then call
    /// [`Recovery::remind`]. `patience`: its idle timeout. Once that is over, there is nobody to remind.
    /// `timer`: quinn's next one.
    pub(crate) fn next_step(
        &self,
        heard_at: Option<Instant>,
        patience: Option<Duration>,
        timer: Option<Instant>,
    ) -> Option<(Instant, Step)> {
        #[cfg(test)]
        if self.never_reminds {
            return None;
        }
        let flight = with(self.flight.as_ref()?, |flight| *flight);
        let heard_at = heard_at?;
        let once = flight.unanswered_since.filter(|_| !self.is_reminded);
        let once = once.map(|since| (heard_at + self.remind_after).max(since + REMIND_LEAST));
        let once = once.map(|at| (at, Step::Once));
        if !self.insists {
            return once;
        }
        let owed = self.owed(&flight);
        let probe = owed.map(|owed| (owed.at, Step::Probe));
        let next = once.into_iter().chain(probe).min_by_key(|step| step.0);
        // With one owed, the timer is that of the same probe, put off.
        let leaves = next.map(|step| step.0);
        let leaves = leaves.into_iter().chain(timer.filter(|_| owed.is_none()));
        let again = self.again(&flight, heard_at, patience, leaves.min());
        let step = again.map(|at| (at, Step::Again)).or(next);
        debug_assert!(step.is_none_or(|step| Self::may_act(Some(heard_at), Some(step.0))));
        step
    }

    /// The probe put off, if nothing of others has left since: quinn would have counted from that.
    fn owed(&self, flight: &Flight) -> Option<Owed> {
        self.owed.filter(|_| flight.left[1] <= self.again_at)
    }

    /// When one more reminder is due, if nothing else `leaves` soon enough.
    fn again(
        &self,
        flight: &Flight,
        heard_at: Instant,
        patience: Option<Duration>,
        leaves: Option<Instant>,
    ) -> Option<Instant> {
        // An acknowledgement of something older does not settle what left last. quinn's probe repeats the oldest
        // packet, often one too small to count.
        let waiting = flight.unanswered_since.or(flight.last.map(|last| last.1))?;
        // On a slow way the answer takes its time. And a server that talks is not silent, even if it does not
        // acknowledge what we wait for: every packet of it puts the reminder off.
        let least = waiting.max(heard_at) + REMIND_LEAST.max(flight.round_trip * 2);
        let last = waiting.max(heard_at).max(flight.left[1]?);
        let last = self.again_at.map_or(last, |at| at.max(last));
        let time = leaves.map_or(INSIST * 2, |at| at.saturating_duration_since(last));
        let count =
            u32::try_from(time.as_millis().div_ceil(INSIST.as_millis())).unwrap_or(u32::MAX);
        if count < 2 {
            return None;
        }
        let part = time / count;
        // Not so early that what remains would take a packet more.
        let from = (last + part * (100 - UNEVEN) / 100)
            .max(last + time.saturating_sub(INSIST * (count - 1)))
            .max(self.ours_at.map_or(last, |at| at + APART))
            .max(least);
        let to = (last + part * (100 + UNEVEN) / 100).max(from + SOON);
        let to = to.min(last + INSIST);
        let to = leaves.map_or(to, |at| to.min(at.checked_sub(SOON).unwrap_or(at)));
        let at = from + to.saturating_duration_since(from) * self.chance / 1000;
        let end = heard_at + patience.map_or(INSIST_FOR, |time| time.min(INSIST_FOR));
        let is_soon = leaves.is_some_and(|leaves| at + SOON > leaves);
        (self.again < INSISTS && at < end && !is_soon).then_some(at)
    }

    /// Lets a reminder leave whatever is in flight. quinn fills it up with data that waits, if there is any.
    /// `timer`: quinn's next one, as in [`Recovery::next_step`]. If it is the probe that is to leave now, the
    /// answer is that timer, and no reminder is needed.
    pub(crate) fn remind(
        &mut self,
        env: &mut Env<'_>,
        step: Step,
        timer: Option<Instant>,
    ) -> Option<Instant> {
        let Some(shared) = &self.flight else {
            return None;
        };
        let flight = with(shared, |flight| *flight);
        let owed = self.owed(&flight);
        #[cfg(test)]
        {
            self.last_step = Some(step);
        }
        match step {
            Step::Again => {
                let since = flight.left;
                let last = since.into_iter().flatten().max();
                let probe = last.zip(self.probe_after).map(|(last, after)| last + after);
                self.owed = owed.or(timer.map(|at| Owed {
                    at,
                    since,
                    then: probe.filter(|probe| *probe > at),
                }));
                self.again_at = Some(env.now);
                self.again += 1;
                self.chance = env.range(0, 1000);
            }
            Step::Once => {
                // quinn would count from this one, and so it does.
                self.owed = None;
                self.is_reminded = true;
            }
            Step::Probe => {
                self.owed = None;
                if let Some((owed, then)) = owed.and_then(|owed| Some((owed, owed.then?))) {
                    self.owed = Some(Owed {
                        at: then,
                        then: None,
                        ..owed
                    });
                    self.again_at = Some(env.now);
                } else if let (Some(owed), Some(timer), Some(again_at)) =
                    (owed, timer, self.again_at)
                {
                    // Another timer may come before the probe: that is not to be hurried. So it is with the last
                    // probe before the connection's own idle timeout: a ping leaves instead.
                    let after = timer.saturating_duration_since(again_at);
                    let is_probe =
                        |since: Option<Instant>| since.is_some_and(|at| at + after == owed.at);
                    if owed.since.into_iter().any(is_probe) {
                        self.probe_after = Some(after * 2);
                        #[cfg(test)]
                        self.hurried.push((env.now, timer));
                        return Some(timer);
                    }
                    #[cfg(test)]
                    if let Some(since) = owed.since.into_iter().flatten().max() {
                        self.pinged.push((again_at + (owed.at - since), timer));
                    }
                }
            }
        }
        #[cfg(test)]
        {
            self.reminders += u64::from(step != Step::Probe);
        }
        if step != Step::Probe {
            self.ours_at = Some(env.now);
        }
        with(shared, |flight| {
            if step == Step::Once {
                flight.room = flight.room.max(REMINDER);
            } else {
                flight.is_reminding = true;
            }
        });
        None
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
        let was_reminded = self.again > 0;
        (self.is_reminded, self.again_at, self.again) = (false, None, 0);
        (self.ours_at, self.probe_after) = (None, None);
        self.owed = None;
        if let Some(flight) = self.flight.as_ref().filter(|_| was_reminded) {
            // Nobody needs one any more that could not leave.
            with(flight, |flight| flight.is_reminding = false);
        }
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

    #[cfg(test)]
    pub(crate) const fn probe_after(&self) -> Option<Duration> {
        self.probe_after
    }

    /// Forgets what is known about the path, and lets a few packets leave whatever is in flight.
    pub(crate) fn start_afresh(&mut self, now: Instant, connection: &mut Connection) {
        self.forget_path(now, connection);
        self.afresh = Some((now, connection.rtt()));
        (self.owed, self.probe_after) = (None, None);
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

    /// See [`zray_machine::quic::Sending`]. `None` also if the connection has another controller.
    pub(crate) fn idle_at(&self) -> Option<Instant> {
        with(self.flight.as_ref()?, |flight| flight.idle_at)
    }

    #[cfg(test)]
    pub(crate) fn round_trip(&self) -> Duration {
        let flight = self.flight.as_ref();
        flight.map_or(UNKNOWN, |flight| with(flight, |flight| flight.round_trip))
    }

    /// A reminder has not left yet.
    #[cfg(test)]
    pub(crate) fn is_reminding(&self) -> bool {
        let flight = self.flight.as_ref();
        flight.is_some_and(|flight| with(flight, |flight| flight.is_reminding))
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
