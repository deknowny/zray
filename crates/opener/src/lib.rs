//! One connection through one link: which hello gets through, and is the connection alive.
//!
//! A pure state machine below a planner. The planner chooses among servers and paths, decides
//! when to leave one, and spaces handshakes to an address; it gives a [`Link`] a [`Grant`]: so
//! many handshakes, until then. The link never goes to another server, never starts over and
//! never exceeds the grant.
//!
//! ```text
//! new(grant) ─> Dial ─> dialing ─> connected ─> secured ═> Ready ─> Silent <─> Alive
//!                         │ the address fails     │ a hello is lost or refused
//!                         v                       v
//!                       Failed <── nothing left ── Dial with another hello, beside the first
//! ```
//!
//! Only the shape of the hello varies; what proves the server's identity never does.
//! `Ready` means that the server is the right one, not that the target answers: only the caller
//! can read the target's answer.

#![forbid(unsafe_code)]

mod notes;
mod policy;

use std::collections::VecDeque;
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zray_machine::{Reason, Stage};

pub use notes::{Lesson, LinkNotes, NetworkNotes};
pub use policy::Policy;

/// A connection that stopped after this much from the server looks like the censor's limit
/// (about 25 packets; 14 to 34 KB were seen).
const CAP_WINDOW: RangeInclusive<u64> = 4 * 1024..=40 * 1024;

/// A ClientHello a link and its server allow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// Stable name (`chrome`, `firefox`, `qq`): the key of what is remembered about it.
    pub name: String,
    /// Does not fit one TCP segment (it carries a post-quantum key share).
    pub big: bool,
}

/// What the planner allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    /// Handshakes at most.
    pub attempts: u32,
    /// `Ready` or `Failed` by then.
    pub deadline: Instant,
}

/// One TCP connection with its handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttemptId(pub u32);

/// What the link wants done, and what it has to say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// Connect with this hello (an index into the ones given). Call [`Link::dialing`] when the
    /// connection begins: waiting for a turn at the address is not the address's fault.
    Dial { attempt: AttemptId, hello: usize },
    /// Close it; no event about it is expected any more.
    Drop { attempt: AttemptId },
    /// The first TCP connection is up.
    TcpUp,
    /// The server proved its identity: use this connection. `spent` handshakes were begun.
    Ready { attempt: AttemptId, spent: u32 },
    /// For the notes.
    Learnt(Lesson),
    /// The connection owes an answer and has been silent for `silent_for`. It stays open: the
    /// planner may race other paths beside it.
    Silent {
        silent_for: Duration,
        received: u64,
        /// It stopped where censors stop connections.
        looks_capped: bool,
    },
    /// Bytes came after all.
    Alive,
    /// The end, said once. `spent` handshakes were begun; with none of them, nothing is known
    /// about the link.
    Failed {
        stage: Stage,
        reason: Reason,
        cause: Cause,
        spent: u32,
    },
}

/// Why a link does not work, as far as it can be told from the outside; later ones explain more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cause {
    /// It never got its turn at the address.
    NoTurn,
    /// Anything else.
    Other,
    /// The device has no route.
    Offline,
    /// The server's name does not resolve.
    Dns,
    /// The address does not answer at all: blocked, or the server is off.
    AddressSilent,
    /// The address refuses the port.
    PortClosed,
    /// The address accepts a connection, hellos are left without an answer.
    HelloSilenced,
    /// This network loses big hellos, and the server takes no other.
    BigHelloCut,
    /// The server answers hellos of either size as somebody else: the link's key is old or wrong.
    KeyRefused,
    /// The server's certificate cannot be trusted. Never connected past this.
    Certificate,
    /// The server does not know the user.
    UserRefused,
    /// It worked and broke.
    Lost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Until [`Link::dialing`].
    Waiting,
    Dialing,
    /// TCP is up, the hello goes out in pieces with pauses.
    Sending,
    /// TCP is up, the hello is on its way.
    Connected,
}

#[derive(Debug)]
struct Attempt {
    id: AttemptId,
    hello: usize,
    phase: Phase,
    /// When the phase began.
    since: Instant,
    rtt: Duration,
    /// Found overdue: it no longer holds back the next hello.
    overdue: bool,
}

#[derive(Debug)]
enum State {
    Trying,
    Ready(Live),
    Over,
}

#[derive(Debug)]
struct Live {
    id: AttemptId,
    rtt: Duration,
    /// The longest recent wait for an answer: a slow target is not a silent one.
    slowest: Duration,
    /// When the wait began, or the last byte came.
    progress: Instant,
    received: u64,
    awaiting: bool,
    silent: bool,
}

/// One connection through one link.
#[derive(Debug)]
pub struct Link {
    policy: Policy,
    hellos: Vec<Hello>,
    grant: Grant,
    state: State,
    /// Hellos not tried yet, the best first.
    order: VecDeque<usize>,
    attempts: Vec<Attempt>,
    asked: u32,
    spent: u32,
    needs_big: bool,
    tcp_up: bool,
    /// Hellos lost in this opening, until another one is answered.
    lost: Vec<usize>,
    refused_big: bool,
    refused_small: bool,
    /// The failure that explains most.
    worst: Option<(Cause, Stage, Reason)>,
    outputs: VecDeque<Output>,
}

impl Link {
    /// `hellos`: the ones the link and its server allow, the link's own first; none for a
    /// protocol without a hello. `unix`: seconds, the clock of the notes.
    #[must_use]
    pub fn new(
        policy: Policy,
        hellos: Vec<Hello>,
        network: &NetworkNotes,
        link: &LinkNotes,
        grant: Grant,
        unix: i64,
    ) -> Self {
        let needs_big = link.needs_big(unix) && hellos.iter().any(|hello| hello.big);
        let mut order: Vec<(f64, usize)> = hellos
            .iter()
            .enumerate()
            .filter(|(_, hello)| hello.big || !needs_big)
            // The link's own order decides between equals.
            .map(|(index, hello)| {
                let score = network.score(hello, unix) + link.score(hello, unix);
                (score + index as f64 * 0.3, index)
            })
            .collect();
        order.sort_by(|a, b| a.0.total_cmp(&b.0));
        let mut order: VecDeque<usize> = order.into_iter().map(|(_, index)| index).collect();
        if hellos.is_empty() {
            order.push_back(0);
        }
        Self {
            policy,
            hellos,
            grant,
            state: State::Trying,
            order,
            attempts: Vec::new(),
            asked: 0,
            spent: 0,
            needs_big,
            tcp_up: false,
            lost: Vec::new(),
            refused_big: false,
            refused_small: false,
            worst: None,
            outputs: VecDeque::new(),
        }
    }

    /// Handshakes begun so far.
    #[must_use]
    pub const fn spent(&self) -> u32 {
        self.spent
    }

    /// The attempt got its turn at the address and begins to connect.
    pub fn dialing(&mut self, now: Instant, id: AttemptId) {
        if let Some(attempt) = self.attempt(id)
            && attempt.phase == Phase::Waiting
        {
            attempt.phase = Phase::Dialing;
            attempt.since = now;
            self.spent += 1;
        }
    }

    /// TCP is up (or QUIC's first answer came).
    pub fn connected(&mut self, now: Instant, id: AttemptId) {
        let Some(attempt) = self.attempt(id) else {
            return;
        };
        if attempt.phase != Phase::Dialing {
            return;
        }
        attempt.phase = Phase::Connected;
        attempt.rtt = now.saturating_duration_since(attempt.since);
        attempt.since = now;
        if !std::mem::replace(&mut self.tcp_up, true) {
            self.outputs.push_back(Output::TcpUp);
        }
    }

    /// The hello of a connected attempt goes out in pieces: until [`Link::sent`] nobody can expect
    /// an answer. Only the deadline ends this.
    pub fn sending(&mut self, id: AttemptId) {
        if let Some(attempt) = self.attempt(id)
            && attempt.phase == Phase::Connected
        {
            attempt.phase = Phase::Sending;
        }
    }

    /// The last piece is out: silence counts from now.
    pub fn sent(&mut self, now: Instant, id: AttemptId) {
        if let Some(attempt) = self.attempt(id)
            && attempt.phase == Phase::Sending
        {
            attempt.phase = Phase::Connected;
            attempt.since = now;
        }
    }

    /// The server's identity is verified. The first one wins, the others are dropped.
    pub fn secured(&mut self, now: Instant, id: AttemptId) {
        let Some(at) = self.attempts.iter().position(|attempt| attempt.id == id) else {
            return;
        };
        let winner = self.attempts.remove(at);
        for other in std::mem::take(&mut self.attempts) {
            // Overtaken by a hello sent later: lost, not slow.
            if self.is_overdue(&other, now) {
                self.hello_lost(other.hello);
            }
            self.outputs.push_back(Output::Drop { attempt: other.id });
        }
        self.hello_answered(winner.hello);
        if self.refused_big && !self.is_big(winner.hello) {
            self.learnt(Lesson::NeedsSmall);
        }
        self.state = State::Ready(Live {
            id,
            rtt: winner.rtt,
            slowest: Duration::ZERO,
            progress: now,
            received: 0,
            awaiting: false,
            silent: false,
        });
        self.outputs.push_back(Output::Ready {
            attempt: id,
            spent: self.spent,
        });
    }

    /// Bytes came from the target through the ready connection.
    pub fn received(&mut self, now: Instant, bytes: u64) {
        let State::Ready(live) = &mut self.state else {
            return;
        };
        live.received += bytes;
        if live.awaiting {
            let waited = now.saturating_duration_since(live.progress);
            live.slowest = waited.max(live.slowest * 7 / 8);
        }
        live.progress = now;
        if std::mem::take(&mut live.silent) {
            self.outputs.push_back(Output::Alive);
        }
    }

    /// Whether the target owes an answer. Silence counts only then.
    pub fn awaiting(&mut self, now: Instant, awaiting: bool) {
        if let State::Ready(live) = &mut self.state {
            if awaiting && !live.awaiting {
                live.progress = now;
            }
            live.awaiting = awaiting;
        }
    }

    /// The process slept: the time away is nobody's silence.
    pub fn resumed(&mut self, now: Instant) {
        if let State::Ready(live) = &mut self.state {
            live.progress = now;
        }
        for attempt in &mut self.attempts {
            attempt.since = now;
        }
    }

    /// The connection could not be made, or broke.
    pub fn failed(&mut self, id: AttemptId, stage: Stage, reason: Reason) {
        if let State::Ready(live) = &self.state {
            if live.id == id {
                self.end(Cause::Lost, stage, reason);
            }
            return;
        }
        let Some(at) = self.attempts.iter().position(|attempt| attempt.id == id) else {
            return;
        };
        let hello = self.attempts.remove(at).hello;
        match (stage, reason) {
            // No other hello will do better.
            (_, Reason::Certificate | Reason::Unverified) => {
                self.end(Cause::Certificate, stage, reason)
            }
            (_, Reason::Auth) => self.end(Cause::UserRefused, stage, reason),
            (_, Reason::Local | Reason::Unread | Reason::NoRoom | Reason::Unsupported) => {
                self.end(Cause::Other, stage, reason);
            }
            (Stage::Resolve, _) => self.end(Cause::Dns, stage, reason),
            (Stage::Connect, _) => {
                let cause = match reason {
                    Reason::Refused => Cause::PortClosed,
                    Reason::Unreachable => Cause::Offline,
                    _ => Cause::AddressSilent,
                };
                self.end(cause, stage, reason);
            }
            (Stage::Security, Reason::RealityRejected) => self.refused(hello),
            (Stage::Security, Reason::Timeout | Reason::Closed) => {
                self.hello_lost(hello);
                self.note_failure(Cause::HelloSilenced, stage, reason);
            }
            _ => self.note_failure(Cause::Other, stage, reason),
        }
    }

    /// The server showed itself as somebody else. Some servers take only big hellos, some only
    /// small ones, and with a wrong key it looks the same: only the other size tells.
    fn refused(&mut self, hello: usize) {
        // An answer, even an unwelcome one: this hello gets through here.
        self.hello_answered(hello);
        let (stage, reason) = (Stage::Security, Reason::RealityRejected);
        let big = self.is_big(hello);
        let other_left = if big {
            let running = self.attempts.iter().map(|attempt| attempt.hello);
            let mut left = running.chain(self.order.iter().copied());
            !self.refused_small && left.any(|index| !self.is_big(index))
        } else {
            // Big ones may be gone already because the network loses them: not the key then.
            !self.refused_big && self.hellos.iter().any(|hello| hello.big)
        };
        if !other_left {
            self.learnt(Lesson::KeyRefused);
            self.end(Cause::KeyRefused, stage, reason);
            return;
        }
        if big {
            self.refused_big = true;
        } else {
            self.refused_small = true;
            if !std::mem::replace(&mut self.needs_big, true) {
                self.learnt(Lesson::NeedsBig);
            }
        }
        let hellos = &self.hellos;
        self.order.retain(|&index| hellos[index].big != big);
        self.note_failure(Cause::Other, stage, reason);
    }

    /// Does what is due. Call it after any event and at [`Link::wake_at`], then take the outputs.
    pub fn advance(&mut self, now: Instant) {
        match &mut self.state {
            State::Over => {}
            State::Ready(live) => {
                if live.awaiting && !live.silent && now >= live.silent_at(&self.policy) {
                    live.silent = true;
                    self.outputs.push_back(Output::Silent {
                        silent_for: now.saturating_duration_since(live.progress),
                        received: live.received,
                        looks_capped: CAP_WINDOW.contains(&live.received),
                    });
                }
            }
            State::Trying => self.try_on(now),
        }
    }

    /// The next thing to do or to know, in order.
    pub fn poll_output(&mut self) -> Option<Output> {
        self.outputs.pop_front()
    }

    /// When to call [`Link::advance`] if nothing happens before. `None` for a connection that
    /// owes nothing: it never wakes a sleeping phone.
    #[must_use]
    pub fn wake_at(&self) -> Option<Instant> {
        match &self.state {
            State::Over => None,
            State::Ready(live) => {
                (live.awaiting && !live.silent).then(|| live.silent_at(&self.policy))
            }
            State::Trying => {
                let may_dial = self.may_dial();
                self.attempts
                    .iter()
                    .flat_map(|attempt| {
                        let company =
                            (may_dial && attempt.phase == Phase::Connected && !attempt.overdue)
                                .then(|| attempt.since + self.policy.silence(attempt.rtt));
                        [self.end_of(attempt), company]
                    })
                    .flatten()
                    .chain([self.grant.deadline])
                    .min()
            }
        }
    }

    fn try_on(&mut self, now: Instant) {
        while let Some((id, phase)) = self
            .attempts
            .iter()
            .find(|attempt| self.end_of(attempt).is_some_and(|end| now >= end))
            .map(|attempt| (attempt.id, attempt.phase))
        {
            self.outputs.push_back(Output::Drop { attempt: id });
            self.failed(id, Self::stage_of(phase), Reason::Timeout);
            if matches!(self.state, State::Over) {
                return;
            }
        }
        if now >= self.grant.deadline {
            self.out_of_time(now);
            return;
        }
        // One hello at a time; an overdue one gets company, it may only be slow.
        let mut busy = false;
        for index in 0..self.attempts.len() {
            let overdue = self.is_overdue(&self.attempts[index], now);
            self.attempts[index].overdue = overdue;
            busy |= !overdue;
        }
        if !busy
            && self.may_dial()
            && let Some(hello) = self.order.pop_front()
        {
            self.asked += 1;
            let id = AttemptId(self.asked);
            self.attempts.push(Attempt {
                id,
                hello,
                phase: Phase::Waiting,
                since: now,
                rtt: Duration::ZERO,
                overdue: false,
            });
            self.outputs.push_back(Output::Dial { attempt: id, hello });
        } else if self.attempts.is_empty() {
            let (cause, stage, reason) =
                self.worst
                    .unwrap_or((Cause::NoTurn, Stage::Connect, Reason::Timeout));
            self.end(cause, stage, reason);
        }
    }

    fn out_of_time(&mut self, now: Instant) {
        for attempt in std::mem::take(&mut self.attempts) {
            self.outputs.push_back(Output::Drop {
                attempt: attempt.id,
            });
            let cause = match attempt.phase {
                Phase::Waiting => continue,
                Phase::Dialing => Cause::AddressSilent,
                Phase::Sending => Cause::Other,
                Phase::Connected => {
                    if self.is_overdue(&attempt, now) {
                        self.hello_lost(attempt.hello);
                    }
                    Cause::HelloSilenced
                }
            };
            self.note_failure(cause, Self::stage_of(attempt.phase), Reason::Timeout);
        }
        let (cause, stage, reason) =
            self.worst
                .unwrap_or((Cause::NoTurn, Stage::Connect, Reason::Timeout));
        self.end(cause, stage, reason);
    }

    fn end(&mut self, cause: Cause, stage: Stage, reason: Reason) {
        for attempt in std::mem::take(&mut self.attempts) {
            self.outputs.push_back(Output::Drop {
                attempt: attempt.id,
            });
        }
        let cause = if cause == Cause::HelloSilenced && self.needs_big {
            Cause::BigHelloCut
        } else {
            cause
        };
        self.state = State::Over;
        self.outputs.push_back(Output::Failed {
            stage,
            reason,
            cause,
            spent: self.spent,
        });
    }

    fn note_failure(&mut self, cause: Cause, stage: Stage, reason: Reason) {
        if self.worst.is_none_or(|(worst, ..)| cause > worst) {
            self.worst = Some((cause, stage, reason));
        }
    }

    const fn stage_of(phase: Phase) -> Stage {
        match phase {
            Phase::Waiting | Phase::Dialing => Stage::Connect,
            Phase::Sending | Phase::Connected => Stage::Security,
        }
    }

    fn may_dial(&self) -> bool {
        self.asked < self.grant.attempts && !self.order.is_empty()
    }

    /// When the attempt is given up.
    fn end_of(&self, attempt: &Attempt) -> Option<Instant> {
        match attempt.phase {
            Phase::Waiting | Phase::Sending => None,
            Phase::Dialing => Some(attempt.since + self.policy.connect),
            Phase::Connected => Some(attempt.since + self.policy.silence_max),
        }
    }

    /// The hello should have been answered by now.
    fn is_overdue(&self, attempt: &Attempt, now: Instant) -> bool {
        attempt.phase == Phase::Connected && now >= attempt.since + self.policy.silence(attempt.rtt)
    }

    fn attempt(&mut self, id: AttemptId) -> Option<&mut Attempt> {
        self.attempts.iter_mut().find(|attempt| attempt.id == id)
    }

    fn is_big(&self, hello: usize) -> bool {
        self.hellos.get(hello).is_some_and(|hello| hello.big)
    }

    fn hello_lost(&mut self, index: usize) {
        if let Some(hello) = self.hellos.get(index).cloned() {
            self.lost.push(index);
            self.learnt(Lesson::HelloLost(hello));
        }
    }

    fn hello_answered(&mut self, index: usize) {
        let Some(hello) = self.hellos.get(index).cloned() else {
            return;
        };
        // The server is there, so the lost ones were lost on the way.
        let lost = std::mem::take(&mut self.lost);
        let cut_big = !hello.big && lost.iter().any(|&index| self.is_big(index));
        for index in lost {
            self.learnt(Lesson::HelloCut(self.hellos[index].clone()));
        }
        if cut_big {
            self.learnt(Lesson::BigHellosCut);
        }
        self.learnt(Lesson::HelloAnswered(hello));
    }

    fn learnt(&mut self, lesson: Lesson) {
        self.outputs.push_back(Output::Learnt(lesson));
    }
}

impl Live {
    fn silent_at(&self, policy: &Policy) -> Instant {
        let limit = policy
            .live_silence
            .unwrap_or_else(|| policy.silence(self.rtt.max(self.slowest)));
        self.progress + limit
    }
}
