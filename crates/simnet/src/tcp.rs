//! One end of a TCP connection: a plain sender and receiver without sockets.
//!
//! Slow start from ten segments, additive increase, selective acknowledgements, a timeout that
//! doubles. The stream is numbered from zero, the end of the stream takes one number. Opening
//! is outside the numbering, and anything from the server counts as its answer to the opening.

use std::collections::{BTreeMap, VecDeque};

use bytes::{Bytes, BytesMut};
use zray_machine::Reason;

/// The buffer grows to twice the congestion window, between these.
const SEND_BUFFER: usize = 128 * 1024;
const MAX_SEND_BUFFER: usize = 4 * 1024 * 1024;
/// An experiment: a client's socket takes more only while less than this is unsent.
pub static MOST_UNSENT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(usize::MAX);
const RECEIVE_BUFFER: usize = 8 * 1024 * 1024;
const FIRST_WINDOW: usize = 10;
const FIRST_RTO: u64 = 1_000_000_000;
const MIN_RTO: u64 = 200_000_000;
const MAX_RTO: u64 = 60_000_000_000;
/// Opening gives up after this long, as phones do.
const OPEN_FOR: u64 = 75_000_000_000;
/// A sender gives up when nothing was acknowledged for this long.
const SEND_FOR: u64 = 120_000_000_000;

/// How an end of a connection is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    Opening,
    Open,
    /// `Refused`, `Closed` (reset) or `Timeout`.
    Failed(Reason),
}

#[derive(Clone, Debug, Default)]
pub struct Segment {
    pub syn: bool,
    pub fin: bool,
    pub rst: bool,
    pub seq: u64,
    pub payload: Bytes,
    pub ack: u64,
    /// Ranges received out of order.
    pub received: Vec<(u64, u64)>,
    /// The receiver takes the stream up to here.
    pub limit: u64,
}

impl Segment {
    fn end(&self) -> u64 {
        self.seq + self.payload.len() as u64 + u64::from(self.fin)
    }
}

#[derive(Debug)]
struct Sent {
    payload: Bytes,
    fin: bool,
    at: u64,
    repeated: bool,
    received: bool,
    lost: bool,
}

impl Sent {
    fn len(&self) -> u64 {
        self.payload.len() as u64 + u64::from(self.fin)
    }
}

#[derive(Debug)]
pub struct Tcp {
    pub state: TcpState,
    client: bool,
    mss: usize,
    started: u64,

    unsent: BytesMut,
    finishing: bool,
    end_sent: bool,
    flight: BTreeMap<u64, Sent>,
    next: u64,
    acked: u64,
    limit: u64,
    congestion: usize,
    threshold: usize,
    /// Losses below this were already answered with a smaller window.
    recover: u64,
    rtt: Option<(u64, u64)>,
    timeouts: u32,
    /// The timeout is measured from here.
    timer_from: u64,
    /// The last acknowledgement of something new, or the start of waiting for one.
    progress: u64,
    probe: bool,
    opening_due: bool,

    expected: u64,
    early: BTreeMap<u64, Segment>,
    inbox: VecDeque<Bytes>,
    inbox_len: usize,
    ended: bool,
    announced: u64,
    ack_due: bool,
    /// The application is gone: whatever still comes is answered with a reset.
    abandoned: bool,
    reset_due: bool,
}

impl Tcp {
    pub fn new(client: bool, mss: usize, now: u64) -> Self {
        Self {
            state: if client {
                TcpState::Opening
            } else {
                TcpState::Open
            },
            client,
            mss,
            started: now,
            unsent: BytesMut::new(),
            finishing: false,
            end_sent: false,
            flight: BTreeMap::new(),
            next: 0,
            acked: 0,
            limit: RECEIVE_BUFFER as u64,
            congestion: FIRST_WINDOW * mss,
            threshold: usize::MAX,
            recover: 0,
            rtt: None,
            timeouts: 0,
            timer_from: now,
            progress: now,
            probe: false,
            opening_due: client,
            expected: 0,
            early: BTreeMap::new(),
            inbox: VecDeque::new(),
            inbox_len: 0,
            ended: false,
            announced: RECEIVE_BUFFER as u64,
            ack_due: false,
            abandoned: false,
            reset_due: false,
        }
    }

    fn alive(&self) -> bool {
        !matches!(self.state, TcpState::Failed(_))
    }

    pub fn fail(&mut self, reason: Reason) {
        if self.alive() {
            self.state = TcpState::Failed(reason);
            self.unsent.clear();
            self.flight.clear();
            self.early.clear();
        }
    }

    /// How much [`Tcp::write`] takes now.
    pub fn room(&self) -> usize {
        if self.finishing || self.state != TcpState::Open {
            return 0;
        }
        let waiting = self.unsent.len() + (self.next - self.acked) as usize;
        let buffer = (2 * self.congestion).clamp(SEND_BUFFER, MAX_SEND_BUFFER);
        let room = buffer.saturating_sub(waiting);
        if self.client {
            let most = MOST_UNSENT.load(std::sync::atomic::Ordering::Relaxed);
            room.min(most.saturating_sub(self.unsent.len()))
        } else {
            room
        }
    }

    pub fn write(&mut self, data: &[u8]) {
        debug_assert!(data.len() <= self.room(), "more than there is room for");
        self.unsent.extend_from_slice(data);
    }

    pub fn finish(&mut self) {
        self.finishing = true;
    }

    /// Breaks the connection off.
    pub fn reset(&mut self) {
        if self.alive() {
            self.fail(Reason::Closed);
            self.reset_due = true;
        }
    }

    /// The application closed the socket.
    pub fn abandon(&mut self) {
        self.finishing = true;
        self.abandoned = true;
        self.inbox.clear();
        self.inbox_len = 0;
        if self.state == TcpState::Opening {
            self.fail(Reason::Closed);
        }
    }

    pub fn read(&mut self) -> Option<Bytes> {
        let data = self.inbox.pop_front()?;
        self.inbox_len -= data.len();
        // A reader that was slow tells the sender about the new room.
        if self.can_take() - self.announced >= RECEIVE_BUFFER as u64 / 2 {
            self.ack_due = true;
        }
        Some(data)
    }

    /// The peer's end was reached and everything was read.
    pub fn is_ended(&self) -> bool {
        self.ended && self.inbox.is_empty()
    }

    fn can_take(&self) -> u64 {
        self.expected + (RECEIVE_BUFFER.saturating_sub(self.inbox_len)) as u64
    }

    fn rto(&self) -> u64 {
        let base = self.rtt.map_or(FIRST_RTO, |(rtt, variance)| {
            rtt + (4 * variance).max(MIN_RTO)
        });
        base.saturating_mul(1 << self.timeouts.min(16)).min(MAX_RTO)
    }

    fn waits(&self) -> bool {
        self.state == TcpState::Opening || !self.flight.is_empty() || !self.unsent.is_empty()
    }

    /// When the connection is given up.
    const fn patience_ends(&self) -> u64 {
        match self.state {
            TcpState::Opening => self.started + OPEN_FOR,
            _ => self.progress + SEND_FOR,
        }
    }

    /// When [`Tcp::on_time`] has something to do.
    pub fn deadline(&self) -> Option<u64> {
        let repeat = self.timer_from + self.rto();
        (self.alive() && self.waits()).then(|| repeat.min(self.patience_ends()))
    }

    pub fn on_time(&mut self, now: u64) {
        if self.deadline().is_none_or(|deadline| deadline > now) {
            return;
        }
        if now >= self.patience_ends() {
            self.fail(Reason::Timeout);
            return;
        }
        self.timeouts += 1;
        self.timer_from = now;
        if self.state == TcpState::Opening {
            self.opening_due = true;
        } else if self.flight.is_empty() {
            self.probe = true;
        } else {
            if self.timeouts == 1 {
                self.threshold = (self.in_flight() / 2).max(2 * self.mss);
            }
            self.congestion = self.mss;
            self.recover = self.next;
            for sent in self.flight.values_mut() {
                sent.lost = !sent.received;
            }
        }
    }

    fn in_flight(&self) -> usize {
        self.flight
            .values()
            .filter(|sent| !sent.received && !sent.lost)
            .map(|sent| sent.payload.len())
            .sum()
    }

    pub fn on_segment(&mut self, now: u64, segment: Segment) {
        if !self.alive() {
            self.reset_due |= !segment.rst && !segment.payload.is_empty();
            return;
        }
        if segment.rst {
            let refused = self.state == TcpState::Opening;
            self.fail(if refused {
                Reason::Refused
            } else {
                Reason::Closed
            });
            self.inbox.clear();
            self.inbox_len = 0;
            return;
        }
        if segment.syn && !self.client {
            self.opening_due = true;
        }
        if self.state == TcpState::Opening {
            self.state = TcpState::Open;
            if self.timeouts == 0 {
                self.measured(now - self.started);
            }
            self.timeouts = 0;
            self.timer_from = now;
            self.progress = now;
        }
        self.ack_due |= segment.syn && self.client;
        self.on_ack(now, &segment);
        if !segment.syn && (!segment.payload.is_empty() || segment.fin) {
            if self.abandoned && !segment.payload.is_empty() {
                self.fail(Reason::Closed);
                self.reset_due = true;
                return;
            }
            self.ack_due = true;
            self.on_data(segment);
        }
    }

    fn on_data(&mut self, segment: Segment) {
        // A probe beyond the window is answered, not taken.
        let beyond = segment.seq + segment.payload.len() as u64 > self.can_take();
        if segment.end() <= self.expected || beyond {
            return;
        }
        self.early.insert(segment.seq, segment);
        while let Some(entry) = self.early.first_entry() {
            if *entry.key() > self.expected {
                return;
            }
            let segment = entry.remove();
            if segment.end() <= self.expected {
                continue;
            }
            let known = (self.expected - segment.seq) as usize;
            let fresh = segment.payload.slice(known..);
            self.expected = segment.end();
            self.ended |= segment.fin;
            self.inbox_len += fresh.len();
            if !fresh.is_empty() {
                self.inbox.push_back(fresh);
            }
        }
    }

    fn on_ack(&mut self, now: u64, segment: &Segment) {
        if segment.limit > self.limit {
            // What went out as a probe was refused; now there is room for it.
            for sent in self.flight.range_mut(self.limit..).map(|(_, sent)| sent) {
                sent.lost = true;
            }
            self.limit = segment.limit;
        } else if self.limit <= self.next {
            // A reader that takes nothing but answers is alive.
            self.progress = now;
        }
        let mut sample = None;
        let mut fresh = 0;
        while let Some(entry) = self.flight.first_entry() {
            if entry.key() + entry.get().len() > segment.ack {
                break;
            }
            let sent = entry.remove();
            fresh += sent.payload.len();
            if !sent.repeated && !sent.received {
                sample = Some(now - sent.at);
            }
        }
        if segment.ack > self.acked {
            self.acked = segment.ack;
            self.timeouts = 0;
            self.timer_from = now;
            self.progress = now;
        }
        if let Some(sample) = sample {
            self.measured(sample);
        }
        if fresh > 0 && self.acked >= self.recover {
            self.congestion += if self.congestion < self.threshold {
                fresh
            } else {
                (self.mss * fresh / self.congestion).max(1)
            };
        }
        for (from, to) in &segment.received {
            for (seq, sent) in self.flight.range_mut(*from..*to) {
                if seq + sent.len() <= *to {
                    sent.received = true;
                    sent.lost = false;
                }
            }
        }
        self.find_losses();
    }

    /// A segment is lost when three sent no earlier than it, and behind it, have arrived.
    fn find_losses(&mut self) {
        let mut later: Vec<u64> = Vec::new();
        let mut first_lost = None;
        for (seq, sent) in self.flight.iter_mut().rev() {
            if sent.received {
                later.push(sent.at);
            } else if !sent.lost && later.iter().filter(|at| **at >= sent.at).count() >= 3 {
                sent.lost = true;
                first_lost = Some(*seq);
            }
        }
        if first_lost.is_some_and(|seq| seq >= self.recover) {
            self.threshold = (self.congestion / 2).max(2 * self.mss);
            self.congestion = self.threshold;
            self.recover = self.next;
        }
    }

    fn measured(&mut self, sample: u64) {
        self.rtt = Some(match self.rtt {
            None => (sample, sample / 2),
            Some((rtt, variance)) => (
                (7 * rtt + sample) / 8,
                (3 * variance + rtt.abs_diff(sample)) / 4,
            ),
        });
    }

    fn segment(&mut self) -> Segment {
        self.ack_due = false;
        self.announced = self.can_take();
        let mut received: Vec<(u64, u64)> = Vec::new();
        for segment in self.early.values() {
            match received.last_mut() {
                Some(last) if last.1 >= segment.seq => last.1 = last.1.max(segment.end()),
                _ => received.push((segment.seq, segment.end())),
            }
        }
        Segment {
            seq: self.next,
            ack: self.expected,
            received,
            limit: self.announced,
            ..Segment::default()
        }
    }

    /// The next segment that may leave now.
    pub fn transmit(&mut self, now: u64) -> Option<Segment> {
        if std::mem::take(&mut self.reset_due) {
            return Some(Segment {
                rst: true,
                ..self.segment()
            });
        }
        if !self.alive() {
            return None;
        }
        if std::mem::take(&mut self.opening_due) {
            return Some(Segment {
                syn: true,
                ..self.segment()
            });
        }
        if self.state == TcpState::Opening {
            return None;
        }
        self.transmit_data(now)
            .or_else(|| self.ack_due.then(|| self.segment()))
    }

    fn transmit_data(&mut self, now: u64) -> Option<Segment> {
        let in_flight = self.in_flight();
        let lost = self
            .flight
            .iter()
            .find(|(_, sent)| sent.lost)
            .map(|(seq, sent)| (*seq, sent.payload.len()));
        if let Some((seq, bytes)) = lost {
            if in_flight > 0 && in_flight + bytes > self.congestion {
                return None;
            }
            let segment = self.segment();
            let sent = self.flight.get_mut(&seq)?;
            sent.lost = false;
            sent.repeated = true;
            sent.at = now;
            return Some(Segment {
                seq,
                payload: sent.payload.clone(),
                fin: sent.fin,
                ..segment
            });
        }
        let probe = std::mem::take(&mut self.probe) && self.limit <= self.next;
        let allowed = if probe {
            1
        } else {
            self.limit.saturating_sub(self.next) as usize
        };
        let size = self.unsent.len().min(self.mss).min(allowed);
        // A sliver of a window is not worth a packet while others are on their way.
        let sliver = size < self.unsent.len().min(self.mss) && in_flight > 0;
        let blocked = size == 0 || sliver || (in_flight > 0 && in_flight + size > self.congestion);
        if !self.unsent.is_empty() && blocked {
            return None;
        }
        let payload = self.unsent.split_to(size).freeze();
        let fin = self.finishing && self.unsent.is_empty() && !self.end_sent;
        if payload.is_empty() && !fin {
            return None;
        }
        if self.flight.is_empty() {
            self.timer_from = now;
            if self.timeouts == 0 {
                self.progress = now;
            }
        }
        let segment = Segment {
            payload: payload.clone(),
            fin,
            ..self.segment()
        };
        let sent = Sent {
            payload,
            fin,
            at: now,
            repeated: false,
            received: false,
            lost: false,
        };
        self.next += sent.len();
        self.end_sent |= fin;
        self.flight.insert(segment.seq, sent);
        Some(segment)
    }
}
