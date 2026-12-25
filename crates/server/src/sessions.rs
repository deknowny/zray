//! The sessions of one Mux connection. The stream of frames comes in and goes out through a pair of
//! pipes; what the sessions still hold for their targets is here, see [`Sessions::held`].
//!
//! Known, and a limit of the protocol: all sessions share the stream, and nothing in it can hold
//! back one of them. When a target takes less than its client sends, the bytes wait here up to a
//! limit, and then the whole stream has to wait, with the other sessions in it. So
//! - a target that takes slowly slows down its neighbours. For how long the stream stood still is
//!   counted, see [`Counts::stood`];
//! - a target that takes nothing at all for [`Patience::stuck`] loses its session, and only that.
//!
//! While the stream stands still, time goes on for the neighbours too, although their bytes may be
//! waiting in it: silent sessions would pile up otherwise. One stop is never long enough to end
//! them, see [`Patience::is_sound`]; many stops in a row, next to a target that takes by drops, may be.
//!
//! A session whose target has not taken everything never ends as if it had, see [`Sessions::end`].
//!
//! Towards the client streams take turns, and only while the way down is not too full: the rest of it
//! is for datagrams, which never wait and are lost without room, and for short answers.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::ops::Bound::{Excluded, Unbounded};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use zray_machine::{Duplex, Host, Pipe, Target};

use crate::mux::{Broken, Frame, Network, Reader, Said, data, end};

/// What a waiting datagram costs besides its bytes and its peer's name, about. Empty ones cost
/// memory too.
const DATAGRAM: usize = 128;

/// Shorter pieces of the stream are copied. They are cut from buffers of up to 16 KiB, which would
/// stay for as long as the piece does; so nothing holds more than twice what is counted.
const OWN_BELOW: usize = 8 * 1024;

/// The most a stream should say at once.
pub const PIECE: usize = 16 * 1024;

/// Streams speak while less than this waits for the client: half of a usual pipe, and with the last
/// piece three quarters.
const STREAMS: usize = 32 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub sessions: usize,
    /// Bytes that wait for the target of one session.
    pub from_session: usize,
    /// The same for all sessions together.
    pub together: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct Patience {
    /// How long a target may take nothing while the stream stands still for it. Every byte it takes
    /// begins the time anew.
    pub stuck: Duration,
    /// For any byte of a session in either direction, also one that its target takes.
    pub idle: Duration,
    /// In place of `idle` for UDP, which has no end of its own.
    pub idle_udp: Duration,
    /// The same, once the client has ended the session.
    pub after_client: Duration,
}

impl Limits {
    /// Whether anything can pass at all.
    #[must_use]
    pub const fn is_sound(&self) -> bool {
        self.sessions > 0 && self.from_session > 0 && self.together > 0
    }
}

impl Patience {
    /// Whether a target that is stuck loses its session before its neighbours lose theirs.
    #[must_use]
    pub fn is_sound(&self) -> bool {
        self.stuck < self.idle && self.stuck < self.idle_udp
    }
}

/// Names a session for the driver. Numbers in the stream are used again, these are not.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Key(u64);

/// What the driver has to do for a session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Ask {
    /// Find a way to the target. Of UDP every datagram has a target of its own, and each must be
    /// checked.
    Open {
        key: Key,
        network: Network,
        target: Target,
        resume: Option<[u8; 8]>,
    },
    /// The session is over: forget its socket.
    Close(Key),
}

/// What happened since the last call of [`Sessions::take_counts`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    /// Sessions beyond the limit.
    pub refused: u64,
    /// Sessions whose targets took nothing.
    pub stuck: u64,
    /// Sessions in which nothing happened for too long.
    pub idle: u64,
    /// Datagrams without room.
    pub lost: u64,
    /// For how long the stream stood still because of targets.
    pub stood: Duration,
}

#[derive(Debug)]
pub struct Sessions {
    limits: Limits,
    patience: Patience,
    reader: Reader,
    /// Whose data are being read; `None`: nobody's.
    current: Option<Current>,
    next: u64,
    sessions: BTreeMap<Key, Session>,
    numbers: BTreeMap<u16, Key>,
    /// Who spoke to the client last.
    spoke: Key,
    asks: VecDeque<Ask>,
    /// See [`Sessions::hold`].
    is_held: bool,
    /// Since when the stream stands still for targets.
    standing: Option<Standing>,
    counts: Counts,
}

#[derive(Debug)]
struct Current {
    key: Key,
    /// Of a datagram.
    peer: Option<Target>,
    /// The session ends after these data.
    is_last: bool,
}

#[derive(Clone, Copy, Debug)]
struct Standing {
    since: Instant,
    /// Up to when it is in [`Counts::stood`].
    counted: Instant,
    /// The session at its own limit; `None`: all together are at theirs.
    session: Option<Key>,
}

#[derive(Debug)]
struct Session {
    number: u16,
    target: Target,
    waiting: Waiting,
    /// Whether there is a way to the target. How long to look for it is the driver's business.
    is_open: bool,
    /// When the target took something, or there was something to take again.
    taken: Instant,
    /// Bytes taken until then.
    removed: u64,
    /// When anything happened.
    last: Instant,
    /// The client says no more.
    is_ended: bool,
}

/// On the way to the target.
#[derive(Debug)]
enum Waiting {
    Stream(Pipe),
    Datagrams {
        queue: VecDeque<(Target, BytesMut)>,
        held: usize,
    },
}

impl Waiting {
    const fn held(&self) -> usize {
        match self {
            Self::Stream(pipe) => pipe.len(),
            Self::Datagrams { held, .. } => *held,
        }
    }
}

/// Why a session has to end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Late {
    Stuck,
    Idle,
}

fn cost(peer: &Target, datagram: &[u8]) -> usize {
    let name = match &peer.host {
        Host::Domain(name) => name.len(),
        Host::Ip(_) => 0,
    };
    DATAGRAM + name + datagram.len()
}

impl Sessions {
    #[must_use]
    pub fn new(limits: Limits, patience: Patience) -> Self {
        Self {
            limits,
            patience,
            reader: Reader::default(),
            current: None,
            next: 0,
            sessions: BTreeMap::new(),
            numbers: BTreeMap::new(),
            spoke: Key(0),
            asks: VecDeque::new(),
            is_held: false,
            standing: None,
            counts: Counts::default(),
        }
    }

    /// Bytes that wait for all targets. Besides them there are only those in the stream's pipes.
    #[must_use]
    pub fn held(&self) -> usize {
        self.sessions
            .values()
            .map(|session| session.waiting.held())
            .sum()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub fn take_counts(&mut self) -> Counts {
        std::mem::take(&mut self.counts)
    }

    /// Take all of them after every call that may end or open a session.
    pub fn next_ask(&mut self) -> Option<Ask> {
        self.asks.pop_front()
    }

    /// Whether the stream is not read because what waits here is too much for the process. Then
    /// it stands still for the targets just as at the common limit.
    pub const fn hold(&mut self, is_held: bool) {
        self.is_held = is_held;
    }

    /// Reads what the client says, as far as there is room. Call it when the stream has changed,
    /// a target has taken something or [`Sessions::wake_at`] has come. In `stream` `up` comes from
    /// the client and `down` leads to it. After an error the whole connection is over: where the
    /// next frame begins is not known.
    pub fn advance(&mut self, now: Instant, stream: &mut Duplex) -> Result<(), Broken> {
        for session in self.sessions.values_mut() {
            if let Waiting::Stream(pipe) = &session.waiting
                && pipe.removed() != session.removed
            {
                session.removed = pipe.removed();
                session.taken = now;
                session.last = now;
            }
        }
        if let Some(standing) = &mut self.standing {
            self.counts.stood += now.saturating_duration_since(standing.counted);
            standing.counted = now;
        }
        self.end_late(now, stream);
        let mut holder = self.read(now, stream)?;
        if self.is_held && self.held() > 0 {
            holder = holder.or(Some(None));
        }
        self.standing = holder.map(|session| Standing {
            // One session does not answer for the time of another.
            since: self
                .standing
                .filter(|standing| standing.session == session)
                .map_or(now, |standing| standing.since),
            counted: now,
            session,
        });
        if stream.up.is_finished() && !self.reader.expects_data() {
            // Nobody can say more in any session.
            for session in self.sessions.values_mut() {
                session.finish(now);
            }
            if self.sessions.is_empty() {
                stream.down.finish();
            }
        }
        Ok(())
    }

    /// Reads until there are no more bytes, or until it has to wait for targets: then returns for
    /// which, as in [`Standing::session`].
    fn read(&mut self, now: Instant, stream: &mut Duplex) -> Result<Option<Option<Key>>, Broken> {
        // Only this adds bytes, so it is enough to count them once.
        let mut left = self.limits.together.saturating_sub(self.held());
        loop {
            if !self.reader.expects_data() {
                // Frames may need answers. A client that does not read them is not heard.
                if stream.down.room() == 0 {
                    return Ok(None);
                }
                let Some(frame) = self.reader.frame(&mut stream.up)? else {
                    return Ok(None);
                };
                let has_data = frame.has_data;
                let is_opening = matches!(frame.said, Said::Opens { .. });
                self.current = self.begin(now, frame, stream);
                if is_opening {
                    // One with the same number may have gone.
                    left = self.limits.together.saturating_sub(self.held());
                }
                if !has_data {
                    self.finish_current(now);
                }
                continue;
            }
            let is_read = match &self.current {
                None => self.reader.data(&mut stream.up, usize::MAX)?.is_some(),
                Some(current) => {
                    let key = current.key;
                    // It cannot end while it is current, see `forget`.
                    let Some(session) = self.sessions.get_mut(&key) else {
                        self.current = None;
                        continue;
                    };
                    match &mut session.waiting {
                        Waiting::Stream(pipe) => {
                            let own = self.limits.from_session.saturating_sub(pipe.len());
                            if own.min(left) == 0 {
                                return Ok(Some((own == 0).then_some(key)));
                            }
                            let data = self.reader.data(&mut stream.up, own.min(left))?;
                            let is_read = data.is_some();
                            if let Some(data) = data {
                                if pipe.is_empty() {
                                    session.taken = now;
                                }
                                session.last = now;
                                left -= data.len();
                                if data.len() < OWN_BELOW {
                                    pipe.push_joined(BytesMut::from(&data[..]));
                                } else {
                                    pipe.push_joined(data);
                                }
                            }
                            is_read
                        }
                        Waiting::Datagrams { queue, held } => {
                            let data = self.reader.datagram(&mut stream.up)?;
                            let is_read = data.is_some();
                            if let Some(data) = data {
                                session.last = now;
                                let peer = current.peer.as_ref().unwrap_or(&session.target);
                                let cost = cost(peer, &data);
                                if *held + cost <= self.limits.from_session && cost <= left {
                                    queue.push_back((peer.clone(), BytesMut::from(&data[..])));
                                    *held += cost;
                                    left -= cost;
                                } else {
                                    self.counts.lost += 1;
                                }
                            }
                            is_read
                        }
                    }
                }
            };
            if !self.reader.expects_data() {
                self.finish_current(now);
            } else if !is_read {
                return Ok(None);
            }
        }
    }

    /// Returns whose data follow.
    fn begin(&mut self, now: Instant, frame: Frame, stream: &mut Duplex) -> Option<Current> {
        let known = self.numbers.get(&frame.session).copied();
        let is_ended = known
            .and_then(|key| self.sessions.get(&key))
            .is_some_and(|session| session.is_ended);
        let (key, peer, is_last) = match frame.said {
            Said::Opens {
                network,
                target,
                resume,
            } => {
                // Not measured yet what others do with a number that is in use. Here the new
                // session takes it.
                if let Some(old) = known {
                    self.forget(old);
                }
                if self.sessions.len() >= self.limits.sessions {
                    self.counts.refused += 1;
                    stream.down.push_slice(&end(frame.session, true));
                    return None;
                }
                (
                    self.open(now, frame.session, network, target, resume),
                    None,
                    false,
                )
            }
            // After its end a client has nothing to say in a session.
            Said::GoesOn(_) | Said::Ends if is_ended => return None,
            Said::GoesOn(peer) => (known?, peer, false),
            Said::Ends => (known?, None, true),
            Said::Idles => return None,
        };
        Some(Current { key, peer, is_last })
    }

    fn open(
        &mut self,
        now: Instant,
        number: u16,
        network: Network,
        target: Target,
        resume: Option<[u8; 8]>,
    ) -> Key {
        self.next += 1;
        let key = Key(self.next);
        let waiting = match network {
            Network::Tcp => Waiting::Stream(Pipe::new(self.limits.from_session)),
            Network::Udp => Waiting::Datagrams {
                queue: VecDeque::new(),
                held: 0,
            },
        };
        let session = Session {
            number,
            target: target.clone(),
            waiting,
            is_open: false,
            taken: now,
            removed: 0,
            last: now,
            is_ended: false,
        };
        self.sessions.insert(key, session);
        self.numbers.insert(number, key);
        self.asks.push_back(Ask::Open {
            key,
            network,
            target,
            resume,
        });
        key
    }

    /// The data of a frame are read, or there were none.
    fn finish_current(&mut self, now: Instant) {
        let Some(current) = self.current.take().filter(|current| current.is_last) else {
            return;
        };
        if let Some(session) = self.sessions.get_mut(&current.key) {
            session.finish(now);
        }
    }

    /// Ends sessions whose time is over.
    fn end_late(&mut self, now: Instant, stream: &mut Duplex) {
        let late: Vec<_> = self
            .deadlines()
            .filter(|(_, at, _)| *at <= now)
            .map(|(key, _, why)| (key, why))
            .collect();
        for (key, why) in late {
            match why {
                Late::Stuck => self.counts.stuck += 1,
                Late::Idle => self.counts.idle += 1,
            }
            // Only a target itself says that a stream is whole.
            let is_stream = self.stream(key).is_some();
            self.end(key, is_stream, stream);
        }
    }

    /// When which session has to end, and why.
    fn deadlines(&self) -> impl Iterator<Item = (Key, Instant, Late)> {
        self.sessions.iter().map(move |(key, session)| {
            let (is_stream, held) = match &session.waiting {
                Waiting::Stream(pipe) => (true, pipe.len()),
                Waiting::Datagrams { held, .. } => (false, *held),
            };
            let mut patience = if is_stream {
                self.patience.idle
            } else {
                self.patience.idle_udp
            };
            if session.is_ended {
                patience = patience.min(self.patience.after_client);
            }
            let idle = session.last + patience;
            let stuck = self
                .standing
                .filter(|standing| match standing.session {
                    Some(holder) => holder == *key,
                    None => held > 0,
                })
                .filter(|_| is_stream && session.is_open)
                .map(|standing| standing.since.max(session.taken) + self.patience.stuck);
            match stuck {
                Some(stuck) if stuck <= idle => (*key, stuck, Late::Stuck),
                _ => (*key, idle, Late::Idle),
            }
        })
    }

    /// When to call [`Sessions::advance`] even if nothing changes.
    #[must_use]
    pub fn wake_at(&self) -> Option<Instant> {
        self.deadlines().map(|(_, at, _)| at).min()
    }

    /// There is a way to the target now.
    pub fn opened(&mut self, now: Instant, key: Key) {
        if let Some(session) = self.sessions.get_mut(&key) {
            session.is_open = true;
            session.taken = now;
            session.last = now;
        }
    }

    /// Bytes for the target of a stream; whoever takes them calls [`Sessions::advance`] after it.
    /// The end of the pipe is the end for the target. `None`: it is no stream, or is over.
    pub fn stream(&mut self, key: Key) -> Option<&mut Pipe> {
        match &mut self.sessions.get_mut(&key)?.waiting {
            Waiting::Stream(pipe) => Some(pipe),
            Waiting::Datagrams { .. } => None,
        }
    }

    /// The datagram that [`Sessions::datagram`] would take, left where it is.
    #[must_use]
    pub fn first_datagram(&self, key: Key) -> Option<(&Target, &[u8])> {
        match &self.sessions.get(&key)?.waiting {
            Waiting::Stream(_) => None,
            Waiting::Datagrams { queue, .. } => queue.front().map(|(peer, data)| (peer, &data[..])),
        }
    }

    /// The next datagram of a session and whom it is for. Whoever takes them calls
    /// [`Sessions::advance`] after it.
    pub fn datagram(&mut self, key: Key) -> Option<(Target, BytesMut)> {
        match &mut self.sessions.get_mut(&key)?.waiting {
            Waiting::Stream(_) => None,
            Waiting::Datagrams { queue, held } => {
                let datagram = queue.pop_front()?;
                *held -= cost(&datagram.0, &datagram.1);
                Some(datagram)
            }
        }
    }

    /// Who may speak now, beginning after the one that spoke last. Let each say one piece and ask
    /// again. Streams are not among them while the way down is too full.
    #[must_use]
    pub fn turns(&self, stream: &Duplex) -> Vec<Key> {
        let has_room = stream.down.len() < STREAMS;
        let after = self.sessions.range((Excluded(self.spoke), Unbounded));
        let before = self.sessions.range(..=self.spoke);
        after
            .chain(before)
            .filter(|(_, session)| has_room || matches!(session.waiting, Waiting::Datagrams { .. }))
            .map(|(key, _)| *key)
            .collect()
    }

    /// Bytes from the target of a stream, no more than [`PIECE`].
    pub fn say(&mut self, now: Instant, key: Key, bytes: &[u8], stream: &mut Duplex) {
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        debug_assert!(bytes.len() <= PIECE, "a piece too large for its turn");
        session.last = now;
        self.spoke = key;
        if let Some(frame) = data(session.number, None, bytes) {
            stream.down.push(frame);
        }
    }

    /// A datagram for the client and whom it is from; `None`: from the target of the session.
    /// Without room it is lost.
    pub fn say_datagram(
        &mut self,
        now: Instant,
        key: Key,
        peer: Option<(IpAddr, u16)>,
        bytes: &[u8],
        stream: &mut Duplex,
    ) {
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        self.spoke = key;
        match data(session.number, peer, bytes) {
            Some(frame) if frame.len() <= stream.down.room() => {
                // A lost one is no life: the client may be gone.
                session.last = now;
                stream.down.push_joined(frame);
            }
            _ => self.counts.lost += 1,
        }
    }

    /// The target is done, or it has `failed`: there is no way to it, or it broke. The session ends
    /// for both sides. It has failed too if the target did not take all that the client sent:
    /// otherwise the client would think it did.
    pub fn end(&mut self, key: Key, failed: bool, stream: &mut Duplex) {
        let has_rest = self.sessions.get(&key).is_some_and(
            |session| matches!(&session.waiting, Waiting::Stream(pipe) if !pipe.is_empty()),
        );
        if let Some(number) = self.forget(key) {
            stream.down.push_slice(&end(number, failed || has_rest));
        }
    }

    fn forget(&mut self, key: Key) -> Option<u16> {
        let session = self.sessions.remove(&key)?;
        self.numbers.remove(&session.number);
        if let Some(current) = &self.current
            && current.key == key
        {
            // The rest of its data is nobody's.
            self.current = None;
        }
        // If the driver has not heard of it yet, it does not have to.
        let is_new = |ask: &Ask| matches!(ask, Ask::Open { key: new, .. } if *new == key);
        if let Some(at) = self.asks.iter().position(is_new) {
            self.asks.remove(at);
        } else {
            self.asks.push_back(Ask::Close(key));
        }
        Some(session.number)
    }
}

impl Session {
    /// The client says no more. The target may.
    fn finish(&mut self, now: Instant) {
        if let Waiting::Stream(pipe) = &mut self.waiting {
            pipe.finish();
        }
        if !self.is_ended {
            self.is_ended = true;
            self.last = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::Host;

    use super::*;

    const SECOND: Duration = Duration::from_secs(1);
    const PATIENCE: Patience = Patience {
        stuck: Duration::from_secs(5),
        idle: Duration::from_secs(1000),
        idle_udp: Duration::from_secs(30),
        after_client: Duration::from_secs(20),
    };
    const LIMITS: Limits = Limits {
        sessions: 4,
        from_session: 1000,
        together: 1500,
    };
    const TCP: u8 = 1;
    const UDP: u8 = 2;

    struct Bench {
        sessions: Sessions,
        now: Instant,
        stream: Duplex,
    }

    impl Bench {
        fn new() -> Self {
            Self {
                sessions: Sessions::new(LIMITS, PATIENCE),
                now: Instant::now(),
                stream: Duplex::default(),
            }
        }

        fn advance(&mut self) {
            self.sessions.advance(self.now, &mut self.stream).unwrap();
        }

        /// Opens a session and returns its key.
        fn open(&mut self, number: u8, network: u8) -> Key {
            let description = [0, number, 1, 0, network, 1, 187, 1, 192, 0, 2, 7];
            self.stream.up.push_slice(&frame(&description, None));
            self.advance();
            match self.sessions.next_ask() {
                Some(Ask::Open { key, target, .. }) => {
                    assert_eq!(target, peer(7));
                    self.sessions.opened(self.now, key);
                    key
                }
                other => panic!("{other:?}"),
            }
        }

        fn send(&mut self, number: u8, data: &[u8]) {
            let frame = frame(&[0, number, 2, 1], Some(data));
            self.stream.up.push_slice(&frame);
        }

        /// The same when the driver has yet to hear of the end of another one.
        fn open_after_close(&mut self, number: u8) -> Key {
            assert!(matches!(self.sessions.next_ask(), Some(Ask::Close(_))));
            self.open(number, TCP)
        }

        /// How long the sessions may still wait.
        fn left(&self) -> Option<Duration> {
            self.sessions.wake_at().map(|at| at - self.now)
        }

        fn turns(&self) -> Vec<Key> {
            self.sessions.turns(&self.stream)
        }

        fn take(&mut self, key: Key, count: usize) -> usize {
            self.sessions.stream(key).unwrap().skip(count)
        }

        /// What the client gets.
        fn heard(&mut self) -> Vec<u8> {
            let length = self.stream.down.len();
            self.stream.down.take(length).unwrap().to_vec()
        }
    }

    fn peer(last: u8) -> Target {
        Target::new(Host::parse(&format!("192.0.2.{last}")), 443)
    }

    fn frame(description: &[u8], data: Option<&[u8]>) -> Vec<u8> {
        let mut out = (description.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(description);
        if let Some(data) = data {
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn sessions_do_not_mix() {
        let mut bench = Bench::new();
        let [one, two] = [bench.open(1, TCP), bench.open(2, TCP)];
        bench.send(1, b"first");
        bench.send(2, b"second");
        // Nobody's.
        bench.send(9, b"lost");
        bench.send(1, b"+");
        bench.advance();
        assert_eq!(bench.sessions.held(), 12);
        let pipe = bench.sessions.stream(one).unwrap();
        assert_eq!(pipe.take(6).as_deref(), Some(&b"first+"[..]));
        assert_eq!(bench.take(two, 100), 6);
        assert_eq!(bench.sessions.held(), 0);

        bench.sessions.say(bench.now, two, b"hi", &mut bench.stream);
        bench.sessions.end(two, false, &mut bench.stream);
        assert_eq!(
            bench.heard(),
            b"\0\x04\0\x02\x02\x01\0\x02hi\0\x04\0\x02\x03\0"
        );
        assert_eq!(bench.sessions.next_ask(), Some(Ask::Close(two)));
        assert_eq!(bench.sessions.len(), 1);
    }

    #[test]
    fn an_upload_far_faster_than_its_target_arrives_and_so_does_its_neighbour() {
        let mut bench = Bench::new();
        let [slow, other] = [bench.open(1, TCP), bench.open(2, TCP)];
        let mut taken = 0;
        for _ in 0..10 {
            bench.send(1, &[7; 2000]);
        }
        bench.send(2, b"neighbour");
        // A tenth of what the session may hold every second, for far longer than a stuck one gets.
        while taken < 20_000 {
            bench.advance();
            assert!(bench.sessions.held() <= LIMITS.together);
            taken += bench.take(slow, 100);
            bench.now += SECOND;
        }
        bench.advance();
        assert_eq!(bench.take(other, 100), 9);
        let counts = bench.sessions.take_counts();
        assert_eq!(counts.stuck, 0);
        assert!(counts.stood > 100 * SECOND, "{counts:?}");
        assert!(bench.heard().is_empty());
    }

    #[test]
    fn a_target_by_drops_is_not_cut_and_one_that_takes_nothing_is() {
        let mut bench = Bench::new();
        let [stuck, other] = [bench.open(1, TCP), bench.open(2, TCP)];
        bench.send(1, &[7; 1200]);
        bench.send(2, b"neighbour");
        bench.advance();
        for _ in 0..10 {
            bench.now += PATIENCE.stuck - SECOND;
            assert_eq!(bench.take(stuck, 1), 1);
            bench.advance();
        }
        // The last byte it took begins the time anew.
        let wake_at = bench.sessions.wake_at().unwrap();
        assert_eq!(wake_at - bench.now, PATIENCE.stuck);
        bench.now = wake_at - SECOND / 1000;
        bench.advance();
        assert_eq!((bench.sessions.len(), bench.take(other, 100)), (2, 0));
        bench.now = wake_at;
        bench.advance();
        assert_eq!(bench.sessions.next_ask(), Some(Ask::Close(stuck)));
        assert_eq!(bench.heard(), end(1, true));
        assert_eq!(bench.sessions.take_counts().stuck, 1);
        // The rest of its data is skipped, and the neighbour goes on.
        assert_eq!(bench.take(other, 100), 9);
        assert_eq!(bench.sessions.held(), 0);
    }

    #[test]
    fn a_silent_target_that_holds_nobody_has_the_usual_time() {
        let mut bench = Bench::new();
        let key = bench.open(1, TCP);
        bench.send(1, &[7; 1000]);
        bench.advance();
        assert_eq!(bench.left(), Some(PATIENCE.idle));
        bench.now += 10 * PATIENCE.stuck;
        // The time begins when it holds the stream, not before.
        bench.send(1, b"+");
        bench.advance();
        assert_eq!(bench.left(), Some(PATIENCE.stuck));
        assert_eq!(bench.take(key, 1), 1);
        bench.advance();
        assert_eq!(bench.left(), Some(PATIENCE.idle));
        bench.now += PATIENCE.idle;
        bench.advance();
        // Not all of it was taken.
        assert_eq!(bench.heard(), end(1, true));
        let counts = bench.sessions.take_counts();
        assert_eq!((counts.stuck, counts.idle), (0, 1));
    }

    #[test]
    fn nobody_is_stuck_before_there_is_a_way() {
        let mut bench = Bench::new();
        let description = [0, 1, 1, 0, TCP, 1, 187, 1, 192, 0, 2, 7];
        bench.stream.up.push_slice(&frame(&description, None));
        bench.send(1, &[7; 1001]);
        bench.advance();
        assert_eq!(bench.left(), Some(PATIENCE.idle));
        bench.now += 10 * PATIENCE.stuck;
        let Some(Ask::Open { key, .. }) = bench.sessions.next_ask() else {
            panic!("not opened");
        };
        bench.sessions.opened(bench.now, key);
        bench.advance();
        assert_eq!(bench.left(), Some(PATIENCE.stuck));
    }

    #[test]
    fn a_silent_session_leaves_whatever_its_neighbours_do() {
        let mut bench = Bench::new();
        let [stream, silent] = [bench.open(1, TCP), bench.open(2, UDP)];
        let from = Some(("192.0.2.8".parse().unwrap(), 443));
        // Anything from the target counts.
        bench.now += PATIENCE.idle_udp - SECOND;
        let (sessions, down) = (&mut bench.sessions, &mut bench.stream);
        sessions.say_datagram(bench.now, silent, from, b".", down);
        assert_eq!(bench.left(), Some(PATIENCE.idle_udp));
        // But not what the client has no room for.
        let room = bench.stream.down.room();
        bench.stream.down.push_slice(&vec![0; room]);
        bench.now += SECOND;
        let (sessions, down) = (&mut bench.sessions, &mut bench.stream);
        sessions.say_datagram(bench.now, silent, from, b".", down);
        assert_eq!(bench.left(), Some(PATIENCE.idle_udp - SECOND));
        bench.heard();
        for _ in 0..PATIENCE.idle_udp.as_secs() {
            bench.send(1, b".");
            bench.now += SECOND;
            bench.advance();
            bench.take(stream, 1);
        }
        assert_eq!(bench.sessions.next_ask(), Some(Ask::Close(silent)));
        assert_eq!(bench.heard(), end(2, false));
        assert_eq!(bench.sessions.len(), 1);
    }

    #[test]
    fn a_session_does_not_answer_for_the_time_of_another() {
        let mut bench = Bench::new();
        let [first, second] = [bench.open(1, TCP), bench.open(2, TCP)];
        bench.sessions.limits.together = 10_000;
        bench.send(2, &[7; 1000]);
        bench.send(1, &[7; 1001]);
        bench.send(2, b"+");
        bench.advance();
        bench.now += PATIENCE.stuck - SECOND;
        assert_eq!(bench.take(first, 1000), 1000);
        bench.advance();
        // Now the second one holds the stream, which it did not until now.
        assert_eq!(bench.left(), Some(PATIENCE.stuck));
        assert_eq!(bench.take(second, 1000), 1000);
        bench.advance();
        assert!(bench.left() > Some(PATIENCE.stuck));
    }

    #[test]
    fn a_full_process_costs_the_stuck_session_and_not_the_others() {
        let mut bench = Bench::new();
        let [stuck, slow, silent] = [1, 2, 3].map(|number| bench.open(number, TCP));
        bench.send(1, &[7; 100]);
        bench.send(2, &[7; 100]);
        bench.advance();
        assert_eq!(bench.left(), Some(PATIENCE.idle));
        bench.sessions.hold(true);
        bench.advance();
        assert_eq!(bench.left(), Some(PATIENCE.stuck));
        for _ in 0..5 {
            bench.now += SECOND;
            assert_eq!(bench.take(slow, 10), 10);
            bench.advance();
        }
        assert_eq!(bench.sessions.next_ask(), Some(Ask::Close(stuck)));
        assert_eq!(bench.sessions.next_ask(), None);
        assert!(bench.sessions.stream(silent).is_some());
        // Read again, nobody is stuck.
        bench.sessions.hold(false);
        bench.advance();
        assert!(bench.left() > Some(PATIENCE.stuck));
    }

    #[test]
    fn at_the_common_limit_only_those_who_take_nothing_end() {
        let mut bench = Bench::new();
        let [stuck, alive] = [bench.open(1, TCP), bench.open(2, TCP)];
        bench.send(1, &[7; 900]);
        bench.send(2, &[7; 900]);
        bench.advance();
        assert_eq!(bench.sessions.held(), LIMITS.together);
        for _ in 0..5 {
            bench.now += SECOND;
            assert_eq!(bench.take(alive, 10), 10);
            bench.advance();
        }
        assert_eq!(bench.sessions.next_ask(), Some(Ask::Close(stuck)));
        assert_eq!(bench.sessions.next_ask(), None);
        assert_eq!(bench.take(alive, 1000), 850);
    }

    #[test]
    fn datagrams_have_their_peers_and_do_not_wait() {
        let mut bench = Bench::new();
        let key = bench.open(1, UDP);
        bench.send(1, b"home");
        let other = [0, 1, 2, 1, UDP, 1, 187, 1, 192, 0, 2, 8];
        bench.stream.up.push_slice(&frame(&other, Some(b"away")));
        for _ in 0..5 {
            bench.send(1, &[7; 400]);
        }
        let stream = bench.open(2, TCP);
        assert!(bench.sessions.held() <= LIMITS.from_session);
        assert_eq!(bench.sessions.take_counts().lost, 4);
        let mut next = || bench.sessions.datagram(key);
        assert_eq!(next(), Some((peer(7), BytesMut::from(&b"home"[..]))));
        assert_eq!(next(), Some((peer(8), BytesMut::from(&b"away"[..]))));
        assert_eq!(next().map(|(_, data)| data.len()), Some(400));
        assert_eq!(next(), None);
        assert_eq!(bench.sessions.held(), 0);
        assert!(bench.sessions.datagram(stream).is_none());

        // Down as well.
        let from = Some(("192.0.2.8".parse().unwrap(), 443));
        let say = |bench: &mut Bench, size| {
            let (sessions, stream) = (&mut bench.sessions, &mut bench.stream);
            sessions.say_datagram(bench.now, key, from, &vec![7; size], stream);
        };
        say(&mut bench, 65_507);
        say(&mut bench, 100);
        assert_eq!(bench.sessions.take_counts().lost, 1);
        assert_eq!(bench.stream.down.len(), 2 + 12 + 2 + 65_507);
    }

    #[test]
    fn sessions_have_a_limit_and_take_turns() {
        let mut bench = Bench::new();
        let keys: Vec<_> = (1..=4).map(|number| bench.open(number, TCP)).collect();
        let description = [0, 5, 1, 1, TCP, 1, 187, 1, 192, 0, 2, 7];
        bench
            .stream
            .up
            .push_slice(&frame(&description, Some(b"data")));
        bench.send(1, b"goes on");
        bench.advance();
        assert_eq!(bench.heard(), end(5, true));
        assert_eq!(bench.sessions.take_counts().refused, 1);
        assert_eq!(bench.take(keys[0], 100), 7);

        assert_eq!(bench.turns(), keys);
        bench
            .sessions
            .say(bench.now, keys[1], b".", &mut bench.stream);
        let expected = [keys[2], keys[3], keys[0], keys[1]];
        assert_eq!(bench.turns(), expected);
    }

    #[test]
    fn a_full_download_leaves_room_for_datagrams_and_answers() {
        let mut bench = Bench::new();
        let [download, call] = [bench.open(1, TCP), bench.open(2, UDP)];
        while bench.turns().contains(&download) {
            let (sessions, stream) = (&mut bench.sessions, &mut bench.stream);
            sessions.say(bench.now, download, &[7; PIECE], stream);
        }
        assert_eq!(bench.turns(), [call]);
        let from = Some(("192.0.2.8".parse().unwrap(), 443));
        for _ in 0..5 {
            let (sessions, stream) = (&mut bench.sessions, &mut bench.stream);
            sessions.say_datagram(bench.now, call, from, &[7; 1400], stream);
        }
        assert_eq!(bench.sessions.take_counts().lost, 0);
        bench.send(1, b"goes on");
        bench.advance();
        assert_eq!(bench.take(download, 100), 7);
    }

    #[test]
    fn little_datagrams_do_not_keep_large_buffers_and_names_are_counted() {
        let mut bench = Bench::new();
        let key = bench.open(1, UDP);
        let mut named = vec![0, 1, 2, 1, UDP, 1, 187, 2, 200];
        named.extend([b'a'; 200]);
        let mut bytes = BytesMut::with_capacity(PIECE);
        bytes.extend_from_slice(&frame(&named, Some(b".")));
        bench.stream.up.push(bytes);
        bench.advance();
        assert_eq!(bench.sessions.held(), DATAGRAM + 200 + 1);
        let (_, datagram) = bench.sessions.datagram(key).unwrap();
        assert!(datagram.capacity() < 100);
        assert_eq!(bench.sessions.held(), 0);
    }

    #[test]
    fn what_was_sent_before_the_end_arrives_however_slowly() {
        let mut bench = Bench::new();
        let key = bench.open(1, TCP);
        bench
            .stream
            .up
            .push_slice(&frame(&[0, 1, 3, 1], Some(&[7; 1000])));
        bench.advance();
        // Ten times as long as a silent target would have.
        for _ in 0..PATIENCE.after_client.as_secs() * 10 {
            bench.now += SECOND;
            assert_eq!(bench.take(key, 5), 5);
            bench.advance();
        }
        assert!(bench.sessions.stream(key).unwrap().is_finished());
        assert!(bench.heard().is_empty());
        assert_eq!(bench.left(), Some(PATIENCE.after_client));
    }

    #[test]
    fn an_end_with_bytes_not_taken_is_a_failure() {
        let mut bench = Bench::new();
        // The target says that it is done, and in the other session it falls silent.
        let done = bench.open(1, TCP);
        bench.send(1, b"rest");
        bench.advance();
        bench.sessions.end(done, false, &mut bench.stream);
        assert_eq!(bench.heard(), end(1, true));

        let silent = bench.open_after_close(2);
        let last = frame(&[0, 2, 3, 1], Some(b"rest"));
        bench.stream.up.push_slice(&last);
        bench.advance();
        assert_eq!(bench.take(silent, 1), 1);
        bench.advance();
        bench.now += PATIENCE.after_client;
        bench.advance();
        assert_eq!(bench.heard(), end(2, true));
    }

    #[test]
    fn a_session_that_is_gone_at_once_is_not_opened() {
        let mut bench = Bench::new();
        let description = [0, 1, 1, 0, TCP, 1, 187, 1, 192, 0, 2, 7];
        for _ in 0..100 {
            bench.stream.up.push_slice(&frame(&description, None));
        }
        bench.advance();
        assert!(matches!(bench.sessions.next_ask(), Some(Ask::Open { .. })));
        assert_eq!(bench.sessions.next_ask(), None);
    }

    #[test]
    fn the_client_ends_a_session_and_the_target_may_still_speak() {
        let mut bench = Bench::new();
        let key = bench.open(1, TCP);
        let last = frame(&[0, 1, 3, 1], Some(b"last"));
        bench.stream.up.push_slice(&last);
        bench.advance();
        assert_eq!(bench.take(key, 100), 4);
        assert!(bench.sessions.stream(key).unwrap().is_finished());
        // Too late, and nobody's.
        bench.send(1, b"more");
        bench.advance();
        assert_eq!((bench.sessions.held(), bench.sessions.len()), (0, 1));
        bench.now += 10 * SECOND;
        bench
            .sessions
            .say(bench.now, key, b"answer", &mut bench.stream);
        let wake_at = bench.now + PATIENCE.after_client;
        assert_eq!(bench.sessions.wake_at(), Some(wake_at));
        bench.heard();
        bench.now = wake_at;
        bench.advance();
        // The answer may have been cut.
        assert_eq!(bench.heard(), end(1, true));
        assert_eq!(bench.sessions.take_counts().stuck, 0);
    }

    #[test]
    fn the_end_of_the_connection_comes_after_the_last_session() {
        let mut bench = Bench::new();
        let key = bench.open(1, TCP);
        bench.stream.up.finish();
        bench.advance();
        assert!(bench.sessions.stream(key).unwrap().is_ended());
        assert!(!bench.stream.down.is_ended());
        bench.sessions.end(key, false, &mut bench.stream);
        bench.advance();
        assert!(bench.stream.down.is_ended());
        assert_eq!(bench.heard(), end(1, false));
    }

    #[test]
    fn a_number_in_use_goes_to_the_new_session() {
        let mut bench = Bench::new();
        let old = bench.open(1, TCP);
        bench.send(1, b"old");
        let description = [0, 1, 1, 1, TCP, 1, 187, 1, 192, 0, 2, 7];
        let again = frame(&description, Some(b"new"));
        bench.stream.up.push_slice(&again);
        bench.advance();
        assert_eq!(bench.sessions.next_ask(), Some(Ask::Close(old)));
        let Some(Ask::Open { key, .. }) = bench.sessions.next_ask() else {
            panic!("not opened");
        };
        assert!(bench.sessions.stream(old).is_none());
        assert_eq!((bench.sessions.len(), bench.sessions.held()), (1, 3));
        assert_eq!(bench.take(key, 100), 3);
    }

    #[test]
    fn a_client_that_does_not_read_is_not_heard() {
        let mut bench = Bench::new();
        let description = [0, 5, 1, 0, TCP, 1, 187, 1, 192, 0, 2, 7];
        bench.stream.down.push_slice(&vec![0; 1 << 16]);
        bench.stream.up.push_slice(&frame(&description, None));
        bench.advance();
        assert!(!bench.stream.up.is_empty() && bench.sessions.is_empty());
        bench.heard();
        bench.advance();
        assert!(bench.stream.up.is_empty());
    }
}
