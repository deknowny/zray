//! The client on one QUIC connection: the token, then TCP streams and UDP sessions.
//!
//! The server never says that it let us in, nor that it reached a target. So nothing here waits
//! for either; a server that does not like what it hears closes the stream or the connection.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use zray_machine::quic::{Liveness, Quic, Read, Sending};
use zray_machine::{
    DialError, Env, PacketDuplex, Reason, SessionId, Stage, StreamEntry, StreamId, StreamState,
    Streams, Target,
};

use crate::command::{self, LONGEST_PACKET, Reassembler};

/// The code to close the QUIC connection with, and to give up streams with.
pub const CLOSE_CODE: u32 = 0;

/// Half of the shortest idle timeout servers are known to have: one may be lost.
const HEARTBEAT: Duration = Duration::from_secs(5);

/// Packets on streams of their own that QUIC has not taken yet, or that have not come whole.
/// More are lost, as in a socket's buffer.
const MAX_CARRIERS: usize = 64;

const READ: usize = 16 * 1024;

/// How long the server may take nothing of what is left when the application has ended after an
/// empty answer. Longer than a pause of a phone's network; a connection that has died ends sooner,
/// by QUIC's idle timeout.
const PATIENCE: Duration = Duration::from_secs(300);

/// A stream given up is reset only when the server must have its command: a reset that comes first makes
/// some servers close the whole connection. QUIC does not say when the command has come, so the server
/// must have been heard, without a silence, for three round trips and this long after it left.
const SPARE: Duration = Duration::from_secs(1);

/// Whether it has left is not told either. It has if nothing waits any more, or if every stream has had so
/// many turns.
const TURNS: u64 = 4;

/// How often a server that says nothing by itself is asked meanwhile, if it answers. In a silence one
/// question is enough: QUIC repeats it.
const QUESTION: Duration = Duration::from_millis(250);

/// All a server says about a wrong password is that it closes the connection, and some end the stream just
/// before. So an end without an answer waits this long for the reason, as long as the server has not answered
/// anything on this connection.
const REASON: Duration = Duration::from_millis(250);

/// How packets travel. The server answers a session the way it was opened.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum UdpMode {
    /// QUIC datagrams.
    #[default]
    Datagrams,
    /// One unidirectional stream per packet.
    Streams,
}

/// The machine. Call [`Client::log_in`] once the QUIC handshake is over, then
/// [`Client::advance`] after any change.
pub struct Client<S> {
    uuid: [u8; 16],
    udp_mode: UdpMode,
    logged_in: bool,
    /// Commands and packets on their way out, each on a stream that ends with it.
    leaving: Vec<(S, Bytes)>,
    /// Commands that wait for a stream.
    waiting: Vec<Vec<u8>>,
    /// Streams of the server: one packet each.
    coming: Vec<(S, BytesMut)>,
    /// Streams that the server ended without a word, until the application drops them.
    doubted: BTreeSet<StreamId>,
    tcp: BTreeMap<StreamId, Tcp<S>>,
    /// Given up by the application, not yet reset.
    late: Vec<Late<S>>,
    hearing: Hearing,
    /// When the server was asked for a sign of life for their sake.
    asked_at: Option<Instant>,
    udp: BTreeMap<SessionId, Session>,
    next_session: u16,
    reassembler: Reassembler,
    beat_at: Option<Instant>,
    has_answered: bool,
    /// The connection has ended: the reason is known.
    is_over: bool,
    relays_udp: bool,
}

struct Tcp<S> {
    /// The command, until there is a stream for it.
    request: Vec<u8>,
    stream: Option<S>,
    /// Taken from the application (or our request), not yet accepted by QUIC.
    unsent: Bytes,
    /// The whole command, once QUIC has taken it.
    command: Option<Mark>,
    /// The server has read the command.
    is_known: bool,
    finished: bool,
    /// The target has said something.
    is_answered: bool,
    /// When the server ended the stream before that. Nobody hears of it before [`REASON`].
    ended_at: Option<Instant>,
    /// So it has, and that was no refusal. It may do so also when it could not reach the
    /// target, and TUIC has no word for that. But the target may also read on, so the application
    /// sees an ordinary end and goes on sending; its own end is the error.
    is_empty: bool,
    /// After such an end and the application's: when to stop waiting for the server.
    given_up_at: Option<Instant>,
    /// The server does not read any more.
    is_refused: bool,
}

/// A stream the application has given up before the server can be known to have its command.
struct Late<S> {
    stream: S,
    /// The rest of the command. What the application wrote is not sent on.
    unsent: Bytes,
    command: Option<Mark>,
}

/// Something written, on its way to the server.
#[derive(Clone, Copy, Debug)]
struct Mark {
    /// When QUIC took it, and then when it had left.
    at: Instant,
    has_left: bool,
    /// After so many pieces every stream has had its turns since.
    pieces: u64,
}

impl Mark {
    fn new(now: Instant, hearing: &Hearing) -> Self {
        Self {
            at: now,
            has_left: false,
            pieces: hearing.sending.pieces + TURNS * hearing.streams,
        }
    }

    /// It must have come, though it was lost once or twice.
    fn has_come(&mut self, now: Instant, hearing: &Hearing) -> bool {
        let Sending { pieces, idle_at } = hearing.sending;
        let has_turned = pieces >= self.pieces;
        if !self.has_left {
            if has_turned || idle_at > Some(self.at) {
                *self = Self::new(now, hearing);
                self.has_left = true;
            }
            return false;
        }
        // What was lost waits for its turn again.
        let time = 3 * hearing.round_trip + SPARE;
        hearing.has_heard(self.at, time) && (has_turned || idle_at >= Some(self.at + time))
    }
}

/// How long the server has been heard without a silence.
#[derive(Default)]
struct Hearing {
    since: Option<Instant>,
    last: Option<Instant>,
    round_trip: Duration,
    sending: Sending,
    /// How many streams may have something to send.
    streams: u64,
}

impl Hearing {
    fn listen(&mut self, quic: &impl Liveness, streams: usize) {
        self.sending = quic.sending();
        self.streams = streams as u64;
        self.round_trip = quic.round_trip().unwrap_or_default();
        let heard_at = quic.heard_at();
        let is_new = match (self.last, heard_at) {
            (Some(last), Some(at)) => at > last + 2 * (self.round_trip + QUESTION),
            _ => true,
        };
        if is_new {
            self.since = heard_at;
        }
        self.last = heard_at;
    }

    /// It has been heard for so long after `at`, all the time.
    fn has_heard(&self, at: Instant, time: Duration) -> bool {
        let start = self.since.map(|since| since.max(at));
        start.is_some_and(|start| self.last >= Some(start + time))
    }
}

#[derive(Debug, Default)]
struct Session {
    packets: PacketDuplex,
    next_packet: u16,
    /// The server has heard of it, or will.
    is_known: bool,
}

/// Without the UUID, and without the token that waits to be sent.
impl<S> std::fmt::Debug for Client<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Client")
            .field("udp_mode", &self.udp_mode)
            .field("logged_in", &self.logged_in)
            .field("tcp", &self.tcp.len())
            .field("udp", &self.udp.len())
            .finish_non_exhaustive()
    }
}

impl<S: Copy + Ord> Client<S> {
    #[must_use]
    pub fn new(uuid: [u8; 16], udp_mode: UdpMode) -> Self {
        Self {
            uuid,
            udp_mode,
            logged_in: false,
            leaving: Vec::new(),
            waiting: Vec::new(),
            coming: Vec::new(),
            doubted: BTreeSet::new(),
            tcp: BTreeMap::new(),
            late: Vec::new(),
            hearing: Hearing::default(),
            asked_at: None,
            udp: BTreeMap::new(),
            next_session: 0,
            reassembler: Reassembler::default(),
            beat_at: None,
            has_answered: false,
            is_over: false,
            relays_udp: true,
        }
    }

    /// `token`: 32 bytes of the TLS connection's keying material (RFC 8446, 7.5) with the UUID's
    /// 16 bytes as the label and the password as the context.
    pub fn log_in(&mut self, token: &[u8; 32]) {
        if !self.logged_in {
            self.logged_in = true;
            let request = command::authenticate(&self.uuid, token);
            self.waiting.insert(0, request);
        }
    }

    #[must_use]
    pub const fn is_logged_in(&self) -> bool {
        self.logged_in
    }

    /// The server has sent something that only a client it let in gets.
    #[must_use]
    pub const fn has_answered(&self) -> bool {
        self.has_answered
    }

    /// False: packets were to travel in datagrams, and the server takes none. Known after the
    /// first [`Client::advance`] that follows the login.
    #[must_use]
    pub const fn relays_udp(&self) -> bool {
        self.relays_udp
    }

    /// Starts a TCP connection to `target`. The application may write at once.
    pub fn open_tcp(&mut self, streams: &mut Streams, target: &Target) -> StreamId {
        let id = streams.add();
        if let Some(request) = command::connect(target) {
            let tcp = Tcp {
                request,
                stream: None,
                unsent: Bytes::new(),
                command: None,
                is_known: false,
                finished: false,
                is_answered: false,
                ended_at: None,
                is_empty: false,
                given_up_at: None,
                is_refused: false,
            };
            self.tcp.insert(id, tcp);
        } else if let Some(entry) = streams.get_mut(id) {
            entry.state = StreamState::Failed(DialError::new(
                Stage::Target,
                Reason::Unsupported,
                "TUIC takes names of 1 to 255 bytes",
            ));
        }
        id
    }

    /// The server has ended the stream without a word: it fails after the application's end, or
    /// has failed already.
    #[must_use]
    pub fn doubts_end(&self, id: StreamId) -> bool {
        self.doubted.contains(&id)
    }

    /// How many bytes of a stream were taken from the application and wait for QUIC to take them.
    #[must_use]
    pub fn unsent(&self, id: StreamId) -> usize {
        self.tcp.get(&id).map_or(0, |tcp| tcp.unsent.len())
    }

    /// Starts a UDP session: a port of its own on the server.
    pub fn open_udp(&mut self) -> SessionId {
        // Numbers come round; one still in use is not given again.
        let free = (0..=u16::MAX)
            .map(|step| self.next_session.wrapping_add(step))
            .find(|number| !self.udp.contains_key(&SessionId(u32::from(*number))))
            .unwrap_or(self.next_session);
        self.next_session = free.wrapping_add(1);
        let id = SessionId(u32::from(free));
        self.udp.insert(id, Session::default());
        id
    }

    /// The datagrams of a session.
    pub fn udp(&mut self, session: SessionId) -> Option<&mut PacketDuplex> {
        self.udp.get_mut(&session).map(|entry| &mut entry.packets)
    }

    /// Ends a session; the server frees its port.
    pub fn close_udp(&mut self, session: SessionId) {
        if self
            .udp
            .remove(&session)
            .is_some_and(|entry| entry.is_known)
        {
            self.waiting.push(command::dissociate(session.0 as u16));
        }
    }

    /// The connection has ended. What has not been told of its streams by now is told by the reason.
    pub const fn end(&mut self) {
        self.is_over = true;
    }

    /// Does whatever is possible now. `is_alive`: the server was heard since the last stream was
    /// asked for; that is all there is to know about a stream before its first bytes.
    pub fn advance<Q: Quic<Stream = S> + Liveness>(
        &mut self,
        env: &mut Env<'_>,
        quic: &mut Q,
        streams: &mut Streams,
        is_alive: bool,
    ) {
        if !self.logged_in {
            return;
        }
        self.relays_udp = self.udp_mode == UdpMode::Streams || quic.max_datagram_size().is_some();
        while !self.waiting.is_empty()
            && let Some(stream) = quic.open_uni()
        {
            self.leaving.push((stream, self.waiting.remove(0).into()));
        }
        self.doubted.retain(|id| streams.get_mut(*id).is_some());
        // One more has said who we are.
        let count = self.tcp.len() + self.late.len() + self.leaving.len() + 1;
        self.hearing.listen(quic, count);
        self.tcp.retain(|id, tcp| {
            tcp.is_known |= tcp.is_answered;
            if !tcp.is_known
                && let Some(command) = &mut tcp.command
            {
                tcp.is_known = command.has_come(env.now, &self.hearing);
            }
            let Some(entry) = streams.get_mut(*id) else {
                self.late.extend(tcp.abandon(quic));
                return false;
            };
            if entry.abandoned {
                self.late.extend(tcp.abandon(quic));
                streams.remove(*id);
                return false;
            }
            // Whoever has answered once lets us in.
            let is_reason_due = match tcp.ended_at {
                _ if self.has_answered => true,
                Some(at) => !self.is_over && env.now >= at + REASON,
                None => false,
            };
            let result = tcp.advance(
                (env.now, &self.hearing),
                quic,
                entry,
                (is_alive, is_reason_due),
            );
            if tcp.is_empty {
                self.doubted.insert(*id);
            }
            match result {
                Ok(has_answered) => {
                    self.has_answered |= has_answered;
                    true
                }
                Err(error) => {
                    self.late.extend(tcp.abandon(quic));
                    entry.state = StreamState::Failed(error);
                    false
                }
            }
        });
        self.reset_late(env.now, quic);
        self.send_packets(quic);
        self.leaving.retain_mut(|(stream, unsent)| {
            // Stopped: nobody wants it.
            let sent = quic.write(*stream, unsent).unwrap_or(unsent.len());
            let _ = unsent.split_to(sent);
            if unsent.is_empty() {
                quic.finish(*stream);
            }
            !unsent.is_empty()
        });
        self.receive_packets(env.now, quic);
        self.beat(env.now, quic);
    }

    /// When to call [`Client::advance`] although nothing has happened.
    #[must_use]
    pub fn wake_at(&self) -> Option<Instant> {
        let given_up = self.tcp.values().filter_map(|tcp| tcp.given_up_at);
        // Once the connection has ended, nothing comes of that time any more.
        let ended = (self.tcp.values()).filter(|tcp| !tcp.is_empty && !self.is_over);
        let told = ended.filter_map(|tcp| Some(tcp.ended_at? + REASON));
        given_up
            .chain(told)
            .chain(self.beat_at)
            .chain(self.ask_at())
            .min()
    }

    /// Resets the streams whose command the server must have by now.
    fn reset_late<Q: Quic<Stream = S> + Liveness>(&mut self, now: Instant, quic: &mut Q) {
        self.late.retain_mut(|late| {
            if late.command.is_none() {
                let Ok(sent) = quic.write(late.stream, &late.unsent) else {
                    // The server has given it up as well.
                    return false;
                };
                let _ = late.unsent.split_to(sent);
                let is_taken = late.unsent.is_empty();
                late.command = is_taken.then(|| Mark::new(now, &self.hearing));
            }
            let command = late.command.as_mut();
            let is_known = command.is_some_and(|command| command.has_come(now, &self.hearing));
            if is_known {
                quic.reset(late.stream, CLOSE_CODE);
            }
            !is_known
        });
        if self.late.is_empty() {
            self.asked_at = None;
        } else if self.asked_at.is_none() || self.ask_at().is_some_and(|at| now >= at) {
            quic.check(now);
            self.asked_at = Some(now);
        }
    }

    /// When to ask again; `None`: not before the last question is answered.
    fn ask_at(&self) -> Option<Instant> {
        let asked_at = self.asked_at?;
        (self.hearing.last > Some(asked_at)).then_some(asked_at + QUESTION)
    }

    fn send_packets<Q: Quic<Stream = S>>(&mut self, quic: &mut Q) {
        let limit = match self.udp_mode {
            UdpMode::Streams => LONGEST_PACKET,
            UdpMode::Datagrams => match quic.max_datagram_size() {
                Some(limit) => limit,
                None => return,
            },
        };
        for (id, session) in &mut self.udp {
            while let Some(packet) = session.packets.up.pop() {
                session.next_packet = session.next_packet.wrapping_add(1);
                // `None`: larger than any UDP packet can be. Nobody could deliver it.
                let Some(pieces) =
                    command::packets(id.0 as u16, session.next_packet, &packet, limit)
                else {
                    continue;
                };
                session.is_known = true;
                for piece in pieces {
                    if self.udp_mode == UdpMode::Datagrams {
                        quic.send_datagram(piece);
                    } else if self.leaving.len() < MAX_CARRIERS
                        && let Some(stream) = quic.open_uni()
                    {
                        self.leaving.push((stream, piece));
                    }
                }
            }
        }
    }

    fn receive_packets<Q: Quic<Stream = S>>(&mut self, now: Instant, quic: &mut Q) {
        while let Some(datagram) = quic.read_datagram() {
            self.receive(now, datagram);
        }
        while let Some(stream) = quic.accept_uni() {
            if self.coming.len() < MAX_CARRIERS {
                self.coming.push((stream, BytesMut::new()));
            } else {
                quic.stop(stream, CLOSE_CODE);
            }
        }
        let mut whole = Vec::new();
        self.coming.retain_mut(|(stream, taken)| {
            loop {
                match quic.read(*stream, READ) {
                    Read::Data(data) if taken.len() + data.len() <= LONGEST_PACKET => {
                        taken.extend_from_slice(&data);
                    }
                    Read::Data(_) => {
                        quic.stop(*stream, CLOSE_CODE);
                        return false;
                    }
                    Read::Blocked => return true,
                    Read::End => {
                        whole.push(taken.split().freeze());
                        return false;
                    }
                    Read::Reset => return false,
                }
            }
        });
        for packet in whole {
            self.receive(now, packet);
        }
    }

    fn receive(&mut self, now: Instant, packet: Bytes) {
        let Some((session, packet)) = self.reassembler.push(now, packet) else {
            return;
        };
        self.has_answered = true;
        if let Some(session) = self.udp.get_mut(&SessionId(u32::from(session))) {
            session.packets.down.push_newest(packet);
        }
    }

    /// While there is something to keep the connection for.
    fn beat<Q: Quic<Stream = S>>(&mut self, now: Instant, quic: &mut Q) {
        if self.tcp.is_empty() && self.udp.is_empty() {
            self.beat_at = None;
        } else if now >= *self.beat_at.get_or_insert(now + HEARTBEAT) {
            self.beat_at = Some(now + HEARTBEAT);
            if quic.max_datagram_size().is_some() {
                quic.send_datagram(Bytes::copy_from_slice(&command::heartbeat()));
            }
        }
    }
}

impl<S: Copy + Ord> Tcp<S> {
    /// True: the target's bytes have come. `is_reason_due`: an end without an answer is told now.
    fn advance<Q: Quic<Stream = S>>(
        &mut self,
        (now, hearing): (Instant, &Hearing),
        quic: &mut Q,
        entry: &mut StreamEntry,
        (is_alive, is_reason_due): (bool, bool),
    ) -> Result<bool, DialError> {
        let stream = match self.stream {
            Some(stream) => stream,
            None => {
                let Some(stream) = quic.open_bi() else {
                    return Ok(false);
                };
                self.unsent = std::mem::take(&mut self.request).into();
                *self.stream.insert(stream)
            }
        };
        let before = entry.pipes.up.version();
        let waiting = self.unsent.len();
        self.send((now, hearing), quic, stream, entry);
        let is_sent = (before, waiting) != (entry.pipes.up.version(), self.unsent.len());
        let mut has_answered = false;
        while self.ended_at.is_none() && entry.pipes.down.room() > 0 && !entry.pipes.down.is_ended()
        {
            match quic.read(stream, entry.pipes.down.room()) {
                Read::Data(data) => {
                    has_answered = true;
                    self.is_answered = true;
                    entry.pipes.down.push(BytesMut::from(data));
                }
                Read::Blocked => break,
                Read::End if self.is_answered => entry.pipes.down.finish(),
                Read::End => self.ended_at = Some(now),
                Read::Reset => {
                    self.is_known = true;
                    let detail = "the server gave the stream up: it could not reach the target, \
                                  or lost it";
                    return Err(DialError::new(Stage::Target, Reason::Closed, detail));
                }
            }
        }
        if self.ended_at.is_some() && is_reason_due && !self.is_empty {
            self.is_empty = true;
            // An application that has said its last is told below.
            if !entry.pipes.up.is_ended() {
                entry.pipes.down.finish();
            }
        }
        if self.is_empty {
            if entry.pipes.up.is_ended() && (is_sent || self.given_up_at.is_none()) {
                self.given_up_at = Some(now + PATIENCE);
            }
            if self.finished || self.is_refused {
                let detail = "closed after an empty answer: unreachable target, or a target that \
                              said nothing";
                return Err(DialError::new(Stage::Proxy, Reason::Closed, detail));
            }
            if self.given_up_at.is_some_and(|at| now >= at) {
                let detail = "the server ended without an answer and takes no more of the upload";
                return Err(DialError::new(Stage::Proxy, Reason::Timeout, detail));
            }
        }
        if is_alive || has_answered || entry.pipes.down.is_ended() {
            entry.state = StreamState::Open;
        }
        Ok(has_answered)
    }

    /// The server may stop reading while the target still talks: then what the application
    /// writes is dropped, and the other direction goes on.
    fn send<Q: Quic<Stream = S>>(
        &mut self,
        (now, hearing): (Instant, &Hearing),
        quic: &mut Q,
        stream: S,
        entry: &mut StreamEntry,
    ) {
        while !self.finished {
            if self.unsent.is_empty() {
                match entry.pipes.up.pop() {
                    Some(chunk) => self.unsent = chunk.freeze(),
                    None => {
                        if entry.pipes.up.is_finished() {
                            quic.finish(stream);
                            self.finished = true;
                        }
                        return;
                    }
                }
            }
            let sent = quic.write(stream, &self.unsent).unwrap_or_else(|_| {
                self.is_refused = true;
                self.unsent.len()
            });
            let _ = self.unsent.split_to(sent);
            if !self.unsent.is_empty() {
                return;
            }
            self.command.get_or_insert_with(|| Mark::new(now, hearing));
        }
    }

    /// `Some`: it cannot be reset yet.
    fn abandon<Q: Quic<Stream = S>>(&mut self, quic: &mut Q) -> Option<Late<S>> {
        let stream = self.stream.take()?;
        let late = (!self.finished && !self.is_known && !self.is_refused).then(|| Late {
            stream,
            unsent: match self.command {
                Some(_) => Bytes::new(),
                None => std::mem::take(&mut self.unsent),
            },
            command: self.command,
        });
        if !self.finished && late.is_none() {
            quic.reset(stream, CLOSE_CODE);
        }
        quic.stop(stream, CLOSE_CODE);
        late
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use zray_machine::quic::{QuicStreams, Stopped};
    use zray_machine::{Host, Packet, SeededRandom};

    use super::*;

    /// A connection that remembers what was sent. Two-way streams are even.
    #[derive(Default)]
    struct Fake {
        opened: u32,
        /// How many more streams the server allows.
        allowed: usize,
        sent: BTreeMap<u32, (Vec<u8>, bool)>,
        given_up: Vec<u32>,
        resets: Vec<u32>,
        heard_at: Option<Instant>,
        sending: Sending,
        /// Something always waits to leave.
        is_busy: bool,
        questions: usize,
        answers: BTreeMap<u32, VecDeque<Read>>,
        accepted: VecDeque<u32>,
        datagrams: Vec<Bytes>,
        incoming: VecDeque<Bytes>,
        /// The server takes no more.
        is_stuck: bool,
        takes_no_datagrams: bool,
    }

    impl Fake {
        fn open(&mut self, parity: u32) -> Option<u32> {
            self.allowed = self.allowed.checked_sub(1)?;
            self.opened += 1;
            let id = self.opened * 2 + parity;
            self.sent.insert(id, (Vec::new(), false));
            Some(id)
        }

        /// What was sent on finished one-way streams.
        fn commands(&self) -> Vec<&[u8]> {
            let done = |(id, (data, is_finished)): (&u32, &'_ (Vec<u8>, bool))| {
                (id % 2 == 1 && *is_finished).then_some(data.len())
            };
            let ids = self
                .sent
                .iter()
                .filter(|(id, sent)| done((id, sent)).is_some());
            ids.map(|(_, (data, _))| &data[..]).collect()
        }
    }

    impl QuicStreams for Fake {
        type Stream = u32;

        fn open_bi(&mut self) -> Option<u32> {
            self.open(0)
        }

        fn open_uni(&mut self) -> Option<u32> {
            self.open(1)
        }

        fn accept_uni(&mut self) -> Option<u32> {
            self.accepted.pop_front()
        }

        fn read(&mut self, stream: u32, _max: usize) -> Read {
            let answers = self.answers.get_mut(&stream);
            answers
                .and_then(VecDeque::pop_front)
                .unwrap_or(Read::Blocked)
        }

        /// Seven bytes at a time: nothing may rely on whole writes.
        fn write(&mut self, stream: u32, data: &[u8]) -> Result<usize, Stopped> {
            let count = if self.is_stuck { 0 } else { data.len().min(7) };
            let sent = self.sent.get_mut(&stream).ok_or(Stopped)?;
            sent.0.extend_from_slice(&data[..count]);
            Ok(count)
        }

        fn finish(&mut self, stream: u32) {
            self.sent.get_mut(&stream).unwrap().1 = true;
        }

        fn reset(&mut self, stream: u32, _code: u32) {
            self.resets.push(stream);
            self.given_up.push(stream);
        }

        fn stop(&mut self, stream: u32, _code: u32) {
            self.given_up.push(stream);
        }
    }

    impl Liveness for Fake {
        fn check(&mut self, _now: Instant) {
            self.questions += 1;
        }

        fn heard_at(&self) -> Option<Instant> {
            self.heard_at
        }

        fn round_trip(&self) -> Option<Duration> {
            Some(Duration::from_millis(100))
        }

        fn sending(&self) -> Sending {
            self.sending
        }
    }

    impl Quic for Fake {
        fn max_datagram_size(&mut self) -> Option<usize> {
            (!self.takes_no_datagrams).then_some(100)
        }

        fn send_datagram(&mut self, datagram: Bytes) {
            self.datagrams.push(datagram);
        }

        fn read_datagram(&mut self) -> Option<Bytes> {
            self.incoming.pop_front()
        }
    }

    struct Bed {
        start: Instant,
        quic: Fake,
        streams: Streams,
        client: Client<u32>,
    }

    impl Bed {
        fn new(udp_mode: UdpMode) -> Self {
            Self {
                start: Instant::now(),
                quic: Fake {
                    allowed: 1_000,
                    ..Fake::default()
                },
                streams: Streams::default(),
                client: Client::new([1; 16], udp_mode),
            }
        }

        /// As often as it takes for what is written to leave.
        fn at(&mut self, seconds: u64, is_alive: bool) {
            self.at_ms(seconds * 1000, is_alive);
        }

        /// The same with the server heard at this very moment.
        fn heard_at_ms(&mut self, millis: u64) {
            self.quic.heard_at = Some(self.start + Duration::from_millis(millis));
            if !self.quic.is_busy {
                self.quic.sending.idle_at = self.quic.heard_at;
            }
            self.at_ms(millis, true);
        }

        fn at_ms(&mut self, millis: u64, is_alive: bool) {
            for _ in 0..50 {
                let env = &mut Env {
                    now: self.start + Duration::from_millis(millis),
                    unix_time: Duration::ZERO,
                    random: &mut SeededRandom(1),
                };
                let (quic, streams) = (&mut self.quic, &mut self.streams);
                self.client.advance(env, quic, streams, is_alive);
            }
        }
    }

    fn target() -> Target {
        Target::new(Host::parse("chat.example"), 443)
    }

    fn packet(size: usize) -> Packet {
        Packet {
            payload: vec![7; size].into(),
            peer: target(),
        }
    }

    #[test]
    fn the_token_goes_first_and_streams_open_without_an_answer() {
        let mut bed = Bed::new(UdpMode::Datagrams);
        let id = bed.client.open_tcp(&mut bed.streams, &target());
        let pipes = &mut bed.streams.get_mut(id).unwrap().pipes;
        pipes.up.push_slice(b"question");
        pipes.up.finish();
        bed.at(0, true);
        assert!(bed.quic.sent.is_empty(), "no token yet");
        bed.client.log_in(&[2; 32]);
        bed.client.log_in(&[3; 32]);
        let shown = format!("{:?}", bed.client);
        assert!(
            !shown.contains("1, 1") && !shown.contains("2, 2"),
            "{shown}"
        );
        bed.at(0, false);
        assert_eq!(
            bed.quic.commands(),
            [command::authenticate(&[1; 16], &[2; 32])]
        );
        // The authentication took the first stream.
        let request = [&command::connect(&target()).unwrap()[..], b"question"].concat();
        assert_eq!(bed.quic.sent[&4], (request, true));
        let state = |bed: &mut Bed| bed.streams.get_mut(id).unwrap().state.clone();
        assert_eq!(state(&mut bed), StreamState::Opening);
        bed.at(1, true);
        assert_eq!(state(&mut bed), StreamState::Open);
        assert!(!bed.client.has_answered());
        let answer = [Read::Data(Bytes::from_static(b"answer")), Read::End];
        bed.quic.answers.insert(4, answer.into());
        bed.at(1, true);
        let down = &mut bed.streams.get_mut(id).unwrap().pipes.down;
        assert_eq!(down.pop().unwrap(), &b"answer"[..]);
        assert!(down.is_finished() && bed.client.has_answered());
    }

    fn is_failed(bed: &mut Bed, id: StreamId) -> bool {
        let state = &bed.streams.get_mut(id).unwrap().state;
        matches!(state, StreamState::Failed(error) if error.reason == Reason::Closed)
    }

    /// The target ended its side at once and reads on.
    #[test]
    fn an_upload_goes_on_after_an_empty_answer() {
        let mut bed = Bed::new(UdpMode::Datagrams);
        bed.client.log_in(&[2; 32]);
        let id = bed.client.open_tcp(&mut bed.streams, &target());
        bed.at(0, true);
        bed.client.has_answered = true;
        bed.quic.answers.insert(4, [Read::End].into());
        for second in [0, 60, 3_600] {
            let entry = bed.streams.get_mut(id).unwrap();
            entry.pipes.up.push_slice(b"more");
            bed.at(second, true);
            assert!(!is_failed(&mut bed, id));
            assert!(bed.streams.get_mut(id).unwrap().pipes.down.is_finished());
            assert!(bed.client.doubts_end(id));
        }
        bed.streams.get_mut(id).unwrap().pipes.up.finish();
        bed.at(3_601, true);
        assert!(is_failed(&mut bed, id));
        let (sent, is_finished) = &bed.quic.sent[&4];
        assert!(sent.ends_with(b"moremoremore") && *is_finished);
    }

    /// The end of a stream may be the first half of a refusal; the other is the end of the connection.
    #[test]
    fn an_empty_answer_of_a_server_that_never_answered_waits_for_the_reason() {
        for has_ended in [false, true] {
            for (is_over, answers) in [(false, false), (true, false), (false, true)] {
                let mut bed = Bed::new(UdpMode::Datagrams);
                bed.client.log_in(&[2; 32]);
                let id = bed.client.open_tcp(&mut bed.streams, &target());
                let other = bed.client.open_tcp(&mut bed.streams, &target());
                if has_ended {
                    bed.streams.get_mut(id).unwrap().pipes.up.finish();
                }
                bed.at_ms(0, true);
                bed.quic.answers.insert(4, [Read::End].into());
                let is_told = |bed: &mut Bed| {
                    let is_failed = is_failed(bed, id);
                    let is_ended = bed.streams.get_mut(id).unwrap().pipes.down.is_ended();
                    assert!(!(is_failed && is_ended));
                    assert_eq!(bed.client.doubts_end(id), is_failed || is_ended);
                    // Whoever has said his last must not see an ordinary end.
                    assert!(!if has_ended { is_ended } else { is_failed });
                    is_failed || is_ended
                };
                bed.at_ms(1, true);
                bed.at_ms(250, true);
                assert!(!is_told(&mut bed));
                let at = bed.start + Duration::from_millis(251);
                assert_eq!(bed.client.wake_at(), Some(at));
                if is_over {
                    bed.client.end();
                }
                if answers {
                    let answer = Read::Data(Bytes::from_static(b"answer"));
                    bed.quic.answers.insert(6, [answer].into());
                    bed.at_ms(250, true);
                    assert!(is_told(&mut bed) && !is_failed(&mut bed, other));
                }
                for millis in [251, 10_000] {
                    bed.at_ms(millis, true);
                    assert_eq!(is_told(&mut bed), !is_over);
                    // Or whoever goes by it would never sleep.
                    let now = bed.start + Duration::from_millis(millis);
                    assert!(bed.client.wake_at().is_none_or(|at| at > now), "{millis}");
                }
            }
        }
    }

    /// The application has ended before: it must not see an ordinary end.
    #[test]
    fn an_empty_answer_after_our_end_is_no_ordinary_end() {
        let mut bed = Bed::new(UdpMode::Datagrams);
        bed.client.log_in(&[2; 32]);
        let id = bed.client.open_tcp(&mut bed.streams, &target());
        bed.streams.get_mut(id).unwrap().pipes.up.finish();
        bed.at(0, true);
        bed.client.has_answered = true;
        bed.quic.answers.insert(4, [Read::End].into());
        bed.at(1, true);
        assert!(is_failed(&mut bed, id));
        assert!(!bed.streams.get_mut(id).unwrap().pipes.down.is_ended());
    }

    #[test]
    fn a_server_that_takes_nothing_more_after_an_empty_answer_is_left() {
        let mut bed = Bed::new(UdpMode::Datagrams);
        bed.client.log_in(&[2; 32]);
        let id = bed.client.open_tcp(&mut bed.streams, &target());
        bed.at(0, true);
        bed.client.has_answered = true;
        bed.quic.answers.insert(4, [Read::End].into());
        bed.quic.is_stuck = true;
        bed.streams
            .get_mut(id)
            .unwrap()
            .pipes
            .up
            .push_slice(b"more");
        bed.at(100, true);
        bed.streams.get_mut(id).unwrap().pipes.up.finish();
        bed.at(100, true);
        bed.at(399, true);
        assert!(!is_failed(&mut bed, id));
        bed.at(400, true);
        let state = &bed.streams.get_mut(id).unwrap().state;
        assert!(matches!(state, StreamState::Failed(error) if error.reason == Reason::Timeout));
        assert!(bed.client.doubts_end(id), "a shutdown hears of it later");
        bed.streams.remove(id);
        bed.at(401, true);
        assert!(!bed.client.doubts_end(id));
    }

    /// The wait counts from the last piece the server took, not from the application's end.
    #[test]
    fn a_target_that_reads_in_fits_gets_all_after_an_empty_answer() {
        let mut bed = Bed::new(UdpMode::Datagrams);
        bed.client.log_in(&[2; 32]);
        let id = bed.client.open_tcp(&mut bed.streams, &target());
        bed.at(0, true);
        bed.client.has_answered = true;
        bed.quic.answers.insert(4, [Read::End].into());
        let before = bed.quic.sent[&4].0.len();
        let entry = bed.streams.get_mut(id).unwrap();
        entry.pipes.up.push_slice(&[7; 1_200]);
        entry.pipes.up.finish();
        // Up to 350 bytes, then nothing for 200 s.
        for fit in 0..3 {
            bed.quic.is_stuck = false;
            bed.at(fit * 200, true);
            bed.quic.is_stuck = true;
            bed.at(fit * 200 + 199, true);
            assert!(!is_failed(&mut bed, id));
        }
        bed.quic.is_stuck = false;
        bed.at(600, true);
        assert!(is_failed(&mut bed, id));
        let (sent, is_finished) = &bed.quic.sent[&4];
        assert_eq!((sent.len() - before, *is_finished), (1_200, true));
    }

    /// The application leaves while its end is still on its way.
    #[test]
    fn a_stream_dropped_in_doubt_is_forgotten() {
        let mut bed = Bed::new(UdpMode::Datagrams);
        bed.client.log_in(&[2; 32]);
        let id = bed.client.open_tcp(&mut bed.streams, &target());
        bed.at(0, true);
        bed.client.has_answered = true;
        bed.quic.answers.insert(4, [Read::End].into());
        bed.quic.is_stuck = true;
        let entry = bed.streams.get_mut(id).unwrap();
        entry.pipes.up.push_slice(b"more");
        entry.pipes.up.finish();
        bed.at(1, true);
        assert!(bed.client.doubts_end(id));
        bed.streams.get_mut(id).unwrap().abandoned = true;
        bed.at(2, true);
        bed.at(2, true);
        assert!(bed.client.tcp.is_empty() && bed.client.doubted.is_empty());
        assert!(bed.quic.given_up.contains(&4));
    }

    #[test]
    fn an_empty_answer_is_told_at_once_when_the_server_refuses_the_rest() {
        let mut bed = Bed::new(UdpMode::Datagrams);
        bed.client.log_in(&[2; 32]);
        let id = bed.client.open_tcp(&mut bed.streams, &target());
        bed.at(0, true);
        bed.client.has_answered = true;
        bed.quic.answers.insert(4, [Read::End].into());
        bed.at(0, true);
        assert!(!is_failed(&mut bed, id));
        bed.quic.sent.remove(&4);
        let entry = bed.streams.get_mut(id).unwrap();
        entry.pipes.up.push_slice(b"more");
        bed.at(1, true);
        assert!(is_failed(&mut bed, id));
    }

    #[test]
    fn an_end_without_an_answer_is_an_error_of_that_stream() {
        let mut bed = Bed::new(UdpMode::Datagrams);
        bed.client.log_in(&[2; 32]);
        let empty = bed.client.open_tcp(&mut bed.streams, &target());
        let brief = bed.client.open_tcp(&mut bed.streams, &target());
        bed.at(0, true);
        bed.client.has_answered = true;
        bed.quic.answers.insert(4, [Read::End].into());
        let byte = Read::Data(Bytes::from_static(b"1"));
        bed.quic.answers.insert(6, [byte].into());
        bed.at(0, true);
        bed.streams.get_mut(empty).unwrap().pipes.up.finish();
        // The end comes much later than the only byte.
        bed.quic.answers.insert(6, [Read::End].into());
        bed.at(3600, true);
        assert!(is_failed(&mut bed, empty));
        let entry = bed.streams.get_mut(brief).unwrap();
        assert_eq!(entry.state, StreamState::Open);
        assert_eq!(entry.pipes.down.pop().unwrap(), &b"1"[..]);
        assert!(entry.pipes.down.is_finished());
    }

    /// A stream that was asked for and given up at once; its number at QUIC is 4.
    fn given_up_at_once() -> Bed {
        let mut bed = Bed::new(UdpMode::Datagrams);
        bed.client.log_in(&[2; 32]);
        bed.heard_at_ms(0);
        let id = bed.client.open_tcp(&mut bed.streams, &target());
        bed.at_ms(0, true);
        bed.streams.get_mut(id).unwrap().abandoned = true;
        bed.at_ms(0, true);
        assert!(bed.streams.get_mut(id).is_none());
        assert!(bed.quic.given_up == [4] && bed.quic.resets.is_empty());
        bed
    }

    #[test]
    fn a_stream_given_up_is_reset_after_its_command_has_come() {
        let mut bed = given_up_at_once();
        // It has left by 250. Then three round trips and a second, with a word every now and then.
        for millis in [250, 500, 750, 1000, 1250, 1500] {
            bed.heard_at_ms(millis);
            assert!(bed.quic.resets.is_empty(), "{millis}");
        }
        assert!(bed.quic.questions >= 6);
        // Time alone proves nothing, and one question is enough.
        let questions = bed.quic.questions;
        for millis in [1600, 1800, 2000] {
            bed.at_ms(millis, true);
        }
        assert!(bed.quic.resets.is_empty() && bed.quic.questions == questions);
        bed.heard_at_ms(2000);
        assert!(bed.quic.resets == [4] && bed.client.late.is_empty());
        assert_eq!(bed.client.asked_at, None);
    }

    /// The server is heard all the time, but on a bad network much waits to leave, and perhaps the command
    /// with it. Every stream has its turn.
    #[test]
    fn a_command_that_waits_to_leave_is_waited_for() {
        let mut bed = given_up_at_once();
        bed.quic.is_busy = true;
        for millis in (250..5000).step_by(250) {
            bed.heard_at_ms(millis);
        }
        // More than enough for two streams.
        bed.quic.sending.pieces += TURNS * 4;
        // It may have been lost, and waits for its turn again.
        for millis in (5000..8000).step_by(250) {
            bed.heard_at_ms(millis);
            assert!(bed.quic.resets.is_empty(), "{millis}");
        }
        bed.quic.sending.pieces += TURNS * 4;
        bed.heard_at_ms(8000);
        assert_eq!(bed.quic.resets, [4]);
    }

    /// The network was away in between, and the command may have got lost with it.
    #[test]
    fn a_silence_begins_the_waiting_anew() {
        let mut bed = given_up_at_once();
        bed.heard_at_ms(500);
        for millis in [9000, 9500, 10_000, 10_250] {
            bed.heard_at_ms(millis);
            assert!(bed.quic.resets.is_empty(), "{millis}");
        }
        bed.heard_at_ms(10_300);
        assert_eq!(bed.quic.resets, [4]);
    }

    #[test]
    fn a_command_that_waits_for_room_is_still_sent_whole_and_nothing_else() {
        let mut bed = Bed::new(UdpMode::Datagrams);
        bed.client.log_in(&[2; 32]);
        bed.heard_at_ms(0);
        bed.quic.is_stuck = true;
        let id = bed.client.open_tcp(&mut bed.streams, &target());
        let entry = bed.streams.get_mut(id).unwrap();
        entry.pipes.up.push_slice(b"question");
        bed.at_ms(0, true);
        bed.streams.get_mut(id).unwrap().abandoned = true;
        // However long that takes.
        for millis in (0..5000).step_by(250) {
            bed.heard_at_ms(millis);
        }
        assert!(bed.quic.sent[&4].0.is_empty() && bed.quic.resets.is_empty());
        bed.quic.is_stuck = false;
        for millis in (5000..6550).step_by(250) {
            bed.heard_at_ms(millis);
            assert!(bed.quic.resets.is_empty(), "{millis}");
        }
        bed.heard_at_ms(6550);
        assert_eq!(bed.quic.resets, [4]);
        let command = command::connect(&target()).unwrap();
        assert_eq!(bed.quic.sent[&4], (command, false));
    }

    #[test]
    fn what_the_server_has_read_is_reset_at_once() {
        let mut bed = Bed::new(UdpMode::Datagrams);
        bed.client.log_in(&[2; 32]);
        bed.heard_at_ms(0);
        let [old, answered] = [0; 2].map(|_| bed.client.open_tcp(&mut bed.streams, &target()));
        bed.heard_at_ms(100);
        let answer = Read::Data(Bytes::from_static(b"answer"));
        bed.quic.answers.insert(6, [answer].into());
        bed.heard_at_ms(200);
        bed.streams.get_mut(answered).unwrap().abandoned = true;
        bed.heard_at_ms(300);
        assert_eq!(bed.quic.resets, [6]);
        for millis in [600, 900, 1200, 1500] {
            bed.heard_at_ms(millis);
        }
        bed.streams.get_mut(old).unwrap().abandoned = true;
        bed.at_ms(1500, true);
        assert!(bed.quic.resets == [6, 4] && bed.client.late.is_empty());
    }

    #[test]
    fn a_stream_the_server_gives_up_fails_alone() {
        let mut bed = Bed::new(UdpMode::Datagrams);
        bed.client.log_in(&[2; 32]);
        let lost = bed.client.open_tcp(&mut bed.streams, &target());
        let other = bed.client.open_tcp(&mut bed.streams, &target());
        let nameless = Target::new(Host::Domain(String::new()), 1);
        let nameless = bed.client.open_tcp(&mut bed.streams, &nameless);
        bed.at(0, true);
        bed.quic.answers.insert(4, [Read::Reset].into());
        bed.at(0, true);
        let mut state = |id| bed.streams.get_mut(id).unwrap().state.clone();
        assert!(matches!(state(lost), StreamState::Failed(error) if error.stage == Stage::Target));
        assert!(matches!(state(nameless), StreamState::Failed(_)));
        assert_eq!(state(other), StreamState::Open);
        // The application leaves: the server hears of it, and nothing is kept.
        bed.streams.get_mut(other).unwrap().abandoned = true;
        bed.at(0, true);
        assert!(bed.streams.get_mut(other).is_none() && bed.client.tcp.is_empty());
        assert!(bed.quic.given_up.contains(&6));
    }

    #[test]
    fn packets_go_as_datagrams_or_streams() {
        for mode in [UdpMode::Datagrams, UdpMode::Streams] {
            let mut bed = Bed::new(mode);
            bed.client.log_in(&[2; 32]);
            let (first, second) = (bed.client.open_udp(), bed.client.open_udp());
            assert_ne!(first, second);
            for size in [10, 300] {
                bed.client.udp(second).unwrap().up.push(packet(size));
            }
            bed.at(0, true);
            let sent: Vec<Bytes> = match mode {
                UdpMode::Datagrams => std::mem::take(&mut bed.quic.datagrams),
                UdpMode::Streams => {
                    let commands = bed.quic.commands();
                    assert_eq!(commands.len(), 3, "the token and one stream per packet");
                    let packets = commands[1..].iter();
                    packets
                        .map(|packet| Bytes::copy_from_slice(packet))
                        .collect()
                }
            };
            // The same come back, by the same way.
            if mode == UdpMode::Datagrams {
                assert_eq!(sent.len(), 1 + 4);
                bed.quic.incoming.extend(sent);
            } else {
                for (number, packet) in (100..).zip(sent) {
                    let (one, two) = (packet.slice(..9), packet.slice(9..));
                    let parts = [Read::Data(one), Read::Data(two), Read::End];
                    bed.quic.answers.insert(number, parts.into());
                    bed.quic.accepted.push_back(number);
                }
            }
            bed.at(0, true);
            let down = &mut bed.client.udp(second).unwrap().down;
            for size in [10, 300] {
                assert_eq!(down.pop().unwrap(), packet(size));
            }
            assert!(bed.client.udp(first).unwrap().down.is_empty());
            assert!(bed.client.has_answered() && bed.client.coming.is_empty());
            // The server knows only one of them.
            let before = bed.quic.commands().len();
            bed.client.close_udp(first);
            bed.client.close_udp(second);
            bed.at(0, true);
            let commands = bed.quic.commands();
            assert_eq!(commands[before..], [command::dissociate(second.0 as u16)]);
        }
    }

    /// Nobody receives for a while: the newest are kept, and the others are counted.
    #[test]
    fn packets_that_nobody_takes_are_counted() {
        let mut bed = Bed::new(UdpMode::Datagrams);
        bed.client.log_in(&[2; 32]);
        let session = bed.client.open_udp();
        for size in 1..=70 {
            bed.client.udp(session).unwrap().up.push(packet(size));
            bed.at(0, true);
        }
        let sent = std::mem::take(&mut bed.quic.datagrams);
        bed.quic.incoming.extend(sent);
        bed.at(0, true);
        let down = &mut bed.client.udp(session).unwrap().down;
        assert_eq!(down.dropped(), 6);
        for size in 7..=70 {
            assert_eq!(down.pop().unwrap(), packet(size));
        }
        assert!(down.is_empty());
    }

    /// Packets would vanish without a word.
    #[test]
    fn without_datagrams_udp_needs_the_mode_with_streams() {
        for (mode, takes_none, relays) in [
            (UdpMode::Datagrams, false, true),
            (UdpMode::Datagrams, true, false),
            (UdpMode::Streams, true, true),
        ] {
            let mut bed = Bed::new(mode);
            bed.quic.takes_no_datagrams = takes_none;
            bed.client.log_in(&[2; 32]);
            bed.at(0, true);
            assert_eq!(bed.client.relays_udp(), relays, "{mode:?}, {takes_none}");
        }
    }

    /// The server allows one stream at a time.
    #[test]
    fn what_cannot_leave_waits_or_is_lost() {
        let mut bed = Bed::new(UdpMode::Streams);
        bed.quic.allowed = 1;
        bed.client.log_in(&[2; 32]);
        let session = bed.client.open_udp();
        bed.client.udp(session).unwrap().up.push(packet(1));
        let id = bed.client.open_tcp(&mut bed.streams, &target());
        bed.at(0, true);
        assert_eq!(bed.quic.sent.len(), 1);
        assert!(bed.client.udp(session).unwrap().up.is_empty(), "lost");
        assert_eq!(bed.streams.get_mut(id).unwrap().state, StreamState::Opening);
        bed.quic.allowed = 1;
        bed.at(1, true);
        assert_eq!(bed.streams.get_mut(id).unwrap().state, StreamState::Open);
        // A server's stream that never ends is not kept for ever.
        let chunk = || Read::Data(vec![0; 30_000].into());
        bed.quic.accepted.push_back(101);
        bed.quic
            .answers
            .insert(101, (0..5).map(|_| chunk()).collect());
        bed.at(1, true);
        assert!(bed.quic.given_up.contains(&101) && bed.client.coming.is_empty());
    }

    #[test]
    fn the_heart_beats_while_there_is_work() {
        let mut bed = Bed::new(UdpMode::Datagrams);
        bed.client.log_in(&[2; 32]);
        bed.at(0, true);
        assert_eq!(bed.client.wake_at(), None);
        let session = bed.client.open_udp();
        for second in 0..=10 {
            bed.at(second, true);
        }
        assert_eq!(bed.quic.datagrams, [&command::heartbeat()[..]; 2]);
        assert_eq!(
            bed.client.wake_at(),
            Some(bed.start + Duration::from_secs(15))
        );
        bed.client.close_udp(session);
        bed.at(11, true);
        assert_eq!(bed.client.wake_at(), None);
    }

    #[test]
    fn numbers_of_sessions_come_round() {
        let mut client = Client::<u32>::new([1; 16], UdpMode::Datagrams);
        let first = client.open_udp();
        client.next_session = u16::MAX;
        assert_eq!(client.open_udp(), SessionId(65_535));
        assert_eq!(first, SessionId(0));
        assert_eq!(client.open_udp(), SessionId(1));
    }
}
