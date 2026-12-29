//! The client on one QUIC connection: the hello, then TCP streams and UDP sessions, each of which
//! the server answers.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use zray_machine::quic::{Quic, Read};
use zray_machine::{
    DialError, PacketDuplex, Reason, SessionId, Stage, StreamEntry, StreamId, StreamState, Streams,
    Target,
};

use crate::message::{self, Rates, Reassembler};

/// The code to close the QUIC connection with, and to give up streams with.
pub const CLOSE_CODE: u32 = 0;

/// How much of an answer is read at once while it is not complete.
const ANSWER_READ: usize = 4 * 1024;

/// How long the server may take nothing of an upload after it has ended its own side without an answer.
/// Giving up throws the rest away, so this is longer than a pause of a phone's network; a connection that
/// has died ends sooner, by QUIC's idle timeout.
const PATIENCE: Duration = Duration::from_secs(300);

/// What the user gave.
#[derive(Clone)]
pub struct Credentials {
    pub auth: String,
    pub rates: Rates,
}

/// The machine. Call [`Client::advance`] once the QUIC handshake is over and after any change.
pub struct Client<S> {
    credentials: Credentials,
    phase: Phase<S>,
    /// Streams that failed because of what [`Client::doubts_end`] tells, until the application
    /// drops them.
    refused: BTreeSet<StreamId>,
    tcp: BTreeMap<StreamId, Tcp<S>>,
    udp: BTreeMap<SessionId, Session<S>>,
    next_session: u32,
    reassembler: Reassembler,
    relays_udp: bool,
}

enum Phase<S> {
    Start,
    /// The stream stays open for as long as the connection.
    Asked(Question<S>),
    Ready(Rates),
    Failed(DialError),
}

/// A request on its way out and the answer on its way in.
struct Question<S> {
    /// `None`: the server had no stream for us yet.
    stream: Option<S>,
    unsent: Bytes,
    /// The server stopped reading, and something was thrown away for it.
    has_lost: bool,
    answer: Vec<u8>,
}

struct Tcp<S> {
    question: Question<S>,
    answered: bool,
    /// The target has said something.
    has_target_spoken: bool,
    finished: bool,
    /// The server has ended its side without a word from the target.
    is_empty: bool,
    /// So has the application, which its pipe may show only later.
    has_app_ended: bool,
    /// Both have, and a part of the upload waits for room. When to stop waiting; every byte that leaves
    /// puts it off.
    given_up_at: Option<Instant>,
}

struct Session<S> {
    packets: PacketDuplex,
    question: Question<S>,
    /// The server's number for it, once it answered.
    number: Option<u32>,
    next_packet: u16,
    /// The application left; the server has yet to hear of it.
    is_closed: bool,
    /// See [`Client::udp_end`].
    end: Option<DialError>,
}

impl<S: Copy + Ord> Question<S> {
    fn new(request: Vec<u8>) -> Self {
        Self {
            stream: None,
            unsent: request.into(),
            has_lost: false,
            answer: Vec::new(),
        }
    }

    fn open<Q: Quic<Stream = S>>(&mut self, quic: &mut Q) -> Option<S> {
        if self.stream.is_none() {
            self.stream = quic.open_bi();
        }
        self.stream
    }

    fn send<Q: Quic<Stream = S>>(&mut self, quic: &mut Q, stream: S) {
        // A server that stopped reading has an answer; that decides.
        let sent = quic.write(stream, &self.unsent).unwrap_or_else(|_| {
            self.has_lost |= !self.unsent.is_empty();
            self.unsent.len()
        });
        let _ = self.unsent.split_to(sent);
    }

    /// The answer when it is complete, and what came behind it.
    fn receive<Q: Quic<Stream = S>, T>(
        &mut self,
        quic: &mut Q,
        stream: S,
        take: impl Fn(&mut &[u8]) -> Option<T>,
    ) -> Result<Option<(T, Vec<u8>)>, DialError> {
        loop {
            match quic.read(stream, ANSWER_READ) {
                Read::Data(data) => self.answer.extend_from_slice(&data),
                Read::Blocked => return Ok(None),
                Read::End | Read::Reset => {
                    let detail = "the server closed the stream without an answer";
                    return Err(DialError::new(Stage::Proxy, Reason::Closed, detail));
                }
            }
            let mut rest = &self.answer[..];
            if let Some(answer) = take(&mut rest) {
                let rest = rest.to_vec();
                self.answer = Vec::new();
                return Ok(Some((answer, rest)));
            }
        }
    }

    fn abandon<Q: Quic<Stream = S>>(&mut self, quic: &mut Q, is_finished: bool) {
        if let Some(stream) = self.stream.take() {
            if !is_finished {
                quic.reset(stream, CLOSE_CODE);
            }
            quic.stop(stream, CLOSE_CODE);
        }
    }
}

/// Without what the user gave.
impl<S> std::fmt::Debug for Client<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Client")
            .field("rates", &self.accepted())
            .field("tcp", &self.tcp.len())
            .field("udp", &self.udp.len())
            .finish_non_exhaustive()
    }
}

impl<S> Client<S> {
    #[must_use]
    pub fn new(credentials: Credentials) -> Self {
        Self {
            credentials,
            phase: Phase::Start,
            refused: BTreeSet::new(),
            tcp: BTreeMap::new(),
            udp: BTreeMap::new(),
            next_session: 0,
            reassembler: Reassembler::default(),
            relays_udp: true,
        }
    }

    /// The server's rates, once it let us in: it receives what we send.
    #[must_use]
    pub const fn accepted(&self) -> Option<Rates> {
        match self.phase {
            Phase::Ready(rates) => Some(rates),
            _ => None,
        }
    }

    /// False: the server takes no datagrams, which packets travel in. Known once it let us in.
    /// Whether it has UDP turned off it says only to a session.
    #[must_use]
    pub const fn relays_udp(&self) -> bool {
        self.relays_udp
    }

    /// The server has what it needs to decide about us, and we have not heard what it decided.
    #[must_use]
    pub fn is_being_judged(&self) -> bool {
        matches!(&self.phase, Phase::Asked(question)
            if question.stream.is_some() && question.unsent.is_empty())
    }

    /// The fixed rate to send at, bytes per second; `None`: ordinary congestion control.
    #[must_use]
    pub fn send_rate(&self) -> Option<u64> {
        let theirs = self.accepted()?.receive;
        let ours = self.credentials.rates.send;
        // The server may only lower it. Zero is not a rate: nothing would ever leave.
        [ours, theirs].into_iter().filter(|rate| *rate > 0).min()
    }
}

impl<S: Copy + Ord> Client<S> {
    /// Starts a TCP connection to `target`. The application may write at once.
    pub fn open_tcp(&mut self, streams: &mut Streams, target: &Target) -> StreamId {
        let id = streams.add();
        if let Some(request) = message::connect(target) {
            let tcp = Tcp {
                question: Question::new(request),
                answered: false,
                has_target_spoken: false,
                finished: false,
                is_empty: false,
                has_app_ended: false,
                given_up_at: None,
            };
            self.tcp.insert(id, tcp);
        } else if let Some(entry) = streams.get_mut(id) {
            let detail = "the target's name is empty or too long";
            entry.state =
                StreamState::Failed(DialError::new(Stage::Target, Reason::Unsupported, detail));
        }
        id
    }

    /// The application has ended its side of a stream. For whoever closes its pipe later than that;
    /// otherwise the pipe says it.
    pub fn finish(&mut self, id: StreamId, now: Instant) {
        if let Some(tcp) = self.tcp.get_mut(&id) {
            tcp.has_app_ended = true;
            if tcp.is_empty && tcp.given_up_at.is_none() {
                // The next turn shows whether anything is left.
                tcp.given_up_at = Some(now + PATIENCE);
            }
        }
    }

    /// The server has answered nothing, and a part of the upload may be lost: a shutdown has to wait.
    /// False again once QUIC has taken all of it. If the server has thrown some of it away, or takes
    /// no more, the stream fails, and this stays true until the application drops it.
    #[must_use]
    pub fn doubts_end(&self, id: StreamId) -> bool {
        let is_waiting = |tcp: &Tcp<S>| tcp.given_up_at.is_some();
        self.refused.contains(&id) || self.tcp.get(&id).is_some_and(is_waiting)
    }

    /// How many bytes of a stream were taken from the application and wait for QUIC to take them.
    #[must_use]
    pub fn unsent(&self, id: StreamId) -> usize {
        self.tcp.get(&id).map_or(0, |tcp| tcp.question.unsent.len())
    }

    /// Starts a UDP session: a port of its own on the server. Packets wait for its answer.
    pub fn open_udp(&mut self) -> SessionId {
        let id = SessionId(self.next_session);
        self.next_session = self.next_session.wrapping_add(1);
        let session = Session {
            packets: PacketDuplex::default(),
            question: Question::new(message::associate()),
            number: None,
            next_packet: 0,
            is_closed: false,
            end: None,
        };
        self.udp.insert(id, session);
        id
    }

    /// Why a session is over although it was not closed: what the server said to it,
    /// [`Reason::Refused`] also if it said nothing and the session never began, or [`Reason::Closed`]. What
    /// came before may still be read.
    #[must_use]
    pub fn udp_end(&self, session: SessionId) -> Option<DialError> {
        self.udp.get(&session)?.end.clone()
    }

    /// The datagrams of a session. `None`: it was closed.
    pub fn udp(&mut self, session: SessionId) -> Option<&mut PacketDuplex> {
        self.udp
            .get_mut(&session)
            .filter(|session| !session.is_closed)
            .map(|session| &mut session.packets)
    }

    /// Ends a session; the server frees its port.
    pub fn close_udp(&mut self, session: SessionId) {
        if let Some(session) = self.udp.get_mut(&session) {
            session.is_closed = true;
        }
    }

    /// Does whatever is possible now. An error is final and is repeated by every later call.
    pub fn advance<Q: Quic<Stream = S>>(
        &mut self,
        now: Instant,
        quic: &mut Q,
        streams: &mut Streams,
    ) -> Result<(), DialError> {
        if let Err(error) = self.greet(quic) {
            for id in std::mem::take(&mut self.tcp).into_keys() {
                if let Some(entry) = streams.get_mut(id) {
                    entry.state = StreamState::Failed(error.clone());
                }
            }
            self.phase = Phase::Failed(error.clone());
            return Err(error);
        }
        if self.accepted().is_none() {
            return Ok(());
        }
        self.relays_udp = quic.max_datagram_size().is_some();
        self.refused.retain(|id| streams.get(*id).is_some());
        self.tcp.retain(|id, tcp| {
            let Some(entry) = streams.get_mut(*id) else {
                tcp.question.abandon(quic, tcp.finished);
                return false;
            };
            if entry.abandoned {
                tcp.question.abandon(quic, tcp.finished);
                streams.remove(*id);
                return false;
            }
            match tcp.advance(now, quic, entry) {
                Ok(()) => true,
                Err(error) => {
                    tcp.question.abandon(quic, tcp.finished);
                    if tcp.is_refused() || tcp.given_up_at.is_some() {
                        self.refused.insert(*id);
                    }
                    entry.state = StreamState::Failed(error);
                    false
                }
            }
        });
        self.udp.retain(|_, session| {
            if session.end.is_none() {
                let result = if session.is_closed {
                    Ok(())
                } else {
                    session.advance(quic)
                };
                session.end = result.err();
                if session.is_closed || session.end.is_some() {
                    session.question.abandon(quic, false);
                }
            }
            !session.is_closed
        });
        self.receive_packets(now, quic);
        for session in self.udp.values_mut().filter(|one| one.end.is_some()) {
            // The server may give it to another one now.
            session.number = None;
        }
        Ok(())
    }

    /// When to call [`Client::advance`] although nothing has happened.
    #[must_use]
    pub fn wake_at(&self) -> Option<Instant> {
        self.tcp.values().filter_map(|tcp| tcp.given_up_at).min()
    }

    fn greet<Q: Quic<Stream = S>>(&mut self, quic: &mut Q) -> Result<(), DialError> {
        if matches!(self.phase, Phase::Start) {
            let credentials = &self.credentials;
            let hello = message::hello(credentials.rates, credentials.auth.as_bytes());
            let hello = hello.ok_or_else(|| {
                DialError::new(Stage::Proxy, Reason::Unsupported, "auth is too long")
            })?;
            self.phase = Phase::Asked(Question::new(hello));
        }
        let question = match &mut self.phase {
            Phase::Asked(question) => question,
            Phase::Failed(error) => return Err(error.clone()),
            Phase::Start | Phase::Ready(_) => return Ok(()),
        };
        let Some(stream) = question.open(quic) else {
            return Ok(());
        };
        question.send(quic, stream);
        match question.receive(quic, stream, message::take_hello_answer)? {
            Some((Ok(rates), _)) => self.phase = Phase::Ready(rates),
            Some((Err(words), _)) => {
                let detail = format!("the server refused: {words}");
                return Err(DialError::new(Stage::Proxy, Reason::Auth, detail));
            }
            None => {}
        }
        Ok(())
    }

    fn receive_packets<Q: Quic<Stream = S>>(&mut self, now: Instant, quic: &mut Q) {
        while let Some(datagram) = quic.read_datagram() {
            let Some((number, packet)) = self.reassembler.push(now, datagram) else {
                continue;
            };
            let mut sessions = self.udp.values_mut();
            if let Some(session) = sessions.find(|session| session.number == Some(number)) {
                session.packets.down.push_newest(packet);
            }
        }
    }
}

impl<S: Copy + Ord> Session<S> {
    fn advance<Q: Quic<Stream = S>>(&mut self, quic: &mut Q) -> Result<(), DialError> {
        let Some(stream) = self.question.open(quic) else {
            return Ok(());
        };
        let Some(number) = self.number else {
            self.question.send(quic, stream);
            let take = message::take_answer_to_request;
            // Without a number it never began, which is no ordinary end.
            let answer = self.question.receive(quic, stream, take);
            match answer.map_err(|error| refused(error.detail))? {
                Some((answer, _)) => self.number = Some(answer.map_err(refused)?),
                None => return Ok(()),
            }
            return self.advance(quic);
        };
        // Nothing more is said here; the server's end is the session's.
        loop {
            match quic.read(stream, ANSWER_READ) {
                Read::Data(_) => {}
                Read::Blocked => break,
                Read::End | Read::Reset => {
                    let detail = "the server ended the UDP session";
                    return Err(DialError::new(Stage::Proxy, Reason::Closed, detail));
                }
            }
        }
        let Some(limit) = quic.max_datagram_size() else {
            return Ok(());
        };
        while let Some(packet) = self.packets.up.pop() {
            self.next_packet = self.next_packet.wrapping_add(1);
            // `None`: larger than any UDP packet can be. Nobody could deliver it.
            let pieces = message::packets(number, self.next_packet, &packet, limit);
            for piece in pieces.into_iter().flatten() {
                quic.send_datagram(piece);
            }
        }
        Ok(())
    }
}

fn refused(words: String) -> DialError {
    DialError::new(Stage::Target, Reason::Refused, words)
}

/// Not an ordinary end: nothing says that the target has got what was sent.
fn lost_upload() -> DialError {
    let detail = "the server ended without an answer and threw away a part of the upload";
    DialError::new(Stage::Proxy, Reason::Closed, detail)
}

impl<S: Copy + Ord> Tcp<S> {
    fn advance<Q: Quic<Stream = S>>(
        &mut self,
        now: Instant,
        quic: &mut Q,
        entry: &mut StreamEntry,
    ) -> Result<(), DialError> {
        let Some(stream) = self.question.open(quic) else {
            return Ok(());
        };
        let before = (entry.pipes.up.removed(), self.question.unsent.len());
        self.send(quic, stream, entry);
        let has_moved = before != (entry.pipes.up.removed(), self.question.unsent.len());
        if !self.answered {
            // The answer first; what follows it is already the target's.
            let take = message::take_answer_to_request;
            let Some((answer, rest)) = self.question.receive(quic, stream, take)? else {
                return Ok(());
            };
            answer.map_err(refused)?;
            self.answered = true;
            entry.state = StreamState::Open;
            self.has_target_spoken = !rest.is_empty();
            entry.pipes.down.push_slice(&rest);
        }
        while !self.is_empty && entry.pipes.down.room() > 0 && !entry.pipes.down.is_ended() {
            match quic.read(stream, entry.pipes.down.room()) {
                Read::Data(data) => {
                    self.has_target_spoken = true;
                    entry.pipes.down.push(BytesMut::from(data));
                }
                Read::Blocked => break,
                // The application may have ended already: then only reading tells it.
                Read::End if self.is_refused() => return Err(lost_upload()),
                Read::End if self.has_target_spoken => entry.pipes.down.finish(),
                Read::End => self.is_empty = true,
                Read::Reset => {
                    let detail = "the server reset the stream";
                    return Err(DialError::new(Stage::Proxy, Reason::Closed, detail));
                }
            }
        }
        // Lost after the end.
        if (self.is_empty || entry.pipes.down.is_ended()) && self.is_refused() {
            return Err(lost_upload());
        }
        if self.is_empty {
            self.end_empty(now, has_moved, entry)?;
        }
        Ok(())
    }

    /// The server has ended without a word. An application that still sends hears of it at once, and the
    /// upload goes on for as long as it likes. One that has ended may have been told that all is well,
    /// so its reader gets the end only when nothing can get lost here any more.
    fn end_empty(
        &mut self,
        now: Instant,
        has_moved: bool,
        entry: &mut StreamEntry,
    ) -> Result<(), DialError> {
        let has_left = entry.pipes.up.is_empty() && self.question.unsent.is_empty();
        let has_app_ended = self.has_app_ended || entry.pipes.up.is_ended();
        if has_left || !has_app_ended {
            self.given_up_at = None;
            entry.pipes.down.finish();
            return Ok(());
        }
        match self.given_up_at {
            Some(at) if !has_moved && now >= at => {
                let detail = "the server ended without an answer and takes no more of the upload";
                Err(DialError::new(Stage::Proxy, Reason::Timeout, detail))
            }
            Some(_) if !has_moved => Ok(()),
            _ => {
                self.given_up_at = Some(now + PATIENCE);
                Ok(())
            }
        }
    }

    /// See [`Client::doubts_end`]. It counts once the server has ended its side.
    const fn is_refused(&self) -> bool {
        self.question.has_lost && !self.has_target_spoken
    }

    /// What the application writes goes right behind the request and saves a round trip.
    fn send<Q: Quic<Stream = S>>(&mut self, quic: &mut Q, stream: S, entry: &mut StreamEntry) {
        while !self.finished {
            if self.question.unsent.is_empty() {
                match entry.pipes.up.pop() {
                    Some(chunk) => self.question.unsent = chunk.freeze(),
                    None => {
                        if entry.pipes.up.is_finished() {
                            quic.finish(stream);
                            self.finished = true;
                        }
                        return;
                    }
                }
            }
            self.question.send(quic, stream);
            if !self.question.unsent.is_empty() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use zray_machine::quic::{QuicStreams, Stopped};
    use zray_machine::{Host, Packet};

    use super::*;

    /// A connection that remembers what was sent.
    #[derive(Default)]
    struct Fake {
        sent: BTreeMap<u32, (Vec<u8>, bool)>,
        given_up: Vec<u32>,
        answers: BTreeMap<u32, VecDeque<Read>>,
        datagrams: Vec<Bytes>,
        incoming: VecDeque<Bytes>,
        /// The server does not read any more.
        is_stopped: bool,
        /// It has no room for more.
        is_stuck: bool,
        takes_no_datagrams: bool,
    }

    impl QuicStreams for Fake {
        type Stream = u32;

        fn open_bi(&mut self) -> Option<u32> {
            let id = self.sent.len() as u32;
            self.sent.insert(id, (Vec::new(), false));
            Some(id)
        }

        fn open_uni(&mut self) -> Option<u32> {
            None
        }

        fn accept_uni(&mut self) -> Option<u32> {
            None
        }

        fn read(&mut self, stream: u32, _max: usize) -> Read {
            let answers = self.answers.get_mut(&stream);
            answers
                .and_then(VecDeque::pop_front)
                .unwrap_or(Read::Blocked)
        }

        /// Seven bytes at a time: nothing may rely on whole writes.
        fn write(&mut self, stream: u32, data: &[u8]) -> Result<usize, Stopped> {
            if self.is_stopped {
                return Err(Stopped);
            }
            let count = if self.is_stuck { 0 } else { data.len().min(7) };
            let sent = self.sent.get_mut(&stream).ok_or(Stopped)?;
            sent.0.extend_from_slice(&data[..count]);
            Ok(count)
        }

        fn finish(&mut self, stream: u32) {
            self.sent.get_mut(&stream).unwrap().1 = true;
        }

        fn reset(&mut self, stream: u32, _code: u32) {
            self.given_up.push(stream);
        }

        fn stop(&mut self, _stream: u32, _code: u32) {}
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

    const OURS: Rates = Rates {
        send: 1_000,
        receive: 9_000,
    };

    struct Bed {
        quic: Fake,
        streams: Streams,
        client: Client<u32>,
        now: Instant,
    }

    impl Bed {
        fn new() -> Self {
            Self {
                quic: Fake::default(),
                streams: Streams::default(),
                client: Client::new(Credentials {
                    auth: "a secret".to_owned(),
                    rates: OURS,
                }),
                now: Instant::now(),
            }
        }

        /// One that the server let in.
        fn ready() -> Self {
            let mut bed = Self::new();
            bed.run().unwrap();
            bed.answer(0, &hello_answer(1, 400, b""));
            bed.run().unwrap();
            bed
        }

        /// One with a stream whose target the server has reached.
        fn connected() -> (Self, StreamId) {
            let mut bed = Self::ready();
            let id = bed.client.open_tcp(&mut bed.streams, &target());
            bed.run().unwrap();
            bed.answer(1, b"\x01\0\0\0\0\0\0");
            bed.run().unwrap();
            assert_eq!(bed.state(id), StreamState::Open);
            (bed, id)
        }

        /// The server ends its side.
        fn end(&mut self) {
            let answers = self.quic.answers.entry(1).or_default();
            answers.push_back(Read::End);
            self.run().unwrap();
        }

        /// In pieces: an answer may come so.
        fn answer(&mut self, stream: u32, bytes: &[u8]) {
            let pieces = bytes.chunks(5).map(Bytes::copy_from_slice);
            let answers = self.quic.answers.entry(stream).or_default();
            answers.extend(pieces.map(Read::Data));
        }

        /// As often as it takes for what is written to leave.
        fn run(&mut self) -> Result<(), DialError> {
            for _ in 0..50 {
                self.step()?;
            }
            Ok(())
        }

        fn step(&mut self) -> Result<(), DialError> {
            let result = self
                .client
                .advance(self.now, &mut self.quic, &mut self.streams);
            // Or its driver would come back at once, again and again.
            let wake_at = self.client.wake_at();
            assert!(wake_at.is_none_or(|at| at > self.now), "wakes in the past");
            result
        }

        fn state(&mut self, id: StreamId) -> StreamState {
            self.streams.get_mut(id).unwrap().state.clone()
        }
    }

    fn hello_answer(yes: u8, receive: u64, words: &[u8]) -> Vec<u8> {
        let length = (words.len() as u16).to_be_bytes();
        let (send, receive) = (7_u64.to_be_bytes(), receive.to_be_bytes());
        [&[yes], &send[..], &receive, &length, words].concat()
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
    fn nothing_is_asked_before_the_server_lets_us_in() {
        let mut bed = Bed::new();
        let id = bed.client.open_tcp(&mut bed.streams, &target());
        let pipes = &mut bed.streams.get_mut(id).unwrap().pipes;
        pipes.up.push_slice(b"question");
        pipes.up.finish();
        bed.run().unwrap();
        assert_eq!(bed.quic.sent.len(), 1);
        let hello = message::hello(OURS, b"a secret").unwrap();
        assert_eq!(bed.quic.sent[&0], (hello, false), "the stream stays open");
        assert!(!format!("{:?}", bed.client).contains("secret"));
        assert_eq!(bed.client.send_rate(), None);

        bed.answer(0, &hello_answer(1, 400, b"welcome"));
        bed.run().unwrap();
        assert_eq!(bed.client.send_rate(), Some(400));
        // What the application wrote goes right behind the request.
        let request = [&message::connect(&target()).unwrap()[..], b"question"].concat();
        assert_eq!(bed.quic.sent[&1], (request, true));
        assert_eq!(bed.state(id), StreamState::Opening);
        bed.answer(1, b"\x01\0\0\0\0\0\x02okanswer");
        bed.quic.answers.get_mut(&1).unwrap().push_back(Read::End);
        bed.run().unwrap();
        assert_eq!(bed.state(id), StreamState::Open);
        let down = &mut bed.streams.get_mut(id).unwrap().pipes.down;
        let mut answer = Vec::new();
        while let Some(part) = down.pop() {
            answer.extend_from_slice(&part);
        }
        assert_eq!(answer, b"answer");
        assert!(down.is_finished());
    }

    /// Whoever drops the stream has to know what QUIC has not taken yet.
    #[test]
    fn what_waits_for_quic_is_still_being_sent() {
        let mut bed = Bed::ready();
        let id = bed.client.open_tcp(&mut bed.streams, &target());
        let up = &mut bed.streams.get_mut(id).unwrap().pipes.up;
        up.push_slice(b"the last words");
        let request = [&message::connect(&target()).unwrap()[..], b"the last words"].concat();
        let mut waits = 0;
        for _ in 0..50 {
            let now = Instant::now();
            bed.client
                .advance(now, &mut bed.quic, &mut bed.streams)
                .unwrap();
            let entry = bed.streams.get_mut(id).unwrap();
            let is_sent = bed.quic.sent.get(&1).is_some_and(|sent| sent.0 == request);
            let (is_taken, unsent) = (entry.pipes.up.is_empty(), bed.client.unsent(id));
            assert_eq!(is_taken && unsent == 0, is_sent);
            waits += u32::from(is_taken && unsent > 0);
        }
        assert!(waits > 0, "all of it was taken at once");
    }

    #[test]
    fn a_refusal_ends_everything_and_says_why() {
        let mut bed = Bed::new();
        let id = bed.client.open_tcp(&mut bed.streams, &target());
        assert!(!bed.client.is_being_judged());
        bed.run().unwrap();
        assert!(bed.client.is_being_judged());
        bed.answer(0, &hello_answer(0, 0, b"wrong password"));
        let error = bed.run().unwrap_err();
        assert_eq!((error.stage, error.reason), (Stage::Proxy, Reason::Auth));
        assert!(error.detail.contains("wrong password"));
        assert_eq!(bed.state(id), StreamState::Failed(error.clone()));
        assert_eq!(bed.run(), Err(error));
        assert!(!bed.client.is_being_judged());
    }

    #[test]
    fn a_target_out_of_reach_costs_one_stream() {
        let mut bed = Bed::ready();
        let lost = bed.client.open_tcp(&mut bed.streams, &target());
        let other = bed.client.open_tcp(&mut bed.streams, &target());
        bed.run().unwrap();
        bed.answer(1, b"\0\0\0\0\0\0\x07refused");
        bed.answer(2, b"\x01\0\0\0\0\0\0");
        bed.run().unwrap();
        let refused = DialError::new(Stage::Target, Reason::Refused, "refused");
        assert_eq!(bed.state(lost), StreamState::Failed(refused));
        assert_eq!(bed.state(other), StreamState::Open);
        // The application leaves: the server hears of it, and nothing is kept.
        bed.streams.get_mut(other).unwrap().abandoned = true;
        bed.run().unwrap();
        assert!(bed.streams.get_mut(other).is_none() && bed.client.tcp.is_empty());
        assert_eq!(bed.quic.given_up, [1, 2]);
    }

    /// Packets would vanish without a word.
    #[test]
    fn a_server_without_datagrams_relays_no_udp() {
        for takes_none in [false, true] {
            let mut bed = Bed::new();
            bed.quic.takes_no_datagrams = takes_none;
            bed.run().unwrap();
            bed.answer(0, &hello_answer(1, 400, b""));
            bed.run().unwrap();
            assert!(bed.client.accepted().is_some());
            assert_eq!(bed.client.relays_udp(), !takes_none);
        }
    }

    #[test]
    fn packets_wait_for_the_sessions_number() {
        let mut bed = Bed::ready();
        let (first, second) = (bed.client.open_udp(), bed.client.open_udp());
        for size in [10, 300] {
            bed.client.udp(second).unwrap().up.push(packet(size));
        }
        bed.run().unwrap();
        assert_eq!(bed.quic.sent[&2], (message::associate(), false));
        assert!(bed.quic.datagrams.is_empty());
        bed.answer(1, b"\0\0\0\0\0\0\x08disabled");
        bed.answer(2, b"\x01\0\0\x01\0\0\0");
        bed.run().unwrap();
        // Refused: whoever uses it hears why.
        let end = bed.client.udp_end(first).unwrap();
        assert_eq!((end.reason, &end.detail[..]), (Reason::Refused, "disabled"));
        assert_eq!(bed.client.udp_end(second), None);
        bed.client.close_udp(first);
        let sent = std::mem::take(&mut bed.quic.datagrams);
        assert!(sent.len() > 4 && sent.iter().all(|one| one[..4] == [0, 0, 1, 0]));
        // The same come back, and one for nobody.
        bed.quic.incoming.extend(sent);
        let stray = message::packets(9, 1, &packet(1), 100).unwrap();
        bed.quic.incoming.extend(stray);
        bed.run().unwrap();
        let down = &mut bed.client.udp(second).unwrap().down;
        for size in [10, 300] {
            assert_eq!(down.pop().unwrap(), packet(size));
        }
        assert!(down.is_empty());
        bed.client.close_udp(second);
        assert!(bed.client.udp(second).is_none());
        bed.run().unwrap();
        assert_eq!(bed.quic.given_up, [1, 2]);
        assert!(bed.client.udp.is_empty());
    }

    /// Nobody receives for a while: the newest are kept, and the others are counted.
    #[test]
    fn packets_that_nobody_takes_are_counted() {
        let mut bed = Bed::ready();
        let session = bed.client.open_udp();
        bed.run().unwrap();
        bed.answer(1, b"\x01\0\0\x01\0\0\0");
        bed.run().unwrap();
        for size in 1..=70 {
            let datagrams = message::packets(256, size as u16, &packet(size), 1_000).unwrap();
            bed.quic.incoming.extend(datagrams);
        }
        bed.run().unwrap();
        let down = &mut bed.client.udp(session).unwrap().down;
        assert_eq!(down.dropped(), 6);
        for size in 7..=70 {
            assert_eq!(down.pop().unwrap(), packet(size));
        }
        assert!(down.is_empty());
    }

    #[test]
    fn a_session_that_never_began_has_not_simply_ended() {
        for end in [Read::End, Read::Reset] {
            let mut bed = Bed::ready();
            let session = bed.client.open_udp();
            bed.run().unwrap();
            bed.quic.answers.entry(1).or_default().push_back(end);
            bed.run().unwrap();
            let reason = bed.client.udp_end(session).unwrap().reason;
            assert_eq!(reason, Reason::Refused);
        }
    }

    #[test]
    fn a_packet_that_comes_with_the_sessions_end_is_still_there() {
        let mut bed = Bed::ready();
        let session = bed.client.open_udp();
        bed.run().unwrap();
        bed.answer(1, b"\x01\0\0\x01\0\0\0");
        bed.run().unwrap();
        let answers = message::packets(256, 1, &packet(10), 1_000).unwrap();
        bed.quic.incoming.extend(answers.clone());
        bed.quic.answers.entry(1).or_default().push_back(Read::End);
        bed.run().unwrap();
        assert_eq!(bed.client.udp_end(session).unwrap().reason, Reason::Closed);
        // Its number is free for others.
        bed.quic.incoming.extend(answers);
        bed.run().unwrap();
        let down = &mut bed.client.udp(session).unwrap().down;
        assert_eq!(down.pop().unwrap(), packet(10));
        assert!(down.is_empty());
        assert_eq!(bed.quic.given_up, [1]);
    }

    #[test]
    fn the_server_only_lowers_the_rate() {
        for (theirs, expected) in [(400, 400), (5_000, 1_000), (0, 1_000)] {
            let mut bed = Bed::new();
            bed.run().unwrap();
            bed.answer(0, &hello_answer(1, theirs, b""));
            bed.run().unwrap();
            assert_eq!(bed.client.send_rate(), Some(expected));
        }
    }

    /// Writes, and lets the client take it.
    fn say(bed: &mut Bed, id: StreamId, words: &[u8]) {
        let up = &mut bed.streams.get_mut(id).unwrap().pipes.up;
        up.push_slice(words);
        bed.run().unwrap();
    }

    #[test]
    fn an_upload_thrown_away_without_an_answer_is_an_error() {
        // The server stops reading before its end, or only what comes after the end is lost.
        for is_lost_first in [true, false] {
            let (mut bed, id) = Bed::connected();
            say(&mut bed, id, b"what the server still reads");
            assert!(!bed.client.doubts_end(id));
            if is_lost_first {
                bed.quic.is_stopped = true;
                say(&mut bed, id, b"what it does not");
                // The answer may still come.
                assert_eq!(bed.state(id), StreamState::Open);
            }
            bed.end();
            if !is_lost_first {
                assert_eq!(bed.state(id), StreamState::Open);
                assert!(!bed.client.doubts_end(id));
                bed.quic.is_stopped = true;
                say(&mut bed, id, b"what it does not");
            }
            assert!(matches!(bed.state(id), StreamState::Failed(_)));
            assert!(bed.client.doubts_end(id), "a shutdown hears of it");
            // A reader hears of it only if the loss came before the end.
            let down = &bed.streams.get_mut(id).unwrap().pipes.down;
            assert_eq!(down.is_finished(), !is_lost_first);
            // Nothing is kept once the application has left.
            bed.streams.remove(id);
            bed.run().unwrap();
            assert!(!bed.client.doubts_end(id) && bed.client.tcp.is_empty());
        }
    }

    /// The server ends without a word while a part of the upload waits for room, before or after the
    /// application does. The end of the application's pipe comes later.
    fn ended_early(is_app_first: bool) -> (Bed, StreamId) {
        let (mut bed, id) = Bed::connected();
        bed.quic.is_stuck = true;
        say(&mut bed, id, b"more than there is room for");
        if is_app_first {
            bed.client.finish(id, bed.now);
            assert!(!bed.client.doubts_end(id), "the server may still answer");
        }
        bed.end();
        assert_eq!(is_held(&mut bed, id), is_app_first);
        if !is_app_first {
            bed.client.finish(id, bed.now);
        }
        assert!(bed.client.doubts_end(id));
        (bed, id)
    }

    /// The application sees neither an end nor an error.
    fn is_held(bed: &mut Bed, id: StreamId) -> bool {
        let entry = bed.streams.get_mut(id).unwrap();
        !entry.pipes.down.is_ended() && entry.state == StreamState::Open
    }

    /// The target may only have nothing to say and read on, with pauses of any length.
    #[test]
    fn an_application_that_still_sends_sees_an_empty_end_at_once() {
        let (mut bed, id) = Bed::connected();
        bed.quic.is_stuck = true;
        say(&mut bed, id, b"more than there is room for");
        bed.end();
        for _ in 0..3 {
            assert!(bed.streams.get_mut(id).unwrap().pipes.down.is_finished());
            assert_eq!(bed.state(id), StreamState::Open);
            assert!(!bed.client.doubts_end(id));
            assert_eq!(bed.client.wake_at(), None);
            bed.now += PATIENCE * 2;
            bed.run().unwrap();
        }
        assert!(bed.client.unsent(id) > 0);
        bed.quic.is_stuck = false;
        bed.run().unwrap();
        assert_eq!(bed.client.unsent(id), 0);
    }

    /// Whoever ended first may have been told that all is well, so the reader has to hear of a loss. Who
    /// saw the end before hears of it from the shutdown.
    #[test]
    fn a_loss_after_an_empty_answer_is_told() {
        for is_app_first in [true, false] {
            let (mut bed, id) = ended_early(is_app_first);
            bed.quic.is_stopped = true;
            bed.run().unwrap();
            assert_eq!(bed.state(id), StreamState::Failed(lost_upload()));
            let down = &bed.streams.get_mut(id).unwrap().pipes.down;
            assert_eq!(down.is_ended(), !is_app_first);
            assert!(bed.client.doubts_end(id));
            assert_eq!(bed.client.wake_at(), None);
        }
    }

    #[test]
    fn nothing_is_in_doubt_when_the_whole_upload_has_left() {
        for is_app_first in [true, false] {
            let (mut bed, id) = ended_early(is_app_first);
            bed.quic.is_stuck = false;
            bed.run().unwrap();
            assert_eq!(bed.state(id), StreamState::Open);
            assert!(bed.streams.get_mut(id).unwrap().pipes.down.is_finished());
            assert!(!bed.client.doubts_end(id));
            assert_eq!(bed.client.wake_at(), None);
        }
    }

    /// A slow upload has all the time it needs, one that nobody takes has not.
    #[test]
    fn a_server_that_takes_no_more_does_not_hold_the_application_for_ever() {
        for is_app_first in [true, false] {
            let (mut bed, id) = ended_early(is_app_first);
            for _ in 0..3 {
                bed.now += PATIENCE - Duration::from_secs(1);
                bed.quic.is_stuck = false;
                bed.step().unwrap();
                bed.quic.is_stuck = true;
                bed.run().unwrap();
                assert_eq!(bed.state(id), StreamState::Open);
                assert!(bed.client.doubts_end(id));
            }
            assert_eq!(bed.client.wake_at(), Some(bed.now + PATIENCE));
            bed.now += PATIENCE;
            bed.run().unwrap();
            let StreamState::Failed(error) = bed.state(id) else {
                panic!("it waits for ever");
            };
            assert_eq!(error.reason, Reason::Timeout);
            assert!(bed.client.doubts_end(id), "a shutdown hears of it");
            assert_eq!(bed.client.wake_at(), None);
        }
    }

    /// Most protocols show the end of the application in the pipe at once, and nobody calls `finish`.
    #[test]
    fn the_end_of_the_pipe_is_the_applications_end_too() {
        let (mut bed, id) = Bed::connected();
        bed.quic.is_stuck = true;
        say(&mut bed, id, b"more than there is room for");
        bed.streams.get_mut(id).unwrap().pipes.up.finish();
        bed.end();
        assert!(is_held(&mut bed, id));
        assert!(bed.client.doubts_end(id));
    }

    /// QUIC forgets a stream that was read to its end, and would call it reset.
    #[test]
    fn a_stream_is_not_read_after_its_end() {
        let (mut bed, id) = ended_early(true);
        let answers = bed.quic.answers.entry(1).or_default();
        answers.push_back(Read::Reset);
        bed.run().unwrap();
        assert!(is_held(&mut bed, id));
    }

    #[test]
    fn ending_twice_gives_no_more_time() {
        let (mut bed, id) = ended_early(false);
        let until = bed.now + PATIENCE;
        bed.now += Duration::from_secs(1);
        bed.client.finish(id, bed.now);
        assert_eq!(bed.client.wake_at(), Some(until));
    }

    #[test]
    fn a_whole_answer_stays_one_whatever_becomes_of_the_upload() {
        let (mut bed, id) = Bed::connected();
        bed.quic.is_stopped = true;
        say(&mut bed, id, b"the rest of a long upload");
        bed.quic
            .answers
            .entry(1)
            .or_default()
            .push_back(Read::Data(Bytes::from_static(b"enough")));
        bed.end();
        // TLS says goodbye after the answer.
        say(&mut bed, id, &[7; 24]);
        bed.streams.get_mut(id).unwrap().pipes.up.finish();
        bed.run().unwrap();
        assert_eq!(bed.state(id), StreamState::Open);
        assert!(!bed.client.doubts_end(id));
        let down = &mut bed.streams.get_mut(id).unwrap().pipes.down;
        assert_eq!(&down.pop().unwrap()[..], b"enough");
        assert!(down.is_finished());
    }

    #[test]
    fn an_empty_answer_to_a_whole_upload_is_an_ordinary_end() {
        let (mut bed, id) = Bed::connected();
        say(&mut bed, id, b"a line of a log");
        bed.streams.get_mut(id).unwrap().pipes.up.finish();
        bed.run().unwrap();
        // Everything has been taken: a server that stops now throws nothing away.
        bed.quic.is_stopped = true;
        bed.end();
        assert_eq!(bed.state(id), StreamState::Open);
        assert!(!bed.client.doubts_end(id));
        assert!(bed.streams.get_mut(id).unwrap().pipes.down.is_finished());
    }
}
