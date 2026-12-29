//! The client on one QUIC connection: authentication, then TCP streams and UDP sessions.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
pub use zray_machine::SessionId;
use zray_machine::{
    DialError, Env, Host, Packet, PacketDuplex, Reason, Stage, StreamEntry, StreamId, StreamState,
    Streams, Target,
};

use crate::auth::{self, Accepted};
use crate::frame::{self, FrameError};
use crate::http3::{self, Http3Error, Part, ResponseReader};
use crate::quic::{Quic, Read};
use crate::udp::{self, Reassembler};

/// HTTP/3's codes for closing without an error and for a request we no longer need (RFC 9114,
/// 8.1).
const H3_NO_ERROR: u32 = 0x100;
const H3_REQUEST_CANCELLED: u32 = 0x10c;

/// How much of an answer we read at once while its head is not complete.
const HEAD_READ: usize = 4 * 1024;

/// How long the server may take nothing of an upload after it has ended its own side without an answer.
/// Giving up throws the rest away, so this is longer than a pause of a phone's network; a connection that
/// has died ends sooner, by QUIC's idle timeout.
const PATIENCE: Duration = Duration::from_secs(300);

/// What the user gave.
#[derive(Clone)]
pub struct Credentials {
    pub auth: String,
    /// How fast the server may send, bytes per second.
    pub receive_rate: Option<u64>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("receive_rate", &self.receive_rate)
            .finish_non_exhaustive()
    }
}

/// The machine. Call [`Client::advance`] once the QUIC handshake is over and after any change.
#[derive(Debug)]
pub struct Client<S> {
    credentials: Credentials,
    phase: Phase<S>,
    /// Streams the server opened for HTTP/3: read and forgotten.
    ignored: Vec<S>,
    /// Streams that failed because of what [`Client::doubts_end`] tells, until the application
    /// drops them.
    refused: BTreeSet<StreamId>,
    tcp: BTreeMap<StreamId, Tcp<S>>,
    udp: BTreeMap<SessionId, PacketDuplex>,
    next_session: u32,
    next_packet: u16,
    reassembler: Reassembler,
}

#[derive(Debug)]
enum Phase<S> {
    Start,
    Asked {
        stream: S,
        unsent: Bytes,
        reader: ResponseReader,
    },
    Ready(Accepted),
    Failed(DialError),
}

#[derive(Debug)]
struct Tcp<S> {
    target: Target,
    /// `None`: the server had no stream for us yet.
    stream: Option<S>,
    /// Taken from the application (or our request), not yet accepted by QUIC.
    unsent: Bytes,
    finished: bool,
    /// The answer, while it is incomplete; `None`: answered.
    head: Option<Vec<u8>>,
    /// The target has said something.
    has_target_spoken: bool,
    /// The server stopped reading, and something was thrown away for it.
    has_lost: bool,
    /// The server has ended its side without a word from the target.
    is_empty: bool,
    /// So has the application, which its pipe may show only later.
    has_app_ended: bool,
    /// Both have, and a part of the upload waits for room. When to stop waiting; every byte that leaves
    /// puts it off.
    given_up_at: Option<Instant>,
}

impl<S: Copy + Ord> Client<S> {
    #[must_use]
    pub fn new(credentials: Credentials) -> Self {
        Self {
            credentials,
            phase: Phase::Start,
            ignored: Vec::new(),
            refused: BTreeSet::new(),
            tcp: BTreeMap::new(),
            udp: BTreeMap::new(),
            next_session: 1,
            next_packet: 1,
            reassembler: Reassembler::default(),
        }
    }

    /// What the server agreed to, once it did.
    #[must_use]
    pub fn accepted(&self) -> Option<Accepted> {
        match self.phase {
            Phase::Ready(accepted) => Some(accepted),
            _ => None,
        }
    }

    /// Starts a TCP connection to `target`. The application may write at once.
    pub fn open_tcp(&mut self, streams: &mut Streams, target: Target) -> StreamId {
        let id = streams.add();
        self.tcp.insert(
            id,
            Tcp {
                target,
                stream: None,
                unsent: Bytes::new(),
                finished: false,
                head: Some(Vec::new()),
                has_target_spoken: false,
                has_lost: false,
                is_empty: false,
                has_app_ended: false,
                given_up_at: None,
            },
        );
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
        self.tcp.get(&id).map_or(0, |tcp| tcp.unsent.len())
    }

    /// Starts a UDP session: a port of its own on the server.
    pub fn open_udp(&mut self) -> SessionId {
        let id = SessionId(self.next_session);
        self.next_session = self.next_session.wrapping_add(1);
        self.udp.insert(id, PacketDuplex::default());
        id
    }

    /// The datagrams of a session.
    pub fn udp(&mut self, session: SessionId) -> Option<&mut PacketDuplex> {
        self.udp.get_mut(&session)
    }

    /// Forgets a session. The server learns nothing: it frees the port when it has been idle.
    pub fn close_udp(&mut self, session: SessionId) {
        self.udp.remove(&session);
    }

    /// Does whatever is possible now. An error is final and is repeated by every later call;
    /// close the QUIC connection with [`CLOSE_CODE`].
    pub fn advance<Q: Quic<Stream = S>>(
        &mut self,
        env: &mut Env<'_>,
        quic: &mut Q,
        streams: &mut Streams,
    ) -> Result<(), DialError> {
        self.drain_ignored(quic);
        if let Err(error) = self.authenticate(env, quic) {
            for id in std::mem::take(&mut self.tcp).into_keys() {
                if let Some(entry) = streams.get_mut(id) {
                    entry.state = StreamState::Failed(error.clone());
                }
            }
            self.phase = Phase::Failed(error.clone());
            return Err(error);
        }
        let Phase::Ready(accepted) = &mut self.phase else {
            return Ok(());
        };
        // Whatever it says: packets travel in datagrams, and nothing would tell of their loss.
        accepted.udp &= quic.max_datagram_size().is_some();
        let relays_udp = accepted.udp;
        self.refused.retain(|id| streams.get(*id).is_some());
        self.tcp.retain(|id, tcp| {
            let Some(entry) = streams.get_mut(*id) else {
                tcp.abandon(quic);
                return false;
            };
            if entry.abandoned {
                tcp.abandon(quic);
                streams.remove(*id);
                return false;
            }
            match tcp.advance(env, quic, entry) {
                Ok(()) => true,
                Err(error) => {
                    tcp.abandon(quic);
                    if tcp.is_refused() || tcp.given_up_at.is_some() {
                        self.refused.insert(*id);
                    }
                    entry.state = StreamState::Failed(error);
                    false
                }
            }
        });
        if relays_udp {
            self.send_packets(quic);
        }
        self.receive_packets(env.now, quic);
        Ok(())
    }

    /// When to call [`Client::advance`] although nothing has happened.
    #[must_use]
    pub fn wake_at(&self) -> Option<Instant> {
        self.tcp.values().filter_map(|tcp| tcp.given_up_at).min()
    }

    fn drain_ignored<Q: Quic<Stream = S>>(&mut self, quic: &mut Q) {
        while let Some(stream) = quic.accept_uni() {
            self.ignored.push(stream);
        }
        self.ignored.retain(|stream| {
            loop {
                match quic.read(*stream, HEAD_READ) {
                    Read::Data(_) => {}
                    Read::Blocked => return true,
                    Read::End | Read::Reset => return false,
                }
            }
        });
    }

    fn authenticate<Q: Quic<Stream = S>>(
        &mut self,
        env: &mut Env<'_>,
        quic: &mut Q,
    ) -> Result<(), DialError> {
        if matches!(self.phase, Phase::Start) {
            let (Some(control), Some(stream)) = (quic.open_uni(), quic.open_bi()) else {
                return Err(DialError::new(
                    Stage::Transport,
                    Reason::Protocol,
                    "the server allows no streams for HTTP/3",
                ));
            };
            // A few bytes on a fresh connection: the window has room for them.
            let settings = http3::control_stream();
            if quic.write(control, &settings) != Ok(settings.len()) {
                return Err(closed("the server refused the control stream"));
            }
            let padding = random(env, &auth::PADDING);
            self.phase = Phase::Asked {
                stream,
                unsent: auth::request(
                    &self.credentials.auth,
                    self.credentials.receive_rate,
                    &padding,
                )
                .into(),
                reader: ResponseReader::default(),
            };
        }
        let (stream, unsent, reader) = match &mut self.phase {
            Phase::Asked {
                stream,
                unsent,
                reader,
            } => (*stream, unsent, reader),
            Phase::Failed(error) => return Err(error.clone()),
            Phase::Start | Phase::Ready(_) => return Ok(()),
        };
        if !unsent.is_empty() {
            // A server may answer without reading everything; the answer decides.
            let sent = quic.write(stream, unsent).unwrap_or(unsent.len());
            let _ = unsent.split_to(sent);
            if unsent.is_empty() {
                quic.finish(stream);
            }
        }
        loop {
            match quic.read(stream, HEAD_READ) {
                Read::Data(data) => reader.push(data),
                Read::Blocked => return Ok(()),
                Read::End => return Err(http_error(Http3Error::Ended)),
                Read::Reset => return Err(closed("the server reset the authentication")),
            }
            // The head comes first, and nothing after it is of interest.
            let Some(Part::Head(response)) = reader.next_part().map_err(http_error)? else {
                continue;
            };
            let accepted = auth::accepted(&response).map_err(|status| {
                DialError::new(
                    Stage::Proxy,
                    Reason::Auth,
                    format!("the server answered {status}: wrong password, or not Hysteria 2"),
                )
            })?;
            quic.stop(stream, H3_NO_ERROR);
            self.phase = Phase::Ready(accepted);
            return Ok(());
        }
    }

    fn send_packets<Q: Quic<Stream = S>>(&mut self, quic: &mut Q) {
        let Some(limit) = quic.max_datagram_size() else {
            return;
        };
        for (session, packets) in &mut self.udp {
            while let Some(packet) = packets.up.pop() {
                self.next_packet = self.next_packet.wrapping_add(1);
                // `None`: larger than any UDP packet can be. Nobody could deliver it.
                let datagrams = udp::split(
                    session.0,
                    self.next_packet,
                    &packet.peer.to_string(),
                    &packet.payload,
                    limit,
                );
                for datagram in datagrams.into_iter().flatten() {
                    quic.send_datagram(datagram);
                }
            }
        }
    }

    fn receive_packets<Q: Quic<Stream = S>>(&mut self, now: Instant, quic: &mut Q) {
        while let Some(datagram) = quic.read_datagram() {
            let Some(received) = self.reassembler.push(now, datagram) else {
                continue;
            };
            let Some(packets) = self.udp.get_mut(&SessionId(received.session)) else {
                continue;
            };
            if let Some(peer) = parse_target(&received.address) {
                packets.down.push_newest(Packet {
                    payload: received.payload,
                    peer,
                });
            }
        }
    }
}

/// The code to close the QUIC connection with.
pub const CLOSE_CODE: u32 = H3_NO_ERROR;

impl<S: Copy + Ord> Tcp<S> {
    fn advance<Q: Quic<Stream = S>>(
        &mut self,
        env: &mut Env<'_>,
        quic: &mut Q,
        entry: &mut StreamEntry,
    ) -> Result<(), DialError> {
        let stream = match self.stream {
            Some(stream) => stream,
            None => {
                let Some(stream) = quic.open_bi() else {
                    return Ok(());
                };
                let padding = random(env, &frame::PADDING);
                self.unsent = frame::tcp_request(&self.target.to_string(), &padding).into();
                *self.stream.insert(stream)
            }
        };
        let before = (entry.pipes.up.removed(), self.unsent.len());
        self.send(quic, stream, entry);
        let has_moved = before != (entry.pipes.up.removed(), self.unsent.len());
        if let Some(head) = &mut self.head {
            // The answer first; what follows it is already the target's.
            loop {
                match quic.read(stream, HEAD_READ) {
                    Read::Data(data) => head.extend_from_slice(&data),
                    Read::Blocked => return Ok(()),
                    Read::End | Read::Reset => {
                        return Err(closed("the server closed the stream without an answer"));
                    }
                }
                let mut rest = &head[..];
                let Some(response) = frame::take_tcp_response(&mut rest).map_err(frame_error)?
                else {
                    continue;
                };
                if !response.connected {
                    return Err(DialError::new(
                        Stage::Target,
                        Reason::Refused,
                        response.message,
                    ));
                }
                entry.state = StreamState::Open;
                self.has_target_spoken = !rest.is_empty();
                entry.pipes.down.push_slice(rest);
                self.head = None;
                break;
            }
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
                Read::Reset => return Err(closed("the server reset the stream")),
            }
        }
        // Lost after the end.
        if (self.is_empty || entry.pipes.down.is_ended()) && self.is_refused() {
            return Err(lost_upload());
        }
        if self.is_empty {
            self.end_empty(env.now, has_moved, entry)?;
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
        let has_left = entry.pipes.up.is_empty() && self.unsent.is_empty();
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

    /// The server may stop reading while the target still talks: then what the application
    /// writes is dropped, and the other direction goes on. It is an error only if nothing comes
    /// from there.
    fn send<Q: Quic<Stream = S>>(&mut self, quic: &mut Q, stream: S, entry: &mut StreamEntry) {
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
                self.has_lost = true;
                self.unsent.len()
            });
            let _ = self.unsent.split_to(sent);
            if !self.unsent.is_empty() {
                return;
            }
        }
    }

    /// See [`Client::doubts_end`]. It counts once the server has ended its side.
    const fn is_refused(&self) -> bool {
        self.has_lost && !self.has_target_spoken
    }

    fn abandon<Q: Quic<Stream = S>>(&mut self, quic: &mut Q) {
        if let Some(stream) = self.stream.take() {
            if !self.finished {
                quic.reset(stream, H3_REQUEST_CANCELLED);
            }
            quic.stop(stream, H3_REQUEST_CANCELLED);
        }
    }
}

fn random(env: &mut Env<'_>, length: &std::ops::RangeInclusive<u32>) -> Vec<u8> {
    let length = env.range(*length.start(), *length.end());
    let mut bytes = vec![0; length as usize];
    env.random.fill(&mut bytes);
    bytes
}

fn closed(detail: &str) -> DialError {
    DialError::new(Stage::Proxy, Reason::Closed, detail)
}

/// Not an ordinary end: nothing says that the target has got what was sent.
fn lost_upload() -> DialError {
    let detail = "the server ended without an answer and threw away a part of the upload";
    DialError::new(Stage::Proxy, Reason::Closed, detail)
}

fn http_error(error: Http3Error) -> DialError {
    DialError::new(Stage::Transport, Reason::Protocol, error.to_string())
}

fn frame_error(error: FrameError) -> DialError {
    DialError::new(Stage::Proxy, Reason::Protocol, error.to_string())
}

fn parse_target(address: &str) -> Option<Target> {
    let (host, port) = address.rsplit_once(':')?;
    Some(Target::new(Host::parse(host), port.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use zray_machine::SeededRandom;

    use super::*;
    use crate::auth::ServerRate;
    use crate::quic::{QuicStreams, Stopped};

    /// A connection whose streams are numbered from 1.
    #[derive(Default)]
    struct Fake {
        opened: u32,
        answers: BTreeMap<u32, VecDeque<Read>>,
        /// The server does not read any more.
        is_stopped: bool,
        /// It has no room for more.
        is_stuck: bool,
        takes_datagrams: bool,
        /// Datagrams from the server.
        incoming: VecDeque<Bytes>,
    }

    impl QuicStreams for Fake {
        type Stream = u32;

        fn open_bi(&mut self) -> Option<u32> {
            self.opened += 1;
            Some(self.opened)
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
        fn write(&mut self, _stream: u32, data: &[u8]) -> Result<usize, Stopped> {
            if self.is_stopped {
                return Err(Stopped);
            }
            Ok(if self.is_stuck { 0 } else { data.len().min(7) })
        }

        fn finish(&mut self, _stream: u32) {}

        fn reset(&mut self, _stream: u32, _code: u32) {}

        fn stop(&mut self, _stream: u32, _code: u32) {}
    }

    impl Quic for Fake {
        fn max_datagram_size(&mut self) -> Option<usize> {
            self.takes_datagrams.then_some(100)
        }

        fn send_datagram(&mut self, _datagram: Bytes) {}

        fn read_datagram(&mut self) -> Option<Bytes> {
            self.incoming.pop_front()
        }
    }

    struct Bed {
        quic: Fake,
        streams: Streams,
        client: Client<u32>,
        now: Instant,
    }

    impl Bed {
        /// The server let us in and reached the target.
        fn connected() -> (Self, StreamId) {
            let mut client = Client::new(Credentials {
                auth: "a secret".to_owned(),
                receive_rate: None,
            });
            client.phase = Phase::Ready(Accepted {
                udp: false,
                rate: ServerRate::Auto,
            });
            let mut streams = Streams::default();
            let target = Target::new(Host::parse("chat.example"), 443);
            let id = client.open_tcp(&mut streams, target);
            let mut bed = Self {
                quic: Fake::default(),
                streams,
                client,
                now: Instant::now(),
            };
            bed.run().unwrap();
            // Connected, no message, no padding.
            let answer = Read::Data(Bytes::from_static(&[0, 0, 0]));
            bed.quic.answers.entry(1).or_default().push_back(answer);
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

        /// As often as it takes for what is written to leave.
        fn run(&mut self) -> Result<(), DialError> {
            for _ in 0..200 {
                self.step()?;
            }
            Ok(())
        }

        fn step(&mut self) -> Result<(), DialError> {
            let env = &mut Env {
                now: self.now,
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            let result = self.client.advance(env, &mut self.quic, &mut self.streams);
            // Or its driver would come back at once, again and again.
            let wake_at = self.client.wake_at();
            assert!(wake_at.is_none_or(|at| at > self.now), "wakes in the past");
            result
        }

        fn state(&mut self, id: StreamId) -> StreamState {
            self.streams.get_mut(id).unwrap().state.clone()
        }
    }

    /// Nobody receives for a while: the newest are kept, and the others are counted.
    #[test]
    fn packets_that_nobody_takes_are_counted() {
        let (mut bed, _) = Bed::connected();
        let session = bed.client.open_udp();
        for size in 1..=70 {
            let payload = vec![7; size];
            let datagrams = udp::split(session.0, size as u16, "192.0.2.1:53", &payload, 1_000);
            bed.quic.incoming.extend(datagrams.unwrap());
        }
        bed.run().unwrap();
        let down = &mut bed.client.udp(session).unwrap().down;
        assert_eq!(down.dropped(), 6);
        for size in 7..=70 {
            assert_eq!(down.pop().unwrap().payload.len(), size);
        }
        assert!(down.is_empty());
    }

    #[test]
    fn a_server_without_datagrams_relays_no_udp() {
        for takes_datagrams in [false, true] {
            let (mut bed, _) = Bed::connected();
            bed.client.phase = Phase::Ready(Accepted {
                udp: true,
                rate: ServerRate::Auto,
            });
            bed.quic.takes_datagrams = takes_datagrams;
            bed.run().unwrap();
            assert_eq!(bed.client.accepted().unwrap().udp, takes_datagrams);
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
