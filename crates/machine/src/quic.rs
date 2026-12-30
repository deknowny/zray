//! A QUIC connection as the protocols on it see it. The machine behind it is `zray_quic`'s; tests
//! and fuzzers put their own server in its place.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::{Env, LinkId, LinkState, Streams};

/// What a stream had to give.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Read {
    Data(Bytes),
    /// Nothing now.
    Blocked,
    /// The peer finished the stream and everything was read.
    End,
    /// The peer reset the stream, or the connection is gone.
    Reset,
}

/// The stream is over: stopped by the peer, reset, or the connection is gone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stopped;

/// The streams of an established QUIC connection, client side. Nothing here blocks.
pub trait QuicStreams {
    type Stream: Copy + Ord + Send + 'static;

    /// `None`: the server allows no more streams now.
    fn open_bi(&mut self) -> Option<Self::Stream>;
    fn open_uni(&mut self) -> Option<Self::Stream>;
    /// The next stream the server opened (HTTP/3 has a few unidirectional ones).
    fn accept_uni(&mut self) -> Option<Self::Stream>;

    /// Up to `max` bytes in order.
    fn read(&mut self, stream: Self::Stream, max: usize) -> Read;
    /// How many bytes were accepted; fewer than given: wait.
    fn write(&mut self, stream: Self::Stream, data: &[u8]) -> Result<usize, Stopped>;
    fn finish(&mut self, stream: Self::Stream);
    /// After [`QuicStreams::finish`]: the server's QUIC has everything, the end too. Until then giving
    /// up receiving may overtake the data. `true` also if nobody knows.
    fn is_confirmed(&self, _stream: Self::Stream) -> bool {
        true
    }
    /// Gives up sending.
    fn reset(&mut self, stream: Self::Stream, code: u32);
    /// Gives up receiving.
    fn stop(&mut self, stream: Self::Stream, code: u32);
}

/// A connection with datagrams beside its streams (RFC 9221).
pub trait Quic: QuicStreams {
    /// `None`: the server takes no datagrams.
    fn max_datagram_size(&mut self) -> Option<usize>;
    /// Queues a datagram; the oldest ones may be dropped for it.
    fn send_datagram(&mut self, datagram: Bytes);
    fn read_datagram(&mut self) -> Option<Bytes>;
}

/// What is known of whether the server is still there. Facts only: what to make of them is the
/// caller's.
pub trait Liveness {
    /// Asks the server for a sign of life. Asking again before it came adds nothing: a lost
    /// question is repeated by QUIC itself.
    fn check(&mut self, now: Instant);
    /// When the last genuine packet came. After a change of network only packets that came the
    /// new way count.
    fn heard_at(&self) -> Option<Instant>;
    /// The usual time between a question and its answer.
    fn round_trip(&self) -> Option<Duration>;
    fn sending(&self) -> Sending;
}

/// What is known of the way of written bytes into the network. That they were accepted says little: on a
/// bad network they may wait for long.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sending {
    /// How many pieces of streams have left. Streams with something to send take turns, one piece each.
    pub pieces: u64,
    /// The last time it was seen that nothing written waited to leave, first or again. `None` also if
    /// nobody can tell.
    pub idle_at: Option<Instant>,
}

/// One of a [`QuicMultiplexer`]'s connections.
#[derive(Debug)]
pub struct QuicLink<Q> {
    /// `Open` with the ALPN the server chose once the handshake is over.
    pub state: LinkState,
    /// There since `Open`. It stays when the connection breaks: what came before may still be
    /// read.
    pub quic: Option<Q>,
    /// See [`QuicLinks::renew`].
    pub is_renewal: bool,
}

/// The QUIC connections of a multiplexer.
#[derive(Debug)]
pub struct QuicLinks<Q> {
    entries: BTreeMap<LinkId, QuicLink<Q>>,
    next: u64,
    closed: Vec<(LinkId, Q, u32)>,
}

impl<Q> Default for QuicLinks<Q> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            next: 0,
            closed: Vec::new(),
        }
    }
}

impl<Q> QuicLinks<Q> {
    /// Asks for a connection (the multiplexer does).
    pub fn open(&mut self) -> LinkId {
        self.add(false)
    }

    /// Asks for a connection in place of one that works but has carried its share, see
    /// [`Links::renew`](crate::Links::renew).
    pub fn renew(&mut self) -> LinkId {
        self.add(true)
    }

    fn add(&mut self, is_renewal: bool) -> LinkId {
        let id = LinkId(self.next);
        self.next += 1;
        let link = QuicLink {
            state: LinkState::Connecting,
            quic: None,
            is_renewal,
        };
        self.entries.insert(id, link);
        id
    }

    pub fn get_mut(&mut self, id: LinkId) -> Option<&mut QuicLink<Q>> {
        self.entries.get_mut(&id)
    }

    /// Those that failed are here too, until they are closed.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (LinkId, &mut QuicLink<Q>)> {
        self.entries.iter_mut().map(|(id, link)| (*id, link))
    }

    /// Drops a connection; the driver tells the server `code`. What the server has not
    /// acknowledged is lost.
    pub fn close(&mut self, id: LinkId, code: u32) {
        if let Some(link) = self.entries.remove(&id)
            && !matches!(link.state, LinkState::Failed(_))
            && let Some(quic) = link.quic
        {
            self.closed.push((id, quic, code));
        }
    }

    /// The connections closed since the last call, with their codes (for the driver).
    pub fn take_closed(&mut self) -> Vec<(LinkId, Q, u32)> {
        std::mem::take(&mut self.closed)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Many streams of the application over QUIC connections that the machine asks for: a
/// [`Multiplexer`](crate::Multiplexer) whose links have streams of their own.
pub trait QuicMultiplexer<Q>: Send {
    /// Called after everything that happens: something came, the application wrote or read (room
    /// in its pipe is a reason to read on), a connection opened or broke, the time of
    /// [`QuicMultiplexer::wake_at`] came. Frees the streams that are
    /// [abandoned](crate::StreamEntry::abandoned).
    fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut QuicLinks<Q>);

    /// When to call `advance` even if nothing arrives.
    fn wake_at(&self) -> Option<Instant> {
        None
    }

    /// The device moved to another network. The connections were told before and try to go on
    /// from there. `advance` follows.
    fn network_changed(&mut self, _now: Instant) {}

    /// The process was suspended and runs again. The connections were told before. `advance`
    /// follows.
    fn revive(&mut self, _now: Instant) {}

    /// The code the connections are closed with when nobody needs them any more.
    fn close_code(&self) -> u32;
}
