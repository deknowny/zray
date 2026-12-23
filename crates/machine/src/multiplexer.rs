//! Many streams over connections the machine asks for.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Instant;

use bytes::BytesMut;

use crate::{DialError, Duplex, Env};

/// A proxied connection inside a multiplexer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub u64);

/// A connection to the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkId(pub u64);

/// A transport that carries streams over as many connections as it sees fit: gRPC and HTTP/2
/// put many streams on one, XHTTP may spread one stream over several requests and connections.
///
/// The driver adds streams to [`Streams`] and marks those the application dropped, connects
/// what [`Links::open`] asked for, moves bytes, and calls `advance` after any change.
pub trait Multiplexer: Send {
    fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links);

    /// When to call `advance` even if nothing arrives.
    fn wake_at(&self) -> Option<Instant> {
        None
    }

    /// The device moved to another network: the present connections are probably dead, though
    /// nothing says so. New streams should not wait for them. `advance` follows.
    fn network_changed(&mut self, _now: Instant) {}

    /// The process was suspended and runs again: the present connections may be dead. `advance`
    /// follows.
    fn revive(&mut self, _now: Instant) {}
}

/// How a stream is doing, set by the multiplexer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamState {
    /// Not accepted by the server yet.
    Opening,
    Open,
    Failed(DialError),
}

/// The most that [`StreamEntry::replay`] keeps.
pub const MAX_REPLAY: usize = 16 * 1024;

/// A stream's entry.
pub struct StreamEntry {
    pub pipes: Duplex,
    pub state: StreamState,
    /// The application dropped the stream: free what it holds and [`Streams::remove`] it.
    pub abandoned: bool,
    /// The machine has taken bytes from `pipes.up` that the server has not confirmed. Only a
    /// protocol that hears of it sets this.
    pub is_sending: bool,
    /// All the stream has sent so far, while the target may get it twice; set by the driver.
    /// `None`: it may not, or the server has answered.
    pub replay: Option<BytesMut>,
}

impl fmt::Debug for StreamEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StreamEntry")
            .field("pipes", &self.pipes)
            .field("state", &self.state)
            .field("abandoned", &self.abandoned)
            .field("is_sending", &self.is_sending)
            .field("replay", &self.replay.as_ref().map(BytesMut::len))
            .finish()
    }
}

impl Default for StreamEntry {
    fn default() -> Self {
        Self {
            pipes: Duplex::default(),
            state: StreamState::Opening,
            abandoned: false,
            is_sending: false,
            replay: None,
        }
    }
}

/// The streams of a multiplexer.
#[derive(Debug, Default)]
pub struct Streams {
    entries: BTreeMap<StreamId, StreamEntry>,
    next: u64,
}

impl Streams {
    /// Adds a stream (the driver does).
    pub fn add(&mut self) -> StreamId {
        let id = StreamId(self.next);
        self.next += 1;
        self.entries.insert(id, StreamEntry::default());
        id
    }

    pub fn get_mut(&mut self, id: StreamId) -> Option<&mut StreamEntry> {
        self.entries.get_mut(&id)
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (StreamId, &mut StreamEntry)> {
        self.entries.iter_mut().map(|(id, entry)| (*id, entry))
    }

    pub fn remove(&mut self, id: StreamId) {
        self.entries.remove(&id);
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// How a connection is doing, set by the driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkState {
    Connecting,
    /// Secured; with the ALPN the server chose.
    Open {
        alpn: Option<String>,
    },
    /// Could not connect, or broke.
    Failed(DialError),
}

/// A connection's entry.
#[derive(Debug)]
pub struct LinkEntry {
    pub pipes: Duplex,
    pub state: LinkState,
}

/// The connections of a multiplexer.
#[derive(Debug, Default)]
pub struct Links {
    entries: BTreeMap<LinkId, LinkEntry>,
    next: u64,
}

impl Links {
    /// Asks for a connection (the multiplexer does).
    pub fn open(&mut self) -> LinkId {
        let id = LinkId(self.next);
        self.next += 1;
        self.entries.insert(
            id,
            LinkEntry {
                pipes: Duplex::default(),
                state: LinkState::Connecting,
            },
        );
        id
    }

    pub fn get_mut(&mut self, id: LinkId) -> Option<&mut LinkEntry> {
        self.entries.get_mut(&id)
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (LinkId, &mut LinkEntry)> {
        self.entries.iter_mut().map(|(id, entry)| (*id, entry))
    }

    /// Drops a connection; the driver closes its socket.
    pub fn close(&mut self, id: LinkId) {
        self.entries.remove(&id);
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
