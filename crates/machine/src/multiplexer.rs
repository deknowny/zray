//! Many streams over connections the machine asks for.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, Instant};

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

    /// The most bytes of a stream that one frame carries, see
    /// [`Layer::max_piece`](crate::Layer::max_piece). The same for all streams at all times.
    fn max_piece(&self) -> usize {
        usize::MAX
    }

    /// Whether much of an answer may wait here for the application, see [`StreamEntry::unread`]. Then the
    /// driver may keep a new stream from asking, see [`StreamEntry::is_held`]. The same at all times.
    fn holds_answers(&self) -> bool {
        false
    }
}

/// How a stream is doing, set by the multiplexer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamState {
    /// Not accepted by the server yet.
    Opening,
    Open,
    Failed(DialError),
}

/// What a protocol knows of an upload once the server or the application has ended its side.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Upload {
    /// The protocol cannot tell, or not yet, and the reader will hear of a loss.
    #[default]
    Untold,
    /// Nobody has ended anything. Once the application does, this is soon one of the others.
    Open,
    /// The server took everything, or it ended after all had left: then nobody tells what the target
    /// read of it.
    Taken,
    /// Some of it has yet to leave, or the server may still say whether it took the last. Whoever waits
    /// for one of the others should not do so for long while nothing moves.
    Asked,
    /// The same, but the application's end has waited long enough. Only the end of the answer waits. A
    /// protocol that learns it only from the server's end says this all the time until then.
    Awaited,
    /// Some of it did not arrive, or nobody knows. The reader still gets the whole answer.
    Cut,
}

/// The most that [`StreamEntry::replay`] keeps.
pub const MAX_REPLAY: usize = 16 * 1024;

/// So many streams of a multiplexer at most go on without their applications because a layer above still has
/// to send something. Each may hold two full pipes, so this is 8 MiB.
pub const MOST_ALONE: usize = 64;

/// A stream's entry.
pub struct StreamEntry {
    pub pipes: Duplex,
    pub state: StreamState,
    /// The application dropped the stream: free what it holds and [`Streams::remove`] it.
    pub abandoned: bool,
    /// All the stream has sent so far, while the target may get it twice; set by the driver.
    /// `None`: it may not, or the server has answered.
    pub replay: Option<BytesMut>,
    /// The machine has taken bytes from `pipes.up` that the server has not confirmed, or, where it does
    /// not say, that have not gone out. Only a protocol that knows of it sets this.
    pub is_sending: bool,
    /// How many bytes of the upload the machine keeps outside `pipes`. Only a protocol that keeps many
    /// sets this.
    pub kept: usize,
    /// Grows whenever something moves of what `is_sending` is about.
    pub moves: u64,
    /// How many bytes of the answer the machine keeps outside `pipes` until the application has read what
    /// is there. Only a protocol that keeps many sets this.
    pub unread: usize,
    /// Others need the memory of these bytes. In its next turn the machine ends the stream with
    /// [`DialError::unread`], unless none are left by then, and takes this back. Only the driver sets
    /// it, and only where `unread` says that there is something.
    pub gives_way: bool,
    /// There is no memory yet for one more answer. The machine finds a connection that takes the request,
    /// tells it in `link`, and asks the server nothing. Only the driver sets this, before the stream's
    /// first turn, and only for a machine that [holds answers](Multiplexer::holds_answers).
    pub is_held: bool,
    /// The connection that brings the answer, or will. Only a machine that holds answers tells it.
    pub link: Option<LinkId>,
    /// Only a protocol where the rest of an upload may get lost in silence sets this.
    pub upload: Upload,
}

impl fmt::Debug for StreamEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StreamEntry")
            .field("pipes", &self.pipes)
            .field("state", &self.state)
            .field("abandoned", &self.abandoned)
            .field("replay", &self.replay.as_ref().map(BytesMut::len))
            .field("is_sending", &self.is_sending)
            .field("upload", &self.upload)
            .finish()
    }
}

impl Default for StreamEntry {
    fn default() -> Self {
        Self {
            pipes: Duplex::default(),
            state: StreamState::Opening,
            abandoned: false,
            replay: None,
            is_sending: false,
            kept: 0,
            moves: 0,
            unread: 0,
            gives_way: false,
            is_held: false,
            link: None,
            upload: Upload::Untold,
        }
    }
}

impl StreamEntry {
    /// Changes whenever the application's side has a reason to look again. After its end that is also
    /// what moves of its data later, see [`StreamEntry::moves`].
    #[must_use]
    pub const fn version(&self) -> u64 {
        let moves = if self.pipes.up.is_ended() {
            self.moves
        } else {
            0
        };
        self.pipes.version() + moves
    }

    /// Nothing that carried the stream is left on the driver's side. Whoever has it hears of `error`, and the
    /// machine is to forget it.
    pub fn fail(&mut self, error: &DialError) {
        if !matches!(self.state, StreamState::Failed(_)) {
            self.state = StreamState::Failed(error.clone());
        }
        self.abandoned = true;
    }

    /// [`StreamEntry::upload`], for the driver. `None`: ask again after the machine's next turn.
    #[must_use]
    pub fn known_upload(&self) -> Option<Upload> {
        match self.upload {
            Upload::Open | Upload::Asked | Upload::Awaited
                if matches!(self.state, StreamState::Failed(_)) =>
            {
                Some(Upload::Cut)
            }
            Upload::Open if self.pipes.up.is_ended() => None,
            Upload::Asked => None,
            // Written after the end, and the machine has not seen it yet.
            Upload::Taken if !self.pipes.up.is_empty() => None,
            known => Some(known),
        }
    }
}

/// The streams of a multiplexer.
///
/// Most of them are silent most of the time. So the machine may ask which ones the driver touched
/// since the last time ([`Streams::take_touched`]) and look only at those, and the driver learns
/// which ones the machine may have changed ([`Streams::take_changed`]). A machine that does not
/// care takes them all with [`Streams::iter_mut`].
#[derive(Debug, Default)]
pub struct Streams {
    entries: BTreeMap<StreamId, StreamEntry>,
    next: u64,
    touched: BTreeSet<StreamId>,
    served: BTreeSet<StreamId>,
}

impl Streams {
    /// Adds a stream (the driver does).
    pub fn add(&mut self) -> StreamId {
        let id = StreamId(self.next);
        self.next += 1;
        self.entries.insert(id, StreamEntry::default());
        self.touched.insert(id);
        id
    }

    /// To look only. This is no reason for anybody to look again.
    #[must_use]
    pub fn get(&self, id: StreamId) -> Option<&StreamEntry> {
        self.entries.get(&id)
    }

    pub fn get_mut(&mut self, id: StreamId) -> Option<&mut StreamEntry> {
        let entry = self.entries.get_mut(&id)?;
        self.touched.insert(id);
        Some(entry)
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (StreamId, &mut StreamEntry)> {
        self.touched.extend(self.entries.keys());
        self.entries.iter_mut().map(|(id, entry)| (*id, entry))
    }

    pub fn remove(&mut self, id: StreamId) {
        self.entries.remove(&id);
        self.touched.remove(&id);
        self.served.remove(&id);
    }

    /// The same as [`Streams::get_mut`] for a machine that goes by [`Streams::take_touched`]:
    /// its own changes are no news to it.
    pub fn serve(&mut self, id: StreamId) -> Option<&mut StreamEntry> {
        let entry = self.entries.get_mut(&id)?;
        self.served.insert(id);
        Some(entry)
    }

    /// The streams somebody may have changed since the last time, new ones too (a machine asks).
    pub fn take_touched(&mut self) -> BTreeSet<StreamId> {
        let touched = std::mem::take(&mut self.touched);
        self.served.extend(&touched);
        touched
    }

    /// The streams the machine may have changed since the last time (the driver asks, after
    /// [`Multiplexer::advance`]).
    pub fn take_changed(&mut self) -> BTreeSet<StreamId> {
        let mut changed = std::mem::take(&mut self.served);
        changed.append(&mut self.touched);
        changed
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
    /// See [`Links::renew`].
    pub is_renewal: bool,
}

/// The connections of a multiplexer. As with [`Streams`], each side can learn which ones the other
/// may have changed.
#[derive(Debug, Default)]
pub struct Links {
    entries: BTreeMap<LinkId, LinkEntry>,
    next: u64,
    touched: BTreeSet<LinkId>,
    served: BTreeSet<LinkId>,
}

impl Links {
    /// The time a connection begun by [`Links::renew`] has to open.
    pub const RENEWAL_LIMIT: Duration = Duration::from_secs(10);

    /// Asks for a connection (the multiplexer does).
    pub fn open(&mut self) -> LinkId {
        self.add(false)
    }

    /// Asks for a connection in place of one that works but has carried its share. An open stream
    /// needs it long after its opening is over, so no opening pays for it: it is one handshake.
    pub fn renew(&mut self) -> LinkId {
        self.add(true)
    }

    fn add(&mut self, is_renewal: bool) -> LinkId {
        let id = LinkId(self.next);
        self.next += 1;
        self.entries.insert(
            id,
            LinkEntry {
                pipes: Duplex::default(),
                state: LinkState::Connecting,
                is_renewal,
            },
        );
        self.served.insert(id);
        id
    }

    pub fn get_mut(&mut self, id: LinkId) -> Option<&mut LinkEntry> {
        let entry = self.entries.get_mut(&id)?;
        self.touched.insert(id);
        Some(entry)
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (LinkId, &mut LinkEntry)> {
        self.touched.extend(self.entries.keys());
        self.entries.iter_mut().map(|(id, entry)| (*id, entry))
    }

    /// The driver's turn with a connection. `turn` says whether anything changed: only then does the
    /// machine have a reason to look at it. `None`: the connection is gone.
    pub fn drive(&mut self, id: LinkId, turn: impl FnOnce(&mut LinkEntry) -> bool) -> Option<bool> {
        let changed = turn(self.entries.get_mut(&id)?);
        if changed {
            self.touched.insert(id);
        }
        Some(changed)
    }

    pub fn ids(&self) -> impl Iterator<Item = LinkId> {
        self.entries.keys().copied()
    }

    /// Drops a connection; the driver closes its socket.
    pub fn close(&mut self, id: LinkId) {
        self.entries.remove(&id);
        self.touched.remove(&id);
        self.served.insert(id);
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The same as [`Links::get_mut`] for a machine that goes by [`Links::take_touched`]: its own
    /// changes are no news to it.
    pub fn serve(&mut self, id: LinkId) -> Option<&mut LinkEntry> {
        let entry = self.entries.get_mut(&id)?;
        self.served.insert(id);
        Some(entry)
    }

    /// The connections somebody may have changed since the last time (a machine asks).
    pub fn take_touched(&mut self) -> BTreeSet<LinkId> {
        let touched = std::mem::take(&mut self.touched);
        self.served.extend(&touched);
        touched
    }

    /// The connections the machine may have changed since the last time, new and closed ones too (the
    /// driver asks, after [`Multiplexer::advance`]).
    pub fn take_changed(&mut self) -> BTreeSet<LinkId> {
        let mut changed = std::mem::take(&mut self.served);
        changed.append(&mut self.touched);
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_learn_what_the_other_touched() {
        let mut streams = Streams::default();
        let ids: Vec<_> = (0..3).map(|_| streams.add()).collect();
        let set = |numbers: &[usize]| numbers.iter().map(|one| ids[*one]).collect::<BTreeSet<_>>();
        assert_eq!(streams.take_touched(), set(&[0, 1, 2]));
        // What the machine does is news for the driver only.
        assert!(streams.serve(ids[1]).is_some());
        assert!(streams.get(ids[0]).is_some());
        assert_eq!(streams.take_touched(), set(&[]));
        assert_eq!(streams.take_changed(), set(&[0, 1, 2]));
        assert!(streams.get_mut(ids[2]).is_some());
        assert_eq!(streams.take_touched(), set(&[2]));
        assert!(streams.serve(ids[1]).is_some());
        assert_eq!(streams.take_changed(), set(&[1, 2]));
        assert_eq!(streams.take_changed(), set(&[]));
        // A machine that goes over all of them, and one that is gone.
        assert_eq!(streams.iter_mut().count(), 3);
        streams.remove(ids[0]);
        assert_eq!(streams.take_changed(), set(&[1, 2]));
        assert!(streams.get_mut(ids[0]).is_none());
        assert_eq!(streams.take_touched(), set(&[]));
    }

    #[test]
    fn what_moves_after_the_end_of_an_application_is_news() {
        let mut entry = StreamEntry::default();
        let before = entry.version();
        entry.moves += 1;
        assert_eq!(entry.version(), before);
        entry.pipes.up.finish();
        let ended = entry.version();
        assert_ne!(ended, before);
        entry.moves += 1;
        assert_ne!(entry.version(), ended);
    }

    #[test]
    fn the_driver_learns_of_new_and_closed_connections() {
        let mut links = Links::default();
        let (first, second) = (links.open(), links.open());
        let set = |ids: &[LinkId]| ids.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(links.take_touched(), set(&[]));
        assert_eq!(links.take_changed(), set(&[first, second]));
        assert!(links.get_mut(first).is_some());
        assert_eq!(links.take_touched(), set(&[first]));
        assert!(links.serve(second).is_some());
        assert_eq!(links.drive(second, |_| false), Some(false));
        assert_eq!(links.take_touched(), set(&[]));
        assert_eq!(links.drive(second, |_| true), Some(true));
        assert_eq!(links.take_touched(), set(&[second]));
        assert_eq!(links.ids().count(), 2);
        links.close(first);
        assert_eq!(links.drive(first, |_| true), None);
        assert_eq!(links.take_touched(), set(&[]));
        assert_eq!(links.take_changed(), set(&[first, second]));
        assert!(links.serve(first).is_none() && links.get_mut(first).is_none());
        assert_eq!(links.take_changed(), set(&[]));
    }
}
