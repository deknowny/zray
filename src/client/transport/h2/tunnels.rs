//! Proxied connections as HTTP requests.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use zray_machine::{
    DialError, Duplex, Env, LinkId, Pipe, Reason, Stage, StreamEntry, StreamId, StreamState,
    Streams, Upload,
};

use super::super::carrier::{Carrier, Reach, Reply};
use super::Field;
use super::carried::number;
use super::connection::{Connection, MAX_DATA, value};
use super::pool::{Pool, Sharing};
use super::rescue::Rescued;
use crate::client::protocol::late_end::LateEnd;

/// One proxied connection of a transport.
pub(crate) trait Tunnel<C: Carrier>: Send {
    /// One step: about one frame, so that all tunnels get their turn. `true`: something moved.
    fn advance(
        &mut self,
        scene: &mut Scene<'_, '_, C>,
        entry: &mut StreamEntry,
    ) -> Result<bool, DialError>;

    /// The end: give back requests and places.
    fn close(&mut self, scene: &mut Scene<'_, '_, C>);

    fn wake_at(&self) -> Option<Instant> {
        None
    }

    /// Waits for more than the application, an answer to its own requests and
    /// [`Tunnel::wake_at`]: for the server's window or for a connection. Then it gets its turn every
    /// time. A tunnel without a [`Tunnel::request`], or whose upward pipe is not empty, does anyway.
    fn is_restless(&self) -> bool {
        false
    }

    /// Waits for a connection that opens without a request of its own on it, so nothing else gives it a
    /// turn. All of the upload may have left long before.
    fn awaits_connection(&self) -> bool {
        false
    }

    /// The request is out on a connection that was silent before. Nothing of the application's data has been
    /// taken, and none is until the server says something.
    fn is_on_trial(&self) -> bool {
        false
    }

    /// The request whose response carries the download, once it is sent.
    fn request(&self) -> Option<Request>;

    /// The same, also where [`Tunnel::request`] does not name it for a reason of its own.
    fn download(&self) -> Option<Request> {
        self.request()
    }

    /// The connection that its next request waits for. An upload whose own connection still takes a few
    /// beyond its share names one, too: somebody who left may then go for nothing, but no more until the
    /// free place is taken.
    fn waits_for(&self, now: Instant) -> Option<LinkId>;

    /// The application has ended and gone. `true`: this tunnel tells the end now and wants more turns,
    /// see [`Leaving`].
    fn leave(&mut self) -> bool {
        false
    }

    /// The request whose body carries the upload, for a tunnel that [leaves](Tunnel::leave). An upload
    /// in many requests: the one of the download, once all the others are answered.
    fn upload(&self) -> Option<Request> {
        None
    }

    /// Whether this is so for any request that carries a part of the upload and is not known to be over.
    fn any_upload(&self, is_so: &mut dyn FnMut(Request) -> bool) -> bool {
        self.upload().is_some_and(is_so)
    }

    /// How many bytes of the upload it keeps itself.
    fn kept(&self) -> usize {
        0
    }

    /// How many of them are copies.
    #[cfg(test)]
    fn copies(&self) -> usize {
        0
    }
}

/// How long a stream that nobody reads any more is kept while nothing of its upload moves. Its requests
/// are given up after that, and a server may then drop what it has not passed on.
pub(crate) const LINGER: Duration = Duration::from_secs(10);
/// And at most, whatever moves.
pub(crate) const LONGEST_LINGER: Duration = Duration::from_secs(30);
/// How long a server gets to pass on what it has when the answer to it begins.
const PASSING_ON: Duration = Duration::from_secs(2);
/// More streams than that do not stay, and not with more bytes that have not left: this is memory for
/// nobody. A browser that closes a page full of requests is far from both.
pub(crate) const MOST_LEAVING: usize = 256;
pub(crate) const MOST_UNSENT: usize = 8 * 1024 * 1024;

/// Of an answer that nobody reads this much is let in, if the upload was over long before the
/// application went. It is a download that somebody cancelled, and it goes on at full speed.
const MOST_WASTED: usize = 256 * 1024;
/// If the upload still moved this long after the application went, it was not over: what was taken from
/// the pipe had not left. The end itself takes a round trip to be confirmed.
const LAST_MOVES: Duration = Duration::from_secs(1);

/// A stream whose application has ended and gone. Giving up a request at once would take along what is
/// still on its way.
struct Leaving {
    /// When the application went.
    left_at: Instant,
    /// When something of the upload moved last, or was still on its way.
    since: Instant,
    /// The end went to the connection.
    told_at: Option<Instant>,
    /// The line has the end once it has taken so many bytes. What others send after that is not ours.
    out_at: Option<u64>,
    /// Some of the upload waited for the line when it was looked at last.
    is_held: bool,
    /// But the server has not confirmed it.
    is_unconfirmed: bool,
    /// The target has said something since then. What else it says would only be thrown away.
    is_answered: bool,
    /// How much of it was.
    wasted: usize,
    /// All of the application's data was taken [`PASSING_ON`] before it went, or it had none.
    is_quiet: bool,
    /// [`moves`] and the pipe down as they were left the last time.
    versions: (u64, u64),
    /// Enough if nothing happens until then.
    gone_at: Instant,
}

/// Another number whenever some of the upload has moved.
const fn moves(entry: &StreamEntry) -> u64 {
    entry.pipes.up.version() + entry.moves
}

/// What a tunnel works with.
pub(crate) struct Scene<'a, 'e, C: Carrier> {
    pub env: &'a mut Env<'e>,
    pub pool: &'a mut Pool<C>,
    pub links: &'a mut C::Lines,
    /// Whose turn it is.
    pub stream: StreamId,
    owners: &'a mut Owners,
    /// See [`StreamEntry::is_held`].
    is_held: bool,
    /// The connection that would take its request now.
    held_at: Option<LinkId>,
}

/// How long the application's own end waits until all of its data has left. Not longer: it may be an
/// application that reads only after its end, and a target that takes no more until somebody reads.
const LAST_DATA: Duration = Duration::from_secs(2);

/// Why some of an upload is still here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rest {
    /// The connection cannot tell.
    Unknown,
    /// It has moved just now where the driver does not see it.
    Moving,
    /// It stands in line, maybe behind others. If the line takes nothing more: until then.
    InLine(Instant),
    /// The server has not said yet that it has all that came before. If it stays silent: until then.
    Asked(Instant),
    /// The server lets nothing more in. If it is known since when it has all that came before: then.
    Held(Option<Instant>),
}

/// Follows an upload that is the body of one request, for [`StreamEntry::upload`]. If the server ends
/// the response and wants no more, what has not left is lost. Of what has, nobody says how much the
/// target read.
#[derive(Default)]
pub(crate) struct Following {
    ended_at: Option<Instant>,
    /// The same of the response. The server's word that it wants no more may come a little later.
    over_at: Option<Instant>,
    /// When the upload last had a reason to stand other than the server.
    moved_at: Option<Instant>,
    /// Or it still has one, but no longer than until then.
    until: Option<Instant>,
    /// That was the line.
    is_in_line: bool,
    /// It has stood still for too long. What is left may still go out, and then nothing is lost.
    is_given_up: bool,
    wake_at: Option<Instant>,
}

impl Following {
    /// `is_lost`: something of the application's will not go out any more. `has_left`: all has.
    /// `rest`: see [`Scene::rest`]. After the response was looked at.
    pub(crate) fn follow(
        &mut self,
        now: Instant,
        entry: &mut StreamEntry,
        is_lost: bool,
        has_left: bool,
        rest: Rest,
    ) {
        self.wake_at = None;
        match rest {
            Rest::Moving => self.moved_at = Some(now),
            // Whatever the server says and the line takes wakes everybody who waits, so nobody has to look
            // before.
            Rest::InLine(_) | Rest::Asked(_) | Rest::Unknown => {}
            Rest::Held(since) => self.moved_at = self.moved_at.max(since),
        }
        // The answer to a question says since when the server has it all. That may be long ago, and says nothing
        // about a line that has just let the upload go.
        if self.is_in_line || matches!(rest, Rest::Held(None) | Rest::Unknown) {
            let until = self.until.map(|until| until.min(now));
            self.moved_at = self.moved_at.max(until);
        }
        self.is_in_line = matches!(rest, Rest::InLine(_));
        self.until = match rest {
            Rest::InLine(until) | Rest::Asked(until) => Some(until),
            _ => None,
        };
        let was_given_up = std::mem::take(&mut self.is_given_up);
        let has_ended = entry.pipes.up.is_ended();
        entry.upload = if is_lost || entry.upload == Upload::Cut && !was_given_up {
            Upload::Cut
        } else if has_left && entry.pipes.down.is_ended() {
            Upload::Taken
        } else if !has_ended {
            Upload::Open
        } else {
            let ours = *self.ended_at.get_or_insert(now) + LAST_DATA;
            if entry.pipes.down.is_ended() {
                self.over_at.get_or_insert(now);
            }
            let theirs = self.over_at.map(|over_at| {
                let since = self.until.or(self.moved_at);
                since.map_or(over_at, |since| since.max(over_at)) + LAST_DATA
            });
            if has_left {
                Upload::Untold
            } else if now < ours {
                self.wake_at = Some(ours);
                Upload::Asked
            } else if let Some(theirs) = theirs.filter(|theirs| now < *theirs) {
                self.wake_at = Some(self.until.unwrap_or(theirs));
                Upload::Awaited
            } else if (matches!(rest, Rest::Held(Some(_)))
                || matches!(rest, Rest::Held(None)) && entry.pipes.up.is_empty())
                && self.over_at.is_some()
            {
                // What waits in the pipe the driver follows itself, as long as nobody knows more. A rest
                // that was taken from there it does not see: that is lost once it has stood still for as
                // long.
                self.is_given_up = true;
                Upload::Cut
            } else {
                Upload::Untold
            }
        };
    }

    pub(crate) const fn wake_at(&self) -> Option<Instant> {
        self.wake_at
    }

    /// Somebody waits for the end of the application's data to leave.
    pub(crate) const fn is_waiting(&self) -> bool {
        self.wake_at.is_some()
    }
}

/// How the body of a request that carries a tunnel both ways ends.
pub(crate) struct Body {
    /// `None`: together with the last of the data.
    late: Option<LateEnd>,
    is_told: bool,
}

impl Body {
    pub(crate) const fn ends_at_once() -> Self {
        Self {
            late: None,
            is_told: true,
        }
    }

    /// Xray closes the connection a second after it hears the end, whether the target has answered or
    /// not. So the end waits for a quiet answer.
    pub(crate) fn ends_late() -> Self {
        Self {
            late: Some(LateEnd::default()),
            is_told: false,
        }
    }

    /// Sends a frame of it. Whether anything moved, and whether some of it will not go out any more.
    pub(crate) fn send<C: Carrier>(
        &self,
        scene: &mut Scene<'_, '_, C>,
        request: Request,
        up: &mut Pipe,
    ) -> (bool, bool) {
        scene.upload_body(request, up, self.is_told)
    }

    /// Tells the end if it is time. After the answer had its turn.
    pub(crate) fn end<C: Carrier>(
        &mut self,
        scene: &mut Scene<'_, '_, C>,
        request: Request,
        pipes: &mut Duplex,
    ) -> bool {
        let (up, down) = (&mut pipes.up, &pipes.down);
        let Some(late) = self.late.as_mut().filter(|_| !self.is_told) else {
            return false;
        };
        if !up.is_finished() {
            return false;
        }
        self.is_told =
            down.is_ended() || late.is_quiet(scene.env.now, down.version(), !down.is_empty());
        self.is_told && scene.send_from(request, up)
    }

    /// Nobody waits for the answer: the end goes with the last of the data.
    pub(crate) const fn leave(&mut self) {
        self.is_told = true;
    }

    pub(crate) fn wake_at(&self) -> Option<Instant> {
        self.late
            .as_ref()
            .filter(|_| !self.is_told)
            .and_then(LateEnd::wake_at)
    }
}

/// Whose requests they are.
type Owners = BTreeMap<(LinkId, u64), StreamId>;

/// A request in progress.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Request {
    pub link: LinkId,
    pub id: u64,
}

impl<C: Carrier> Scene<'_, '_, C> {
    /// See [`Pool::ready`]. A stream that [is held](StreamEntry::is_held) keeps its place there and waits on.
    pub(crate) fn ready(
        &mut self,
        place: &mut Option<LinkId>,
    ) -> Result<Option<LinkId>, DialError> {
        let found = self.pool.ready(self.env, self.links, self.stream, place)?;
        if self.is_held {
            self.held_at = found;
            return Ok(None);
        }
        Ok(found)
    }

    /// Sends a request on a connection that is [`Pool::ready`].
    pub(crate) fn request(&mut self, link: LinkId, fields: &[Field], is_last: bool) -> Request {
        self.pool.count(link);
        let tries = self.pool.tries();
        let asks_along = self.pool.may_hold_answers();
        let id = self
            .pool
            .get(self.links, link)
            .map_or(0, |(connection, wire)| {
                if tries {
                    connection.try_request(fields, is_last, asks_along, wire)
                } else {
                    connection.request(fields, is_last, wire)
                }
            });
        self.owners.insert((link, id), self.stream);
        Request { link, id }
    }

    /// Whether the next request there is [on trial](Tunnel::is_on_trial): then what [`Carrier::words`] says
    /// now.
    pub(crate) fn begin_trial(&mut self, link: LinkId) -> Option<u64> {
        if !self.pool.tries() {
            return None;
        }
        let (connection, _) = self.pool.get(self.links, link)?;
        connection.is_quiet().then(|| connection.words())
    }

    /// Whether the server has still said nothing since [`Scene::begin_trial`]. An error: the connection takes
    /// no more, and the request was all that was sent.
    pub(crate) fn is_on_trial(&mut self, request: Request, words: u64) -> Result<bool, DialError> {
        if let Some(error) = self.pool.failure(request.link) {
            return Err(error);
        }
        let Some((connection, _)) = self.pool.get(self.links, request.link) else {
            return Ok(true);
        };
        if connection.is_leaving() {
            return Err(DialError::new(
                Stage::Transport,
                Reason::Closed,
                "the server is leaving",
            ));
        }
        let is_silent = connection.words() == words;
        match connection.reply(request.id).and_then(|reply| reply.broken) {
            Some(error) => Err(error.clone()),
            None => Ok(is_silent),
        }
    }

    /// Sends a frame of the request's body. What the server no longer takes is thrown away,
    /// as after the other side of a TCP connection closed. So is everything once the connection
    /// broke: who writes must not wait until somebody reads the rest of the answer and its error.
    pub(crate) fn send_from(&mut self, request: Request, from: &mut Pipe) -> bool {
        self.send_body(request, from, true)
    }

    fn send_body(&mut self, request: Request, from: &mut Pipe, tells_end: bool) -> bool {
        if self.pool.failure(request.link).is_some() {
            return from.skip(from.len()) > 0;
        }
        let Some((connection, wire)) = self.pool.get(self.links, request.link) else {
            return false;
        };
        if connection.is_sent(request.id) {
            return from.skip(from.len()) > 0;
        }
        if tells_end {
            connection.send_from(request.id, from, wire)
        } else {
            connection.send_data(request.id, from, wire)
        }
    }

    /// [`Scene::send_from`], and whether some of the body will not go out any more.
    pub(crate) fn upload_from(&mut self, request: Request, from: &mut Pipe) -> (bool, bool) {
        self.upload_body(request, from, true)
    }

    fn upload_body(&mut self, request: Request, from: &mut Pipe, tells_end: bool) -> (bool, bool) {
        let is_lost = !from.is_empty() && self.is_sent(request);
        let moved = self.send_body(request, from, tells_end);
        (moved, is_lost || self.is_cut(request))
    }

    /// Some of the body was taken from its pipe and will not go out any more.
    pub(crate) fn is_cut(&mut self, request: Request) -> bool {
        self.pool
            .get(self.links, request.link)
            .is_some_and(|(connection, _)| connection.is_cut(request.id))
    }

    /// Some of the body was taken from its pipe and waits.
    pub(crate) fn has_unsent(&mut self, request: Request) -> bool {
        self.pool
            .get(self.links, request.link)
            .is_some_and(|(connection, _)| connection.has_unsent(request.id))
    }

    /// What an upload waits for if some of it is left. `has_moved`: some went out just now. `has_left`: all
    /// has.
    pub(crate) fn rest(
        &mut self,
        request: Request,
        has_moved: bool,
        has_left: bool,
        entry: &StreamEntry,
    ) -> Rest {
        let pipes = &entry.pipes;
        if !C::KNOWS_LINE {
            return Rest::Unknown;
        }
        let line = self.pool.get(self.links, request.link);
        let until = line.and_then(|(connection, wire)| connection.in_line_until(request.id, wire));
        if let Some(until) = until {
            return if self.env.now < until {
                Rest::InLine(until)
            } else {
                Rest::Held(Some(until))
            };
        }
        if has_moved && pipes.up.is_empty() {
            return Rest::Moving;
        }
        // Only then a rest may be a loss, and somebody has to be there to hear of it.
        let is_over = pipes.up.is_ended() && pipes.down.is_ended() && !entry.abandoned;
        if has_left || !is_over {
            return Rest::Held(None);
        }
        let line = self.pool.get(self.links, request.link);
        match line.map(|(connection, wire)| connection.reach(request.id, wire)) {
            Some((Reach::Underway, until)) => until.map_or(Rest::Moving, Rest::Asked),
            Some((Reach::There(at), _)) => Rest::Held(Some(at)),
            Some((Reach::Unknown, _)) | None => Rest::Held(None),
        }
    }

    /// Some of the body is on the connection and waits for the line.
    fn is_in_line(&mut self, request: Request) -> bool {
        self.pool
            .get(self.links, request.link)
            .is_some_and(|(connection, wire)| connection.is_in_line(request.id, wire))
    }

    /// The whole body went out, and the server has not confirmed it yet.
    pub(crate) fn is_unconfirmed(&mut self, request: Request) -> bool {
        self.pool
            .get(self.links, request.link)
            .is_some_and(|(connection, _)| connection.is_unconfirmed(request.id))
    }

    /// The whole body went out, or nobody takes it any more.
    pub(crate) fn is_sent(&mut self, request: Request) -> bool {
        if self.pool.failure(request.link).is_some() {
            return true;
        }
        self.pool
            .get(self.links, request.link)
            .is_none_or(|(connection, _)| connection.is_sent(request.id))
    }

    /// What the server has said so far. `None`: the request or its connection is gone.
    pub(crate) fn reply(&mut self, request: Request) -> Option<Reply<'_>> {
        let (connection, _) = self.pool.get(self.links, request.link)?;
        connection.reply(request.id)
    }

    /// Whether the response's headers are here. Anything but 200 is an error.
    pub(crate) fn is_answered(&mut self, request: Request) -> Result<bool, DialError> {
        let Some(reply) = self.reply(request) else {
            return Ok(false);
        };
        let Some(status) = reply.status else {
            return Ok(false);
        };
        if status != 200 {
            return Err(DialError::new(
                Stage::Transport,
                Reason::HttpStatus(status),
                "is the path, the host and the mode right?",
            ));
        }
        if let Some(coding) = value(reply.fields, "content-encoding")
            && coding != "identity"
        {
            return Err(DialError::new(
                Stage::Transport,
                Reason::Protocol,
                format!("somebody on the way compresses the response: {coding:?}"),
            ));
        }
        Ok(true)
    }

    /// The next piece of the response's body. `Ok(None)`: nothing yet, or the end
    /// ([`Scene::is_received`]).
    pub(crate) fn receive(&mut self, request: Request) -> Result<Option<BytesMut>, DialError> {
        self.is_answered(request)?;
        loop {
            if let Some(reply) = self.reply(request) {
                if let Some(data) = reply.body.pop() {
                    return Ok(Some(data));
                }
                if reply.body.is_ended() {
                    return Ok(None);
                }
                if let Some(error) = reply.broken {
                    return Err(error.clone());
                }
            }
            let Some(error) = self.pool.failure(request.link) else {
                return Ok(None);
            };
            let carrier = self.pool.get(self.links, request.link);
            if !carrier.is_some_and(|(connection, wire)| connection.drain(request.id, wire)) {
                return Err(error);
            }
        }
    }

    /// The response is over and its body taken.
    pub(crate) fn is_received(&mut self, request: Request) -> bool {
        self.reply(request)
            .is_some_and(|reply| reply.body.is_finished())
    }

    /// Moves the response's body to the application, the end included.
    pub(crate) fn receive_into(
        &mut self,
        request: Request,
        to: &mut Pipe,
    ) -> Result<bool, DialError> {
        if to.is_ended() {
            return Ok(false);
        }
        let mut moved = false;
        while to.room() > 0 {
            let Some(data) = self.receive(request)? else {
                break;
            };
            to.push(data);
            moved = true;
        }
        if self.is_received(request) {
            to.finish();
            moved = true;
        }
        Ok(moved)
    }

    /// Ends the request, whatever state it is in.
    pub(crate) fn forget(&mut self, request: Request) {
        self.owners.remove(&(request.link, request.id));
        if let Some((connection, wire)) = self.pool.get(self.links, request.link) {
            connection.forget(request.id, wire);
        }
    }
}

impl Scene<'_, '_, Connection> {
    /// Whether the server takes a frame of any size now. It does not ask about a trial: not for a request
    /// that may be [on trial](Tunnel::is_on_trial), whose data waits for the server's first word.
    pub(crate) fn takes_any_frame(&mut self, request: Request) -> bool {
        self.pool.failure(request.link).is_none()
            && self
                .pool
                .get(self.links, request.link)
                .is_some_and(|(connection, wire)| {
                    connection.quota(number(request.id), wire) == MAX_DATA
                })
    }

    /// Sends one frame of the request's body, after [`Scene::takes_any_frame`].
    pub(crate) fn send_parts(&mut self, request: Request, parts: &[&[u8]]) {
        if let Some((connection, wire)) = self.pool.get(self.links, request.link) {
            connection.send_parts(number(request.id), parts, false, wire);
            #[cfg(test)]
            STRAIGHT.with(|times| times.set(times.get() + 1));
        }
    }
}

/// Makes a tunnel for a new proxied connection.
pub(crate) type NewTunnel<C> = Box<dyn Fn(&mut Env<'_>) -> Box<dyn Tunnel<C>> + Send>;

/// A tunnel and what is known about its next turn.
struct Slot<C: Carrier> {
    /// `None`: failed, and the application did not notice yet.
    tunnel: Option<Rescued<C>>,
    /// As it stands in [`Tunnels::wakes`].
    wake_at: Option<Instant>,
    /// When the application's data was last on its way to the connection.
    sent_at: Option<Instant>,
    leaving: Option<Leaving>,
}

#[cfg(test)]
thread_local! {
    /// How many turns tunnels got on this thread.
    pub(super) static TURNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The most that one stream held of its upload on this thread, copies included, and how much of
    /// that were copies: with one tunnel, and while a second one tried too.
    pub(super) static HELD: std::cell::Cell<[(usize, usize); 2]> =
        const { std::cell::Cell::new([(0, 0); 2]) };
    /// How many messages went straight into their frames on this thread, past the queue.
    pub(super) static STRAIGHT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The multiplexer. What the driver calls is where the kind of connection is.
///
/// Most tunnels are silent most of the time, so only those get a turn that have a reason: the
/// application or the server did something, their time has come, or they are restless.
pub(crate) struct Tunnels<C: Carrier> {
    pool: Pool<C>,
    new: NewTunnel<C>,
    tunnels: BTreeMap<StreamId, Slot<C>>,
    /// Who was served first the last time.
    turn: StreamId,
    owners: Owners,
    /// See [`Tunnel::is_restless`].
    restless: BTreeSet<StreamId>,
    /// When tunnels want their turn even if nothing happens.
    wakes: BTreeSet<(Instant, StreamId)>,
    /// Those of [`Leaving`].
    leaving: BTreeSet<StreamId>,
    /// Something happened to the whole device.
    is_stirred: bool,
    /// See [`Layer::max_piece`](zray_machine::Layer::max_piece).
    pub(super) max_piece: usize,
}

impl<C: Carrier> Tunnels<C> {
    pub(crate) const fn with_max_piece(mut self, max_piece: usize) -> Self {
        self.max_piece = max_piece;
        self
    }

    pub(crate) fn new(sharing: Sharing, new: NewTunnel<C>) -> Self {
        Self {
            pool: Pool::new(sharing),
            new,
            tunnels: BTreeMap::new(),
            turn: StreamId(0),
            owners: BTreeMap::new(),
            restless: BTreeSet::new(),
            wakes: BTreeSet::new(),
            leaving: BTreeSet::new(),
            is_stirred: false,
            max_piece: usize::MAX,
        }
    }

    /// One round over everything that has something to do.
    pub(crate) fn run(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut C::Lines) {
        self.pool.receive(env, links);
        let mut ready = streams.take_touched();
        for id in &ready {
            let Some(is_abandoned) = streams.get(*id).map(|entry| entry.abandoned) else {
                continue;
            };
            self.tunnels.entry(*id).or_insert_with(|| Slot {
                tunnel: Some(Rescued::new((self.new)(env))),
                wake_at: None,
                sent_at: None,
                leaving: None,
            });
            if is_abandoned && !self.leave(*id, env.now, streams, links) {
                self.remove(*id, env, links);
                streams.remove(*id);
            }
            self.give_way(*id, env, streams, links);
        }
        self.gather(env.now, &mut ready);
        self.make_way(env, streams, links);

        // The room below is short when many upload: another one begins every time.
        let next = self
            .tunnels
            .range(StreamId(self.turn.0 + 1)..)
            .chain(&self.tunnels)
            .next();
        self.turn = next.map_or(StreamId(0), |(id, _)| *id);
        let order: Vec<StreamId> = ready
            .range(self.turn..)
            .chain(ready.range(..self.turn))
            .copied()
            .collect();
        let mut moved = true;
        while moved {
            moved = false;
            for id in &order {
                moved |= self.serve(*id, env, streams, links);
            }
        }
        for id in &order {
            if self.has_left(*id, env, streams, links) {
                self.remove(*id, env, links);
                streams.remove(*id);
            }
            self.plan(*id, streams);
        }
        while let Some(id) = self.first_to_go(streams) {
            self.remove(id, env, links);
            streams.remove(id);
        }
        self.pool.relieve(env, links);
        self.pool.settle(env.now, links);
    }

    /// Adds those who have a reason besides the application.
    fn gather(&mut self, now: Instant, ready: &mut BTreeSet<StreamId>) {
        for (link, request) in self.pool.take_changed() {
            let requests =
                request.map_or((link, 0)..=(link, u64::MAX), |id| (link, id)..=(link, id));
            ready.extend(self.owners.range(requests).map(|(_, stream)| *stream));
        }
        ready.extend(&self.restless);
        // The line does not say when it has taken what they wait for.
        let is_held = |id: &&StreamId| {
            let leaving = self.tunnels.get(*id).and_then(|one| one.leaving.as_ref());
            leaving.is_some_and(|one| one.is_held)
        };
        ready.extend(self.leaving.iter().filter(is_held));
        let due = self.wakes.iter().take_while(|(at, _)| *at <= now);
        ready.extend(due.map(|(_, id)| *id));
        if std::mem::take(&mut self.is_stirred) {
            ready.extend(self.tunnels.keys());
        }
    }

    /// Gives a tunnel its turn. `true`: something moved.
    fn serve(
        &mut self,
        id: StreamId,
        env: &mut Env<'_>,
        streams: &mut Streams,
        links: &mut C::Lines,
    ) -> bool {
        let Some(slot) = self.tunnels.get_mut(&id) else {
            return false;
        };
        let (Some(tunnel), Some(entry)) = (&mut slot.tunnel, streams.serve(id)) else {
            return false;
        };
        #[cfg(test)]
        TURNS.with(|turns| turns.set(turns.get() + 1));
        #[cfg(test)]
        HELD.with(|most| {
            let (is_second, held) = tunnel.held(entry);
            let mut now = most.get();
            now[usize::from(is_second)] = now[usize::from(is_second)].max(held);
            most.set(now);
        });
        let now = env.now;
        let scene = &mut Scene {
            env,
            pool: &mut self.pool,
            links,
            stream: id,
            owners: &mut self.owners,
            is_held: entry.is_held,
            held_at: None,
        };
        // With `packet-up` it is on its way until every request is answered.
        let is_on_its_way = tunnel.upload().is_none_or(|one| scene.has_unsent(one));
        let had_data = !entry.pipes.up.is_empty() || is_on_its_way;
        let result = tunnel.advance(scene, entry, &self.new);
        entry.kept = tunnel.kept();
        entry.unread = tunnel.unread(scene.pool);
        entry.link = tunnel.link().or(scene.held_at);
        match result {
            Ok(progress) => {
                if had_data || tunnel.is_restless(entry) {
                    slot.sent_at = Some(now);
                }
                // Nobody reads it, and a target may take no more until somebody does.
                if let Some(leaving) = &mut slot.leaving {
                    let wasted = entry.pipes.down.skip(entry.pipes.down.len());
                    if leaving.told_at.is_some() {
                        leaving.wasted += wasted;
                    }
                }
                progress
            }
            Err(error) => {
                tunnel.close(scene);
                entry.state = StreamState::Failed(error);
                (entry.kept, entry.unread) = (0, 0);
                slot.tunnel = None;
                // What it held may be what another waits for.
                true
            }
        }
    }

    /// Others need the memory of an answer that nobody reads: see [`StreamEntry::gives_way`]. The server
    /// is told, and the connection's window is free for the others. What the application has not taken from
    /// the stream's own pipe stays there, and the error comes after it.
    fn give_way(
        &mut self,
        id: StreamId,
        env: &mut Env<'_>,
        streams: &mut Streams,
        links: &mut C::Lines,
    ) {
        let Some(entry) = streams.serve(id) else {
            return;
        };
        // Of one that the application has left nothing is kept, and its upload may still go on.
        if !std::mem::take(&mut entry.gives_way) || entry.abandoned {
            return;
        }
        let Some(slot) = self.tunnels.get_mut(&id) else {
            return;
        };
        let Some(tunnel) = &mut slot.tunnel else {
            return;
        };
        // It may have been read since.
        if tunnel.unread(&self.pool) == 0 {
            return;
        }
        tunnel.close(&mut Scene {
            env,
            pool: &mut self.pool,
            links,
            stream: id,
            owners: &mut self.owners,
            is_held: false,
            held_at: None,
        });
        entry.state = StreamState::Failed(DialError::unread());
        (entry.kept, entry.unread) = (0, 0);
        slot.tunnel = None;
    }

    /// The application is gone. `true`: its tunnel stays for a while, see [`Leaving`]. Without an end
    /// before, the stream was given up, and so are its requests.
    fn leave(
        &mut self,
        id: StreamId,
        now: Instant,
        streams: &mut Streams,
        links: &mut C::Lines,
    ) -> bool {
        let (Some(slot), Some(entry)) = (self.tunnels.get_mut(&id), streams.serve(id)) else {
            return false;
        };
        if slot.leaving.is_some() {
            return true;
        }
        let is_ended = entry.pipes.up.is_ended() && matches!(entry.state, StreamState::Open);
        let Some(tunnel) = slot.tunnel.as_mut().filter(|_| is_ended) else {
            return false;
        };
        if entry.pipes.down.is_ended() || !tunnel.leave() {
            return false;
        }
        // Its last turn may be long ago, and what waited then still does.
        let is_all_out = !tunnel.is_restless(entry)
            && tunnel.upload().is_some_and(|one| {
                let connection = self.pool.get(links, one.link);
                connection.is_some_and(|(connection, _)| !connection.has_unsent(one.id))
            });
        let is_quiet = is_all_out && slot.sent_at.is_none_or(|at| now >= at + PASSING_ON);
        entry.replay = None;
        entry.pipes.down.skip(entry.pipes.down.len());
        slot.leaving = Some(Leaving {
            left_at: now,
            since: now,
            told_at: None,
            out_at: None,
            is_held: false,
            is_unconfirmed: false,
            is_answered: false,
            wasted: 0,
            is_quiet,
            versions: (moves(entry), entry.pipes.down.version()),
            gone_at: now + LINGER,
        });
        self.leaving.insert(id);
        true
    }

    /// There is no other connection to be had, so those of [`Leaving`] whose end is told give their places
    /// to those who wait, first the ones that lose nothing.
    fn make_way(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut C::Lines) {
        if self.leaving.is_empty() || !self.pool.is_full(env.now) {
            return;
        }
        let now = env.now;
        let is_stranded = |id: &&StreamId| {
            let slot = self.tunnels.get(*id).filter(|slot| slot.leaving.is_none());
            let tunnel = slot.and_then(|slot| slot.tunnel.as_ref());
            let takes = |link| self.pool.takes(now, link);
            tunnel
                .is_some_and(|one| one.waits_for(now, |link| self.pool.has_not_opened(link), takes))
        };
        let count = self.restless.iter().filter(is_stranded).count();
        for _ in 0..count {
            let rank = |id: &StreamId| {
                let slot = self.tunnels.get(id)?;
                let one = slot.leaving.as_ref()?;
                let upload = slot.tunnel.as_ref()?.upload()?;
                let rank = (one.is_unconfirmed, !one.is_answered, one.told_at?);
                let is_enough = self.pool.is_only_full(env.now, upload.link);
                is_enough.then_some((rank, *id))
            };
            let Some((_, id)) = self.leaving.iter().filter_map(rank).min() else {
                return;
            };
            self.remove(id, env, links);
            streams.remove(id);
        }
    }

    /// Who of [`Leaving`] has to go because there are too many. If they are too many streams, one that has
    /// told its end loses least, and nothing if everything has arrived: the one that did it first. If they
    /// hold too many bytes, only one that has some helps, and they are lost: the server gets a reset, not
    /// an end.
    fn first_to_go(&self, streams: &Streams) -> Option<StreamId> {
        let left = |id: &StreamId| self.tunnels.get(id)?.leaving.as_ref();
        if self.leaving.len() > MOST_LEAVING {
            let rank = |id: &&StreamId| {
                left(id).map(|one| {
                    let since = one.told_at.unwrap_or(one.left_at);
                    (one.told_at.is_none(), one.is_unconfirmed, since)
                })
            };
            return self.leaving.iter().min_by_key(rank).copied();
        }
        let unsent = |id: &StreamId| {
            let tunnel = self.tunnels.get(id).and_then(|slot| slot.tunnel.as_ref());
            let piped = streams.get(*id).map_or(0, |entry| entry.pipes.up.len());
            piped + tunnel.map_or(0, Rescued::kept)
        };
        if self.leaving.iter().map(unsent).sum::<usize>() <= MOST_UNSENT {
            return None;
        }
        let holders = self.leaving.iter().filter(|id| unsent(id) > 0);
        holders
            .min_by_key(|id| left(id).map(|one| one.left_at))
            .copied()
    }

    /// Whether a stream that [leaves](Tunnels::leave) needs nothing more.
    fn has_left(
        &mut self,
        id: StreamId,
        env: &mut Env<'_>,
        streams: &mut Streams,
        links: &mut C::Lines,
    ) -> bool {
        let Some(slot) = self.tunnels.get_mut(&id) else {
            return false;
        };
        let (Some(leaving), Some(entry)) = (&mut slot.leaving, streams.serve(id)) else {
            return false;
        };
        let Some(tunnel) = &slot.tunnel else {
            return true;
        };
        let now = env.now;
        let upload = tunnel.upload();
        let scene = &mut Scene {
            env,
            pool: &mut self.pool,
            links,
            stream: id,
            owners: &mut self.owners,
            is_held: false,
            held_at: None,
        };
        // What had not arrived is lost, however little of it seems to wait here.
        if upload.is_some_and(|one| scene.pool.failure(one.link).is_some()) {
            return true;
        }
        let versions = (moves(entry), entry.pipes.down.version());
        let is_heard = versions.1 != leaving.versions.1;
        leaving.is_unconfirmed = tunnel.any_upload(&mut |one| scene.is_unconfirmed(one));
        let has_moved = versions.0 != leaving.versions.0;
        let is_held = tunnel.any_upload(&mut |one| {
            let is_held = match leaving.out_at {
                Some(all) => Pool::<C>::line(scene.links, one.link).0 < all,
                None => scene.is_in_line(one),
            };
            is_held || scene.has_unsent(one)
        });
        // Nobody knows when the line took the last of it, so the time begins now.
        let was_held = std::mem::replace(&mut leaving.is_held, is_held);
        let is_moving = has_moved || leaving.is_unconfirmed || is_held || was_held;
        leaving.versions = versions;
        if leaving.told_at.is_some() {
            leaving.is_answered |= is_heard;
        } else if let Some(one) = upload.filter(|one| scene.is_sent(*one)) {
            let (taken, waiting) = Pool::<C>::line(scene.links, one.link);
            leaving.out_at = Some(taken + waiting as u64);
            leaving.told_at = Some(now);
            leaving.since = now;
            leaving.is_held |= waiting > 0;
        }
        if is_moving {
            leaving.since = now;
        }
        let last = (leaving.since + LINGER).min(leaving.left_at + LONGEST_LINGER);
        let passed_on = leaving.told_at.filter(|_| leaving.is_answered);
        // It cannot pass on what has not reached it.
        let passed_on = passed_on.map(|told_at| told_at.max(leaving.since) + PASSING_ON);
        leaving.gone_at = passed_on.map_or(last, |at| last.min(at));
        let is_cancelled = leaving.is_quiet
            && !is_moving
            && leaving.since <= leaving.left_at + LAST_MOVES
            && leaving.wasted >= MOST_WASTED;
        entry.pipes.down.is_ended() || is_cancelled || now >= leaving.gone_at
    }

    /// Notes when the tunnel wants its next turn.
    fn plan(&mut self, id: StreamId, streams: &Streams) {
        let (Some(slot), Some(entry)) = (self.tunnels.get_mut(&id), streams.get(id)) else {
            return;
        };
        let tunnel = slot.tunnel.as_ref();
        if tunnel.is_some_and(|tunnel| tunnel.is_restless(entry) || tunnel.awaits_connection()) {
            self.restless.insert(id);
        } else {
            self.restless.remove(&id);
        }
        let gone_at = slot.leaving.as_ref().map(|one| one.gone_at);
        let wake_at = tunnel.and_then(Rescued::wake_at);
        let wake_at = wake_at.into_iter().chain(gone_at).min();
        if wake_at != slot.wake_at {
            if let Some(at) = slot.wake_at {
                self.wakes.remove(&(at, id));
            }
            self.wakes.extend(wake_at.map(|at| (at, id)));
            slot.wake_at = wake_at;
        }
    }

    /// Nobody needs the tunnel any more.
    fn remove(&mut self, id: StreamId, env: &mut Env<'_>, links: &mut C::Lines) {
        let Some(slot) = self.tunnels.remove(&id) else {
            return;
        };
        self.restless.remove(&id);
        self.leaving.remove(&id);
        self.pool.forget_refusal(id);
        if let Some(at) = slot.wake_at {
            self.wakes.remove(&(at, id));
        }
        if let Some(mut tunnel) = slot.tunnel {
            tunnel.close(&mut Scene {
                env,
                pool: &mut self.pool,
                links,
                stream: id,
                owners: &mut self.owners,
                is_held: false,
                held_at: None,
            });
        }
    }

    /// The device moved to another network.
    pub(crate) fn leave_network(&mut self, now: Instant) {
        self.pool.network_changed(now);
        self.is_stirred = true;
    }

    /// The process slept.
    pub(crate) fn wake_up(&mut self, now: Instant) {
        self.pool.revive(now);
        self.is_stirred = true;
    }

    pub(crate) fn next_wake(&self) -> Option<Instant> {
        let tunnel = self.wakes.first().map(|(at, _)| *at);
        tunnel.into_iter().chain(self.pool.wake_at()).min()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use zray_machine::{Links, SeededRandom};

    use super::super::connection::Connection;
    use super::*;

    /// While the server is asked or the line is full an upload wants no turn before the time is over. The 2 s run
    /// from the answer, from the end of that time, or from when nobody waits for it any more. After the line they
    /// never run from an answer that came before.
    #[test]
    fn a_question_wakes_nobody_before_its_time() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let (asked, in_line) = (Rest::Asked(at(85)), Rest::InLine(at(85)));
        for (first, then, rest, wanted) in [
            (asked, 30, Rest::Held(Some(at(29))), 31),
            (asked, 85, Rest::Held(None), 87),
            (asked, 40, Rest::Held(None), 42),
            (asked, 40, Rest::Unknown, 42),
            (in_line, 30, Rest::Held(Some(start)), 32),
            (in_line, 30, Rest::Held(None), 32),
            (in_line, 30, Rest::Unknown, 32),
            (in_line, 85, Rest::Held(Some(at(85))), 87),
        ] {
            let mut streams = Streams::default();
            let id = streams.add();
            let entry = streams.get_mut(id).unwrap();
            entry.pipes.up.finish();
            entry.pipes.down.finish();
            let mut following = Following::default();
            following.follow(start, entry, false, false, first);
            assert_eq!(following.wake_at(), Some(at(2)));
            following.follow(at(2), entry, false, false, first);
            assert_eq!(following.wake_at(), Some(at(85)));
            assert_eq!(entry.upload, Upload::Awaited);
            following.follow(at(then), entry, false, false, rest);
            assert_eq!(
                following.wake_at(),
                Some(at(wanted)),
                "{first:?}, {then}, {rest:?}"
            );
            following.follow(at(wanted), entry, false, false, rest);
            assert_eq!(following.wake_at(), None);
            let is_known = rest != Rest::Unknown;
            assert_eq!(
                entry.upload == Upload::Cut,
                is_known,
                "{first:?}, {then}, {rest:?}"
            );
        }
    }

    /// What the tunnels of the test know of each other.
    #[derive(Default)]
    struct Place {
        is_free: AtomicBool,
        /// The one that waits has had its look in this round.
        is_seen: AtomicBool,
        may_fail: AtomicBool,
    }

    enum Role {
        /// Has the place, fails and gives it up.
        Holds,
        Waits,
        /// Says once that some of the upload is lost.
        Loses,
        Idle,
    }

    struct Player(Role, Arc<Place>);

    impl Tunnel<Connection> for Player {
        fn advance(
            &mut self,
            _scene: &mut Scene<'_, '_, Connection>,
            entry: &mut StreamEntry,
        ) -> Result<bool, DialError> {
            let place = &self.1;
            match self.0 {
                Role::Holds => {
                    let is_time = place.is_seen.load(Ordering::Relaxed)
                        && place.may_fail.load(Ordering::Relaxed);
                    if is_time {
                        return Err(DialError::new(Stage::Transport, Reason::Closed, "a test"));
                    }
                }
                Role::Waits => {
                    place.is_seen.store(true, Ordering::Relaxed);
                    if place.is_free.load(Ordering::Relaxed) {
                        entry.state = StreamState::Open;
                    }
                }
                Role::Loses => {
                    entry.upload = Upload::Cut;
                    self.0 = Role::Idle;
                }
                Role::Idle => {}
            }
            Ok(false)
        }

        fn close(&mut self, _scene: &mut Scene<'_, '_, Connection>) {
            if matches!(self.0, Role::Holds) {
                self.1.is_free.store(true, Ordering::Relaxed);
            }
        }

        fn request(&self) -> Option<Request> {
            None
        }

        fn waits_for(&self, _now: Instant) -> Option<LinkId> {
            None
        }
    }

    /// Whoever waits for what a failed tunnel held gets it in the same round, even if it had its turn
    /// before: over QUIC nothing else may happen for a while. Also if the failed one was the first of
    /// two for its stream.
    #[test]
    fn what_a_failed_tunnel_held_goes_to_the_next_at_once() {
        for is_racing in [false, true] {
            let place = Arc::<Place>::default();
            let player = |role| Box::new(Player(role, place.clone()));
            let idle = place.clone();
            let mut machine: Tunnels<Connection> = Tunnels::new(
                Sharing::default(),
                Box::new(move |_| Box::new(Player(Role::Idle, idle.clone()))),
            );
            let (mut streams, mut links) = (Streams::default(), Links::default());
            let mut random = SeededRandom(1);
            let env = &mut Env {
                now: Instant::now(),
                unix_time: Duration::ZERO,
                random: &mut random,
            };
            let (holder, waiter) = (streams.add(), streams.add());
            machine.run(env, &mut streams, &mut links);
            let held = if is_racing {
                Rescued::racing(player(Role::Holds), player(Role::Idle))
            } else {
                Rescued::new(player(Role::Holds))
            };
            machine.tunnels.get_mut(&holder).unwrap().tunnel = Some(held);
            let waiting = Rescued::new(player(Role::Waits));
            machine.tunnels.get_mut(&waiter).unwrap().tunnel = Some(waiting);
            place.may_fail.store(true, Ordering::Relaxed);
            // They take turns to be the first, and the one that waits has to be.
            let rounds = (0..4).find(|_| {
                place.is_seen.store(false, Ordering::Relaxed);
                machine.run(env, &mut streams, &mut links);
                place.is_free.load(Ordering::Relaxed)
            });
            assert!(rounds.is_some(), "it did not fail");
            let state = &streams.get(waiter).unwrap().state;
            assert_eq!(*state, StreamState::Open, "racing: {is_racing}");
        }
    }

    /// The first of two tunnels says only once that it has lost some of the upload, as a request does
    /// whose body the server no longer takes. The second may still deliver that; once it fails, the loss
    /// is told.
    #[test]
    fn a_loss_told_once_is_not_forgotten_when_the_second_tunnel_fails() {
        let place = Arc::<Place>::default();
        let player = |role| Box::new(Player(role, place.clone()));
        let idle = place.clone();
        let mut machine: Tunnels<Connection> = Tunnels::new(
            Sharing::default(),
            Box::new(move |_| Box::new(Player(Role::Idle, idle.clone()))),
        );
        let (mut streams, mut links) = (Streams::default(), Links::default());
        let mut random = SeededRandom(1);
        let env = &mut Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut random,
        };
        let id = streams.add();
        machine.run(env, &mut streams, &mut links);
        let racing = Rescued::racing(player(Role::Loses), player(Role::Holds));
        machine.tunnels.get_mut(&id).unwrap().tunnel = Some(racing);
        streams.get_mut(id).unwrap().upload = Upload::Open;
        machine.run(env, &mut streams, &mut links);
        assert_eq!(streams.get(id).unwrap().upload, Upload::Open);
        place.is_seen.store(true, Ordering::Relaxed);
        place.may_fail.store(true, Ordering::Relaxed);
        machine.run(env, &mut streams, &mut links);
        assert!(place.is_free.load(Ordering::Relaxed), "it did not fail");
        let entry = streams.get(id).unwrap();
        assert!(!matches!(entry.state, StreamState::Failed(_)));
        assert_eq!(entry.upload, Upload::Cut);
    }
}
