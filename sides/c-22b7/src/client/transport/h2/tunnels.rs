//! Proxied connections as HTTP requests.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use bytes::BytesMut;
use zray_machine::{
    DialError, Env, LinkId, Pipe, Reason, Stage, StreamEntry, StreamId, StreamState, Streams,
};

use super::super::carrier::{Carrier, Reply};
use super::Field;
use super::connection::value;
use super::pool::{Pool, Sharing};
use super::rescue::Rescued;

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

    /// The request whose response carries the download, once it is sent.
    fn request(&self) -> Option<Request>;
}

/// What a tunnel works with.
pub(crate) struct Scene<'a, 'e, C: Carrier> {
    pub env: &'a mut Env<'e>,
    pub pool: &'a mut Pool<C>,
    pub links: &'a mut C::Lines,
    /// Whose turn it is.
    pub stream: StreamId,
    owners: &'a mut Owners,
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
    /// Sends a request on a connection that is [`Pool::ready`].
    pub(crate) fn request(&mut self, link: LinkId, fields: &[Field], is_last: bool) -> Request {
        self.pool.count(link);
        let id = self
            .pool
            .get(self.links, link)
            .map_or(0, |(connection, wire)| {
                connection.request(fields, is_last, wire)
            });
        self.owners.insert((link, id), self.stream);
        Request { link, id }
    }

    /// Sends a frame of the request's body. What the server no longer takes is thrown away,
    /// as after the other side of a TCP connection closed. So is everything once the connection
    /// broke: who writes must not wait until somebody reads the rest of the answer and its error.
    pub(crate) fn send_from(&mut self, request: Request, from: &mut Pipe) -> bool {
        if self.pool.failure(request.link).is_some() {
            return from.skip(from.len()) > 0;
        }
        let Some((connection, wire)) = self.pool.get(self.links, request.link) else {
            return false;
        };
        if connection.is_sent(request.id) {
            return from.skip(from.len()) > 0;
        }
        connection.send_from(request.id, from, wire)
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

/// Makes a tunnel for a new proxied connection.
pub(crate) type NewTunnel<C> = Box<dyn Fn(&mut Env<'_>) -> Box<dyn Tunnel<C>> + Send>;

/// A tunnel and what is known about its next turn.
struct Slot<C: Carrier> {
    /// `None`: failed, and the application did not notice yet.
    tunnel: Option<Rescued<C>>,
    /// As it stands in [`Tunnels::wakes`].
    wake_at: Option<Instant>,
}

#[cfg(test)]
thread_local! {
    /// How many turns tunnels got on this thread.
    pub(super) static TURNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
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
            });
            if is_abandoned {
                self.remove(*id, env, links);
                streams.remove(*id);
            }
        }
        self.gather(env.now, &mut ready);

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
            self.plan(*id, streams);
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
        let scene = &mut Scene {
            env,
            pool: &mut self.pool,
            links,
            stream: id,
            owners: &mut self.owners,
        };
        match tunnel.advance(scene, entry, &self.new) {
            Ok(progress) => progress,
            Err(error) => {
                tunnel.close(scene);
                entry.state = StreamState::Failed(error);
                slot.tunnel = None;
                false
            }
        }
    }

    /// Notes when the tunnel wants its next turn.
    fn plan(&mut self, id: StreamId, streams: &Streams) {
        let (Some(slot), Some(entry)) = (self.tunnels.get_mut(&id), streams.get(id)) else {
            return;
        };
        let tunnel = slot.tunnel.as_ref();
        if tunnel.is_some_and(|tunnel| tunnel.is_restless(entry)) {
            self.restless.insert(id);
        } else {
            self.restless.remove(&id);
        }
        let wake_at = tunnel.and_then(Rescued::wake_at);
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
            });
        }
    }

    /// The device moved to another network.
    pub(crate) fn leave_network(&mut self, now: Instant) {
        self.pool.network_changed(now);
        self.is_stirred = true;
    }

    /// The process slept.
    pub(crate) fn wake_up(&mut self) {
        self.pool.revive();
        self.is_stirred = true;
    }

    pub(crate) fn next_wake(&self) -> Option<Instant> {
        let tunnel = self.wakes.first().map(|(at, _)| *at);
        tunnel.into_iter().chain(self.pool.wake_at()).min()
    }
}
