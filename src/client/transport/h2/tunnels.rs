//! Proxied connections as HTTP/2 requests.

use std::collections::BTreeMap;
use std::time::Instant;

use bytes::BytesMut;
use zray_machine::{
    DialError, Env, LinkId, Links, Multiplexer, Pipe, Reason, Stage, StreamEntry, StreamId,
    StreamState, Streams,
};

use super::Field;
use super::connection::{Answer, value};
use super::pool::{Pool, Sharing};

/// One proxied connection of a transport.
pub(crate) trait Tunnel: Send {
    /// One step: about one frame, so that all tunnels get their turn. `true`: something moved.
    fn advance(
        &mut self,
        scene: &mut Scene<'_, '_>,
        entry: &mut StreamEntry,
    ) -> Result<bool, DialError>;

    /// The end: give back requests and places.
    fn close(&mut self, scene: &mut Scene<'_, '_>);

    fn wake_at(&self) -> Option<Instant> {
        None
    }
}

/// What a tunnel works with.
pub(crate) struct Scene<'a, 'e> {
    pub env: &'a mut Env<'e>,
    pub pool: &'a mut Pool,
    pub links: &'a mut Links,
}

/// A request in progress.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Request {
    pub link: LinkId,
    pub id: u32,
}

impl Scene<'_, '_> {
    /// Sends a request on a connection that is [`Pool::ready`].
    pub(crate) fn request(&mut self, link: LinkId, fields: &[Field], is_last: bool) -> Request {
        self.pool.count(link);
        let id = self
            .pool
            .get(self.links, link)
            .map_or(0, |(connection, wire)| {
                connection.request(fields, is_last, wire)
            });
        Request { link, id }
    }

    /// Sends a frame of the request's body. What the server no longer takes is thrown away,
    /// as after the other side of a TCP connection closed.
    pub(crate) fn send_from(&mut self, request: Request, from: &mut Pipe) -> bool {
        let Some((connection, wire)) = self.pool.get(self.links, request.link) else {
            return false;
        };
        if connection.is_sent(request.id) {
            return from.skip(from.len()) > 0;
        }
        connection.send_from(request.id, from, wire)
    }

    /// The whole body went out, or the server stopped taking it.
    pub(crate) fn is_sent(&mut self, request: Request) -> bool {
        self.pool
            .get(self.links, request.link)
            .is_none_or(|(connection, _)| connection.is_sent(request.id))
    }

    /// The response's headers, checked: anything but 200 is an error.
    pub(crate) fn answer(&mut self, request: Request) -> Result<Option<&Answer>, DialError> {
        let answer = self
            .pool
            .get(self.links, request.link)
            .and_then(|(connection, _)| connection.exchange(request.id))
            .and_then(|exchange| exchange.answer.as_ref());
        let Some(answer) = answer else {
            return Ok(None);
        };
        if answer.status != 200 {
            return Err(DialError::new(
                Stage::Transport,
                Reason::HttpStatus(answer.status),
                "is the path, the host and the mode right?",
            ));
        }
        if let Some(coding) = value(&answer.fields, "content-encoding")
            && coding != "identity"
        {
            return Err(DialError::new(
                Stage::Transport,
                Reason::Protocol,
                format!("somebody on the way compresses the response: {coding:?}"),
            ));
        }
        Ok(Some(answer))
    }

    /// The next piece of the response's body. `Ok(None)`: nothing yet, or the end
    /// ([`Scene::is_received`]).
    pub(crate) fn receive(&mut self, request: Request) -> Result<Option<BytesMut>, DialError> {
        self.answer(request)?;
        let broken = match self
            .pool
            .get(self.links, request.link)
            .and_then(|(connection, _)| connection.exchange(request.id))
        {
            Some(exchange) => {
                if let Some(data) = exchange.body.pop() {
                    return Ok(Some(data));
                }
                if exchange.body.is_ended() {
                    return Ok(None);
                }
                exchange.broken.clone()
            }
            None => None,
        };
        match broken.or_else(|| self.pool.failure(request.link)) {
            Some(error) => Err(error),
            None => Ok(None),
        }
    }

    /// The response is over and its body taken.
    pub(crate) fn is_received(&mut self, request: Request) -> bool {
        self.pool
            .get(self.links, request.link)
            .and_then(|(connection, _)| connection.exchange(request.id))
            .is_some_and(|exchange| exchange.body.is_finished())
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
        if let Some((connection, wire)) = self.pool.get(self.links, request.link) {
            connection.forget(request.id, wire);
        }
    }
}

/// Makes a tunnel for a new proxied connection.
pub(crate) type NewTunnel = Box<dyn Fn(&mut Env<'_>) -> Box<dyn Tunnel> + Send>;

/// The multiplexer.
pub(crate) struct Tunnels {
    pool: Pool,
    new: NewTunnel,
    /// `None`: failed, and the application did not notice yet.
    tunnels: BTreeMap<StreamId, Option<Box<dyn Tunnel>>>,
    /// Who was served first the last time.
    turn: StreamId,
}

impl Tunnels {
    pub(crate) fn new(sharing: Sharing, new: NewTunnel) -> Self {
        Self {
            pool: Pool::new(sharing),
            new,
            tunnels: BTreeMap::new(),
            turn: StreamId(0),
        }
    }
}

impl Multiplexer for Tunnels {
    fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
        self.pool.receive(env.now, links);
        let mut gone = Vec::new();
        for (id, entry) in streams.iter_mut() {
            let tunnel = self
                .tunnels
                .entry(id)
                .or_insert_with(|| Some((self.new)(env)));
            if entry.abandoned {
                if let Some(tunnel) = tunnel {
                    tunnel.close(&mut Scene {
                        env,
                        pool: &mut self.pool,
                        links,
                    });
                }
                gone.push(id);
            }
        }
        for id in gone {
            self.tunnels.remove(&id);
            streams.remove(id);
        }

        // The room below is short when many upload: another one begins every time.
        let next = self
            .tunnels
            .range(StreamId(self.turn.0 + 1)..)
            .chain(&self.tunnels)
            .next();
        self.turn = next.map_or(StreamId(0), |(id, _)| *id);
        let order: Vec<StreamId> = self
            .tunnels
            .range(self.turn..)
            .chain(self.tunnels.range(..self.turn))
            .map(|(id, _)| *id)
            .collect();
        let mut moved = true;
        while moved {
            moved = false;
            for id in &order {
                let (Some(slot), Some(entry)) = (self.tunnels.get_mut(id), streams.get_mut(*id))
                else {
                    continue;
                };
                let Some(tunnel) = slot else {
                    continue;
                };
                let scene = &mut Scene {
                    env,
                    pool: &mut self.pool,
                    links,
                };
                match tunnel.advance(scene, entry) {
                    Ok(progress) => moved |= progress,
                    Err(error) => {
                        tunnel.close(scene);
                        entry.state = StreamState::Failed(error);
                        *slot = None;
                    }
                }
            }
        }
        self.pool.relieve(env, links);
        self.pool.settle(env.now, links);
    }

    fn network_changed(&mut self, now: Instant) {
        self.pool.network_changed(now);
    }

    fn revive(&mut self, _now: Instant) {
        self.pool.revive();
    }

    fn wake_at(&self) -> Option<Instant> {
        let tunnels = self.tunnels.values().flatten();
        tunnels
            .filter_map(|tunnel| tunnel.wake_at())
            .chain(self.pool.wake_at())
            .min()
    }
}
