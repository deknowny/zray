//! AnyTLS, the client side (github.com/anytls/anytls-go, docs/protocol.md).
//!
//! ```text
//! TLS connection:  SHA-256(password) (32) length (2) padding   then frames both ways
//! frame:           command (1) stream (4) length (2) data
//! stream:          opened by the client; its first data is the target's address (SOCKS5)
//! ```
//!
//! A connection carries one proxied connection at a time and the next one after it, so nobody
//! waits for somebody else's lost packet. The first writes are cut and filled as the server's
//! padding scheme says ([`padding`]). UDP is a stream to a special name ([`datagrams`]).

mod datagrams;
mod padding;
mod session;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use bytes::{BufMut, BytesMut};
use rock::sha2::sha256;
use zray_machine::{
    DialError, Duplex, Env, Layer, LinkId, LinkState, Links, Multiplexer, Reason, Stage, StreamId,
    StreamState, Streams, Target,
};

use super::{ProxyProtocol, Udp, address};
use crate::client::security::Alpn;
use crate::client::settings::{AnyTlsSettings, Security, StreamServer, Transport};
use crate::client::transport::Plan;
use padding::Scheme;
use session::{Session, refuse};

/// Command, stream, length.
const HEADER: usize = 1 + 4 + 2;

/// Padding, to be thrown away.
const WASTE: u8 = 0;

fn put_header(out: &mut BytesMut, command: u8, stream: u32, length: usize) {
    out.put_u8(command);
    out.put_u32(stream);
    out.put_u16(length as u16);
}

pub(super) fn protocol() -> Box<dyn ProxyProtocol> {
    Box::new(AnyTls)
}

/// The connections: the protocol brings a multiplexer of its own.
pub fn plan(settings: &AnyTlsSettings, server: &StreamServer) -> Result<Plan, DialError> {
    if server.transport != Transport::Raw {
        return Err(DialError::new(
            Stage::Proxy,
            Reason::Unsupported,
            "AnyTLS has no other transport than its own",
        ));
    }
    if server.security == Security::None {
        return Err(DialError::new(
            Stage::Proxy,
            Reason::Unsupported,
            "AnyTLS without TLS would show the password's hash",
        ));
    }
    Ok(Plan::Multiplexer {
        alpn: Alpn::DefaultOrNone,
        machine: Box::new(Sessions {
            token: sha256(settings.password.as_bytes()),
            scheme: Arc::default(),
            sessions: BTreeMap::new(),
            places: BTreeMap::new(),
        }),
    })
}

/// What a stream says first: where to.
#[derive(Debug)]
struct AnyTls;

impl ProxyProtocol for AnyTls {
    fn tcp(&self, target: &Target) -> Result<Box<dyn Layer>, DialError> {
        let mut out = Vec::new();
        address::put(&mut out, target)?;
        Ok(Box::new(Stream {
            target: Some(BytesMut::from(&out[..])),
        }))
    }

    fn udp(&self, first: &Target, _resume: [u8; 8]) -> Result<Udp, DialError> {
        Ok(Udp::Stream(Box::new(datagrams::Datagrams::new(first)?)))
    }
}

struct Stream {
    target: Option<BytesMut>,
}

impl Layer for Stream {
    fn advance(
        &mut self,
        _env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        // In a write of its own: the padding scheme expects the target alone.
        if let Some(target) = self.target.take() {
            wire.up.push(target);
        }
        app.up.forward(&mut wire.up);
        wire.down.forward(&mut app.down);
        Ok(())
    }
}

/// Where a proxied connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// Takes the first free session.
    Waiting,
    On(LinkId),
    /// Over; the application has not dropped it yet.
    Over,
}

struct Sessions {
    /// What stands for the password on the wire: as secret as the password.
    token: [u8; 32],
    /// For new sessions: the server's, once it sent one.
    scheme: Arc<Scheme>,
    /// `None`: connecting.
    sessions: BTreeMap<LinkId, Option<Session>>,
    places: BTreeMap<StreamId, Place>,
}

impl Sessions {
    /// Fails the stream that has waited longest when no connection is on its way for it.
    fn fail_one(&mut self, streams: &mut Streams, error: DialError) {
        let connecting = self.sessions.values().filter(|one| one.is_none()).count();
        let mut waiting = self
            .places
            .iter_mut()
            .filter(|(_, place)| **place == Place::Waiting);
        // The ones behind the first `connecting` are left without; the oldest gives way.
        let first = waiting.next();
        if let Some((id, place)) = first
            && waiting.count() >= connecting
        {
            *place = Place::Over;
            if let Some(entry) = streams.get_mut(*id) {
                entry.state = StreamState::Failed(error);
            }
        }
    }

    fn welcome_and_see_off(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
        let mut gone = Vec::new();
        for (id, entry) in streams.iter_mut() {
            self.places.entry(id).or_insert(Place::Waiting);
            if entry.abandoned {
                gone.push(id);
            }
        }
        for id in gone {
            if let Some(Place::On(link)) = self.places.remove(&id)
                && let Some(Some(session)) = self.sessions.get_mut(&link)
                && session.tenant() == Some(id)
                && let Some(link) = links.get_mut(link)
            {
                session.leave(env, &mut link.pipes.up);
            }
            streams.remove(id);
        }
    }

    /// Reads one connection; an error is the end of it.
    fn receive(
        &mut self,
        id: LinkId,
        env: &mut Env<'_>,
        streams: &mut Streams,
        links: &mut Links,
    ) -> Result<(), DialError> {
        let (Some(slot), Some(link)) = (self.sessions.get_mut(&id), links.get_mut(id)) else {
            return Ok(());
        };
        let session = match (&mut *slot, &link.state) {
            (Some(session), _) => session,
            (None, LinkState::Connecting) => return Ok(()),
            (None, LinkState::Failed(error)) => return Err(error.clone()),
            (None, LinkState::Open { .. }) => {
                let up = &mut link.pipes.up;
                slot.insert(Session::new(env, &self.token, self.scheme.clone(), up))
            }
        };
        let entry = session.tenant().and_then(|id| streams.get_mut(id));
        let received = session.receive(env, &mut link.pipes, entry)?;
        if let Some(scheme) = received.scheme {
            self.scheme = Arc::new(scheme);
        }
        if received.is_blocked {
            return Ok(());
        }
        let closed = |detail| Err(DialError::new(Stage::Proxy, Reason::Closed, detail));
        match &link.state {
            LinkState::Failed(error) if session.is_heard || error.reason != Reason::Closed => {
                Err(error.clone())
            }
            LinkState::Open { .. } if !link.pipes.down.is_ended() => {
                if session.is_over(env.now) {
                    return Err(DialError::new(
                        Stage::Proxy,
                        Reason::Timeout,
                        "the server does not answer any more",
                    ));
                }
                Ok(())
            }
            _ if session.is_heard => closed("the server closed the session"),
            _ => closed("closed without an answer: wrong password?"),
        }
    }

    /// Forgets a connection and fails who depended on it.
    fn lose(&mut self, id: LinkId, streams: &mut Streams, links: &mut Links, error: DialError) {
        links.close(id);
        let Some(session) = self.sessions.remove(&id) else {
            return;
        };
        match session {
            None => self.fail_one(streams, error),
            Some(session) => {
                if let Some(tenant) = session.tenant() {
                    self.places.insert(tenant, Place::Over);
                    if let Some(entry) = streams.get_mut(tenant) {
                        entry.state = StreamState::Failed(error);
                    }
                }
            }
        }
    }

    /// Gives waiting streams free sessions, the newest first, and asks for as many connections
    /// as are missing.
    fn settle_in(&mut self, now: Instant, streams: &mut Streams, links: &mut Links) {
        let mut missing = 0;
        for (id, place) in &mut self.places {
            if *place != Place::Waiting {
                continue;
            }
            let free =
                self.sessions.iter_mut().rev().find_map(|(link, one)| {
                    Some((*link, one.as_mut().filter(|one| one.is_free())?))
                });
            let Some((link, session)) = free else {
                missing += 1;
                continue;
            };
            session.take(now, *id);
            *place = Place::On(link);
            if let Some(entry) = streams.get_mut(*id) {
                // The server's word comes later, if at all: do not wait a round trip for it.
                entry.state = StreamState::Open;
            }
        }
        let connecting = self.sessions.values().filter(|one| one.is_none()).count();
        for _ in connecting..missing {
            self.sessions.insert(links.open(), None);
        }
    }
}

impl Multiplexer for Sessions {
    fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
        self.welcome_and_see_off(env, streams, links);
        let ids: Vec<LinkId> = self.sessions.keys().copied().collect();
        for id in ids {
            if let Err(error) = self.receive(id, env, streams, links) {
                self.lose(id, streams, links, error);
            }
        }
        // Streams that ended with a word from the server have left their sessions.
        for (id, place) in &mut self.places {
            if let Place::On(link) = place {
                let session = self.sessions.get(link).and_then(Option::as_ref);
                if session.and_then(Session::tenant) != Some(*id) {
                    *place = Place::Over;
                }
            }
            if *place == Place::Over
                && let Some(entry) = streams.get_mut(*id)
            {
                refuse(entry);
            }
        }
        self.settle_in(env.now, streams, links);
        for (id, session) in &mut self.sessions {
            if let (Some(session), Some(link)) = (session, links.get_mut(*id)) {
                let entry = session.tenant().and_then(|id| streams.get_mut(id));
                session.send(env, &mut link.pipes.up, entry);
            }
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        let sessions = self.sessions.values().flatten();
        sessions.filter_map(Session::wake_at).min()
    }

    fn network_changed(&mut self, _now: Instant) {
        for session in self.sessions.values_mut().flatten() {
            session.doubt();
        }
    }

    fn revive(&mut self, now: Instant) {
        self.network_changed(now);
    }
}

#[cfg(test)]
mod tests;
