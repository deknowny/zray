//! Plain HTTP/2 (`http`, `h2`): one `PUT` with streams both ways per proxied connection.

use std::time::Instant;

use zray_machine::{DialError, Env, LinkId, StreamEntry, StreamState};

use super::carrier::Carrier;
use super::h2::Field;
use super::h2::connection::Connection;
use super::h2::pool::Sharing;
use super::h2::tunnels::{Body, Following, Request, Scene, Tunnel, Tunnels};
use super::{Plan, browser};
use crate::client::security::{Alpn, Limits};
use crate::client::settings::StreamServer;

pub(super) fn plan(
    hosts: &[String],
    path: &str,
    server: &StreamServer,
    limits: &Limits,
) -> Result<Plan, DialError> {
    let hosts = if hosts.is_empty() {
        vec![browser::authority(server)]
    } else {
        hosts.to_vec()
    };
    let (path, scheme) = (path.to_owned(), browser::scheme(server));
    let new = move |env: &mut Env<'_>| -> Box<dyn Tunnel<Connection>> {
        let host = &hosts[env.range(0, hosts.len() as u32 - 1) as usize];
        let mut fields: Vec<Field> = [
            (":method", "PUT"),
            (":authority", host),
            (":scheme", scheme),
            (":path", &path),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .into();
        fields.extend(browser::fetch(None, None));
        Box::new(OneRequest::new(fields, Body::ends_at_once()))
    };
    Ok(Plan::Multiplexer {
        alpn: Alpn::Default,
        machine: Box::new(Tunnels::new(
            Sharing {
                tries: limits.tries,
                knock: limits.knock,
                silence: limits.silence,
                ..Sharing::default()
            },
            Box::new(new),
        )),
    })
}

/// A proxied connection as one request: its body is one direction, the response's the other.
pub(super) struct OneRequest {
    fields: Vec<Field>,
    body: Body,
    place: Option<LinkId>,
    request: Option<Request>,
    following: Following,
}

impl OneRequest {
    pub(super) fn new(fields: Vec<Field>, body: Body) -> Self {
        Self {
            fields,
            body,
            place: None,
            request: None,
            following: Following::default(),
        }
    }
}

impl<C: Carrier> Tunnel<C> for OneRequest {
    fn advance(
        &mut self,
        scene: &mut Scene<'_, '_, C>,
        entry: &mut StreamEntry,
    ) -> Result<bool, DialError> {
        let request = match self.request {
            Some(request) => request,
            None => {
                let Some(link) = scene.ready(&mut self.place)? else {
                    return Ok(false);
                };
                // Some servers answer only after the first bytes of the body: do not wait.
                entry.state = StreamState::Open;
                *self
                    .request
                    .insert(scene.request(link, &self.fields, false))
            }
        };
        let (sent, is_lost) = self.body.send(scene, request, &mut entry.pipes.up);
        let received = scene.receive_into(request, &mut entry.pipes.down)?;
        let has_left = entry.pipes.up.is_empty() && !scene.has_unsent(request);
        let ended = self.body.end(scene, request, &mut entry.pipes);
        let rest = scene.rest(request, sent, has_left, entry);
        let now = scene.env.now;
        self.following.follow(now, entry, is_lost, has_left, rest);
        Ok(sent || received || ended)
    }

    fn close(&mut self, scene: &mut Scene<'_, '_, C>) {
        if let Some(request) = self.request.take() {
            scene.forget(request);
        }
        scene.pool.leave(scene.env.now, &mut self.place);
    }

    fn wake_at(&self) -> Option<Instant> {
        let end = self.body.wake_at();
        end.into_iter().chain(self.following.wake_at()).min()
    }

    fn is_restless(&self) -> bool {
        self.following.is_waiting()
    }

    fn request(&self) -> Option<Request> {
        self.request
    }

    fn waits_for(&self, _now: Instant) -> Option<LinkId> {
        self.place.filter(|_| self.request.is_none())
    }

    fn leave(&mut self) -> bool {
        self.body.leave();
        true
    }

    fn upload(&self) -> Option<Request> {
        self.request
    }
}
