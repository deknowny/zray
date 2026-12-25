//! A request lost with its connection goes out again on another one.
//!
//! A connection that has just answered takes a new request without questions. If the network
//! dies at that moment, nothing but silence says so, and the request is lost. While all the
//! stream has sent may reach the target twice ([`StreamEntry::replay`]), it is sent again
//! after a silence longer than an answer takes. Whichever response brings data first is the
//! stream's; the other request is cancelled. Headers alone say little: servers send them before
//! they have heard from the target. The silent connection and what else runs on it
//! stay as they are.

use std::time::{Duration, Instant};

use zray_machine::{DialError, LinkId, Pipe, StreamEntry, Upload};

use super::super::carrier::{Carrier, Pulse};
use super::tunnels::{NewTunnel, Request, Scene, Tunnel};

/// The server is alive, but the response is not there: it is asked again after each of these. The
/// network may die while the target thinks. Then no more, a long wait is what the request is for.
const LOOK_AGAIN: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

/// A tunnel, and for a while another one for the same stream.
pub(super) struct Rescued<C: Carrier> {
    tunnel: Box<dyn Tunnel<C>>,
    /// The first tunnel's end while the second still tries.
    failed: Option<DialError>,
    second: Option<Second<C>>,
    /// When the request went out, later when to look for life again.
    sent_at: Option<Instant>,
    /// How many of [`LOOK_AGAIN`] have begun.
    looks: usize,
    wake_at: Option<Instant>,
}

struct Second<C: Carrier> {
    tunnel: Box<dyn Tunnel<C>>,
    /// Has the stream's data once more.
    entry: StreamEntry,
    /// What the first tunnel has not sent of that yet: its connection may be stuck.
    unsent: Pipe,
    /// Some of that is lost with the first, which matters only if its answer comes first.
    has_lost: bool,
    /// The first had its headers before.
    was_answered: bool,
}

/// The target has said something, or the response is over.
fn has_begun(down: &Pipe) -> bool {
    !down.is_empty() || down.is_ended()
}

/// Puts what came while two tunnels ran behind what the first of them has not sent.
fn put_back(mut unsent: Pipe, up: &mut Pipe) {
    while let Some(chunk) = up.pop() {
        unsent.push(chunk);
    }
    if up.is_ended() {
        unsent.finish();
    }
    *up = unsent;
}

/// The server has begun to respond, whatever it says.
fn is_answered<C: Carrier>(scene: &mut Scene<'_, '_, C>, request: Option<Request>) -> bool {
    request.is_some_and(|request| !matches!(scene.is_answered(request), Ok(false)))
}

impl<C: Carrier> Rescued<C> {
    pub(super) const fn new(tunnel: Box<dyn Tunnel<C>>) -> Self {
        Self {
            tunnel,
            failed: None,
            second: None,
            sent_at: None,
            looks: 0,
            wake_at: None,
        }
    }

    /// Both at once from the start.
    #[cfg(test)]
    pub(super) fn racing(first: Box<dyn Tunnel<C>>, second: Box<dyn Tunnel<C>>) -> Self {
        let mut rescued = Self::new(first);
        rescued.second = Some(Second {
            tunnel: second,
            entry: StreamEntry::default(),
            unsent: Pipe::new(0),
            has_lost: false,
            was_answered: false,
        });
        rescued
    }

    pub(super) fn advance(
        &mut self,
        scene: &mut Scene<'_, '_, C>,
        entry: &mut StreamEntry,
        new: &NewTunnel<C>,
    ) -> Result<bool, DialError> {
        if self.second.is_some() {
            self.wake_at = None;
            let result = self.race(scene, entry);
            // What the first has not sent waits here, out of sight. Afterwards the tunnel that
            // is left says what it knows.
            entry.is_sending = self.second.is_some();
            return result;
        }
        let moved = self.tunnel.advance(scene, entry)?;
        if entry.replay.is_some() {
            self.watch(scene, entry, new);
        } else {
            // Nothing to send twice, so nothing to look after. A time in the past would wake the driver
            // again and again.
            self.wake_at = None;
        }
        Ok(moved || self.second.is_some())
    }

    /// Looks for signs of life since the request went out.
    fn watch(&mut self, scene: &mut Scene<'_, '_, C>, entry: &mut StreamEntry, new: &NewTunnel<C>) {
        self.wake_at = None;
        let Some(request) = self.tunnel.request() else {
            return;
        };
        // By the connection's clock: the `PING` beside the request counts.
        let sent = scene.pool.clock(request.link).unwrap_or(scene.env.now);
        let since = *self.sent_at.get_or_insert(sent);
        if has_begun(&entry.pipes.down) {
            entry.replay = None;
            return;
        }
        if entry.replay.as_ref().is_none_or(|one| one.is_empty()) {
            return;
        }
        if scene.env.now < since {
            self.wake_at = Some(since);
            return;
        }
        match scene.pool.rescue(request.link, since, scene.links) {
            Pulse::Alive => {
                if let Some(pause) = LOOK_AGAIN.get(self.looks) {
                    self.looks += 1;
                    self.sent_at = Some(scene.env.now + *pause);
                    self.wake_at = self.sent_at;
                }
            }
            Pulse::Unknown(at) => self.wake_at = Some(at),
            Pulse::Silent => {
                let mut again = StreamEntry::default();
                again.pipes.up.push(entry.replay.take().unwrap_or_default());
                let unsent = std::mem::take(&mut entry.pipes.up);
                if unsent.is_ended() {
                    entry.pipes.up.finish();
                }
                // The second has all of it once more.
                let has_lost = entry.upload == Upload::Cut;
                if has_lost {
                    entry.upload = Upload::Open;
                }
                self.second = Some(Second {
                    tunnel: new(scene.env),
                    entry: again,
                    unsent,
                    has_lost,
                    was_answered: is_answered(scene, Some(request)),
                });
            }
        }
    }

    /// Both tunnels run until one has a response. What the application writes meanwhile waits:
    /// it goes out once.
    fn race(
        &mut self,
        scene: &mut Scene<'_, '_, C>,
        entry: &mut StreamEntry,
    ) -> Result<bool, DialError> {
        let Some(second) = &mut self.second else {
            return Ok(false);
        };
        let mut moved = false;
        // With more to send, the headers must do: the target may wait for the rest.
        let has_more = !entry.pipes.up.is_empty() || entry.pipes.up.is_ended();
        if self.failed.is_none() {
            let upload = entry.upload;
            std::mem::swap(&mut entry.pipes.up, &mut second.unsent);
            let result = self.tunnel.advance(scene, entry);
            std::mem::swap(&mut entry.pipes.up, &mut second.unsent);
            match result {
                Ok(progress) => moved = progress,
                Err(error) => {
                    self.tunnel.close(scene);
                    // Another answer does not go on where this one broke off. Whoever hears of the
                    // error closes the second tunnel.
                    if has_begun(&entry.pipes.down) {
                        return Err(error);
                    }
                    self.failed = Some(error);
                    // What it held may be what another waits for.
                    moved = true;
                }
            }
            second.has_lost |= entry.upload == Upload::Cut;
            let is_enough = has_begun(&entry.pipes.down)
                || !second.was_answered && has_more && is_answered(scene, self.tunnel.request());
            if self.failed.is_none()
                && is_enough
                && let Some(mut second) = self.second.take()
            {
                second.tunnel.close(scene);
                if second.has_lost {
                    entry.upload = Upload::Cut;
                }
                put_back(second.unsent, &mut entry.pipes.up);
                return Ok(true);
            }
            // What the first has lost, the second may still deliver.
            entry.upload = upload;
        }
        let Some(second) = &mut self.second else {
            return Ok(moved);
        };
        match second.tunnel.advance(scene, &mut second.entry) {
            Ok(progress) => moved |= progress,
            Err(error) => {
                second.tunnel.close(scene);
                if let Some(second) = self.second.take() {
                    if second.has_lost {
                        entry.upload = Upload::Cut;
                    }
                    put_back(second.unsent, &mut entry.pipes.up);
                }
                // The first may still answer.
                return if self.failed.is_some() {
                    Err(error)
                } else {
                    Ok(true)
                };
            }
        }
        if second.entry.pipes.up.is_empty()
            && (has_begun(&second.entry.pipes.down)
                || has_more && is_answered(scene, second.tunnel.request()))
            && let Some(mut second) = self.second.take()
        {
            if self.failed.take().is_none() {
                self.tunnel.close(scene);
            }
            second.entry.pipes.down.forward(&mut entry.pipes.down);
            entry.upload = second.entry.upload;
            self.tunnel = second.tunnel;
            moved = true;
        }
        Ok(moved)
    }

    /// Whether a second tunnel tries too, how much of the upload the stream holds, and how many bytes of
    /// that are copies.
    #[cfg(test)]
    pub(super) fn held(&self, entry: &StreamEntry) -> (bool, (usize, usize)) {
        let replay = entry.replay.as_ref().map_or(0, |sent| sent.len());
        let mut all = self.kept() + entry.pipes.up.len() + replay;
        let mut copies = self.tunnel.copies() + replay;
        if let Some(second) = &self.second {
            all += second.entry.pipes.up.len() + second.unsent.len();
            copies += second.tunnel.copies();
        }
        (self.second.is_some(), (all, copies))
    }

    /// See [`Tunnel::is_restless`]. After [`Rescued::advance`].
    pub(super) fn is_restless(&self, entry: &StreamEntry) -> bool {
        let is_unanswered = entry.replay.as_ref().is_some_and(|sent| !sent.is_empty());
        self.second.is_some()
            || is_unanswered
            || !entry.pipes.up.is_empty()
            || self.tunnel.request().is_none()
            || self.tunnel.is_restless()
    }

    /// See [`Tunnel::awaits_connection`]. Two tunnels are restless anyway.
    pub(super) fn awaits_connection(&self) -> bool {
        self.tunnel.awaits_connection()
    }

    /// Whether it [waits for](Tunnel::waits_for) such a connection, and the one it has does not take the
    /// request.
    pub(super) fn waits_for(
        &self,
        now: Instant,
        is_so: impl Fn(LinkId) -> bool,
        takes: impl Fn(LinkId) -> bool,
    ) -> bool {
        let first = self.failed.is_none().then_some(&self.tunnel);
        let second = self.second.as_ref().map(|second| &second.tunnel);
        let mut both = first.into_iter().chain(second);
        both.any(|tunnel| {
            let has_other = tunnel.request().is_some_and(|one| takes(one.link));
            !has_other && tunnel.waits_for(now).is_some_and(&is_so)
        })
    }

    /// See [`Tunnel::leave`].
    pub(super) fn leave(&mut self) -> bool {
        let second = self.second.as_mut().map(|second| second.tunnel.leave());
        self.tunnel.leave() || second == Some(true)
    }

    /// See [`Tunnel::upload`]. `None` as long as there are two.
    pub(super) fn upload(&self) -> Option<Request> {
        self.tunnel.upload().filter(|_| self.second.is_none())
    }

    /// See [`Tunnel::any_upload`]. Either may be the one that brings it there.
    pub(super) fn any_upload(&self, is_so: &mut dyn FnMut(Request) -> bool) -> bool {
        let second = self.second.as_ref();
        self.failed.is_none() && self.tunnel.any_upload(is_so)
            || second.is_some_and(|second| second.tunnel.any_upload(is_so))
    }

    /// See [`Tunnel::kept`].
    pub(super) fn kept(&self) -> usize {
        let second = self.second.as_ref();
        self.tunnel.kept() + second.map_or(0, |second| second.tunnel.kept())
    }

    pub(super) fn close(&mut self, scene: &mut Scene<'_, '_, C>) {
        if let Some(mut second) = self.second.take() {
            second.tunnel.close(scene);
        }
        // Closing twice does nothing.
        self.tunnel.close(scene);
    }

    pub(super) fn wake_at(&self) -> Option<Instant> {
        let second = self.second.as_ref();
        [
            self.wake_at,
            // After its failure it gets no more turns.
            self.tunnel.wake_at().filter(|_| self.failed.is_none()),
            second.and_then(|second| second.tunnel.wake_at()),
        ]
        .into_iter()
        .flatten()
        .min()
    }
}
