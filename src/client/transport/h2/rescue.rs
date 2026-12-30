//! A request lost with its connection goes out again on another one.
//!
//! A connection that has just answered takes a new request without questions. If the network
//! dies at that moment, nothing but silence says so, and the request is lost. While all the
//! stream has sent may reach the target twice ([`StreamEntry::replay`]), it is sent again
//! after a silence longer than an answer takes. Whichever response brings data first is the
//! stream's; the other request is cancelled. Headers alone say little: servers send them before
//! they have heard from the target. The silent connection and what else runs on it
//! stay as they are.
//!
//! On a connection that was silent before, a request may go out alone, without the application's data
//! ([`Tunnel::is_on_trial`]). If the server's first word is late, another tunnel tries as well. No data has
//! been sent, so this repeats nothing, and whichever gets a word first carries the stream. One on a connection that
//! has just spoken is not on trial and carries it at once.

use std::time::{Duration, Instant};

use zray_machine::{DialError, LinkId, Pipe, StreamEntry, Upload};

use super::super::carrier::{Carrier, Pulse};
use super::pool::Pool;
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
    /// Beside a tunnel on trial.
    rival: Option<Rival<C>>,
    /// Why there is none any more.
    refused: Option<DialError>,
    /// When the request went out, later when to look for life again.
    sent_at: Option<Instant>,
    /// How many of [`LOOK_AGAIN`] have begun.
    looks: usize,
    wake_at: Option<Instant>,
}

/// Has none of the application's data.
struct Rival<C: Carrier> {
    tunnel: Box<dyn Tunnel<C>>,
    entry: StreamEntry,
}

impl<C: Carrier> Rival<C> {
    fn new(scene: &mut Scene<'_, '_, C>, new: &NewTunnel<C>) -> Self {
        Self {
            tunnel: new(scene.env),
            entry: StreamEntry::default(),
        }
    }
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

/// When the server's first word for a tunnel on trial should be here. `None`: it is late, and the connection
/// is asked about that.
fn word_due<C: Carrier>(scene: &mut Scene<'_, '_, C>, tunnel: &dyn Tunnel<C>) -> Option<Instant> {
    let link = tunnel.request()?.link;
    let due = scene.pool.answer_due(link).filter(|at| scene.env.now < *at);
    if due.is_none()
        && let Some((connection, wire)) = scene.pool.get(scene.links, link)
    {
        connection.ask_late(wire);
    }
    due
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
            rival: None,
            refused: None,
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
        let result = self.tunnel.advance(scene, entry);
        if self.tunnel.is_on_trial() || self.rival.is_some() {
            return self.try_out(result, scene, entry, new);
        }
        let moved = result?;
        if entry.replay.is_some() {
            self.watch(scene, entry, new);
        } else {
            // Nothing to send twice, so nothing to look after. A time in the past would wake the driver
            // again and again.
            self.wake_at = None;
        }
        Ok(moved || self.second.is_some())
    }

    /// After a turn of a tunnel that is, or was before it, on trial.
    fn try_out(
        &mut self,
        result: Result<bool, DialError>,
        scene: &mut Scene<'_, '_, C>,
        entry: &mut StreamEntry,
        new: &NewTunnel<C>,
    ) -> Result<bool, DialError> {
        self.wake_at = None;
        if !self.tunnel.is_on_trial() {
            // The server has spoken there, and the application's data may be out already.
            if let Some(mut rival) = self.rival.take() {
                rival.tunnel.close(scene);
            }
            return result.map(|_| true);
        }
        let mut moved = match result {
            Ok(moved) => moved,
            Err(_) => {
                // The connection is gone, and nothing of the application's with it.
                self.tunnel.close(scene);
                if let Some(error) = self.refused.take() {
                    return Err(error);
                }
                let rival = self.rival.take();
                let next = rival.unwrap_or_else(|| Rival::new(scene, new));
                self.go_on_with(next, entry);
                return Ok(true);
            }
        };
        let Some(rival) = &mut self.rival else {
            if let Some(error) = &self.refused {
                let request = self.tunnel.request();
                return if request.is_some_and(|one| scene.pool.is_doubtful(one.link)) {
                    Err(error.clone())
                } else {
                    Ok(moved)
                };
            }
            self.wake_at = word_due(scene, self.tunnel.as_ref());
            if self.wake_at.is_none() {
                self.rival = Some(Rival::new(scene, new));
                moved = true;
            }
            return Ok(moved);
        };
        match rival.tunnel.advance(scene, &mut rival.entry) {
            Ok(progress) => moved |= progress,
            Err(error) => {
                rival.tunnel.close(scene);
                if rival.tunnel.is_on_trial() {
                    *rival = Rival::new(scene, new);
                } else {
                    self.rival = None;
                    self.refused = Some(error);
                }
                return Ok(true);
            }
        }
        if rival.tunnel.is_on_trial() {
            self.wake_at = word_due(scene, rival.tunnel.as_ref());
            if self.wake_at.is_none() {
                rival.tunnel.close(scene);
                *rival = Rival::new(scene, new);
                moved = true;
            }
        } else if rival.tunnel.request().is_some()
            && let Some(rival) = self.rival.take()
        {
            self.tunnel.close(scene);
            self.go_on_with(rival, entry);
            moved = true;
        }
        Ok(moved)
    }

    fn go_on_with(&mut self, mut rival: Rival<C>, entry: &mut StreamEntry) {
        rival.entry.pipes.down.forward(&mut entry.pipes.down);
        self.tunnel = rival.tunnel;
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
            || self.rival.is_some()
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
        let rival = self.rival.as_ref().map(|rival| &rival.tunnel);
        let mut all = first.into_iter().chain(second).chain(rival);
        all.any(|tunnel| {
            let has_other = tunnel.request().is_some_and(|one| takes(one.link));
            !has_other && tunnel.waits_for(now).is_some_and(&is_so)
        })
    }

    /// See [`Tunnel::leave`].
    pub(super) fn leave(&mut self) -> bool {
        if let Some(rival) = &mut self.rival {
            rival.tunnel.leave();
        }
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

    /// How much of the answers waits below for the application.
    pub(super) fn unread(&self, pool: &Pool<C>) -> usize {
        let second = self.second.as_ref().map(|one| &one.tunnel);
        let rival = self.rival.as_ref().map(|one| &one.tunnel);
        let all = [Some(&self.tunnel), second, rival].into_iter().flatten();
        all.filter_map(|tunnel| tunnel.download())
            .map(|one| pool.unread(one.link, one.id))
            .sum()
    }

    /// The connection that brings the answer.
    pub(super) fn link(&self) -> Option<LinkId> {
        self.tunnel.download().map(|one| one.link)
    }

    pub(super) fn close(&mut self, scene: &mut Scene<'_, '_, C>) {
        if let Some(mut second) = self.second.take() {
            second.tunnel.close(scene);
        }
        if let Some(mut rival) = self.rival.take() {
            rival.tunnel.close(scene);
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
            self.rival.as_ref().and_then(|rival| rival.tunnel.wake_at()),
        ]
        .into_iter()
        .flatten()
        .min()
    }
}
