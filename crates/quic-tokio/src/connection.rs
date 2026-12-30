//! One QUIC connection with a server and the task that runs it.
//!
//! The machines sit behind a mutex. The task gives them datagrams and time and sends what they
//! produce; streams take and add bytes themselves and wake the task when that lets it go on.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant, SystemTime};

use bytes::{Bytes, BytesMut};
use tokio::sync::Notify;
use tokio::time::Sleep;
use zray_machine::{Env, Packet, Random, SessionId, StreamEntry, StreamId, StreamState, Streams};
use zray_outbound::{DialError, Opening, Progress, Reason, Stage, Target};
use zray_quic::spare::Health;
use zray_quic::{Event, Quic, Sockets, Transmit, VarInt};

use crate::ending::Ending;
use crate::pool::Member;
use crate::protocol::Protocol;
use crate::unread::Unread;

/// Datagrams made or taken under one lock, so that streams get their turn.
const BATCH: usize = 32;

/// How long a writer waits for the reader once the connection is over.
const UNREAD: Duration = Duration::from_secs(30);

/// How long an error waits for a reader who may not have passed on what it took. Who copies drops
/// that at an error, tokio's `copy` for one.
const HELD: Duration = Duration::from_secs(2);

/// So much may be written after the server's end and go nowhere: the goodbye of TLS is no loss.
const FAREWELL: usize = 16 * 1024;

/// The operating system's randomness.
struct SystemRandom;

impl Random for SystemRandom {
    fn fill(&mut self, out: &mut [u8]) {
        zray_browser_tls::rng::fill(out).expect("the system has randomness");
    }
}

/// The present moment and the system's randomness, as machines take them.
pub fn with_env<T>(act: impl FnOnce(&mut Env<'_>) -> T) -> T {
    act(&mut Env {
        now: Instant::now(),
        unix_time: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default(),
        random: &mut SystemRandom,
    })
}

/// What has come is heard before the machine judges by the clock. The order is the clock, the sockets, the judgement
/// by that clock: then a process may be frozen at any point in between, and an answer that is there still counts. The
/// runtime alone would not do, see [`Sockets::take_waiting`]. True: there may be more.
pub(crate) fn hear(quic: &mut Quic, sockets: &mut Sockets, env: &mut Env<'_>) -> bool {
    sockets.take_waiting(|socket, datagram| quic.receive_on(env, socket, datagram))
}

#[derive(Default)]
struct Wakers {
    alive: Option<Waker>,
    read: Option<Waker>,
    write: Option<Waker>,
    shutdown: Option<Waker>,
    /// The application has read the end, or why there is none.
    is_told: bool,
    /// Not everything it wrote had left when the connection ended.
    is_lost: bool,
    // The rest is for writers of a connection that is over, see `State::poll_late`.
    /// Bytes thrown away after the server's end; `usize::MAX` once a write wanted more than that.
    farewell: usize,
    /// The last read, or the first wait for one.
    read_at: Option<tokio::time::Instant>,
    patience: Option<Pin<Box<Sleep>>>,
    /// When the reader took data; `None` once it came back for more with nothing left of it.
    held_at: Option<tokio::time::Instant>,
    /// For the reader's own error.
    holding: Option<Pin<Box<Sleep>>>,
    /// The wait for the reader is over: it read nothing for too long, or kept what it took.
    is_refused: bool,
}

pub(crate) struct State {
    quic: Quic,
    protocol: Box<dyn Protocol>,
    streams: Streams,
    stream_wakers: BTreeMap<StreamId, Wakers>,
    /// Streams whose application has said its last.
    endings: BTreeMap<StreamId, Ending>,
    unread: Unread,
    packet_wakers: HashMap<SessionId, Waker>,
    secured: bool,
    settled: bool,
    /// The application is back from the background; the task has not dealt with it yet.
    woken: bool,
    /// The connection is over, and why.
    error: Option<DialError>,
    /// It ended without our wish: what QUIC still holds is the application's.
    is_cut: bool,
    /// Those who wait for a sign of life.
    alive_wakers: Vec<Waker>,
    /// Hears the steps of the handshake.
    opening: Option<Opening>,
    steps: Vec<Progress>,
}

pub(crate) struct Shared {
    state: Mutex<State>,
    /// Something changed that the task does not know of.
    work: Notify,
    /// The server let us in, or it is over.
    settled: Notify,
    /// It is over and nothing is left to send, see [`Member::over`].
    over: Arc<Notify>,
}

/// A user of the connection. When the last one goes, the connection is closed.
pub(crate) struct Connection {
    shared: Arc<Shared>,
}

impl fmt::Debug for Connection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Connection").finish_non_exhaustive()
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.shared.close();
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn close(&self) {
        let mut state = self.lock();
        if state.error.is_none() {
            state.end(DialError::new(
                Stage::Transport,
                Reason::Closed,
                "closed by us",
            ));
            drop(state);
            self.work.notify_one();
        }
    }
}

impl State {
    fn new(quic: Quic, protocol: Box<dyn Protocol>, opening: Option<Opening>) -> Self {
        Self {
            quic,
            protocol,
            streams: Streams::default(),
            stream_wakers: BTreeMap::new(),
            endings: BTreeMap::new(),
            unread: Unread::default(),
            packet_wakers: HashMap::new(),
            secured: false,
            settled: false,
            woken: false,
            error: None,
            is_cut: false,
            alive_wakers: Vec::new(),
            opening,
            steps: Vec::new(),
        }
    }

    fn end(&mut self, error: DialError) {
        let code = VarInt::from_u32(self.protocol.close_code());
        with_env(|env| self.quic.close(env, code));
        self.error = Some(error);
    }

    /// Does everything possible now. True: there is more to send at once.
    fn run(&mut self, env: &mut Env<'_>, out: &mut Vec<Transmit>) -> bool {
        self.quic.advance(env);
        let was_secured = self.secured;
        let mut cut = None;
        while let Some(event) = self.quic.poll_event() {
            match event {
                Event::Heard => self.steps.push(Progress::Connected),
                Event::Connected => {
                    self.secured = true;
                    self.steps.push(Progress::Secured);
                }
                Event::Closed(error) if self.error.is_none() => cut = Some(error),
                // The protocol looks at its streams itself.
                _ => {}
            }
        }
        if let Some(error) = cut {
            self.cut(env, error, was_secured);
        } else if self.secured && self.error.is_none() {
            self.let_go();
            let mut result = self.advance_protocol(env);
            if result.is_ok() && self.advance_endings(env.now) {
                result = self.advance_protocol(env);
            }
            if let Err(error) = result {
                self.end(error);
            } else {
                self.note_unread(env.now);
                self.settled = self.protocol.accepted().is_some();
            }
        }
        while out.len() < BATCH {
            let Some(transmit) = self.quic.transmit(env) else {
                break;
            };
            out.push(transmit);
        }
        self.wake();
        out.len() == BATCH
    }

    /// Answers that were given up take no more room before the protocol lets go of them: what lies of them
    /// is thrown away then, and pays for the room they had, see [`Quic::stop`].
    fn let_go(&mut self) {
        let (streams, callers) = (&self.streams, &self.stream_wakers);
        let is_there =
            |id: &StreamId| callers.contains_key(id) && streams.get(*id).is_some_and(may_get_more);
        if let Some(count) = self.unread.keep(is_there) {
            self.quic.note_unread(count);
        }
    }

    /// The protocol has just filled the pipes.
    fn note_unread(&mut self, now: Instant) {
        let streams = &self.streams;
        let fullness = |id: &StreamId| {
            let entry = streams.get(*id).filter(|entry| may_get_more(entry))?;
            Some((*id, entry.pipes.down.room() == 0))
        };
        let all = self.stream_wakers.keys().filter_map(fullness);
        let count = self.unread.turn(now, all);
        self.quic.note_unread(count);
    }

    /// QUIC is over. The last words of the server may have come together with its end.
    fn cut(&mut self, env: &mut Env<'_>, error: DialError, was_secured: bool) {
        // Of a complaint about the closed connection the protocol knows better before it complains.
        let mut why = self.protocol.explain(error.clone());
        // Otherwise it has said nothing yet, and must not begin now.
        if was_secured {
            self.is_cut = true;
            for (id, caller) in &mut self.stream_wakers {
                let is_waiting = |entry: &StreamEntry| !entry.pipes.up.is_empty();
                caller.is_lost =
                    self.streams.get(*id).is_some_and(is_waiting) || self.protocol.unsent(*id) > 0;
            }
            // Nobody waits for these, and nothing more of them can leave.
            let streams = &mut self.streams;
            self.endings.retain(|id, ending| {
                if ending.is_dropped()
                    && let Some(entry) = streams.get_mut(*id)
                {
                    entry.abandoned = true;
                }
                !ending.is_dropped()
            });
            match self.advance_protocol(env) {
                Ok(()) => why = self.protocol.explain(error),
                Err(refusal) if refusal.reason == Reason::Auth => why = refusal,
                Err(_) => {}
            }
        }
        self.error = Some(why);
    }

    /// After [`State::cut`] the task is gone: whoever has read all takes the next part himself.
    fn refill(&mut self, id: StreamId) {
        if self.is_cut && self.streams.get_mut(id).is_some_and(is_dry) {
            // A failure changes nothing: it is over already.
            let _ = with_env(|env| self.advance_protocol(env));
        }
    }

    /// Why a stream failed, whatever became of the connection.
    fn failure(&self, id: StreamId) -> Option<&DialError> {
        match &self.streams.get(id)?.state {
            StreamState::Failed(error) => Some(error),
            _ => None,
        }
    }

    /// What a write of so many bytes gets once the connection is over or the stream has failed, and
    /// a shutdown (`None`) once the connection is over. The result `None`: neither is so.
    ///
    /// Many applications stop at the first error and would lose an answer they have not read. So
    /// both wait until it is read, and nothing is taken meanwhile: the bytes would go nowhere.
    fn poll_late(
        &mut self,
        id: StreamId,
        count: Option<usize>,
        cx: &mut Context<'_>,
    ) -> Option<Poll<Result<(), DialError>>> {
        let own = count.and_then(|_| self.failure(id).cloned());
        let over = self.error.clone().filter(|_| self.is_cut);
        let error = own.or(over)?;
        self.refill(id);
        let is_doubtful = self.protocol.doubts_end(id);
        let Some(entry) = self.streams.get(id) else {
            return Some(Poll::Ready(Err(error)));
        };
        let caller = self.stream_wakers.entry(id).or_default();
        let down = &entry.pipes.down;
        if self.is_cut && down.is_ended() && !is_doubtful && !caller.is_lost {
            let farewell = caller.farewell.saturating_add(count.unwrap_or(0));
            // A shutdown after a write that got nothing in has something to tell too.
            if farewell <= FAREWELL && (count.is_none() || !caller.is_told) {
                caller.farewell = farewell;
                return Some(Poll::Ready(Ok(())));
            }
            // More than a goodbye. `Connection::upload_error` has to know while this one waits.
            caller.farewell = usize::MAX;
        }
        let until = if down.is_empty() {
            caller.held_at.map(|at| at + HELD)
        } else {
            let read_at = caller.read_at.get_or_insert_with(tokio::time::Instant::now);
            Some(*read_at + UNREAD)
        };
        let Some(until) = until.filter(|_| !caller.is_refused) else {
            return Some(Poll::Ready(Err(error)));
        };
        let patience = caller
            .patience
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(until)));
        if patience.deadline() != until {
            patience.as_mut().reset(until);
        }
        if patience.as_mut().poll(cx).is_ready() {
            caller.is_refused = true;
            return Some(Poll::Ready(Err(error)));
        }
        let waker = match count {
            Some(_) => &mut caller.write,
            None => &mut caller.shutdown,
        };
        *waker = Some(cx.waker().clone());
        Some(Poll::Pending)
    }

    fn advance_protocol(&mut self, env: &mut Env<'_>) -> Result<(), DialError> {
        self.protocol
            .advance(env, &mut self.quic, &mut self.streams)
    }

    /// True: the protocol has to look at its streams again.
    fn advance_endings(&mut self, now: Instant) -> bool {
        let mut is_news = false;
        let (streams, protocol) = (&mut self.streams, &self.protocol);
        self.endings.retain(|id, ending| {
            let Some(entry) = streams.get_mut(*id) else {
                return false;
            };
            let was_ended = entry.pipes.up.is_ended();
            let is_done = ending.advance(now, entry, protocol.unsent(*id));
            is_news |= is_done || entry.pipes.up.is_ended() != was_ended;
            if is_done && ending.is_dropped() && matches!(entry.state, StreamState::Failed(_)) {
                // The protocol has let go of it already.
                streams.remove(*id);
            }
            !is_done
        });
        is_news
    }

    fn wake_at(&mut self) -> Option<Instant> {
        let ending = self.endings.values().filter_map(Ending::wake_at).min();
        let unread = self.unread.wake_at();
        let all = [self.quic.wake_at(), self.protocol.wake_at(), ending, unread];
        all.into_iter().flatten().min()
    }

    /// Wakes those who can go on.
    fn wake(&mut self) {
        let over = self.error.is_some();
        let in_doubt = self.quic.is_in_doubt();
        if over || in_doubt || !self.quic.is_silent() {
            self.alive_wakers.drain(..).for_each(Waker::wake);
        }
        let is_alive = !self.quic.is_silent();
        for (id, wakers) in &mut self.stream_wakers {
            let is_doubtful = self.protocol.doubts_end(*id);
            let entry = self.streams.get_mut(*id);
            let shutdown = verdict(is_doubtful, self.error.as_ref(), entry).is_some();
            let (alive, read, write) = match self.streams.get_mut(*id) {
                Some(entry) if !over => (
                    is_alive || in_doubt || entry.state != StreamState::Opening,
                    readable(entry),
                    writable(entry),
                ),
                _ => (true, true, true),
            };
            for (ready, waker) in [
                (alive, &mut wakers.alive),
                (read, &mut wakers.read),
                (write, &mut wakers.write),
                (shutdown, &mut wakers.shutdown),
            ] {
                if ready && let Some(waker) = waker.take() {
                    waker.wake();
                }
            }
        }
        let protocol = &mut self.protocol;
        self.packet_wakers.retain(|session, waker| {
            let waits = !over
                && protocol.udp_end(*session).is_none()
                && protocol
                    .udp(*session)
                    .is_some_and(|packets| packets.down.is_empty());
            if !waits {
                waker.wake_by_ref();
            }
            waits
        });
    }
}

fn readable(entry: &StreamEntry) -> bool {
    !entry.pipes.down.is_empty()
        || entry.pipes.down.is_ended()
        || matches!(entry.state, StreamState::Failed(_))
}

/// Of what the server sends on it.
fn may_get_more(entry: &StreamEntry) -> bool {
    let is_over = entry.abandoned || matches!(entry.state, StreamState::Failed(_));
    !is_over && !entry.pipes.down.is_ended()
}

/// Read to the last byte that the protocol has handed over, and not to the end.
fn is_dry(entry: &mut StreamEntry) -> bool {
    let down = &entry.pipes.down;
    down.is_empty() && !down.is_ended() && !matches!(entry.state, StreamState::Failed(_))
}

/// How the end of our side went; `None`: not known yet. Only a stream whose end is in doubt can
/// fail here: elsewhere the answer has told all there is.
fn verdict(
    is_doubtful: bool,
    over: Option<&DialError>,
    entry: Option<&mut StreamEntry>,
) -> Option<Result<(), DialError>> {
    if !is_doubtful {
        return Some(Ok(()));
    }
    match entry.map(|entry| &entry.state) {
        Some(StreamState::Failed(error)) => Some(Err(error.clone())),
        Some(_) => over.cloned().map(Err),
        None => Some(Err(gone())),
    }
}

fn writable(entry: &StreamEntry) -> bool {
    entry.pipes.up.room() > 0 || matches!(entry.state, StreamState::Failed(_))
}

/// So many batches of datagrams are read after a sleep.
const MOST_SLEPT: usize = 64;

/// Runs the connection until it is over.
async fn drive(shared: Arc<Shared>, mut sockets: Sockets) {
    let mut out = Vec::with_capacity(BATCH);
    loop {
        let (more, wake_at, over, settled, steps, opening) = {
            let state = &mut *shared.lock();
            let more = with_env(|env| {
                if std::mem::take(&mut state.woken) {
                    // All that came during the sleep goes first, or it would spoil the timing. A socket holds less
                    // than that.
                    let mut rounds = 0..MOST_SLEPT;
                    while hear(&mut state.quic, &mut sockets, env) && rounds.next().is_some() {}
                    state.quic.revive(env);
                } else if state.wake_at().is_some_and(|at| at <= env.now) {
                    hear(&mut state.quic, &mut sockets, env);
                }
                state.run(env, &mut out)
            });
            (
                more,
                state.wake_at(),
                state.error.is_some(),
                state.settled || state.error.is_some(),
                std::mem::take(&mut state.steps),
                state.opening.clone(),
            )
        };
        if let Some(opening) = opening {
            for step in steps {
                opening.report(step);
            }
        }
        if settled {
            shared.settled.notify_waiters();
        }
        for transmit in out.drain(..) {
            // As good as a loss; the machine's deadlines tell when it is more than that.
            let _ = sockets.send(&transmit).await;
        }
        if more {
            continue;
        }
        if over {
            shared.over.notify_one();
            return;
        }
        let wake_at = wake_at.unwrap_or_else(|| Instant::now() + Duration::from_secs(1));
        tokio::select! {
            first = sockets.receive() => take(&shared, &mut sockets, first),
            () = tokio::time::sleep_until(wake_at.into()) => {}
            () = shared.work.notified() => {}
        }
    }
}

/// Hands over `first` and whatever else has come.
fn take(shared: &Shared, sockets: &mut Sockets, first: (u64, BytesMut)) {
    let mut state = shared.lock();
    let mut next = Some(first);
    let mut count = 0;
    while let Some((socket, datagram)) = next {
        with_env(|env| state.quic.receive_on(env, socket, datagram));
        count += 1;
        next = if count < BATCH {
            sockets.try_receive()
        } else {
            None
        };
    }
}

/// Everything a new connection is made of.
pub struct Parts {
    pub quic: Quic,
    pub protocol: Box<dyn Protocol>,
    pub sockets: Sockets,
}

impl Connection {
    /// Starts the task and waits until the server lets us in.
    pub(crate) async fn establish(parts: Parts, opening: &Opening) -> Result<Self, DialError> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::new(
                parts.quic,
                parts.protocol,
                Some(opening.clone()),
            )),
            work: Notify::new(),
            settled: Notify::new(),
            over: Arc::default(),
        });
        tokio::spawn(drive(shared.clone(), parts.sockets));
        let connection = Self { shared };
        // QUIC keeps the deadline of the handshake itself; this is for the answer to the login.
        let limit = opening.remaining(Instant::now(), ANSWER);
        let waited = tokio::time::timeout(limit, connection.settled()).await;
        let result = waited.unwrap_or_else(|_| {
            Err(DialError::new(
                Stage::Proxy,
                Reason::Timeout,
                "the server did not answer the authentication in time",
            ))
        });
        connection.shared.lock().opening = None;
        result.map(|()| connection)
    }

    async fn settled(&self) -> Result<(), DialError> {
        loop {
            let mut changed = std::pin::pin!(self.shared.settled.notified());
            changed.as_mut().enable();
            {
                let state = self.shared.lock();
                if let Some(error) = &state.error {
                    return Err(error.clone());
                }
                if state.settled {
                    return Ok(());
                }
            }
            changed.await;
        }
    }

    pub(crate) fn network_changed(&self) {
        with_env(|env| self.shared.lock().quic.network_changed(env));
        self.shared.work.notify_one();
    }

    pub(crate) fn revive(&self) {
        self.shared.lock().woken = true;
        self.shared.work.notify_one();
    }

    /// Whether the server relays UDP.
    pub(crate) fn relays_udp(&self) -> bool {
        let state = self.shared.lock();
        state
            .protocol
            .accepted()
            .is_some_and(|accepted| accepted.udp)
    }

    /// Asks for a stream. The server is asked for a sign of life too, so that a connection
    /// that died unnoticed costs a second and not the whole deadline.
    pub(crate) fn open_stream(&self, target: &Target) -> StreamId {
        let mut state = self.shared.lock();
        let state = &mut *state;
        with_env(|env| state.quic.check(env));
        let id = state.protocol.open_tcp(&mut state.streams, target.clone());
        state.stream_wakers.insert(id, Wakers::default());
        self.shared.work.notify_one();
        id
    }

    /// Waits until the connection is not in doubt any more, or over. By the clock, like
    /// [`Member::health`]: otherwise whoever chooses by that would come back at once, again and
    /// again, until the task has had its turn.
    pub(crate) async fn heard(&self) {
        self.wait(|state| (!state.quic.health(Instant::now()).in_doubt).then_some(()))
            .await;
    }

    /// Waits for the sign of life that [`Connection::open_session`] asked for. False: it did not
    /// come in time.
    pub(crate) async fn alive(&self) -> bool {
        self.wait(|state| {
            if state.quic.is_in_doubt() {
                return Some(false);
            }
            (!state.quic.is_silent()).then_some(true)
        })
        .await
        .unwrap_or(false)
    }

    /// `None`: the connection is over.
    async fn wait<T>(&self, ready: impl Fn(&State) -> Option<T>) -> Option<T> {
        poll_fn(|cx| {
            let mut state = self.shared.lock();
            if state.error.is_some() {
                return Poll::Ready(None);
            }
            let ready = ready(&state);
            if ready.is_some() {
                return Poll::Ready(ready);
            }
            state.alive_wakers.push(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Ready when the server has shown that it lives since [`Connection::open_stream`]. False:
    /// the stream is better off on another connection, because this one is over or in doubt.
    pub(crate) fn poll_alive(
        &self,
        id: StreamId,
        cx: &Context<'_>,
    ) -> Poll<Result<bool, DialError>> {
        let mut state = self.shared.lock();
        if state.error.is_some() {
            return Poll::Ready(Ok(false));
        }
        match state.streams.get_mut(id).map(|entry| entry.state.clone()) {
            Some(StreamState::Open) => Poll::Ready(Ok(true)),
            Some(StreamState::Failed(error)) => Poll::Ready(Err(error)),
            Some(StreamState::Opening) if state.quic.is_in_doubt() => Poll::Ready(Ok(false)),
            Some(StreamState::Opening) if !state.quic.is_silent() => Poll::Ready(Ok(true)),
            Some(StreamState::Opening) => {
                state.wait(id, |wakers| &mut wakers.alive, cx);
                Poll::Pending
            }
            None => Poll::Ready(Err(gone())),
        }
    }

    /// Whether the server has not said yet that it reached the target.
    pub(crate) fn is_opening(&self, id: StreamId) -> bool {
        let mut state = self.shared.lock();
        let entry = state.streams.get_mut(id);
        entry.is_some_and(|entry| entry.state == StreamState::Opening)
    }

    /// Bytes from the target, at most `limit`; empty at the end. What has arrived is given
    /// before any failure. `has_rest`: the caller still holds a part of what it took before.
    pub(crate) fn poll_read(
        &self,
        id: StreamId,
        cx: &mut Context<'_>,
        limit: usize,
        has_rest: bool,
    ) -> Poll<Result<BytesMut, DialError>> {
        let mut state = self.shared.lock();
        if !has_rest {
            state.stream_wakers.entry(id).or_default().held_at = None;
        }
        let Some(result) = self.read(&mut state, id, limit) else {
            state.wait(id, |wakers| &mut wakers.read, cx);
            return Poll::Pending;
        };
        let is_told = result.as_ref().map_or(true, BytesMut::is_empty);
        let is_over = state.is_cut || state.failure(id).is_some();
        if let Some(caller) = state.stream_wakers.get_mut(&id) {
            if let (Err(_), Some(at)) = (&result, caller.held_at) {
                let holding = caller
                    .holding
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at + HELD)));
                if holding.deadline() != at + HELD {
                    holding.as_mut().reset(at + HELD);
                }
                ready!(holding.as_mut().poll(cx));
                caller.held_at = None;
            }
            if !is_told {
                caller.held_at = Some(tokio::time::Instant::now());
            }
            caller.is_told |= is_told;
            if is_over {
                caller.read_at = Some(tokio::time::Instant::now());
                let waiting = [caller.write.take(), caller.shutdown.take()];
                waiting.into_iter().flatten().for_each(Waker::wake);
            }
        }
        Poll::Ready(result)
    }

    /// `None`: nothing yet.
    fn read(
        &self,
        state: &mut State,
        id: StreamId,
        limit: usize,
    ) -> Option<Result<BytesMut, DialError>> {
        let over = state.error.clone();
        state.refill(id);
        // A shutdown that went well before said nothing of what was lost.
        let is_shut = |entry: &StreamEntry| entry.pipes.up.is_ended();
        let is_loss = state.stream_wakers.get(&id).is_some_and(|one| one.is_lost)
            && (state.endings.contains_key(&id) || state.streams.get(id).is_some_and(is_shut));
        let is_doubtful = state.is_cut && (is_loss || state.protocol.doubts_end(id));
        let Some(entry) = state.streams.get_mut(id) else {
            return Some(Err(over.unwrap_or_else(gone)));
        };
        let was_full = entry.pipes.down.room() == 0;
        if let Some(data) = entry.pipes.down.pop_up_to(limit) {
            // An ending counts the quiet from the last read, so the task has to see it now.
            if was_full || state.endings.contains_key(&id) {
                self.shared.work.notify_one();
            }
            return Some(Ok(data));
        }
        // With a doubt there is nobody left to ask.
        if entry.pipes.down.is_finished() {
            if !is_doubtful {
                return Some(Ok(BytesMut::new()));
            }
            if !state.protocol.doubts_end(id) {
                return Some(Err(DialError::upload_cut()));
            }
        }
        if let StreamState::Failed(error) = &entry.state {
            return Some(Err(error.clone()));
        }
        over.map(Err)
    }

    /// Why nothing more of the upload arrives, if that is known: a write says it only once the
    /// answer has been read.
    pub(crate) fn upload_error(&self, id: StreamId) -> Option<DialError> {
        let state = self.shared.lock();
        if let Some(error) = state.failure(id) {
            return Some(error.clone());
        }
        let entry = state.streams.get(id)?;
        let error = state.error.as_ref().filter(|_| state.is_cut)?;
        let caller = state.stream_wakers.get(&id);
        let is_lost = caller.is_some_and(|one| one.is_lost || one.farewell > FAREWELL);
        let is_well = entry.pipes.down.is_ended() && !is_lost && !state.protocol.doubts_end(id);
        (!is_well).then(|| error.clone())
    }

    /// How many bytes were taken.
    pub(crate) fn poll_write(
        &self,
        id: StreamId,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<Result<usize, DialError>> {
        let mut state = self.shared.lock();
        let state = &mut *state;
        if let Some(late) = state.poll_late(id, Some(data.len()), cx) {
            return late.map_ok(|()| data.len());
        }
        if let Some(error) = &state.error {
            return Poll::Ready(Err(error.clone()));
        }
        let Some(entry) = state.streams.get_mut(id) else {
            return Poll::Ready(Err(gone()));
        };
        if let StreamState::Failed(error) = &entry.state {
            return Poll::Ready(Err(error.clone()));
        }
        if entry.pipes.up.is_ended() || state.endings.contains_key(&id) {
            return Poll::Ready(Err(gone()));
        }
        let count = data.len().min(entry.pipes.up.room());
        if count == 0 && !data.is_empty() {
            state.wait(id, |wakers| &mut wakers.write, cx);
            return Poll::Pending;
        }
        entry.pipes.up.push_slice(&data[..count]);
        self.shared.work.notify_one();
        Poll::Ready(Ok(count))
    }

    /// Our side ends after what was written, see [`Ending`].
    pub(crate) fn finish(&self, id: StreamId) {
        let mut state = self.shared.lock();
        let state = &mut *state;
        if let Some(entry) = state.streams.get_mut(id)
            && !entry.pipes.up.is_ended()
            && !state.endings.contains_key(&id)
        {
            let now = Instant::now();
            let ending = if state.protocol.answers_after_the_end() {
                Ending::at_once(now, entry)
            } else {
                Ending::new(now)
            };
            state.endings.insert(id, ending);
            // Afterwards nothing leaves any more, and what was lost is known.
            if state.error.is_none() {
                state.protocol.finish(id, now);
            }
        }
        self.shared.work.notify_one();
    }

    /// After [`Connection::finish`]. Ready at once, unless the end that the application has seen
    /// may still turn out a failure.
    pub(crate) fn poll_finished(
        &self,
        id: StreamId,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), DialError>> {
        let mut state = self.shared.lock();
        if let Some(late) = state.poll_late(id, None, cx) {
            return late;
        }
        let is_doubtful = state.protocol.doubts_end(id);
        let over = state.error.clone();
        let result = verdict(is_doubtful, over.as_ref(), state.streams.get_mut(id));
        if let Some(result) = result {
            return Poll::Ready(result);
        }
        state.wait(id, |wakers| &mut wakers.shutdown, cx);
        Poll::Pending
    }

    pub(crate) fn abandon(&self, id: StreamId) {
        let mut state = self.shared.lock();
        let state = &mut *state;
        state.stream_wakers.remove(&id);
        if state.is_cut {
            // There is nobody to end for, and what it has not read takes room.
            state.endings.remove(&id);
            if let Some(entry) = state.streams.get_mut(id) {
                entry.abandoned = true;
                let _ = with_env(|env| state.advance_protocol(env));
            }
        }
        if let Some(entry) = state.streams.get_mut(id) {
            if matches!(entry.state, StreamState::Failed(_)) {
                // The protocol has let go of it already.
                state.streams.remove(id);
                state.endings.remove(&id);
            } else if let Some(ending) = state.endings.get_mut(&id) {
                ending.drop_stream(Instant::now(), entry);
            } else {
                entry.abandoned = true;
            }
        }
        self.shared.work.notify_one();
    }

    pub(crate) fn open_session(&self) -> SessionId {
        let mut state = self.shared.lock();
        with_env(|env| state.quic.check(env));
        self.shared.work.notify_one();
        state.protocol.open_udp()
    }

    pub(crate) fn close_session(&self, session: SessionId) {
        let mut state = self.shared.lock();
        state.packet_wakers.remove(&session);
        state.protocol.close_udp(session);
        // The server is to hear of it now, not when something else happens.
        self.shared.work.notify_one();
    }

    /// Queues a datagram; dropped when the queue is full, as a socket would.
    pub(crate) fn send_packet(
        &self,
        session: SessionId,
        payload: Bytes,
        peer: Target,
    ) -> Result<(), DialError> {
        let mut state = self.shared.lock();
        if let Some(error) = &state.error {
            return Err(error.clone());
        }
        if let Some(error) = state.protocol.udp_end(session) {
            return Err(error);
        }
        let packets = state.protocol.udp(session).ok_or_else(gone)?;
        if packets.up.room() > 0 {
            packets.up.push(Packet { payload, peer });
            self.shared.work.notify_one();
        }
        Ok(())
    }

    /// How many datagrams nobody received in time.
    pub(crate) fn dropped_packets(&self, session: SessionId) -> u64 {
        let mut state = self.shared.lock();
        let packets = state.protocol.udp(session);
        packets.map_or(0, |packets| packets.down.dropped())
    }

    /// `None`: the server ended the session.
    pub(crate) fn poll_packet(
        &self,
        session: SessionId,
        cx: &Context<'_>,
    ) -> Poll<Result<Option<Packet>, DialError>> {
        let mut state = self.shared.lock();
        if let Some(packet) = state
            .protocol
            .udp(session)
            .and_then(|packets| packets.down.pop())
        {
            return Poll::Ready(Ok(Some(packet)));
        }
        if let Some(error) = &state.error {
            return Poll::Ready(Err(error.clone()));
        }
        if let Some(error) = state.protocol.udp_end(session) {
            let is_ordinary = error.reason == Reason::Closed;
            return Poll::Ready(if is_ordinary { Ok(None) } else { Err(error) });
        }
        state.packet_wakers.insert(session, cx.waker().clone());
        Poll::Pending
    }
}

/// Limit of the QUIC handshake and the authentication together.
const ANSWER: Duration = Duration::from_secs(15);

impl State {
    fn wait(
        &mut self,
        id: StreamId,
        which: impl FnOnce(&mut Wakers) -> &mut Option<Waker>,
        cx: &Context<'_>,
    ) {
        *which(self.stream_wakers.entry(id).or_default()) = Some(cx.waker().clone());
    }
}

fn gone() -> DialError {
    DialError::new(Stage::Proxy, Reason::Closed, "the stream is closed")
}

impl Member for Connection {
    fn health(&self) -> Option<Health> {
        let state = self.shared.lock();
        let is_over = state.error.is_some();
        (!is_over).then(|| state.quic.health(Instant::now()))
    }

    fn over(&self) -> Arc<Notify> {
        self.shared.over.clone()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Wake;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zray_hysteria2::client::{Client, Credentials};
    use zray_hysteria2::http3;
    use zray_hysteria2::qpack::NeverIndex;
    use zray_machine::quic::{self, QuicStreams, Stopped};
    use zray_machine::{Host, PacketDuplex};
    use zray_outbound::UdpReceiver;
    use zray_quic::testing::Server;
    use zray_quic::{Read, Write};

    use crate::protocol::Accepted;
    use crate::stream::{ProxiedStream, Receiver, Session};

    use super::*;

    /// Sends what the application writes as it is, and gives it what comes back.
    #[derive(Default)]
    pub(crate) struct Plain {
        open: BTreeMap<StreamId, (zray_quic::StreamId, BytesMut, bool)>,
        /// Ends say nothing about whether all went well.
        doubts: bool,
        /// What it says about a closed connection.
        complaint: Option<DialError>,
        /// Takes a closed connection for a refusal after so many looks at it.
        suspects: Option<usize>,
        looks: usize,
        /// What it says about sessions.
        session_end: Option<DialError>,
        /// Whose applications have ended.
        finished: Arc<Mutex<Vec<StreamId>>>,
        /// Tells the server of streams that are given up.
        stops: bool,
    }

    impl Protocol for Plain {
        fn open_tcp(&mut self, streams: &mut Streams, _: Target) -> StreamId {
            streams.add()
        }
        fn unsent(&self, id: StreamId) -> usize {
            self.open.get(&id).map_or(0, |(_, unsent, _)| unsent.len())
        }
        fn doubts_end(&self, _: StreamId) -> bool {
            self.doubts
        }
        fn finish(&mut self, id: StreamId, _: Instant) {
            self.finished.lock().unwrap().push(id);
        }
        fn open_udp(&mut self) -> SessionId {
            SessionId(0)
        }
        fn udp(&mut self, _: SessionId) -> Option<&mut PacketDuplex> {
            None
        }
        fn udp_end(&self, _: SessionId) -> Option<DialError> {
            self.session_end.clone()
        }
        fn close_udp(&mut self, _: SessionId) {}

        fn advance(
            &mut self,
            _: &mut Env<'_>,
            quic: &mut Quic,
            streams: &mut Streams,
        ) -> Result<(), DialError> {
            if quic.is_closed() {
                self.looks += 1;
                if let Some(error) = &self.complaint {
                    return Err(error.clone());
                }
            }
            let abandoned = streams.iter_mut().filter(|(_, entry)| entry.abandoned);
            let gone: Vec<_> = abandoned.map(|(id, _)| id).collect();
            for id in gone {
                streams.remove(id);
                if self.stops
                    && let Some((stream, ..)) = self.open.remove(&id)
                {
                    quic.stop(stream, VarInt::from_u32(0));
                }
            }
            for (id, entry) in streams.iter_mut() {
                let (stream, unsent, is_sent) = self.open.entry(id).or_insert_with(|| {
                    let stream = quic.open_bi().expect("the server allows streams");
                    (stream, BytesMut::new(), false)
                });
                if entry.state == StreamState::Opening {
                    entry.state = StreamState::Open;
                }
                while let Some(data) = entry.pipes.up.pop() {
                    unsent.extend_from_slice(&data);
                }
                while !unsent.is_empty()
                    && let Write::Accepted(count) = quic.write(*stream, unsent)
                {
                    let _ = unsent.split_to(count);
                }
                if unsent.is_empty() && entry.pipes.up.is_finished() && !*is_sent {
                    quic.finish(*stream);
                    *is_sent = true;
                }
                while entry.pipes.down.room() > 0 && !entry.pipes.down.is_ended() {
                    match quic.read(*stream, entry.pipes.down.room()) {
                        Read::Data(data) => entry.pipes.down.push(BytesMut::from(data)),
                        Read::End => entry.pipes.down.finish(),
                        Read::Blocked | Read::Reset => break,
                    }
                }
            }
            Ok(())
        }

        fn explain(&self, error: DialError) -> DialError {
            if self.suspects == Some(self.looks) {
                return DialError::new(Stage::Proxy, Reason::Auth, "wrong password?");
            }
            error
        }
        fn accepted(&self) -> Option<Accepted> {
            Some(Accepted { udp: false })
        }
        fn close_code(&self) -> u32 {
            0
        }
    }

    /// A connection without its task, and the server it talks to.
    struct Bench {
        connection: Connection,
        server: Server,
        stream: StreamId,
        /// How long ago all this happens.
        age: Duration,
    }

    impl Bench {
        /// Connected, with one stream.
        fn new(protocol: impl Protocol) -> Self {
            let mut bench = Self::unconnected(protocol);
            bench.until(|bench| bench.connection.shared.lock().settled);
            let target = Target::new(Host::parse("target.invalid"), 80);
            bench.stream = bench.connection.open_stream(&target);
            bench
        }

        fn unconnected(protocol: impl Protocol) -> Self {
            Self::aged(protocol, Duration::ZERO)
        }

        fn aged(protocol: impl Protocol, age: Duration) -> Self {
            let quic = with_env(|env| {
                env.now -= age;
                Server::client(env)
            });
            let connection = Connection {
                shared: Arc::new(Shared {
                    state: Mutex::new(State::new(quic, Box::new(protocol), None)),
                    work: Notify::new(),
                    settled: Notify::new(),
                    over: Arc::default(),
                }),
            };
            Self {
                connection,
                server: Server::default(),
                stream: StreamId(0),
                age,
            }
        }

        /// What the client sends now.
        fn send(&mut self) {
            let mut out = Vec::new();
            with_env(|env| {
                env.now -= self.age;
                self.connection.shared.lock().run(env, &mut out);
            });
            for transmit in out {
                let now = Instant::now() - self.age;
                self.server.receive(now, transmit.datagram);
            }
        }

        fn receive(&mut self, datagrams: Vec<BytesMut>) {
            let mut state = self.connection.shared.lock();
            for datagram in datagrams {
                with_env(|env| {
                    env.now -= self.age;
                    state.quic.receive(env, datagram);
                });
            }
        }

        fn until(&mut self, is_done: impl Fn(&Self) -> bool) {
            let start = Instant::now();
            while !is_done(self) {
                assert!(
                    start.elapsed() < Duration::from_secs(20),
                    "it takes too long"
                );
                self.send();
                let datagrams = self.server.run(Instant::now() - self.age);
                self.receive(datagrams);
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        /// The application writes, and with `is_last` ends.
        fn write(&mut self, data: &[u8], is_last: bool) {
            let mut state = self.connection.shared.lock();
            let up = &mut state.streams.get_mut(self.stream).unwrap().pipes.up;
            up.push_slice(data);
            if is_last {
                up.finish();
            }
        }

        /// Everything there is to read, and how it ended.
        fn read(&self) -> (Vec<u8>, Result<(), DialError>) {
            let mut all = Vec::new();
            loop {
                let mut cx = Context::from_waker(Waker::noop());
                let read = self
                    .connection
                    .poll_read(self.stream, &mut cx, 16 * 1024, false);
                match read {
                    Poll::Ready(Ok(data)) if data.is_empty() => return (all, Ok(())),
                    Poll::Ready(Ok(data)) => all.extend_from_slice(&data),
                    Poll::Ready(Err(error)) => return (all, Err(error)),
                    Poll::Pending => panic!("the connection is over, nothing is to wait for"),
                }
            }
        }

        /// The server answers `data` and closes the connection, and all of that arrives at once.
        fn answer_and_close(&mut self, data: &[u8], is_last: bool) {
            self.write(data, is_last);
            self.send();
            let mut datagrams = self.server.run(Instant::now());
            self.server.close(Instant::now());
            datagrams.extend(self.server.run(Instant::now()));
            self.receive(datagrams);
            self.send();
            assert!(self.connection.shared.lock().error.is_some());
        }
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|at| (at % 251) as u8).collect()
    }

    /// What lies of them pays for their room, but only if the window is smaller before it is thrown away.
    #[test]
    fn answers_given_up_give_their_room_back_at_once() {
        const KIB: u32 = 1024;
        let plain = Plain {
            stops: true,
            ..Plain::default()
        };
        let mut bench = Bench::aged(plain, Duration::from_secs(10));
        bench.connection.shared.lock().quic = with_env(|env| {
            env.now -= bench.age;
            let mut quic = Server::client_holding([1500 * KIB, 600 * KIB], env);
            quic.lend_room(1500 * KIB, 600 * KIB, 3000 * KIB);
            quic
        });
        bench.server = Server::answering(pattern(1000 * 1024), 64 * 1024);
        bench.until(|bench| bench.connection.shared.lock().settled);
        let target = Target::new(Host::parse("target.invalid"), 80);
        let unread = [(); 3].map(|()| bench.connection.open_stream(&target));
        bench.send();
        for id in unread {
            bench.stream = id;
            bench.write(b"request", false);
        }
        // The window is nearly full, and all pipes are.
        bench.until(|bench| bench.server.sent() > 1400 * 1024);
        bench.age -= Duration::from_millis(1100);
        bench.send();
        assert_eq!(bench.connection.shared.lock().quic.lent(), 1500 * 1024);
        // Now each has brought a window of its own, 64 KiB of that are in the pipe.
        bench.until(|bench| bench.server.sent() > 1800 * 1024);
        for id in unread {
            bench.connection.abandon(id);
        }
        bench.send();
        let lent = bench.connection.shared.lock().quic.lent();
        assert!(lent < 150 * 1024, "{lent}");
    }

    #[test]
    fn a_slow_reader_gets_a_whole_answer_after_the_connection_ended() {
        let mut bench = Bench::new(Plain::default());
        let data = pattern(200 * 1024);
        bench.write(&data, true);
        bench.until(|bench| bench.server.delivered() == 1);
        bench.server.close(Instant::now());
        bench.until(|bench| bench.connection.shared.lock().error.is_some());
        let (read, end) = bench.read();
        assert_eq!(read.len(), data.len());
        assert!(read == data, "other bytes than were sent");
        assert_eq!(end, Ok(()));
    }

    /// Copying both ways, an application writes before it reads and stops at the first error.
    #[tokio::test]
    async fn a_writer_does_not_keep_the_reader_from_the_rest() {
        for is_whole in [true, false] {
            let mut bench = Bench::new(Plain::default());
            let data = pattern(200 * 1024);
            bench.write(&data, is_whole);
            // Without an end nobody confirms the last bytes. Most of them will do: more than the
            // pipe takes, so that the rest waits in QUIC.
            bench.until(|bench| {
                bench.server.delivered() == usize::from(is_whole)
                    && (is_whole || bench.server.sent() > 150 * 1024)
            });
            bench.server.close(Instant::now());
            bench.until(|bench| bench.connection.shared.lock().error.is_some());
            let mut cx = Context::from_waker(Waker::noop());
            let mut all = Vec::new();
            let end = loop {
                let written = bench.connection.poll_write(bench.stream, &mut cx, b"more");
                let shutdown = bench.connection.poll_finished(bench.stream, &mut cx);
                let read = bench
                    .connection
                    .poll_read(bench.stream, &mut cx, 16 * 1024, false);
                match read {
                    Poll::Ready(Ok(piece)) if !piece.is_empty() => {
                        assert!(!matches!(written, Poll::Ready(Err(_))), "{written:?}");
                        assert!(!matches!(shutdown, Poll::Ready(Err(_))), "{shutdown:?}");
                        all.extend_from_slice(&piece);
                    }
                    Poll::Ready(end) => break end.map(drop),
                    Poll::Pending => panic!("nothing is to wait for"),
                }
            };
            assert!(data.starts_with(&all), "{} bytes", all.len());
            assert!(all.len() > 128 * 1024, "{} bytes", all.len());
            assert!(all.len() == data.len() || !is_whole);
            assert_eq!(end.is_ok(), is_whole);
            let shutdown = bench.connection.poll_finished(bench.stream, &mut cx);
            assert_eq!(shutdown == Poll::Ready(Ok(())), is_whole);
            // Now it has to know.
            let written = bench.connection.poll_write(bench.stream, &mut cx, b"more");
            assert!(matches!(written, Poll::Ready(Err(_))));
            let shutdown = bench.connection.poll_finished(bench.stream, &mut cx);
            assert!(matches!(shutdown, Poll::Ready(Err(_))));
        }
    }

    /// The server resets one stream, and the connection lives on.
    #[tokio::test]
    async fn a_failed_stream_gives_its_answer_before_the_writers_error() {
        for size in [40 * 1024, 0] {
            let mut bench = Bench::new(Plain::default());
            let id = bench.stream;
            let data = pattern(size);
            bench.write(&data, false);
            bench.until(|bench| {
                let state = bench.connection.shared.lock();
                state.streams.get(id).unwrap().pipes.down.len() == size
            });
            let mut state = bench.connection.shared.lock();
            let reset = DialError::new(Stage::Proxy, Reason::Closed, "reset");
            state.streams.get_mut(id).unwrap().state = StreamState::Failed(reset);
            assert!(!state.is_cut);
            drop(state);
            assert_eq!(bench.connection.upload_error(id).unwrap().detail, "reset");
            let mut cx = Context::from_waker(Waker::noop());
            let mut all = Vec::new();
            loop {
                let written = bench.connection.poll_write(id, &mut cx, b"more");
                // Until the reader comes back with nothing left of the answer.
                assert_eq!(written.is_pending(), size > 0);
                let read = bench.connection.poll_read(id, &mut cx, 16 * 1024, false);
                match read {
                    Poll::Ready(Ok(piece)) => all.extend_from_slice(&piece),
                    Poll::Ready(Err(error)) => {
                        assert_eq!(error.detail, "reset");
                        break;
                    }
                    Poll::Pending => panic!("it has failed"),
                }
            }
            assert!(all == data, "{} bytes", all.len());
        }
    }

    /// It keeps its own reason when the connection ends after it.
    #[tokio::test]
    async fn a_failed_stream_keeps_its_reason_when_the_connection_ends() {
        let mut bench = Bench::new(Plain::default());
        let id = bench.stream;
        let data = pattern(40 * 1024);
        bench.write(&data, false);
        bench.until(|bench| {
            let state = bench.connection.shared.lock();
            state.streams.get(id).unwrap().pipes.down.len() == data.len()
        });
        let reset = DialError::new(Stage::Proxy, Reason::Closed, "reset");
        let mut state = bench.connection.shared.lock();
        state.streams.get_mut(id).unwrap().state = StreamState::Failed(reset);
        drop(state);
        bench.server.close(Instant::now());
        bench.until(|bench| bench.connection.shared.lock().is_cut);
        let mut cx = Context::from_waker(Waker::noop());
        let written = bench.connection.poll_write(id, &mut cx, b"more");
        assert!(written.is_pending());
        let (read, end) = bench.read();
        assert!(read == data, "{} bytes", read.len());
        assert_eq!(end.unwrap_err().detail, "reset");
        let Poll::Ready(Err(error)) = bench.connection.poll_write(id, &mut cx, b"more") else {
            panic!("it has failed");
        };
        assert_eq!(error.detail, "reset");
    }

    /// The writer learns it as soon as the reader has come back, not when its patience ends.
    #[tokio::test(start_paused = true)]
    async fn a_writer_in_another_task_is_woken_by_the_reader() {
        let mut bench = Bench::new(Plain::default());
        let data = pattern(4 * 1024);
        bench.answer_and_close(&data, false);
        let id = bench.stream;
        let connection = Arc::new(bench.connection);
        let start = tokio::time::Instant::now();
        let writer = tokio::spawn({
            let connection = connection.clone();
            async move {
                let written = poll_fn(|cx| connection.poll_write(id, cx, b"more")).await;
                (written.is_err(), start.elapsed())
            }
        });
        tokio::task::yield_now().await;
        assert!(!writer.is_finished());
        let mut count = 0;
        let read = || poll_fn(|cx| connection.poll_read(id, cx, 16 * 1024, false));
        while let Ok(piece) = read().await {
            count += piece.len();
        }
        assert_eq!(count, data.len());
        let (is_err, took) = writer.await.unwrap();
        assert!(is_err && took < Duration::from_secs(1), "{took:?}");
    }

    /// tokio's own copy, between the server and a client that writes on and reads slowly.
    #[tokio::test(start_paused = true)]
    async fn a_copy_both_ways_passes_on_all_that_came() {
        for is_whole in [true, false] {
            let mut bench = Bench::new(Plain::default());
            let data = pattern(40 * 1024);
            bench.write(&data, is_whole);
            bench.until(|bench| {
                let state = bench.connection.shared.lock();
                let down = &state.streams.get(bench.stream).unwrap().pipes.down;
                down.len() == data.len() && down.is_ended() == is_whole
            });
            bench.server.close(Instant::now());
            bench.until(|bench| bench.connection.shared.lock().is_cut);
            let mut stream = ProxiedStream::of(Arc::new(bench.connection), bench.stream);
            let (mut near, far) = tokio::io::duplex(1024);
            let copy = async move {
                // Dropped at the first error, with all that the copy still held.
                tokio::io::copy_bidirectional(&mut near, &mut stream).await
            };
            let (mut from, mut to) = tokio::io::split(far);
            let writer = async move { while to.write_all(&[1; 1024]).await.is_ok() {} };
            let reader = async move {
                let (mut all, mut piece) = (Vec::new(), [0; 1024]);
                while let Ok(count @ 1..) = from.read(&mut piece).await {
                    all.extend_from_slice(&piece[..count]);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                all
            };
            let (copied, (), all) = tokio::join!(copy, writer, reader);
            assert!(copied.is_err());
            assert!(all == data, "{is_whole}: {} bytes", all.len());
        }
    }

    #[test]
    fn a_refusal_of_the_upload_is_withdrawn_once_the_answer_is_whole() {
        let mut bench = Bench::new(Plain::default());
        let data = pattern(200 * 1024);
        bench.write(&data, true);
        bench.until(|bench| bench.server.delivered() == 1);
        assert!(bench.connection.upload_error(bench.stream).is_none());
        bench.server.close(Instant::now());
        bench.until(|bench| bench.connection.shared.lock().error.is_some());
        assert!(bench.connection.upload_error(bench.stream).is_some());
        assert_eq!(bench.read(), (data, Ok(())));
        assert!(bench.connection.upload_error(bench.stream).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_loss_waits_for_the_reader_but_not_for_ever() {
        let mut bench = Bench::new(Plain::default());
        let data = pattern(4 * 1024);
        bench.answer_and_close(&data, true);
        let id = bench.stream;
        {
            let mut state = bench.connection.shared.lock();
            state.stream_wakers.get_mut(&id).unwrap().is_lost = true;
        }
        let start = tokio::time::Instant::now();
        let write = || poll_fn(|cx| bench.connection.poll_write(id, cx, b"more"));
        assert_eq!(write().await.unwrap_err().reason, Reason::Closed);
        assert!(start.elapsed() >= UNREAD, "{:?}", start.elapsed());
        // Not a second time.
        let start = tokio::time::Instant::now();
        assert!(write().await.is_err());
        let shutdown = poll_fn(|cx| bench.connection.poll_finished(id, cx)).await;
        assert!(shutdown.is_err() && start.elapsed() < Duration::from_secs(1));
        // The answer is still there. The application had ended before the loss was known.
        let (read, end) = bench.read();
        assert!(read == data && end.is_err());
    }

    /// It has the whole answer and has passed on none of it: an error now would cost that.
    #[tokio::test(start_paused = true)]
    async fn an_error_waits_for_what_the_reader_holds() {
        for is_back in [false, true] {
            let mut bench = Bench::new(Plain::default());
            let data = pattern(4 * 1024);
            bench.answer_and_close(&data, false);
            let id = bench.stream;
            assert!(bench.connection.upload_error(id).is_some());
            let read = |has_rest| {
                let connection = &bench.connection;
                poll_fn(move |cx| connection.poll_read(id, cx, 16 * 1024, has_rest))
            };
            let mut count = 0;
            while count < data.len() {
                count += read(count > 0).await.unwrap().len();
            }
            let start = tokio::time::Instant::now();
            if is_back {
                assert!(read(false).await.is_err());
            }
            let written = poll_fn(|cx| bench.connection.poll_write(id, cx, b"more")).await;
            assert!(written.is_err());
            let least = if is_back { Duration::ZERO } else { HELD };
            assert!(start.elapsed() >= least);
            assert!(start.elapsed() < least + Duration::from_secs(1));
        }
    }

    /// Its own error costs the reader the same.
    #[tokio::test(start_paused = true)]
    async fn a_reader_with_a_rest_hears_of_the_end_later() {
        let mut bench = Bench::new(Plain::default());
        let data = pattern(4 * 1024);
        bench.answer_and_close(&data, false);
        let read = || {
            poll_fn(|cx| {
                bench
                    .connection
                    .poll_read(bench.stream, cx, 16 * 1024, true)
            })
        };
        let mut count = 0;
        while count < data.len() {
            count += read().await.unwrap().len();
        }
        let start = tokio::time::Instant::now();
        assert!(read().await.is_err());
        assert!(start.elapsed() >= HELD);
    }

    #[tokio::test(start_paused = true)]
    async fn a_goodbye_after_the_servers_end_is_no_loss() {
        let mut bench = Bench::new(Plain::default());
        let data = pattern(4 * 1024);
        bench.answer_and_close(&data, true);
        let mut cx = Context::from_waker(Waker::noop());
        let goodbye = bench
            .connection
            .poll_write(bench.stream, &mut cx, b"goodbye");
        assert_eq!(goodbye, Poll::Ready(Ok(7)));
        assert_eq!(bench.read(), (data, Ok(())));
        let upload = bench.connection.poll_write(bench.stream, &mut cx, b"more");
        assert!(matches!(upload, Poll::Ready(Err(_))));
    }

    /// More than a goodbye waits for the reader, and whoever will not wait can ask why.
    #[tokio::test(start_paused = true)]
    async fn a_write_beyond_a_goodbye_has_its_reason_at_once() {
        let mut bench = Bench::new(Plain::default());
        let data = pattern(4 * 1024);
        bench.answer_and_close(&data, true);
        let id = bench.stream;
        let mut cx = Context::from_waker(Waker::noop());
        let goodbye = bench.connection.poll_write(id, &mut cx, &[7; FAREWELL]);
        assert_eq!(goodbye, Poll::Ready(Ok(FAREWELL)));
        assert_eq!(bench.connection.upload_error(id), None);
        let shutdown = bench.connection.poll_finished(id, &mut cx);
        assert_eq!(shutdown, Poll::Ready(Ok(())));
        let written = bench.connection.poll_write(id, &mut cx, b"more");
        assert!(written.is_pending());
        assert!(bench.connection.upload_error(id).is_some());
        // The application may give the write up, so a shutdown has to tell as well.
        assert!(bench.connection.poll_finished(id, &mut cx).is_pending());
        assert_eq!(bench.read(), (data, Ok(())));
        let shutdown = bench.connection.poll_finished(id, &mut cx);
        assert!(matches!(shutdown, Poll::Ready(Err(_))));
        let written = bench.connection.poll_write(id, &mut cx, b"more");
        assert!(matches!(written, Poll::Ready(Err(_))));
    }

    /// That only the upload was lost has its own word: the reader has the whole answer. An end in
    /// doubt is none.
    #[test]
    fn a_lost_upload_is_not_a_broken_answer() {
        for doubts in [false, true] {
            let mut bench = Bench::new(Plain {
                doubts,
                ..Plain::default()
            });
            let data = pattern(4 * 1024);
            bench.answer_and_close(&data, true);
            let mut state = bench.connection.shared.lock();
            state.stream_wakers.entry(bench.stream).or_default().is_lost = true;
            drop(state);
            let (read, end) = bench.read();
            assert!(read == data);
            assert_eq!(end == Err(DialError::upload_cut()), !doubts, "{end:?}");
            assert!(end.is_err());
        }
    }

    /// Who only writes hears of the end at once.
    #[tokio::test(start_paused = true)]
    async fn without_an_answer_a_writer_fails_at_once() {
        let mut bench = Bench::new(Plain::default());
        bench.send();
        bench.server.close(Instant::now());
        bench.until(|bench| bench.connection.shared.lock().error.is_some());
        let mut cx = Context::from_waker(Waker::noop());
        let written = bench.connection.poll_write(bench.stream, &mut cx, b"more");
        assert!(matches!(written, Poll::Ready(Err(_))));
        let shutdown = bench.connection.poll_finished(bench.stream, &mut cx);
        assert!(matches!(shutdown, Poll::Ready(Err(_))));
    }

    #[test]
    fn an_answer_that_comes_together_with_the_end_is_whole() {
        let mut bench = Bench::new(Plain::default());
        let data = pattern(4 * 1024);
        bench.answer_and_close(&data, true);
        assert_eq!(bench.read(), (data, Ok(())));
    }

    #[test]
    fn a_broken_answer_is_not_taken_for_a_whole_one() {
        let mut bench = Bench::new(Plain::default());
        let data = pattern(4 * 1024);
        bench.answer_and_close(&data, false);
        let (read, end) = bench.read();
        assert_eq!(read, data);
        assert_eq!(end.unwrap_err().reason, Reason::Closed);
    }

    #[test]
    fn an_end_in_doubt_is_a_failure_once_nobody_can_confirm_it() {
        let mut bench = Bench::new(Plain {
            doubts: true,
            ..Plain::default()
        });
        let data = pattern(4 * 1024);
        bench.answer_and_close(&data, true);
        let (read, end) = bench.read();
        assert_eq!(read, data);
        assert_eq!(end.unwrap_err().reason, Reason::Closed);
    }

    #[test]
    fn a_receiver_hears_that_the_server_ended_the_session() {
        for (reason, is_error) in [(Reason::Refused, true), (Reason::Closed, false)] {
            let bench = Bench::new(Plain {
                session_end: Some(DialError::new(Stage::Target, reason, "disabled")),
                ..Plain::default()
            });
            let session = bench.connection.open_session();
            let cx = Context::from_waker(Waker::noop());
            let Poll::Ready(packet) = bench.connection.poll_packet(session, &cx) else {
                panic!("{reason:?}: it waits");
            };
            assert_eq!(packet.is_err(), is_error);
            let peer = Target::new(Host::parse("target.invalid"), 53);
            let sent = bench.connection.send_packet(session, Bytes::new(), peer);
            assert_eq!(sent.unwrap_err().detail, "disabled");
        }
    }

    #[test]
    fn the_task_hears_at_once_that_a_session_is_closed() {
        let bench = Bench::new(Plain::default());
        let session = bench.connection.open_session();
        let is_told = || {
            let mut cx = Context::from_waker(Waker::noop());
            let told = std::pin::pin!(bench.connection.shared.work.notified());
            told.poll(&mut cx).is_ready()
        };
        assert!(is_told() && !is_told());
        bench.connection.close_session(session);
        assert!(is_told());
    }

    /// The server's idle timeout is over by the clock, and the task has not had its turn since.
    #[test]
    fn a_connection_given_up_by_the_clock_is_not_heard() {
        let mut bench = Bench::aged(Plain::default(), Duration::from_secs(40));
        bench.until(|bench| bench.connection.shared.lock().settled);
        assert!(!bench.connection.shared.lock().quic.is_in_doubt());
        assert!(bench.connection.health().unwrap().in_doubt);
        let mut cx = Context::from_waker(Waker::noop());
        let mut heard = std::pin::pin!(bench.connection.heard());
        assert!(heard.as_mut().poll(&mut cx).is_pending());
    }

    /// The end comes together with the handshake: nothing was asked, so nothing was refused.
    #[test]
    fn a_login_that_was_never_sent_is_not_refused() {
        let mut bench = Bench::unconnected(Plain {
            suspects: Some(1),
            ..Plain::default()
        });
        bench.send();
        let mut datagrams = bench.server.run(Instant::now());
        bench.server.close(Instant::now());
        datagrams.extend(bench.server.run(Instant::now()));
        bench.receive(datagrams);
        bench.send();
        let state = bench.connection.shared.lock();
        assert!(state.secured);
        assert_ne!(state.error.as_ref().unwrap().reason, Reason::Auth);
    }

    /// The stream of the question ends together with the connection. That the protocol then
    /// complains about the stream does not hide what it makes of the end.
    #[test]
    fn a_refusal_without_words_stays_one() {
        let mut bench = Bench::new(Plain {
            suspects: Some(0),
            complaint: Some(DialError::new(Stage::Proxy, Reason::Closed, "no answer")),
            ..Plain::default()
        });
        bench.answer_and_close(b"question", true);
        let error = bench.connection.shared.lock().error.clone();
        assert_eq!(error.unwrap().reason, Reason::Auth);
    }

    /// The streams of a server that lets the client in, reaches the target and has nothing else to say.
    struct Line {
        opened: u32,
        answers: BTreeMap<u32, VecDeque<quic::Read>>,
        /// It has no room for more.
        is_stuck: bool,
        /// It does not read any more.
        is_stopped: bool,
        /// Streams that the client has ended.
        finished: Vec<u32>,
    }

    impl Line {
        /// After the control stream and the login.
        const TARGET: u32 = 3;

        fn new() -> Self {
            let login = http3::request(&[(":status", b"233", NeverIndex(false))]);
            // Connected, no message, no padding.
            let answers = [(2, login), (Self::TARGET, vec![0; 3])];
            let first = |data: Vec<u8>| VecDeque::from([quic::Read::Data(data.into())]);
            Self {
                opened: 0,
                answers: answers.map(|(id, data)| (id, first(data))).into(),
                is_stuck: false,
                is_stopped: false,
                finished: Vec::new(),
            }
        }

        /// The server ends its side.
        fn end(&mut self) {
            let answers = self.answers.entry(Self::TARGET).or_default();
            answers.push_back(quic::Read::End);
        }
    }

    impl QuicStreams for Line {
        type Stream = u32;

        fn open_bi(&mut self) -> Option<u32> {
            self.opened += 1;
            Some(self.opened)
        }
        fn open_uni(&mut self) -> Option<u32> {
            self.open_bi()
        }
        fn accept_uni(&mut self) -> Option<u32> {
            None
        }
        fn read(&mut self, stream: u32, _: usize) -> quic::Read {
            let answers = self.answers.get_mut(&stream);
            let next = answers.and_then(VecDeque::pop_front);
            next.unwrap_or(quic::Read::Blocked)
        }
        fn write(&mut self, _: u32, data: &[u8]) -> Result<usize, Stopped> {
            if self.is_stopped {
                return Err(Stopped);
            }
            Ok(if self.is_stuck { 0 } else { data.len() })
        }
        fn finish(&mut self, stream: u32) {
            self.finished.push(stream);
        }
        fn reset(&mut self, _: u32, _: u32) {}
        fn stop(&mut self, _: u32, _: u32) {}
    }

    impl quic::Quic for Line {
        fn max_datagram_size(&mut self) -> Option<usize> {
            None
        }
        fn send_datagram(&mut self, _: Bytes) {}
        fn read_datagram(&mut self) -> Option<Bytes> {
            None
        }
    }

    /// Hysteria 2 on such a line, whatever the connection itself does.
    struct Hysteria {
        client: Client<u32>,
        line: Arc<Mutex<Line>>,
    }

    impl Protocol for Hysteria {
        fn open_tcp(&mut self, streams: &mut Streams, target: Target) -> StreamId {
            self.client.open_tcp(streams, target)
        }
        fn unsent(&self, id: StreamId) -> usize {
            self.client.unsent(id)
        }
        fn doubts_end(&self, id: StreamId) -> bool {
            self.client.doubts_end(id)
        }
        fn finish(&mut self, id: StreamId, now: Instant) {
            self.client.finish(id, now);
        }
        fn open_udp(&mut self) -> SessionId {
            self.client.open_udp()
        }
        fn udp(&mut self, session: SessionId) -> Option<&mut PacketDuplex> {
            self.client.udp(session)
        }
        fn close_udp(&mut self, session: SessionId) {
            self.client.close_udp(session);
        }
        fn advance(
            &mut self,
            env: &mut Env<'_>,
            _: &mut Quic,
            streams: &mut Streams,
        ) -> Result<(), DialError> {
            let line = &mut *self.line.lock().unwrap();
            self.client.advance(env, line, streams)
        }
        fn accepted(&self) -> Option<Accepted> {
            let accepted = self.client.accepted()?;
            Some(Accepted { udp: accepted.udp })
        }
        fn wake_at(&self) -> Option<Instant> {
            self.client.wake_at()
        }
        fn close_code(&self) -> u32 {
            0
        }
    }

    /// An application's stream whose server takes nothing more of it.
    struct Stuck {
        bench: Bench,
        line: Arc<Mutex<Line>>,
        /// The stream is not the last user of the connection.
        connection: Arc<Connection>,
        stream: ProxiedStream,
    }

    impl Stuck {
        fn new() -> Self {
            let line = Arc::new(Mutex::new(Line::new()));
            let credentials = Credentials {
                auth: "a secret".to_owned(),
                receive_rate: None,
            };
            let mut bench = Bench::new(Hysteria {
                client: Client::new(credentials),
                line: line.clone(),
            });
            bench.send();
            assert!(!bench.connection.is_opening(bench.stream));
            line.lock().unwrap().is_stuck = true;
            let shared = bench.connection.shared.clone();
            let connection = Arc::new(Connection { shared });
            let stream = ProxiedStream::of(connection.clone(), bench.stream);
            Self {
                bench,
                line,
                connection,
                stream,
            }
        }

        /// The application writes and ends well, and only then the server ends without a word.
        fn ended_first() -> Self {
            let mut stuck = Self::new();
            stuck.write();
            assert!(matches!(stuck.shutdown(), Poll::Ready(Ok(()))));
            stuck.after(Line::end);
            assert!(stuck.read().is_pending(), "it may still be lost");
            stuck
        }

        /// The connection's next turn after this happened to the line.
        fn after(&mut self, what: impl FnOnce(&mut Line)) {
            what(&mut self.line.lock().unwrap());
            self.bench.send();
        }

        fn write(&mut self) {
            let written = once(self.stream.write(b"more than there is room for"));
            assert!(matches!(written, Poll::Ready(Ok(27))));
        }

        fn read(&mut self) -> Poll<std::io::Result<usize>> {
            once(self.stream.read(&mut [0; 16]))
        }

        fn shutdown(&mut self) -> Poll<std::io::Result<()>> {
            once(self.stream.shutdown())
        }
    }

    fn once<T>(future: impl Future<Output = T>) -> Poll<T> {
        std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop()))
    }

    /// The application hears how many datagrams it was too slow for.
    #[tokio::test]
    async fn a_slow_receiver_hears_of_what_it_missed() {
        let stuck = Stuck::new();
        let session = Session::open(stuck.connection.clone());
        let id = session.id;
        let receiver = Receiver(session);
        assert_eq!(receiver.dropped(), 0);
        for _ in 0..70 {
            let mut state = stuck.connection.shared.lock();
            let packets = state.protocol.udp(id).unwrap();
            packets.down.push_newest(Packet {
                payload: Bytes::from_static(b"news"),
                peer: Target::new(Host::parse("chat.example"), 443),
            });
        }
        assert_eq!(receiver.dropped(), 6);
    }

    /// The target may only have nothing to say, and read on.
    #[tokio::test]
    async fn an_application_that_still_sends_sees_an_empty_end_at_once() {
        let mut stuck = Stuck::new();
        stuck.write();
        stuck.after(Line::end);
        assert!(matches!(stuck.read(), Poll::Ready(Ok(0))));
        assert_eq!(stuck.connection.upload_error(stuck.bench.stream), None);
        assert_eq!(
            stuck.bench.connection.shared.lock().protocol.wake_at(),
            None
        );
    }

    #[tokio::test]
    async fn a_reader_hears_of_a_loss_after_a_shutdown_that_went_well() {
        for is_lost in [true, false] {
            let mut stuck = Stuck::ended_first();
            stuck.after(|line| {
                line.is_stopped = is_lost;
                line.is_stuck = false;
            });
            let Poll::Ready(end) = stuck.read() else {
                panic!("it is known now");
            };
            assert_eq!(end.is_err(), is_lost, "{end:?}");
        }
    }

    #[tokio::test]
    async fn a_connection_that_breaks_before_the_upload_has_left_is_an_error() {
        let mut stuck = Stuck::ended_first();
        stuck.bench.server.close(Instant::now());
        let bench = &mut stuck.bench;
        bench.until(|bench| bench.connection.shared.lock().is_cut);
        assert!(matches!(stuck.read(), Poll::Ready(Err(_))));
        assert!(matches!(stuck.shutdown(), Poll::Ready(Err(_))));
    }

    /// The application goes while the end is kept back: the rest may still leave, and nothing stays.
    #[tokio::test]
    async fn a_stream_dropped_with_an_upload_in_doubt_is_forgotten_after_it() {
        for is_lost in [true, false] {
            let Stuck {
                mut bench,
                line,
                connection: _connection,
                stream,
            } = Stuck::ended_first();
            drop(stream);
            bench.send();
            let is_kept = |bench: &Bench| {
                let state = bench.connection.shared.lock();
                state.streams.get(bench.stream).is_some()
            };
            assert!(is_kept(&bench));
            {
                let mut line = line.lock().unwrap();
                line.is_stopped = is_lost;
                line.is_stuck = false;
            }
            bench.send();
            assert!(!is_kept(&bench));
            let state = bench.connection.shared.lock();
            assert!(state.endings.is_empty() && !state.protocol.doubts_end(bench.stream));
            assert_eq!(state.protocol.wake_at(), None);
            let is_told = line.lock().unwrap().finished.contains(&Line::TARGET);
            // Once the server has stopped reading, our end means nothing.
            assert!(is_lost || is_told);
        }
    }

    /// Nobody waits any more, so the rest has only as long as after any other stream, and not as long as
    /// a shutdown would wait.
    #[tokio::test]
    async fn a_stream_dropped_before_a_server_that_takes_no_more_does_not_stay() {
        let Stuck {
            mut bench,
            line: _line,
            connection: _connection,
            stream,
        } = Stuck::ended_first();
        drop(stream);
        bench.send();
        for (seconds, is_kept) in [(9, true), (11, false)] {
            let state = &mut *bench.connection.shared.lock();
            // Only the streams get older: the connection itself has nobody to talk to.
            with_env(|env| {
                env.now += Duration::from_secs(seconds);
                state.advance_protocol(env).unwrap();
                if state.advance_endings(env.now) {
                    state.advance_protocol(env).unwrap();
                }
            });
            let id = bench.stream;
            assert_eq!(state.streams.get(id).is_some(), is_kept, "{seconds} s");
            assert_eq!(state.endings.contains_key(&id), is_kept, "{seconds} s");
            assert_eq!(state.protocol.doubts_end(id), is_kept, "{seconds} s");
            assert_eq!(state.protocol.wake_at().is_some(), is_kept, "{seconds} s");
        }
    }

    /// It has seen an ordinary end already, so only the shutdown can tell.
    #[tokio::test]
    async fn a_shutdown_after_an_empty_end_waits_for_the_rest() {
        for is_lost in [true, false] {
            let mut stuck = Stuck::new();
            stuck.after(Line::end);
            assert!(matches!(stuck.read(), Poll::Ready(Ok(0))));
            stuck.write();
            assert!(stuck.shutdown().is_pending(), "nobody has looked yet");
            stuck.bench.send();
            assert!(stuck.shutdown().is_pending(), "it waits for room");
            stuck.after(|line| {
                line.is_stopped = is_lost;
                line.is_stuck = false;
            });
            let Poll::Ready(end) = stuck.shutdown() else {
                panic!("it is known now");
            };
            assert_eq!(end.is_err(), is_lost, "{end:?}");
        }
    }

    /// Remembers that it was woken.
    #[derive(Default)]
    struct Alarm(AtomicBool);

    impl Wake for Alarm {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    /// The doubt ends with the last byte that leaves. The server says nothing more, so nothing else would
    /// wake the application.
    #[tokio::test]
    async fn a_waiting_shutdown_is_woken_when_the_rest_has_left() {
        let mut stuck = Stuck::new();
        stuck.after(Line::end);
        stuck.write();
        let alarm = Arc::new(Alarm::default());
        let waker = Waker::from(alarm.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(
            std::pin::pin!(stuck.stream.shutdown())
                .poll(&mut cx)
                .is_pending()
        );
        stuck.bench.send();
        assert!(!alarm.0.load(Ordering::Relaxed), "it still waits for room");
        // Turns of the connection only: no datagram comes in.
        stuck.after(|line| line.is_stuck = false);
        assert!(alarm.0.load(Ordering::Relaxed), "nobody wakes it");
        assert!(matches!(stuck.shutdown(), Poll::Ready(Ok(()))));
    }

    /// Before the pipe shows it, and in time for the shutdown that asks next.
    #[test]
    fn a_protocol_hears_once_that_the_application_has_ended() {
        for is_over in [false, true] {
            let finished = Arc::<Mutex<Vec<StreamId>>>::default();
            let mut bench = Bench::new(Plain {
                finished: finished.clone(),
                ..Plain::default()
            });
            let id = bench.stream;
            if is_over {
                bench.answer_and_close(b"question", false);
            }
            bench.connection.finish(id);
            let state = bench.connection.shared.lock();
            assert!(!state.streams.get(id).unwrap().pipes.up.is_ended());
            drop(state);
            bench.connection.finish(id);
            let expected = if is_over { vec![] } else { vec![id] };
            assert_eq!(*finished.lock().unwrap(), expected);
        }
    }

    #[test]
    fn an_abandoned_answer_takes_no_room() {
        let mut bench = Bench::new(Plain::default());
        bench.answer_and_close(&pattern(4 * 1024), true);
        bench.connection.finish(bench.stream);
        bench.connection.abandon(bench.stream);
        let state = bench.connection.shared.lock();
        assert!(state.streams.get(bench.stream).is_none() && state.endings.is_empty());
    }

    /// Dropped while its last bytes were on their way, and then the connection ends.
    #[test]
    fn a_dropped_stream_takes_no_room_after_the_end() {
        let mut bench = Bench::new(Plain::default());
        bench.write(&pattern(4 * 1024), false);
        bench.connection.finish(bench.stream);
        bench.connection.abandon(bench.stream);
        assert_eq!(bench.connection.shared.lock().endings.len(), 1);
        bench.server.close(Instant::now());
        bench.until(|bench| bench.connection.shared.lock().error.is_some());
        let state = bench.connection.shared.lock();
        assert!(state.streams.get(bench.stream).is_none() && state.endings.is_empty());
    }

    #[test]
    fn only_a_refusal_explains_the_end_better_than_the_end_itself() {
        for (said, heard) in [
            (Reason::Auth, Reason::Auth),
            (Reason::Protocol, Reason::Closed),
        ] {
            let mut bench = Bench::new(Plain {
                complaint: Some(DialError::new(Stage::Proxy, said, "said")),
                ..Plain::default()
            });
            bench.answer_and_close(b"question", true);
            let error = bench.connection.shared.lock().error.clone();
            assert_eq!(error.unwrap().reason, heard);
        }
    }

    #[test]
    fn a_shutdown_waits_only_while_the_end_is_in_doubt() {
        let mut streams = Streams::default();
        let id = streams.add();
        let broken = DialError::new(Stage::Transport, Reason::Closed, "broken");
        // Room to write and an answer read to its end are no reasons to wake it.
        let entry = streams.get_mut(id).unwrap();
        entry.state = StreamState::Open;
        entry.pipes.down.finish();
        assert_eq!(verdict(true, None, Some(entry)), None);
        assert_eq!(
            verdict(true, Some(&broken), Some(entry)),
            Some(Err(broken.clone()))
        );
        assert_eq!(verdict(true, None, None), Some(Err(gone())));
        // A whole answer stays one, whatever breaks after it.
        assert_eq!(verdict(false, Some(&broken), Some(entry)), Some(Ok(())));
        entry.state = StreamState::Failed(broken.clone());
        assert_eq!(verdict(false, None, Some(entry)), Some(Ok(())));
        assert_eq!(verdict(true, None, Some(entry)), Some(Err(broken)));
    }
}
