//! One QUIC connection with a server and the task that runs it.
//!
//! The machines sit behind a mutex. The task gives them datagrams and time and sends what they
//! produce; streams take and add bytes themselves and wake the task when that lets it go on.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::poll_fn;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime};

use bytes::{Bytes, BytesMut};
use tokio::sync::Notify;
use zray_machine::{Env, Packet, Random, SessionId, StreamEntry, StreamId, StreamState, Streams};
use zray_outbound::{DialError, Opening, Progress, Reason, Stage, Target};
use zray_quic::spare::Health;
use zray_quic::{Event, Quic, Sockets, Transmit, VarInt};

use crate::ending::Ending;
use crate::pool::Member;
use crate::protocol::Protocol;

/// Datagrams made or taken under one lock, so that streams get their turn.
const BATCH: usize = 32;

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

#[derive(Default)]
struct Wakers {
    alive: Option<Waker>,
    read: Option<Waker>,
    write: Option<Waker>,
    shutdown: Option<Waker>,
}

pub(crate) struct State {
    quic: Quic,
    protocol: Box<dyn Protocol>,
    streams: Streams,
    stream_wakers: BTreeMap<StreamId, Wakers>,
    /// Streams whose application has said its last.
    endings: BTreeMap<StreamId, Ending>,
    packet_wakers: HashMap<SessionId, Waker>,
    secured: bool,
    settled: bool,
    /// The application is back from the background; the task has not dealt with it yet.
    woken: bool,
    /// The connection is over, and why.
    error: Option<DialError>,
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
    fn end(&mut self, error: DialError) {
        let code = VarInt::from_u32(self.protocol.close_code());
        with_env(|env| self.quic.close(env, code));
        self.error = Some(error);
    }

    /// Does everything possible now. True: there is more to send at once.
    fn run(&mut self, env: &mut Env<'_>, out: &mut Vec<Transmit>) -> bool {
        self.quic.advance(env);
        while let Some(event) = self.quic.poll_event() {
            match event {
                Event::Heard => self.steps.push(Progress::Connected),
                Event::Connected => {
                    self.secured = true;
                    self.steps.push(Progress::Secured);
                }
                Event::Closed(error) if self.error.is_none() => {
                    self.error = Some(self.protocol.explain(error));
                }
                // The protocol looks at its streams itself.
                _ => {}
            }
        }
        if self.secured && self.error.is_none() {
            let mut result = self.advance_protocol(env);
            if result.is_ok() && self.advance_endings(env.now) {
                result = self.advance_protocol(env);
            }
            if let Err(error) = result {
                self.end(error);
            } else {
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
        let all = [self.quic.wake_at(), self.protocol.wake_at(), ending];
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

/// Runs the connection until it is over.
async fn drive(shared: Arc<Shared>, mut sockets: Sockets) {
    let mut out = Vec::with_capacity(BATCH);
    loop {
        let (more, wake_at, over, settled, steps, opening) = {
            let mut state = shared.lock();
            if std::mem::take(&mut state.woken) {
                // What came during the sleep goes first, or it would spoil the timing.
                with_env(|env| {
                    state.quic.advance(env);
                    while let Some((socket, datagram)) = sockets.try_receive() {
                        state.quic.receive_on(env, socket, datagram);
                    }
                    state.quic.revive(env);
                });
            }
            let more = with_env(|env| state.run(env, &mut out));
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
            state: Mutex::new(State {
                quic: parts.quic,
                protocol: parts.protocol,
                streams: Streams::default(),
                stream_wakers: BTreeMap::new(),
                endings: BTreeMap::new(),
                packet_wakers: HashMap::new(),
                secured: false,
                settled: false,
                woken: false,
                error: None,
                alive_wakers: Vec::new(),
                opening: Some(opening.clone()),
                steps: Vec::new(),
            }),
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

    /// Waits until the connection is not in doubt any more, or over.
    pub(crate) async fn heard(&self) {
        self.wait(|state| (!state.quic.is_in_doubt()).then_some(()))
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
    /// before any failure.
    pub(crate) fn poll_read(
        &self,
        id: StreamId,
        cx: &Context<'_>,
        limit: usize,
    ) -> Poll<Result<BytesMut, DialError>> {
        let mut state = self.shared.lock();
        let over = state.error.clone();
        let Some(entry) = state.streams.get_mut(id) else {
            return Poll::Ready(Err(over.unwrap_or_else(gone)));
        };
        let was_full = entry.pipes.down.room() == 0;
        if let Some(data) = entry.pipes.down.pop_up_to(limit) {
            // An ending counts the quiet from the last read, so the task has to see it now.
            if was_full || state.endings.contains_key(&id) {
                self.shared.work.notify_one();
            }
            return Poll::Ready(Ok(data));
        }
        if entry.pipes.down.is_finished() {
            return Poll::Ready(Ok(BytesMut::new()));
        }
        if let StreamState::Failed(error) = &entry.state {
            return Poll::Ready(Err(error.clone()));
        }
        if let Some(error) = over {
            return Poll::Ready(Err(error));
        }
        state.wait(id, |wakers| &mut wakers.read, cx);
        Poll::Pending
    }

    /// How many bytes were taken.
    pub(crate) fn poll_write(
        &self,
        id: StreamId,
        cx: &Context<'_>,
        data: &[u8],
    ) -> Poll<Result<usize, DialError>> {
        let mut state = self.shared.lock();
        let state = &mut *state;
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
        {
            let now = Instant::now();
            let ending = if state.protocol.answers_after_the_end() {
                Ending::at_once(now, entry)
            } else {
                Ending::new(now)
            };
            state.endings.entry(id).or_insert(ending);
        }
        self.shared.work.notify_one();
    }

    /// After [`Connection::finish`]. Ready at once, unless the end that the application has seen
    /// may still turn out a failure.
    pub(crate) fn poll_finished(
        &self,
        id: StreamId,
        cx: &Context<'_>,
    ) -> Poll<Result<(), DialError>> {
        let mut state = self.shared.lock();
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
        let packets = state.protocol.udp(session).ok_or_else(gone)?;
        if packets.up.room() > 0 {
            packets.up.push(Packet { payload, peer });
            self.shared.work.notify_one();
        }
        Ok(())
    }

    pub(crate) fn poll_packet(
        &self,
        session: SessionId,
        cx: &Context<'_>,
    ) -> Poll<Result<Packet, DialError>> {
        let mut state = self.shared.lock();
        if let Some(packet) = state
            .protocol
            .udp(session)
            .and_then(|packets| packets.down.pop())
        {
            return Poll::Ready(Ok(packet));
        }
        if let Some(error) = &state.error {
            return Poll::Ready(Err(error.clone()));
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
mod tests {
    use super::*;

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
