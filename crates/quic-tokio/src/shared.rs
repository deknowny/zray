//! A machine with several QUIC connections, run by one task.
//!
//! The machine, the application's streams and the connections sit behind one mutex. The task
//! moves datagrams, keeps time and connects; streams take and add bytes themselves and wake it.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::mem::{Discriminant, discriminant};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use zray_machine::quic::{QuicLinks, QuicMultiplexer};
use zray_machine::{
    Env, LinkId, LinkState, Links, MAX_REPLAY, MOST_ALONE, StreamEntry, StreamId, StreamState,
    Streams, Upload,
};
use zray_outbound::{BoxFuture, DialError, Dialer, Host, Opening, Progress, Reason, Stage};
use zray_quic::{Event, Quic, Sockets, Transmit, VarInt};

use crate::connection::{hear, with_env};
use crate::dial::{Site, dial};

/// Datagrams of one connection made or taken under one lock, so that streams get their turn.
const BATCH: usize = 32;

/// Makes what one attempt to connect needs. The deadline is that of the opening.
type Make = dyn Fn(IpAddr, Instant) -> Result<(Quic, Sockets), DialError> + Send + Sync;

/// A machine with its task. The task ends when the last stream and this handle are gone.
pub struct Shared {
    core: Arc<Core>,
}

struct Core {
    state: Mutex<State>,
    /// Something changed that the task does not know of.
    work: Notify,
    site: Site,
    make: Box<Make>,
}

struct State {
    machine: Box<dyn QuicMultiplexer<Quic>>,
    streams: Streams,
    links: QuicLinks<Quic>,
    callers: BTreeMap<StreamId, Caller>,
    signals: Vec<Signal>,
    is_running: bool,
    has_handle: bool,
    /// How many streams have been [detached](SharedStream::detach).
    alone: usize,
}

/// Who uses a stream, and what they were last woken for.
struct Caller {
    reader: Option<Waker>,
    writer: Option<Waker>,
    seen: Option<(u64, Discriminant<StreamState>, Upload)>,
    /// New connections are at the expense of one of these.
    opening: Opening,
}

#[derive(Clone, Copy)]
enum Signal {
    NetworkChanged,
    Revive,
}

impl fmt::Debug for Shared {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Shared").finish_non_exhaustive()
    }
}

impl Core {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Shared {
    pub fn new(
        machine: Box<dyn QuicMultiplexer<Quic>>,
        host: Host,
        dialer: Arc<dyn Dialer>,
        make: impl Fn(IpAddr, Instant) -> Result<(Quic, Sockets), DialError> + Send + Sync + 'static,
    ) -> Self {
        let state = State {
            machine,
            streams: Streams::default(),
            links: QuicLinks::default(),
            callers: BTreeMap::new(),
            signals: Vec::new(),
            is_running: false,
            has_handle: true,
            alone: 0,
        };
        Self {
            core: Arc::new(Core {
                state: Mutex::new(state),
                work: Notify::new(),
                site: Site { host, dialer },
                make: Box::new(make),
            }),
        }
    }

    /// Opens a stream and waits until the machine says that it is open.
    pub async fn open(&self, opening: &Opening) -> Result<SharedStream, DialError> {
        let (stream, task) = {
            let mut state = self.core.lock();
            let id = state.streams.add();
            let caller = Caller {
                reader: None,
                writer: None,
                seen: None,
                opening: opening.clone(),
            };
            state.callers.insert(id, caller);
            let is_running = std::mem::replace(&mut state.is_running, true);
            let stream = SharedStream {
                core: self.core.clone(),
                id,
                takes_all: false,
                is_alone: false,
                is_given_away: false,
            };
            (stream, (!is_running).then(|| Running(self.core.clone())))
        };
        if let Some(task) = task {
            // Not under the lock: a runtime that is going drops the task here and now.
            tokio::spawn(run(task));
        }
        self.core.work.notify_one();
        poll_fn(|cx| stream.poll_open(cx)).await?;
        Ok(stream)
    }

    pub fn network_changed(&self) {
        self.signal(Signal::NetworkChanged);
    }

    /// The process was suspended and runs again.
    pub fn revive(&self) {
        self.signal(Signal::Revive);
    }

    fn signal(&self, signal: Signal) {
        self.core.lock().signals.push(signal);
        self.core.work.notify_one();
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.core.lock().has_handle = false;
        self.core.work.notify_one();
    }
}

/// One stream of the machine.
pub struct SharedStream {
    core: Arc<Core>,
    id: StreamId,
    /// See [`SharedStream::take_all`].
    takes_all: bool,
    /// It came from [`SharedStream::detach`].
    is_alone: bool,
    /// Another one has the stream now.
    is_given_away: bool,
}

fn gone() -> DialError {
    DialError::new(Stage::Transport, Reason::Closed, "the stream is gone")
}

impl fmt::Debug for SharedStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharedStream")
            .finish_non_exhaustive()
    }
}

impl SharedStream {
    /// Keeps what is sent, so that the machine can send it again elsewhere if the connection
    /// falls silent, until [`SharedStream::set_replayable`] forbids it.
    #[must_use]
    pub fn replayable(self) -> Self {
        if let Some(entry) = self.core.lock().streams.get_mut(self.id) {
            entry.replay = Some(BytesMut::new());
        }
        self
    }

    /// `false`: the target must not get what was sent twice. That is final.
    pub fn set_replayable(&mut self, is_replayable: bool) {
        if !is_replayable && let Some(entry) = self.core.lock().streams.get_mut(self.id) {
            entry.replay = None;
        }
    }

    /// Nothing written is known to be still on its way to the server. The machine knows, see
    /// [`StreamEntry::is_sending`].
    #[must_use]
    pub fn has_arrived(&self) -> bool {
        let mut state = self.core.lock();
        let entry = state.streams.get_mut(self.id);
        entry.is_none_or(|entry| entry.pipes.up.is_empty() && !entry.is_sending)
    }

    /// From now on writes are taken whatever room there is: the application has ended, and the little that
    /// is left goes down with its end. The limit of the queue does not hold for it: nobody would come back to
    /// write the rest.
    pub const fn take_all(&mut self) {
        self.takes_all = true;
    }

    /// The application goes, but whatever is above this stream still has something to send. The stream goes on
    /// with the one returned, and nothing happens to it when this one is dropped. `None`: with [`MOST_ALONE`]
    /// of them there is no more room for what nobody waits for.
    #[must_use]
    pub fn detach(&mut self) -> Option<Self> {
        let mut state = self.core.lock();
        if self.is_given_away || state.alone >= MOST_ALONE {
            return None;
        }
        state.alone += 1;
        drop(state);
        self.is_given_away = true;
        Some(Self {
            core: self.core.clone(),
            id: self.id,
            takes_all: self.takes_all,
            is_alone: true,
            is_given_away: false,
        })
    }

    /// The machine has taken everything written.
    #[must_use]
    pub fn is_drained(&self) -> bool {
        let state = self.core.lock();
        let entry = state.streams.get(self.id);
        entry.is_none_or(|entry| entry.pipes.up.is_empty())
    }

    /// Another number whenever something written has moved on towards the server.
    #[must_use]
    pub fn moves(&self) -> u64 {
        let mut state = self.core.lock();
        let entry = state.streams.get_mut(self.id);
        entry.map_or(0, |entry| entry.pipes.up.version() + entry.moves)
    }

    /// What became of the upload if the server has ended the stream. Waits while the server may still
    /// say so, see [`Upload`].
    pub fn poll_upload(&self, cx: &Context<'_>) -> Poll<Upload> {
        let mut state = self.core.lock();
        state.wait(self.id, |caller| &mut caller.writer, cx);
        let entry = state.streams.get(self.id);
        entry
            .map_or(Some(Upload::Untold), StreamEntry::known_upload)
            .map_or(Poll::Pending, Poll::Ready)
    }

    fn poll_open(&self, cx: &Context<'_>) -> Poll<Result<(), DialError>> {
        let mut state = self.core.lock();
        state.wait(self.id, |caller| &mut caller.reader, cx);
        match state.streams.get_mut(self.id).map(|entry| &entry.state) {
            Some(StreamState::Opening) => Poll::Pending,
            Some(StreamState::Open) => Poll::Ready(Ok(())),
            Some(StreamState::Failed(error)) => Poll::Ready(Err(error.clone())),
            None => Poll::Ready(Err(gone())),
        }
    }

    /// Runs `with` on what goes up, unless the stream failed.
    fn poll_up<T>(
        &self,
        cx: &Context<'_>,
        with: impl FnOnce(&mut StreamEntry) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let mut state = self.core.lock();
        state.wait(self.id, |caller| &mut caller.writer, cx);
        let Some(entry) = state.streams.get_mut(self.id) else {
            return Poll::Ready(Err(gone().into_io()));
        };
        if let StreamState::Failed(error) = &entry.state {
            return Poll::Ready(Err(error.clone().into_io()));
        }
        let before = entry.pipes.up.version();
        let result = with(entry);
        if entry.pipes.up.version() != before {
            self.core.work.notify_one();
        }
        result
    }
}

impl Drop for SharedStream {
    fn drop(&mut self) {
        let mut state = self.core.lock();
        state.alone -= usize::from(self.is_alone);
        if self.is_given_away {
            return;
        }
        state.callers.remove(&self.id);
        if let Some(entry) = state.streams.get_mut(self.id) {
            entry.abandoned = true;
        }
        self.core.work.notify_one();
    }
}

impl AsyncRead for SharedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = self.core.lock();
        state.wait(self.id, |caller| &mut caller.reader, cx);
        let Some(entry) = state.streams.get_mut(self.id) else {
            return Poll::Ready(Err(gone().into_io()));
        };
        if let Some(chunk) = entry.pipes.down.pop_up_to(buf.remaining()) {
            buf.put_slice(&chunk);
            // There is room for more.
            self.core.work.notify_one();
            return Poll::Ready(Ok(()));
        }
        if entry.pipes.down.is_finished() {
            return Poll::Ready(Ok(()));
        }
        match &entry.state {
            StreamState::Failed(error) => Poll::Ready(Err(error.clone().into_io())),
            _ => Poll::Pending,
        }
    }
}

impl AsyncWrite for SharedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_up(cx, |entry| {
            let up = &mut entry.pipes.up;
            if up.is_ended() {
                return Poll::Ready(Err(gone().into_io()));
            }
            let count = if self.takes_all {
                data.len()
            } else {
                up.room().min(data.len())
            };
            if count == 0 && !data.is_empty() {
                return Poll::Pending;
            }
            up.push_slice(&data[..count]);
            if let Some(replay) = &mut entry.replay {
                replay.extend_from_slice(&data[..count]);
                if replay.len() > MAX_REPLAY {
                    entry.replay = None;
                }
            }
            Poll::Ready(Ok(count))
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // What was written leaves without being asked.
        self.poll_up(cx, |_| Poll::Ready(Ok(())))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_up(cx, |entry| {
            entry.pipes.up.finish();
            Poll::Ready(Ok(()))
        })
    }
}

/// A connection on the task's side.
enum Way {
    Connecting {
        /// Whose opening pays for it. `None`: nobody's, see [`QuicLinks::renew`].
        payer: Option<StreamId>,
        step: BoxFuture<'static, Result<(Quic, Sockets), DialError>>,
    },
    Open(Sockets),
    /// Its last datagrams are to be sent, then it is gone.
    Closing(Sockets),
    /// It failed; the machine has not let go of it yet.
    Dead,
}

type Ways = BTreeMap<LinkId, Way>;

/// What the task does between two looks at the state.
struct Round {
    out: Vec<(LinkId, Transmit)>,
    /// There is more to do at once.
    more: bool,
    wake_at: Option<Instant>,
    is_over: bool,
}

impl State {
    fn wait(
        &mut self,
        id: StreamId,
        which: impl FnOnce(&mut Caller) -> &mut Option<Waker>,
        cx: &Context<'_>,
    ) {
        if let Some(caller) = self.callers.get_mut(&id) {
            which(caller)
                .get_or_insert_with(|| cx.waker().clone())
                .clone_from(cx.waker());
        }
    }

    /// Wakes those whose streams changed.
    fn wake_callers(&mut self) {
        for (id, caller) in &mut self.callers {
            let entry = self.streams.get_mut(*id);
            let now = entry.map(|entry| {
                let state = discriminant(&entry.state);
                (entry.version(), state, entry.upload)
            });
            if now != caller.seen {
                caller.seen = now;
                let wakers = [caller.reader.take(), caller.writer.take()];
                wakers.into_iter().flatten().for_each(Waker::wake);
            }
        }
    }

    /// Does everything possible now.
    fn round(&mut self, core: &Arc<Core>, ways: &mut Ways, env: &mut Env<'_>) -> Round {
        self.receive(ways, env);
        self.pass_signals(env);
        self.settle(ways, env);
        self.machine
            .advance(env, &mut self.streams, &mut self.links);
        let is_over = !self.has_handle && self.streams.is_empty();
        if is_over {
            let code = self.machine.close_code();
            let ids: Vec<_> = self.links.iter_mut().map(|(id, _)| id).collect();
            for id in ids {
                self.links.close(id, code);
            }
        }
        let mut more = self.connect(core, ways);
        let mut out = Vec::new();
        for (id, mut quic, code) in self.links.take_closed() {
            quic.close(env, VarInt::from_u32(code));
            while let Some(transmit) = quic.transmit(env) {
                out.push((id, transmit));
            }
            if let Some(way) = ways.get_mut(&id)
                && let Way::Open(sockets) = std::mem::replace(way, Way::Dead)
            {
                *way = Way::Closing(sockets);
            }
        }
        let links = &mut self.links;
        ways.retain(|id, way| links.get_mut(*id).is_some() || matches!(way, Way::Closing(_)));
        for (id, link) in self.links.iter_mut() {
            let (Some(quic), Some(Way::Open(_))) = (&mut link.quic, ways.get(&id)) else {
                continue;
            };
            let mut count = 0;
            while count < BATCH
                && let Some(transmit) = quic.transmit(env)
            {
                out.push((id, transmit));
                count += 1;
            }
            more |= count == BATCH;
        }
        // Sending may end a connection, too.
        more |= self.settle(ways, env);
        let timers = self.links.iter_mut().filter_map(|(id, link)| {
            let is_open = matches!(ways.get(&id), Some(Way::Open(_)));
            link.quic.as_mut().filter(|_| is_open)?.wake_at()
        });
        let wake_at = timers.min().into_iter().chain(self.machine.wake_at()).min();
        self.wake_callers();
        Round {
            out,
            more,
            wake_at,
            is_over,
        }
    }

    /// Takes what waits in the sockets, a share from each.
    fn receive(&mut self, ways: &mut Ways, env: &mut Env<'_>) {
        let is_judged = !self.signals.is_empty()
            || self
                .links
                .iter_mut()
                .filter_map(|(_, link)| link.quic.as_mut()?.wake_at())
                .chain(self.machine.wake_at())
                .any(|at| at <= env.now);
        for (id, way) in ways {
            let Way::Open(sockets) = way else { continue };
            let Some(quic) = self.links.get_mut(*id).and_then(|link| link.quic.as_mut()) else {
                continue;
            };
            if is_judged {
                // Every one of them: the time of any may have come.
                hear(quic, sockets, env);
                continue;
            }
            for _ in 0..BATCH {
                let Some((socket, datagram)) = sockets.try_receive() else {
                    break;
                };
                quic.receive_on(env, socket, datagram);
            }
        }
    }

    /// The connections hear of it before the machine: it asks them.
    fn pass_signals(&mut self, env: &mut Env<'_>) {
        for signal in std::mem::take(&mut self.signals) {
            for quic in self
                .links
                .iter_mut()
                .filter_map(|(_, link)| link.quic.as_mut())
            {
                match signal {
                    Signal::NetworkChanged => quic.network_changed(env),
                    Signal::Revive => quic.revive(env),
                }
            }
            match signal {
                Signal::NetworkChanged => self.machine.network_changed(env.now),
                Signal::Revive => self.machine.revive(env.now),
            }
        }
    }

    /// Lets time pass for the connections. True: one of them broke.
    fn settle(&mut self, ways: &mut Ways, env: &mut Env<'_>) -> bool {
        let mut broke = false;
        for (id, link) in self.links.iter_mut() {
            let (Some(quic), Some(way)) = (&mut link.quic, ways.get_mut(&id)) else {
                continue;
            };
            if !matches!(way, Way::Open(_)) {
                continue;
            }
            quic.advance(env);
            // The machine looks at the streams itself.
            while let Some(event) = quic.poll_event() {
                if let Event::Closed(error) = event {
                    link.state = LinkState::Failed(error);
                    broke = true;
                }
            }
            if matches!(link.state, LinkState::Failed(_)) {
                *way = Way::Dead;
            }
        }
        broke
    }

    /// Begins with the connections the machine has asked for. True: one could not even begin.
    fn connect(&mut self, core: &Arc<Core>, ways: &mut Ways) -> bool {
        let mut failed = false;
        for (id, link) in self.links.iter_mut() {
            if ways.contains_key(&id) {
                continue;
            }
            if matches!(link.state, LinkState::Failed(_)) {
                // An earlier task had it.
                ways.insert(id, Way::Dead);
                continue;
            }
            let (payer, opening) = if link.is_renewal {
                let deadline = Instant::now() + Links::RENEWAL_LIMIT;
                (None, Some(Opening::silent(deadline, 1)))
            } else {
                let payer = payer(&self.callers, &mut self.streams, ways);
                let opening = payer.and_then(|id| Some(self.callers.get(&id)?.opening.clone()));
                (payer, opening)
            };
            let way = if let Some(opening) = opening {
                let core = core.clone();
                let step = Box::pin(async move { connect(&core, &opening).await });
                Way::Connecting { payer, step }
            } else {
                failed = true;
                let detail = "no stream has a handshake left for a new connection";
                let error = DialError::new(Stage::Connect, Reason::BudgetSpent, detail);
                link.state = LinkState::Failed(error);
                Way::Dead
            };
            ways.insert(id, way);
        }
        failed
    }

    fn connected(&mut self, id: LinkId, way: &mut Way, result: Result<(Quic, Sockets), DialError>) {
        let Some(link) = self.links.get_mut(id) else {
            return;
        };
        match result {
            Ok((quic, sockets)) => {
                link.state = LinkState::Open { alpn: quic.alpn() };
                link.quic = Some(quic);
                *way = Way::Open(sockets);
            }
            Err(error) => {
                link.state = LinkState::Failed(error);
                *way = Way::Dead;
            }
        }
    }
}

/// Whose opening pays for one more connection: a stream that still waits for the server before
/// one that is open, then the one that pays for the fewest, then the one with the most time. An
/// opening is charged only when the connection begins, so what it already pays for is set aside.
fn payer(
    callers: &BTreeMap<StreamId, Caller>,
    streams: &mut Streams,
    ways: &Ways,
) -> Option<StreamId> {
    let now = Instant::now();
    let candidates = callers.iter().filter_map(|(&id, Caller { opening, .. })| {
        let pays = |way: &&Way| matches!(way, Way::Connecting { payer, .. } if *payer == Some(id));
        let paid = ways.values().filter(pays).count();
        if opening.left() as usize <= paid || opening.deadline <= now {
            return None;
        }
        let is_opening = streams
            .get_mut(id)
            .is_some_and(|entry| entry.state == StreamState::Opening);
        Some(((is_opening, Reverse(paid), opening.deadline), id))
    });
    candidates.max().map(|(_, id)| id)
}

async fn connect(core: &Core, opening: &Opening) -> Result<(Quic, Sockets), DialError> {
    dial(&core.site, opening, |ip| async move {
        let (quic, sockets) = (core.make)(ip, opening.deadline)?;
        handshake(quic, sockets, opening).await
    })
    .await
}

/// Runs a connection until its handshake is over. QUIC keeps the deadline itself.
async fn handshake(
    mut quic: Quic,
    mut sockets: Sockets,
    opening: &Opening,
) -> Result<(Quic, Sockets), DialError> {
    loop {
        with_env(|env| {
            hear(&mut quic, &mut sockets, env);
            quic.advance(env);
        });
        let mut result = None;
        while let Some(event) = quic.poll_event() {
            match event {
                Event::Heard => opening.report(Progress::Connected),
                Event::Connected => {
                    opening.report(Progress::Secured);
                    result.get_or_insert(Ok(()));
                }
                Event::Closed(error) => result = Some(Err(error)),
                _ => {}
            }
        }
        while let Some(transmit) = with_env(|env| quic.transmit(env)) {
            // As good as a loss; the machine's deadlines tell when it is more than that.
            let _ = sockets.send(&transmit).await;
        }
        if let Some(result) = result {
            return result.map(|()| (quic, sockets));
        }
        let wake_at = quic.wake_at().unwrap_or_else(later);
        tokio::select! {
            (socket, datagram) = sockets.receive() => {
                with_env(|env| quic.receive_on(env, socket, datagram));
            }
            () = tokio::time::sleep_until(wake_at.into()) => {}
        }
    }
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

/// What the task waited for.
enum Arrival {
    Connected(Box<Result<(Quic, Sockets), DialError>>),
    Datagram(u64, BytesMut),
}

/// The next thing that happens to any of the connections. Dropping the future loses nothing.
async fn arrival(ways: &mut Ways) -> (LinkId, Arrival) {
    // First the handshakes: they are few and have an end, and a connection that always has a
    // datagram ready would keep them waiting.
    let (mut all, mut open) = (Vec::new(), Vec::new());
    for (id, way) in ways {
        match way {
            Way::Connecting { step, .. } => {
                let wait: BoxFuture<'_, Arrival> =
                    Box::pin(async move { Arrival::Connected(Box::new(step.as_mut().await)) });
                all.push((*id, wait));
            }
            Way::Open(sockets) => {
                let wait: BoxFuture<'_, Arrival> = Box::pin(async move {
                    let (socket, datagram) = sockets.receive().await;
                    Arrival::Datagram(socket, datagram)
                });
                open.push((*id, wait));
            }
            Way::Closing(_) | Way::Dead => {}
        }
    }
    all.append(&mut open);
    poll_fn(|cx| {
        for (id, wait) in &mut all {
            if let Poll::Ready(arrival) = wait.as_mut().poll(cx) {
                return Poll::Ready((*id, arrival));
            }
        }
        Poll::Pending
    })
    .await
}

/// The task while it is there.
struct Running(Arc<Core>);

impl Drop for Running {
    /// If it is not over, its runtime has ended, or the machine has panicked, and nobody moves these
    /// connections any more. Whoever has a stream hears of it, and the next stream gets a task and a
    /// connection of its own.
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.is_running = false;
        let error = DialError::runtime_ended();
        for (_, link) in state.links.iter_mut() {
            link.state = LinkState::Failed(error.clone());
        }
        for (_, stream) in state.streams.iter_mut() {
            stream.fail(&error);
        }
        state.wake_callers();
    }
}

async fn run(running: Running) {
    let core = &running.0;
    let mut ways = Ways::new();
    loop {
        let round = with_env(|env| core.lock().round(core, &mut ways, env));
        for (id, transmit) in round.out {
            if let Some(Way::Open(sockets) | Way::Closing(sockets)) = ways.get_mut(&id) {
                let _ = sockets.send(&transmit).await;
            }
        }
        ways.retain(|_, way| !matches!(way, Way::Closing(_)));
        if round.is_over {
            return;
        }
        if round.more {
            continue;
        }
        let wake_at = round.wake_at.unwrap_or_else(later);
        let (id, arrival) = tokio::select! {
            arrival = arrival(&mut ways) => arrival,
            () = tokio::time::sleep_until(wake_at.into()) => continue,
            () = core.work.notified() => continue,
        };
        let mut state = core.lock();
        match arrival {
            Arrival::Connected(result) => {
                if let Some(way) = ways.get_mut(&id) {
                    state.connected(id, way, *result);
                }
            }
            Arrival::Datagram(socket, datagram) => {
                let link = state.links.get_mut(id);
                if let Some(quic) = link.and_then(|link| link.quic.as_mut()) {
                    with_env(|env| quic.receive_on(env, socket, datagram));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use zray_quic::Path;

    use super::*;

    #[tokio::test]
    async fn a_busy_connection_does_not_keep_a_handshake_waiting() {
        let home = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let server = tokio::net::UdpSocket::bind((home, 0)).await.unwrap();
        let bind = |server: IpAddr| {
            let socket = std::net::UdpSocket::bind((server, 0))?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        };
        let mut sockets = Sockets::new(home, Box::new(bind));
        let path = Path {
            socket: 0,
            port: server.local_addr().unwrap().port(),
        };
        let datagram = BytesMut::from(&b"ping"[..]);
        sockets.send(&Transmit { path, datagram }).await.unwrap();
        let (_, client) = server.recv_from(&mut [0; 16]).await.unwrap();
        for answer in [b"1", b"2"] {
            server.send_to(answer, client).await.unwrap();
        }
        // One has arrived, and so has the other, or will at once.
        assert_eq!(sockets.receive().await.1, &b"1"[..]);
        let step: BoxFuture<'static, Result<(Quic, Sockets), DialError>> =
            Box::pin(async { Err(DialError::new(Stage::Connect, Reason::Refused, "over")) });
        let connecting = Way::Connecting { payer: None, step };
        let mut ways = Ways::from([(LinkId(0), Way::Open(sockets)), (LinkId(1), connecting)]);
        let (id, arrival) = arrival(&mut ways).await;
        assert_eq!(id, LinkId(1));
        assert!(matches!(arrival, Arrival::Connected(_)));
    }
}
