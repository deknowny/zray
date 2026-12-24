//! The tokio driver: moves bytes between sockets and machines, passes time and randomness in.
//!
//! No tasks for a connection of its own ([`LayerStream`]): it runs inside the caller's reads
//! and writes. A multiplexer is shared by many callers, so it has one task ([`Shared`]).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::mem::{Discriminant, discriminant};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::time::Sleep;
use zray_machine::{
    DatagramCodec, DialError, Duplex, Env, Layer, LinkEntry, LinkId, LinkState, Links, Multiplexer,
    Opening, Packet, PacketDuplex, PacketLayer, Progress, Random, Reason, Stage, StreamEntry,
    StreamId, StreamState, Streams, Target,
};
use zray_outbound::{BoxFuture, Stream, UdpReceiver, UdpSender, UdpSession};

use super::harmless::{MAX_START, is_harmless};
use super::parting::{Ours, Parting};
use super::security::{Alpn, Connector, SecureStream};

/// The operating system's randomness.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRandom;

impl Random for SystemRandom {
    fn fill(&mut self, out: &mut [u8]) {
        // Without randomness no key is safe; the systems we run on cannot fail here once booted.
        zray_browser_tls::rng::fill(out).expect("the operating system's random source works");
    }
}

/// This moment.
pub(super) fn env_now(random: &mut SystemRandom) -> Env<'_> {
    Env {
        now: Instant::now(),
        unix_time: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default(),
        random,
    }
}

/// How much of a write of `size` bytes is taken now, with `room` left beside the `held` bytes. With
/// frames there is none when there is none for a whole piece, not only for the last byte: the few
/// that still fit would travel as a tiny frame.
fn accepted(room: usize, held: usize, size: usize, piece: usize) -> usize {
    let count = size.min(piece);
    if piece != usize::MAX && room < count && held > 0 {
        return 0;
    }
    count.min(room)
}

/// What a machine's wire can be put on.
pub trait Below: AsyncRead + AsyncWrite + Unpin + Send {
    /// Writes go around this stream's own framing from now on; see
    /// [`Pipe::go_direct`](zray_machine::Pipe::go_direct).
    fn write_raw(&mut self) {}
    /// Reads do.
    fn read_raw(&mut self) {}
    /// Nothing written is known to be still on its way to the server.
    fn has_arrived(&self) -> bool {
        true
    }
    /// The application's data came, or more of it: whether everything so far may be sent twice.
    fn set_replayable(&mut self, _is_replayable: bool) {}
    /// Another number whenever something written has moved on towards the server.
    fn moves(&self) -> u64 {
        0
    }
    /// See [`Layer::max_piece`].
    fn max_piece(&self) -> usize {
        usize::MAX
    }
    /// The most that one read brings.
    fn most_at_once(&self) -> usize {
        SMALL_READ_SIZE
    }
    /// Nothing has come for a while: gives back the read buffers that are empty.
    fn release(&mut self) {}
}

impl Below for zray_quic_tokio::SharedStream {
    fn has_arrived(&self) -> bool {
        Self::has_arrived(self)
    }

    fn set_replayable(&mut self, is_replayable: bool) {
        Self::set_replayable(self, is_replayable);
    }

    fn moves(&self) -> u64 {
        Self::moves(self)
    }
}

impl Below for SecureStream {
    fn write_raw(&mut self) {
        Self::write_raw(self);
    }

    fn read_raw(&mut self) {
        Self::read_raw(self);
    }

    fn most_at_once(&self) -> usize {
        if self.is_tls() {
            SMALL_READ_SIZE
        } else {
            READ_SIZE
        }
    }

    fn release(&mut self) {
        Self::release(self);
    }
}

impl Below for tokio::io::DuplexStream {}

impl<S: Below> Stream for LayerStream<S> {
    fn max_piece(&self) -> usize {
        self.piece()
    }
}

impl<S: Below> Below for LayerStream<S> {
    fn max_piece(&self) -> usize {
        self.piece()
    }

    fn has_arrived(&self) -> bool {
        self.app.up.is_empty() && self.wire.has_arrived()
    }

    fn moves(&self) -> u64 {
        self.app.up.version() + self.wire.moves()
    }

    fn release(&mut self) {
        self.wire.release();
    }
}

/// What one read asks the socket for. Mostly it brings less; but a download through a kernel that
/// sees only small reads may crawl, its receive window never growing.
const READ_SIZE: usize = 64 * 1024;

/// The same where a read brings no more than a TLS record, or the pipe has little room.
const SMALL_READ_SIZE: usize = 16 * 1024;

/// After so long without a byte a connection gives its read buffers back. Not at once: a download
/// waits for the next bytes all the time, and new buffers for each of them cost speed.
const SILENCE: Duration = Duration::from_secs(1);

/// How much of an upload one connection holds, above the layers and below them together.
const MOST_HELD: usize = 64 * 1024;

/// How long the end of a connection that refuses our writes may take to show itself to the reader.
const REFUSAL_LIMIT: Duration = Duration::from_secs(1);

/// A socket and the bytes in between.
#[derive(Debug)]
struct Wire<S> {
    io: S,
    pipes: Duplex,
    writing: BytesMut,
    /// How much `io` has taken.
    written: u64,
    needs_flush: bool,
    is_shut: bool,
    read_buffer: BytesMut,
    read_size: usize,
    /// Something came since `silence` began.
    has_read: bool,
    silence: Option<Pin<Box<Sleep>>>,
    stage: Stage,
    /// The other side takes no more of ours. What it said before is still to be read.
    refusal: Option<DialError>,
    /// Reading has failed, but the layer has yet to go through what came before.
    broken: Option<DialError>,
}

impl<S: Below> Wire<S> {
    fn new(io: S) -> Self {
        Self {
            read_size: io.most_at_once(),
            io,
            pipes: Duplex::default(),
            writing: BytesMut::new(),
            written: 0,
            needs_flush: false,
            is_shut: false,
            read_buffer: BytesMut::new(),
            has_read: false,
            silence: None,
            stage: Stage::Proxy,
            refusal: None,
            broken: None,
        }
    }

    /// Nothing to read now. Whoever holds buffers for a flow gives them back when it has ended;
    /// without one there is nothing to hold them for.
    fn wait(&mut self, cx: &mut Context<'_>) {
        if self.silence.is_none() && !self.has_read {
            self.release();
            return;
        }
        loop {
            let silence = self.silence.get_or_insert_with(|| {
                self.has_read = false;
                Box::pin(tokio::time::sleep(SILENCE))
            });
            if silence.as_mut().poll(cx).is_pending() {
                return;
            }
            self.silence = None;
            if !self.has_read {
                self.release();
                return;
            }
        }
    }

    fn release(&mut self) {
        self.read_buffer = BytesMut::new();
        self.io.release();
    }

    /// Moves what can be moved both ways.
    fn pump(&mut self, cx: &mut Context<'_>) -> Result<(), DialError> {
        let stage = self.stage;
        self.write(cx)
            .and_then(|()| self.read(cx))
            .map_err(|error| DialError::from_io(stage, &error))
    }

    /// The same, but a refused write is only noted: a whole answer may have come before it. So is
    /// a failed read while something read before it waits for the layer. Without `is_wanted` it
    /// does not read.
    fn pump_past_refusal(
        &mut self,
        cx: &mut Context<'_>,
        is_wanted: bool,
    ) -> Result<(), DialError> {
        if self.broken.is_some() {
            return Ok(());
        }
        if self.refusal.is_none()
            && let Err(error) = self.write(cx)
        {
            self.refusal = Some(DialError::from_io(self.stage, &error));
            self.writing.clear();
        }
        if self.refusal.is_some() {
            self.pipes.up.skip(self.pipes.up.len());
        }
        if !is_wanted {
            return Ok(());
        }
        let result = self.read(cx).map_err(|error| {
            let refusal = self.refusal.clone();
            refusal.unwrap_or_else(|| DialError::from_io(self.stage, &error))
        });
        self.after_the_layer(result)
    }

    /// The same for packets: read first, for a refused write must not hide what has come either.
    fn pump_packets(&mut self, cx: &mut Context<'_>) -> Result<(), DialError> {
        if self.broken.is_some() {
            return Ok(());
        }
        let result = self.read(cx).and_then(|()| self.write(cx));
        let result = result.map_err(|error| DialError::from_io(self.stage, &error));
        self.after_the_layer(result)
    }

    /// An error now, or, if the layer has yet to go through what came before, [`Self::broken`].
    fn after_the_layer(&mut self, result: Result<(), DialError>) -> Result<(), DialError> {
        if self.pipes.down.is_empty() {
            return result;
        }
        self.broken = result.err();
        Ok(())
    }

    fn write(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        loop {
            if self.writing.is_empty() {
                if self.pipes.up.is_direct() {
                    self.io.write_raw();
                }
                let Some(chunk) = self.pipes.up.pop() else {
                    break;
                };
                self.writing = chunk;
            }
            match Pin::new(&mut self.io).poll_write(cx, &self.writing) {
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(count)) => {
                    let _ = self.writing.split_to(count);
                    self.written += count as u64;
                    if self.writing.is_empty() {
                        // Even an empty rest would keep the whole chunk in memory.
                        self.writing = BytesMut::new();
                    }
                    self.needs_flush = true;
                }
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Pending => return Ok(()),
            }
        }
        if self.needs_flush && Pin::new(&mut self.io).poll_flush(cx)?.is_ready() {
            self.needs_flush = false;
        }
        if self.pipes.up.is_finished() && !self.is_shut && !self.needs_flush {
            self.is_shut = Pin::new(&mut self.io).poll_shutdown(cx)?.is_ready();
        }
        Ok(())
    }

    fn read(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        while self.pipes.down.room() > 0 {
            if self.pipes.down.is_direct() {
                self.io.read_raw();
                self.read_size = READ_SIZE;
            }
            // No more than there is room for, so that a pipe holds no more than it did.
            let size = if self.read_size > self.pipes.down.room() {
                SMALL_READ_SIZE
            } else {
                self.read_size
            };
            if self.read_buffer.capacity() < size {
                self.read_buffer = BytesMut::with_capacity(size);
            }
            // The buffer may be a large one, left from a small read.
            let mut space = (&mut self.read_buffer).limit(size);
            let reading = pin!(self.io.read_buf(&mut space)).poll(cx);
            let count = match reading {
                Poll::Pending => {
                    self.wait(cx);
                    return Ok(());
                }
                Poll::Ready(result) => result?,
            };
            if count == 0 {
                self.pipes.down.finish();
                self.read_buffer = BytesMut::new();
                return Ok(());
            }
            self.has_read = true;
            // A full read is handed over as it is, a small one copied: a pipe full of tiny
            // chunks must not pin a whole buffer each.
            let parts = if self.read_buffer.capacity() > SMALL_READ_SIZE {
                2
            } else {
                4
            };
            if count * parts >= self.read_buffer.capacity() {
                self.pipes.down.push(std::mem::take(&mut self.read_buffer));
            } else {
                self.pipes.down.push_slice(&self.read_buffer);
                self.read_buffer.clear();
            }
        }
        Ok(())
    }

    /// Everything accepted so far is with the socket.
    fn is_flushed(&self) -> bool {
        self.writing.is_empty() && self.pipes.up.is_empty() && !self.needs_flush
    }

    fn has_arrived(&self) -> bool {
        self.refusal.is_none() && self.is_flushed() && self.io.has_arrived()
    }

    fn moves(&self) -> u64 {
        self.written + self.pipes.up.version() + self.io.moves()
    }
}

/// Wakes the reader and the writer: they may be different tasks, and progress of one can be
/// what the other waits for.
#[derive(Debug, Default)]
struct BothWakers {
    reader: Mutex<Option<Waker>>,
    writer: Mutex<Option<Waker>>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl BothWakers {
    fn store(slot: &Mutex<Option<Waker>>, waker: &Waker) {
        let mut slot = locked(slot);
        if !slot.as_ref().is_some_and(|old| old.will_wake(waker)) {
            *slot = Some(waker.clone());
        }
    }
}

impl Wake for BothWakers {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        for slot in [&self.reader, &self.writer] {
            let waker = locked(slot).take();
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }
}

/// A timer that follows a machine's `wake_at`.
#[derive(Debug, Default)]
struct Timer {
    sleep: Option<Pin<Box<Sleep>>>,
    at: Option<Instant>,
}

impl Timer {
    /// `true`: the time has come, call the machine again.
    fn poll(&mut self, at: Option<Instant>, cx: &mut Context<'_>) -> bool {
        let Some(at) = at else {
            self.at = None;
            return false;
        };
        let sleep = self
            .sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at.into())));
        if self.at != Some(at) {
            sleep.as_mut().reset(at.into());
            self.at = Some(at);
        }
        if sleep.as_mut().poll(cx).is_ready() {
            // A finished sleep must be reset before it is polled again.
            self.at = None;
            self.sleep = None;
            return true;
        }
        false
    }
}

/// A connection of its own: a layer between the caller and a stream.
pub struct LayerStream<S> {
    layer: Box<dyn Layer>,
    app: Duplex,
    wire: Wire<S>,
    timer: Timer,
    wakers: Arc<BothWakers>,
    failed: Option<DialError>,
    /// The server takes no more, and until then its answer or its end may still show.
    refused_until: Option<Instant>,
    /// The application has written something.
    has_written: bool,
    /// It says that this may be sent twice.
    has_replayable_start: bool,
    /// Hears of the first byte from the target, once.
    waiting: Option<Opening>,
    /// Makes the end where the server would not.
    parting: Option<Parting>,
}

impl<S> std::fmt::Debug for LayerStream<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LayerStream")
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl<S: Below> LayerStream<S> {
    #[must_use]
    pub fn new(layer: Box<dyn Layer>, io: S) -> Self {
        Self {
            layer,
            app: Duplex::default(),
            wire: Wire::new(io),
            timer: Timer::default(),
            wakers: Arc::default(),
            failed: None,
            refused_until: None,
            has_written: false,
            has_replayable_start: false,
            waiting: None,
            parting: None,
        }
    }

    /// See [`Layer::max_piece`].
    fn piece(&self) -> usize {
        self.layer.max_piece(self.wire.io.max_piece())
    }

    /// The stream does not wait for the server's end for ever after the application's.
    #[must_use]
    pub(super) fn parting(mut self, parting: Parting) -> Self {
        self.parting = Some(parting);
        self
    }

    /// Reports the first byte from the target to the opening.
    #[must_use]
    pub fn reporting(mut self, opening: &Opening) -> Self {
        self.waiting = Some(opening.clone());
        self.has_replayable_start = opening.has_replayable_start();
        self
    }

    /// Runs until nothing moves.
    fn drive(&mut self) {
        let waker = Waker::from(self.wakers.clone());
        let cx = &mut Context::from_waker(&waker);
        while self.failed.is_none() {
            let before = self.app.version() + self.wire.pipes.version();
            let mut random = SystemRandom;
            let env = &mut env_now(&mut random);
            let now = env.now;
            let unread = self.app.down.len();
            let result = if self.parting.as_ref().is_some_and(Parting::is_over) {
                while self.wire.pipes.down.pop().is_some() {}
                self.wire.pump(cx)
            } else {
                let result = self.layer.advance(env, &mut self.app, &mut self.wire.pipes);
                if self.app.down.len() > unread
                    && let Some(parting) = &mut self.parting
                {
                    parting.hear();
                }
                // With a full pipe before it the layer takes nothing: what is read now would only
                // lie in memory. The application's next read comes back here.
                let is_wanted = self.app.down.is_ended() || self.app.down.room() > 0;
                result
                    .and_then(|()| self.wire.pump_past_refusal(cx, is_wanted))
                    .and_then(|()| self.part(now, unread))
            };
            if let Err(error) = result {
                self.failed = Some(error);
                // The other half may wait in a task of its own.
                self.wakers.wake_by_ref();
                return;
            }
            if !self.app.down.is_empty()
                && let Some(opening) = self.waiting.take()
            {
                opening.report(Progress::Answered);
            }
            let moved = self.app.version() + self.wire.pipes.version() != before;
            let mut wake_at = match &self.parting {
                Some(parting) if parting.is_over() => None,
                Some(parting) => self
                    .layer
                    .wake_at()
                    .into_iter()
                    .chain(parting.wake_at())
                    .min(),
                None => self.layer.wake_at(),
            };
            if moved {
                self.refused_until = None;
                continue;
            }
            if let Some(error) = &self.wire.broken {
                // The layer has taken all it could, unless the application has yet to make room.
                if self.app.down.is_ended() || self.app.down.room() > 0 {
                    self.failed = Some(error.clone());
                    self.wakers.wake_by_ref();
                }
                return;
            }
            if let Some(refusal) = &self.wire.refusal {
                // That there is nothing to read now does not mean that nothing came before the
                // refusal: the runtime may not have heard of it yet. Its end will show. And the
                // application may have yet to make room.
                let has_ended = self.app.down.is_ended();
                if has_ended || self.app.down.room() > 0 {
                    let until = *self.refused_until.get_or_insert(now + REFUSAL_LIMIT);
                    if has_ended || now >= until {
                        self.failed = Some(refusal.clone());
                        self.wakers.wake_by_ref();
                        return;
                    }
                    wake_at = Some(wake_at.map_or(until, |at| at.min(until)));
                }
            }
            if !self.timer.poll(wake_at, cx) {
                return;
            }
        }
    }

    /// `unread`: how much the application had to read before the layer's turn.
    fn part(&mut self, now: Instant, unread: usize) -> Result<(), DialError> {
        let Some(parting) = &mut self.parting else {
            return Ok(());
        };
        let is_answer = self.app.down.len() > unread;
        let ours = Ours {
            has_arrived: self.wire.has_arrived(),
            moves: self.app.up.version() + self.wire.moves(),
        };
        parting.advance(now, &mut self.app, is_answer, ours)?;
        if parting.is_over() {
            self.wire.pipes.up.finish();
        }
        Ok(())
    }

    fn is_withheld(&self) -> bool {
        self.parting.as_ref().is_some_and(Parting::is_withheld)
    }

    /// How much of a write of `size` bytes is taken now.
    fn accepts(&self, size: usize) -> usize {
        let held = self.app.up.len() + self.wire.pipes.up.len() + self.wire.writing.len();
        let room = self.app.up.room().min(MOST_HELD.saturating_sub(held));
        accepted(room, held, size, self.piece())
    }

    fn failure(&self) -> Option<io::Error> {
        self.failed.clone().map(DialError::into_io)
    }

    /// What the writer hears; the reader first gets what came before.
    fn refusal(&self) -> Option<io::Error> {
        let wire = &self.wire;
        let refusal = [&self.failed, &wire.refusal, &wire.broken];
        let refusal = refusal.into_iter().flatten().next();
        refusal.cloned().map(DialError::into_io)
    }

    /// Waits until the layer's own handshake is over.
    pub async fn opened(&mut self) -> Result<(), DialError> {
        std::future::poll_fn(|cx| {
            BothWakers::store(&self.wakers.reader, cx.waker());
            self.drive();
            match &self.failed {
                Some(error) => Poll::Ready(Err(error.clone())),
                None if self.layer.is_open() => Poll::Ready(Ok(())),
                None => Poll::Pending,
            }
        })
        .await
    }
}

impl<S: Below> AsyncRead for LayerStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        BothWakers::store(&this.wakers.reader, cx.waker());
        if this.app.down.is_empty() {
            this.drive();
        }
        let before = buf.filled().len();
        // As much as fits: every call costs the caller a write of its own.
        while let Some(chunk) = this.app.down.pop_up_to(buf.remaining()) {
            buf.put_slice(&chunk);
        }
        if buf.filled().len() > before {
            return Poll::Ready(Ok(()));
        }
        if this.app.down.is_finished() && !(this.is_withheld() && this.app.up.is_ended()) {
            return Poll::Ready(Ok(()));
        }
        this.failure()
            .map_or(Poll::Pending, |error| Poll::Ready(Err(error)))
    }
}

impl<S: Below> AsyncWrite for LayerStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        BothWakers::store(&this.wakers.writer, cx.waker());
        if this.app.up.is_ended() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if this.accepts(data.len()) == 0 {
            this.drive();
        }
        if let Some(error) = this.refusal() {
            return Poll::Ready(Err(error));
        }
        let count = this.accepts(data.len());
        if count == 0 && !data.is_empty() {
            return Poll::Pending;
        }
        if count > 0 {
            let is_first = !std::mem::replace(&mut this.has_written, true);
            let may_repeat = || this.has_replayable_start || is_harmless(data);
            let is_replayable = is_first && count == data.len() && may_repeat();
            this.wire.io.set_replayable(is_replayable);
        }
        this.app.up.push_slice(&data[..count]);
        this.drive();
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        BothWakers::store(&this.wakers.writer, cx.waker());
        this.drive();
        if let Some(error) = this.refusal() {
            return Poll::Ready(Err(error));
        }
        if this.app.up.is_empty() && this.wire.is_flushed() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.app.up.finish();
        BothWakers::store(&this.wakers.writer, cx.waker());
        this.drive();
        if let Some(error) = this.refusal() {
            return Poll::Ready(Err(error));
        }
        // The server has ended without a word: an error follows when all of ours has left.
        let is_doubtful = this.is_withheld() && this.app.down.is_ended();
        if this.app.up.is_finished() && this.wire.is_flushed() && !is_doubtful {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

/// A UDP session inside a stream.
struct PacketStream<S> {
    layer: Box<dyn PacketLayer>,
    app: PacketDuplex,
    wire: Wire<S>,
    timer: Timer,
    wakers: Arc<BothWakers>,
    failed: Option<DialError>,
    /// Hears of the first byte from the target, once.
    waiting: Option<Opening>,
}

impl<S: Below> PacketStream<S> {
    fn drive(&mut self) {
        let waker = Waker::from(self.wakers.clone());
        let cx = &mut Context::from_waker(&waker);
        while self.failed.is_none() {
            let before = self.app.version() + self.wire.pipes.version();
            let mut random = SystemRandom;
            let env = &mut env_now(&mut random);
            let result = self
                .layer
                .advance(env, &mut self.app, &mut self.wire.pipes)
                .and_then(|()| self.wire.pump_packets(cx));
            if let Err(error) = result {
                self.failed = Some(error);
                self.wakers.wake_by_ref();
                return;
            }
            if !self.app.down.is_empty()
                && let Some(opening) = self.waiting.take()
            {
                opening.report(Progress::Answered);
            }
            let moved = self.app.version() + self.wire.pipes.version() != before;
            if !moved && let Some(error) = &self.wire.broken {
                if self.app.down.room() > 0 {
                    self.failed = Some(error.clone());
                    self.wakers.wake_by_ref();
                }
                return;
            }
            if !moved && !self.timer.poll(self.layer.wake_at(), cx) {
                return;
            }
        }
    }
}

/// Runs a packet layer over a stream.
pub fn packet_session<S: Below + 'static>(
    layer: Box<dyn PacketLayer>,
    io: S,
    opening: &Opening,
) -> UdpSession {
    let shared = Arc::new(Mutex::new(PacketStream {
        layer,
        app: PacketDuplex::default(),
        wire: Wire::new(io),
        timer: Timer::default(),
        wakers: Arc::default(),
        failed: None,
        waiting: Some(opening.clone()),
    }));
    UdpSession {
        sender: Box::new(PacketHalf(shared.clone())),
        receiver: Box::new(PacketHalf(shared)),
    }
}

struct PacketHalf<S>(Arc<Mutex<PacketStream<S>>>);

impl<S: Below + 'static> UdpSender for PacketHalf<S> {
    fn send_to<'a>(
        &'a mut self,
        payload: Bytes,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<(), DialError>> {
        let size = payload.len();
        let mut packet = Some(Packet {
            payload,
            peer: target.clone(),
        });
        Box::pin(std::future::poll_fn(move |cx| {
            let stream = &mut *locked(&self.0);
            BothWakers::store(&stream.wakers.writer, cx.waker());
            stream.drive();
            // The reader may have a queue to go through before it hears of the same.
            if let Some(error) = stream.failed.as_ref().or(stream.wire.broken.as_ref()) {
                return Poll::Ready(Err(error.clone()));
            }
            if size > stream.layer.max_payload() {
                return Poll::Ready(Err(DialError::new(
                    Stage::Proxy,
                    Reason::DatagramTooLarge,
                    format!("{size} bytes"),
                )));
            }
            if stream.app.up.room() == 0 {
                return Poll::Pending;
            }
            if let Some(packet) = packet.take() {
                stream.app.up.push(packet);
                stream.drive();
            }
            Poll::Ready(Ok(()))
        }))
    }
}

impl<S: Below + 'static> UdpReceiver for PacketHalf<S> {
    fn recv_from(&mut self) -> BoxFuture<'_, Result<Option<(Bytes, Target)>, DialError>> {
        Box::pin(std::future::poll_fn(move |cx| {
            let stream = &mut *locked(&self.0);
            BothWakers::store(&stream.wakers.reader, cx.waker());
            if stream.app.down.is_empty() {
                stream.drive();
            }
            if let Some(packet) = stream.app.down.pop() {
                return Poll::Ready(Ok(Some((packet.payload, packet.peer))));
            }
            if stream.app.down.is_finished() {
                return Poll::Ready(Ok(None));
            }
            match &stream.failed {
                Some(error) => Poll::Ready(Err(error.clone())),
                None => Poll::Pending,
            }
        }))
    }
}

/// Runs a datagram codec over a connected socket.
pub fn datagram_session(
    codec: Box<dyn DatagramCodec>,
    socket: UdpSocket,
    opening: &Opening,
) -> UdpSession {
    let shared = Arc::new(NativeUdp {
        codec: Mutex::new(codec),
        waiting: Mutex::new(Some(opening.clone())),
        socket,
    });
    UdpSession {
        sender: Box::new(NativeHalf(shared.clone())),
        receiver: Box::new(NativeHalf(shared)),
    }
}

struct NativeUdp {
    codec: Mutex<Box<dyn DatagramCodec>>,
    waiting: Mutex<Option<Opening>>,
    socket: UdpSocket,
}

struct NativeHalf(Arc<NativeUdp>);

impl UdpSender for NativeHalf {
    fn send_to<'a>(
        &'a mut self,
        payload: Bytes,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<(), DialError>> {
        Box::pin(async move {
            let datagram =
                locked(&self.0.codec).seal(&mut env_now(&mut SystemRandom), &payload, target)?;
            self.0
                .socket
                .send(&datagram)
                .await
                .map(drop)
                .map_err(|error| DialError::from_io(Stage::Proxy, &error))
        })
    }
}

impl UdpReceiver for NativeHalf {
    fn recv_from(&mut self) -> BoxFuture<'_, Result<Option<(Bytes, Target)>, DialError>> {
        Box::pin(async move {
            let mut buffer = vec![0; 64 * 1024];
            loop {
                let count = self
                    .0
                    .socket
                    .recv(&mut buffer)
                    .await
                    .map_err(|error| DialError::from_io(Stage::Proxy, &error))?;
                let opened =
                    locked(&self.0.codec).open(&mut env_now(&mut SystemRandom), &buffer[..count]);
                if let Ok(packet) = opened {
                    if let Some(opening) = locked(&self.0.waiting).take() {
                        opening.report(Progress::Answered);
                    }
                    return Ok(Some((packet.payload, packet.peer)));
                }
            }
        })
    }
}

/// A multiplexer with its task. The task ends when the last stream and handle are gone.
pub struct Shared {
    state: Arc<Mutex<MuxState>>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Shared").finish_non_exhaustive()
    }
}

struct MuxState {
    machine: Box<dyn Multiplexer>,
    streams: Streams,
    links: Links,
    /// Callers waiting for a stream.
    waiting: BTreeMap<StreamId, Waiting>,
    /// The task; `None` while it does not run.
    task: Option<Waker>,
    is_running: bool,
    handles: usize,
}

/// A stream's caller and what it was last woken for.
struct Waiting {
    wakers: Arc<BothWakers>,
    seen: Option<(u64, Discriminant<StreamState>)>,
    /// New connections are at the expense of one of these.
    opening: Opening,
}

impl MuxState {
    /// Wakes the callers whose streams changed.
    fn wake_callers(&mut self) {
        for id in self.streams.take_changed() {
            let Some(waiting) = self.waiting.get_mut(&id) else {
                continue;
            };
            let now = self
                .streams
                .get(id)
                .map(|entry| (entry.pipes.version(), discriminant(&entry.state)));
            if now != waiting.seen {
                waiting.seen = now;
                waiting.wakers.wake_by_ref();
            }
        }
    }

    fn wake_task(&mut self) {
        if let Some(waker) = self.task.take() {
            waker.wake();
        }
    }
}

impl Shared {
    #[must_use]
    pub fn new(machine: Box<dyn Multiplexer>) -> Self {
        Self {
            state: Arc::new(Mutex::new(MuxState {
                machine,
                streams: Streams::default(),
                links: Links::default(),
                waiting: BTreeMap::new(),
                task: None,
                is_running: false,
                handles: 1,
            })),
        }
    }

    /// Opens a stream and waits until the server accepted it.
    pub async fn open(
        &self,
        connector: &Arc<Connector>,
        alpn: Alpn,
        opening: &Opening,
    ) -> Result<SharedStream, DialError> {
        let stream = {
            let mut state = locked(&self.state);
            let id = state.streams.add();
            let wakers = Arc::<BothWakers>::default();
            state.waiting.insert(
                id,
                Waiting {
                    wakers: wakers.clone(),
                    seen: None,
                    opening: opening.clone(),
                },
            );
            if !state.is_running {
                state.is_running = true;
                tokio::spawn(MuxTask {
                    state: self.state.clone(),
                    connector: connector.clone(),
                    alpn,
                    links: BTreeMap::new(),
                    woken: Arc::new(Woken {
                        links: Mutex::default(),
                        task: Mutex::new(Waker::noop().clone()),
                    }),
                    timer: Timer::default(),
                });
            }
            state.wake_task();
            SharedStream {
                state: self.state.clone(),
                id,
                wakers,
                max_piece: state.machine.max_piece(),
            }
        };
        let opened = std::future::poll_fn(|cx| {
            BothWakers::store(&stream.wakers.reader, cx.waker());
            match locked(&stream.state)
                .streams
                .get_mut(stream.id)
                .map(|entry| &entry.state)
            {
                Some(StreamState::Opening) => Poll::Pending,
                Some(StreamState::Open) => Poll::Ready(Ok(())),
                Some(StreamState::Failed(error)) => Poll::Ready(Err(error.clone())),
                None => Poll::Ready(Err(stream_gone())),
            }
        });
        opened.await?;
        Ok(stream)
    }

    /// Tells the machine that the device moved to another network.
    pub fn network_changed(&self) {
        let mut state = locked(&self.state);
        state.machine.network_changed(Instant::now());
        state.wake_task();
    }

    /// Tells the machine that the process was suspended.
    pub fn revive(&self) {
        let mut state = locked(&self.state);
        state.machine.revive(Instant::now());
        state.wake_task();
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let mut state = locked(&self.state);
        state.handles -= 1;
        state.wake_task();
    }
}

fn stream_gone() -> DialError {
    DialError::new(Stage::Transport, Reason::Closed, "the stream is gone")
}

/// One stream of a multiplexer.
pub struct SharedStream {
    state: Arc<Mutex<MuxState>>,
    id: StreamId,
    wakers: Arc<BothWakers>,
    max_piece: usize,
}

impl Below for SharedStream {
    fn has_arrived(&self) -> bool {
        let state = &mut *locked(&self.state);
        state
            .streams
            .get_mut(self.id)
            .is_none_or(|entry| entry.pipes.up.is_empty() && !entry.is_sending)
    }

    fn set_replayable(&mut self, is_replayable: bool) {
        if !is_replayable && let Some(entry) = locked(&self.state).streams.get_mut(self.id) {
            entry.replay = None;
        }
    }

    fn moves(&self) -> u64 {
        let state = &mut *locked(&self.state);
        let entry = state.streams.get_mut(self.id);
        entry.map_or(0, |entry| entry.pipes.up.version() + entry.moves)
    }

    fn max_piece(&self) -> usize {
        self.max_piece
    }
}

impl Drop for SharedStream {
    fn drop(&mut self) {
        let mut state = locked(&self.state);
        state.waiting.remove(&self.id);
        if let Some(entry) = state.streams.get_mut(self.id) {
            entry.abandoned = true;
        }
        state.wake_task();
    }
}

impl AsyncRead for SharedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        BothWakers::store(&self.wakers.reader, cx.waker());
        let state = &mut *locked(&self.state);
        let Some(entry) = state.streams.get_mut(self.id) else {
            return Poll::Ready(Err(stream_gone().into_io()));
        };
        if let Some(chunk) = entry.pipes.down.pop_up_to(buf.remaining()) {
            buf.put_slice(&chunk);
            state.wake_task();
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

impl SharedStream {
    /// Keeps what is sent, to send it again if the connection falls silent, until
    /// [`Below::set_replayable`] forbids it.
    #[must_use]
    pub fn replayable(self) -> Self {
        if let Some(entry) = locked(&self.state).streams.get_mut(self.id) {
            entry.replay = Some(BytesMut::new());
        }
        self
    }

    /// Runs `with` on the stream's upward pipe unless the stream failed.
    fn poll_up<T>(
        &self,
        cx: &mut Context<'_>,
        with: impl FnOnce(&mut StreamEntry) -> Poll<T>,
    ) -> Poll<io::Result<T>> {
        BothWakers::store(&self.wakers.writer, cx.waker());
        let state = &mut *locked(&self.state);
        let Some(entry) = state.streams.get_mut(self.id) else {
            return Poll::Ready(Err(stream_gone().into_io()));
        };
        if let StreamState::Failed(error) = &entry.state {
            return Poll::Ready(Err(error.clone().into_io()));
        }
        let before = entry.pipes.up.version();
        let result = with(entry);
        // Only for a reason: the task wakes the callers in turn.
        if entry.pipes.up.version() != before {
            state.wake_task();
        }
        result.map(Ok)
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
            let count = accepted(up.room(), up.len(), data.len(), self.max_piece);
            if count == 0 && !data.is_empty() {
                return Poll::Pending;
            }
            up.push_slice(&data[..count]);
            if let Some(replay) = &mut entry.replay {
                replay.extend_from_slice(&data[..count]);
                if replay.len() > MAX_START {
                    entry.replay = None;
                }
            }
            Poll::Ready(count)
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The multiplexer sends as soon as flow control lets it.
        self.poll_up(cx, |_| Poll::Ready(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_up(cx, |entry| {
            entry.pipes.up.finish();
            Poll::Ready(())
        })
    }
}

/// A connection of the multiplexer on the driver's side. Only those get a turn that have a reason:
/// most are silent, and asking a socket costs.
struct LinkIo {
    progress: LinkProgress,
    waker: Arc<LinkWaker>,
}

/// The pipes live in [`Links`], where the machine sees them, and visit [`Wire`] for the pump.
enum LinkProgress {
    Connecting {
        /// Whose opening pays for it.
        payer: Option<StreamId>,
        step: BoxFuture<'static, Result<super::Connection, DialError>>,
    },
    Open(Box<Wire<SecureStream>>),
    Dead,
}

/// Which connections the task is woken for.
struct Woken {
    links: Mutex<BTreeSet<LinkId>>,
    task: Mutex<Waker>,
}

struct LinkWaker {
    id: LinkId,
    woken: Arc<Woken>,
}

impl Wake for LinkWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        locked(&self.woken.links).insert(self.id);
        locked(&self.woken.task).wake_by_ref();
    }
}

impl LinkIo {
    /// One turn; `true`: something changed.
    fn pump(&mut self, entry: &mut LinkEntry) -> bool {
        let waker = Waker::from(self.waker.clone());
        let cx = &mut Context::from_waker(&waker);
        let mut changed = false;
        if let LinkProgress::Connecting { step, .. } = &mut self.progress
            && let Poll::Ready(result) = step.as_mut().poll(cx)
        {
            changed = true;
            match result {
                Ok(connection) => {
                    entry.state = LinkState::Open {
                        alpn: connection.alpn,
                    };
                    let mut wire = Wire::new(connection.stream);
                    wire.stage = Stage::Transport;
                    self.progress = LinkProgress::Open(Box::new(wire));
                }
                Err(error) => {
                    entry.state = LinkState::Failed(error);
                    self.progress = LinkProgress::Dead;
                }
            }
        }
        if let LinkProgress::Open(wire) = &mut self.progress {
            let before = entry.pipes.version();
            std::mem::swap(&mut wire.pipes, &mut entry.pipes);
            let result = wire.pump(cx);
            std::mem::swap(&mut wire.pipes, &mut entry.pipes);
            changed |= entry.pipes.version() != before;
            if let Err(error) = result {
                changed = true;
                entry.state = LinkState::Failed(error);
                self.progress = LinkProgress::Dead;
            }
        }
        changed
    }
}

struct MuxTask {
    state: Arc<Mutex<MuxState>>,
    connector: Arc<Connector>,
    alpn: Alpn,
    links: BTreeMap<LinkId, LinkIo>,
    woken: Arc<Woken>,
    timer: Timer,
}

impl MuxTask {
    /// Whose opening pays for one more connection: a stream that still waits for the server
    /// before one that is open, then the one that pays for the fewest, then the one with the
    /// most time. An opening is charged only when the connection begins, so what it already pays
    /// for is set aside.
    fn payer(&self, streams: &Streams, waiting: &BTreeMap<StreamId, Waiting>) -> Option<StreamId> {
        let now = Instant::now();
        waiting
            .iter()
            .filter_map(|(&id, Waiting { opening, .. })| {
                let pays = |io: &&LinkIo| matches!(&io.progress, LinkProgress::Connecting { payer, .. } if *payer == Some(id));
                let paid = self.links.values().filter(pays).count();
                if opening.left() as usize <= paid || opening.deadline <= now {
                    return None;
                }
                let is_opening = streams
                    .get(id)
                    .is_some_and(|entry| entry.state == StreamState::Opening);
                Some(((is_opening, Reverse(paid), opening.deadline), id))
            })
            .max()
            .map(|(_, id)| id)
    }

    fn connect(
        &self,
        streams: &Streams,
        waiting: &BTreeMap<StreamId, Waiting>,
        is_renewal: bool,
    ) -> LinkProgress {
        let (payer, opening) = if is_renewal {
            let deadline = Instant::now() + Links::RENEWAL_LIMIT;
            (None, Some(Opening::silent(deadline, 1)))
        } else {
            let payer = self.payer(streams, waiting);
            let opening = payer.and_then(|id| Some(waiting.get(&id)?.opening.clone()));
            (payer, opening)
        };
        let (connector, alpn) = (self.connector.clone(), self.alpn);
        let step = Box::pin(async move {
            match &opening {
                Some(opening) => connector.connect(alpn, opening).await,
                None => Err(DialError::new(
                    Stage::Connect,
                    Reason::BudgetSpent,
                    "no stream has a handshake left for a new connection",
                )),
            }
        });
        LinkProgress::Connecting { payer, step }
    }

    /// One round over the connections the machine or the network did something to; `true`: something
    /// changed.
    fn pump_links(
        &mut self,
        links: &mut Links,
        streams: &Streams,
        waiting: &BTreeMap<StreamId, Waiting>,
    ) -> bool {
        // Forgotten before the sockets are asked: whatever comes from now on is for the next round.
        let mut ready = std::mem::take(&mut *locked(&self.woken.links));
        ready.append(&mut links.take_changed());
        let mut changed = false;
        for id in ready {
            let turn = links.drive(id, |entry| {
                let io = self.links.remove(&id).unwrap_or_else(|| LinkIo {
                    progress: self.connect(streams, waiting, entry.is_renewal),
                    waker: Arc::new(LinkWaker {
                        id,
                        woken: self.woken.clone(),
                    }),
                });
                self.links.entry(id).or_insert(io).pump(entry)
            });
            match turn {
                Some(turn) => changed |= turn,
                None => drop(self.links.remove(&id)),
            }
        }
        changed
    }
}

impl Future for MuxTask {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let shared = this.state.clone();
        let mut guard = locked(&shared);
        let state = &mut *guard;
        state.task = Some(cx.waker().clone());
        locked(&this.woken.task).clone_from(cx.waker());
        loop {
            let mut random = SystemRandom;
            let env = &mut env_now(&mut random);
            state
                .machine
                .advance(env, &mut state.streams, &mut state.links);
            if !this.pump_links(&mut state.links, &state.streams, &state.waiting)
                && !this.timer.poll(state.machine.wake_at(), cx)
            {
                break;
            }
        }
        state.wake_callers();
        if state.handles == 0 && state.streams.is_empty() {
            state.is_running = false;
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

/// Waits for `future` at most `limit`.
pub(crate) async fn within<T>(
    limit: Duration,
    stage: Stage,
    what: &str,
    future: impl Future<Output = Result<T, DialError>>,
) -> Result<T, DialError> {
    tokio::time::timeout(limit, future)
        .await
        .unwrap_or_else(|_| {
            Err(DialError::new(
                stage,
                Reason::Timeout,
                format!("{what}: nothing in {} ms", limit.as_millis()),
            ))
        })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zray_machine::Transparent;
    use zray_outbound::SystemDialer;

    use super::super::harmless::tests::{hello, record};
    use super::*;
    use crate::client::Platform;
    use crate::client::settings::Security;

    /// Says `answer` and ends, and then takes no more, or takes nothing from the start.
    struct Refusing {
        answer: &'static [u8],
        is_over: bool,
        /// The runtime learns of the answer only after the refusal.
        is_late: bool,
    }

    impl AsyncRead for Refusing {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if std::mem::take(&mut self.is_late) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            buf.put_slice(std::mem::take(&mut self.answer));
            self.is_over |= buf.filled().is_empty();
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Refusing {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _data: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.is_over {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            } else {
                Poll::Pending
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Refusing {}

    /// The refusal of the rest comes right after the end, or before anything was read: an
    /// application that has sent all must not see an ordinary end unless the target has said
    /// something, and then it gets all of it.
    #[tokio::test]
    async fn a_refusal_right_after_the_end_does_not_hide_an_empty_answer() {
        let answers = [(&b""[..], false), (b"1", true)];
        let cases = answers.iter().flat_map(|case| {
            [
                (case, false, false),
                (case, true, false),
                (case, true, true),
            ]
        });
        for (&(answer, is_ordinary), is_over, is_late) in cases {
            let refusing = Refusing {
                answer,
                is_over,
                is_late,
            };
            let mut stream = LayerStream::new(Box::new(zray_machine::Transparent), refusing)
                .parting(Parting::new(true, false));
            let _ = stream.write(b"upload").await;
            assert!(stream.shutdown().await.is_err());
            let mut got = Vec::new();
            let end = stream.read_to_end(&mut got).await;
            assert_eq!((&got[..], end.is_ok()), (answer, is_ordinary), "{end:?}");
        }
    }

    /// Refuses every write, and says its parts one by one, 100 ms apart. An empty part is the end.
    struct Late {
        parts: VecDeque<&'static [u8]>,
        pause: Pin<Box<tokio::time::Sleep>>,
    }

    impl Late {
        const PAUSE: Duration = Duration::from_millis(100);

        fn new(parts: &[&'static [u8]]) -> Self {
            Self {
                parts: parts.iter().copied().collect(),
                pause: Box::pin(tokio::time::sleep(Self::PAUSE)),
            }
        }
    }

    impl AsyncRead for Late {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.parts.is_empty() {
                return Poll::Pending;
            }
            if self.pause.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.pause = Box::pin(tokio::time::sleep(Self::PAUSE));
            buf.put_slice(self.parts.pop_front().unwrap());
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Late {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Late {}

    /// First the refusal, then the answer, then the end: the answer is whole and its end an
    /// ordinary one. Without an end the refusal is told, soon, and after the answer.
    #[tokio::test]
    async fn an_answer_that_shows_after_the_refusal_is_read_to_its_end() {
        type Case = (&'static [&'static [u8]], &'static [u8], bool);
        let cases: [Case; 3] = [
            (&[b"that ", b"will do", b""], b"that will do", true),
            (&[b"that ", b"will do"], b"that will do", false),
            (&[], b"", false),
        ];
        for (parts, answer, is_ordinary) in cases {
            let mut stream =
                LayerStream::new(Box::new(zray_machine::Transparent), Late::new(parts))
                    .parting(Parting::new(true, false));
            let _ = stream.write(b"upload").await;
            let mut got = Vec::new();
            let end = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut got));
            let end = end.await.expect("an end, or the refusal");
            assert_eq!((&got[..], end.is_ok()), (answer, is_ordinary), "{end:?}");
        }
    }

    /// Says all it has as fast as it is asked, then breaks. Takes no writes.
    struct Torn(BytesMut);

    impl AsyncRead for Torn {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.0.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            let count = buf.remaining().min(self.0.len());
            buf.put_slice(&self.0.split_to(count));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Torn {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl Below for Torn {}

    /// The answer and the reset may come together, and the answer may be more than the pipes
    /// hold: all of it is read, and only then the error.
    #[tokio::test]
    async fn what_came_before_a_reset_is_read_first() {
        for size in [0, 1, 12, READ_SIZE, 1_000_000] {
            let answer: Vec<u8> = (0..=250).cycle().take(size).collect();
            let torn = Torn(BytesMut::from(&answer[..]));
            let mut stream =
                LayerStream::new(Box::new(Transparent), torn).parting(Parting::new(true, false));
            let mut got = Vec::new();
            let end = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut got));
            let end = end.await.expect("an end");
            assert_eq!(got.len(), size);
            assert!(got == answer, "{size}: other bytes");
            assert_eq!(end.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        }
    }

    /// Four bytes are a packet.
    struct Fours;

    impl PacketLayer for Fours {
        fn advance(
            &mut self,
            _env: &mut Env<'_>,
            app: &mut PacketDuplex,
            wire: &mut Duplex,
        ) -> Result<(), DialError> {
            while app.down.room() > 0
                && let Some(payload) = wire.down.take(4)
            {
                app.down.push(Packet {
                    payload: payload.freeze(),
                    peer: Target::from(std::net::SocketAddr::from(([127, 0, 0, 1], 9))),
                });
            }
            Ok(())
        }
    }

    /// The same for packets, more of them than the queue holds. Half a packet is not waited for.
    /// `is_told`: one who sends hears of the reset at once, with the queue still full.
    #[tokio::test]
    async fn packets_before_a_reset_are_read_first() {
        for (size, whole, is_told) in [
            (0, 0, false),
            (4, 1, false),
            (6, 1, false),
            (4_000, 1_000, true),
            (400_000, 100_000, false),
        ] {
            let torn = Torn(BytesMut::from(&vec![7; size][..]));
            let opening = Opening::silent(Instant::now() + Duration::from_secs(5), 1);
            let mut session = packet_session(Box::new(Fours), torn, &opening);
            if is_told {
                let target = Target::from(std::net::SocketAddr::from(([127, 0, 0, 1], 9)));
                let sent = session.sender.send_to(Bytes::from_static(b"late"), &target);
                assert_eq!(sent.await.unwrap_err().reason, Reason::Closed);
            }
            let mut got = 0;
            let end = loop {
                let next = session.receiver.recv_from();
                match tokio::time::timeout(Duration::from_secs(5), next).await {
                    Ok(Ok(Some(_))) => got += 1,
                    end => break end.expect("an end"),
                }
            };
            assert_eq!(got, whole);
            assert_eq!(end.unwrap_err().reason, Reason::Closed);
        }
    }

    /// Brings so much at a time, or as much as is asked for.
    struct Brings(VecDeque<usize>);

    impl AsyncRead for Brings {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let Some(size) = self.0.pop_front() else {
                return Poll::Pending;
            };
            let size = size.min(buf.remaining());
            buf.put_slice(&vec![7; size]);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Brings {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Brings {}

    /// A small read leaves a large buffer. Without room for as much the next ones must not fill it.
    #[test]
    fn a_large_buffer_does_not_overfill_a_pipe() {
        let steps = [20_000, usize::MAX, usize::MAX, usize::MAX, usize::MAX];
        let mut wire = Wire::new(Brings(steps.into()));
        wire.read_size = READ_SIZE;
        let mut cx = Context::from_waker(Waker::noop());
        wire.read(&mut cx).unwrap();
        // The last of them starts with room for 12,768 bytes.
        assert_eq!(wire.pipes.down.len(), 20_000 + 3 * SMALL_READ_SIZE);
    }

    /// Bursts both ways with silence between them: every byte comes, and a connection that has been
    /// silent for a while holds neither a buffer, however large they were, nor a timer.
    #[tokio::test(start_paused = true)]
    async fn buffers_are_given_back_in_every_silence() {
        const BURST: usize = 1_000_000;
        let (near, mut far) = tokio::io::duplex(256 * 1024);
        let mut stream = LayerStream::new(Box::new(Transparent), near);
        stream.wire.read_size = READ_SIZE;
        for round in 0..5 {
            let sent: Vec<u8> = (0..BURST).map(|place| (place / 7 + round) as u8).collect();
            let (mut down, mut up) = (vec![0; BURST], vec![0; BURST]);
            let (mut far_reader, mut far_writer) = tokio::io::split(&mut far);
            let near = async {
                let mut got = 0;
                while got < BURST {
                    got += stream.read(&mut down[got..]).await.unwrap();
                }
                stream.write_all(&sent).await.unwrap();
                stream.flush().await.unwrap();
            };
            let (_, written, read) = tokio::join!(
                near,
                far_writer.write_all(&sent),
                far_reader.read_exact(&mut up)
            );
            written.unwrap();
            read.unwrap();
            assert!(down == sent && up == sent, "round {round}");
            for (silence, waits) in [(SILENCE / 10, true), (SILENCE * 2, false)] {
                let end = tokio::time::timeout(silence, stream.read(&mut [0; 9])).await;
                assert!(end.is_err(), "round {round}: something came");
                assert_eq!(stream.wire.silence.is_some(), waits, "round {round}");
            }
            let wire = &stream.wire;
            assert_eq!(
                (wire.read_buffer.capacity(), wire.writing.capacity()),
                (0, 0),
                "round {round}"
            );
        }
    }

    /// While the application does not read, no more is read than its pipe holds. Later all of it
    /// arrives, and the end.
    #[tokio::test]
    async fn nothing_is_read_ahead_of_a_full_pipe() {
        const SIZE: usize = 1_000_000;
        let (near, mut far) = tokio::io::duplex(2 * SIZE);
        let mut stream = LayerStream::new(Box::new(Transparent), near);
        let sent: Vec<u8> = (0..SIZE).map(|place| (place / 7) as u8).collect();
        far.write_all(&sent).await.unwrap();
        far.shutdown().await.unwrap();
        let mut got = vec![0; 1];
        stream.read_exact(&mut got).await.unwrap();
        let ahead = &stream.wire.pipes.down;
        assert_eq!((stream.app.down.len(), ahead.len()), (READ_SIZE - 1, 0));
        stream.read_to_end(&mut got).await.unwrap();
        assert!(got == sent);
    }

    /// Opens a connection for every stream.
    #[derive(Default)]
    struct OneEach(BTreeMap<StreamId, LinkId>);

    impl Multiplexer for OneEach {
        /// As gRPC has it.
        fn max_piece(&self) -> usize {
            16_367
        }

        fn advance(&mut self, _env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
            for (id, entry) in streams.iter_mut() {
                let link = *self.0.entry(id).or_insert_with(|| links.open());
                match links.get_mut(link).map(|link| &link.state) {
                    Some(LinkState::Open { .. }) => entry.state = StreamState::Open,
                    Some(LinkState::Failed(error)) => {
                        entry.state = StreamState::Failed(error.clone());
                    }
                    _ => {}
                }
            }
        }
    }

    fn connector(listener: &TcpListener) -> Arc<Connector> {
        let server = listener.local_addr().unwrap().into();
        let platform = Platform::new(Arc::new(SystemDialer));
        Arc::new(Connector::new(server, &Security::None, &platform).unwrap())
    }

    /// Ends every stream it has when told about the network.
    #[derive(Default)]
    struct EndsOnSignal {
        inner: OneEach,
        signals: Vec<&'static str>,
    }

    impl Multiplexer for EndsOnSignal {
        fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
            self.inner.advance(env, streams, links);
            if self.signals == ["changed", "revived"] {
                for (_, entry) in streams.iter_mut() {
                    entry.pipes.down.finish();
                }
            }
        }

        fn network_changed(&mut self, _now: Instant) {
            self.signals.push("changed");
        }

        fn revive(&mut self, _now: Instant) {
            self.signals.push("revived");
        }
    }

    #[tokio::test]
    async fn signals_reach_the_machine_and_wake_its_task() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let shared = Shared::new(Box::new(EndsOnSignal::default()));
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
        let mut stream = shared
            .open(&connector(&listener), Alpn::Default, &opening)
            .await
            .unwrap();
        let mut byte = [0];
        let quiet = Duration::from_millis(50);
        let read = tokio::time::timeout(quiet, stream.read(&mut byte)).await;
        assert!(read.is_err(), "nothing was sent yet");
        shared.network_changed();
        shared.revive();
        // Nothing else happens on the wire: only the signals can have woken the task.
        let limit = Duration::from_secs(5);
        let read = tokio::time::timeout(limit, stream.read(&mut byte)).await;
        assert_eq!(read.expect("the task woke up").unwrap(), 0);
    }

    #[tokio::test]
    async fn every_new_connection_is_paid_by_an_opening_that_can() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let connector = connector(&listener);
        let shared = Shared::new(Box::new(OneEach::default()));
        let opening =
            |handshakes| Opening::silent(Instant::now() + Duration::from_secs(10), handshakes);
        // Both streams are there before the task connects anything.
        let (one, other, nothing) = (opening(1), opening(1), opening(0));
        let (first, second) = tokio::join!(
            shared.open(&connector, Alpn::Default, &one),
            shared.open(&connector, Alpn::Default, &other),
        );
        let _streams = (first.unwrap(), second.unwrap());
        assert_eq!((one.spent(), other.spent()), (1, 1));
        // The budgets are gone, and nobody else pays.
        let third = shared.open(&connector, Alpn::Default, &nothing).await;
        assert_eq!(third.err().unwrap().reason, Reason::BudgetSpent);
    }

    /// Its first connection is one in place of a worn-out one.
    #[derive(Default)]
    struct Renews(OneEach);

    impl Multiplexer for Renews {
        fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
            for (id, _) in streams.iter_mut() {
                self.0.0.entry(id).or_insert_with(|| links.renew());
            }
            self.0.advance(env, streams, links);
        }
    }

    #[tokio::test]
    async fn no_opening_pays_for_a_renewal() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let connector = connector(&listener);
        let shared = Shared::new(Box::new(Renews::default()));
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 0);
        let stream = shared.open(&connector, Alpn::Default, &opening).await;
        assert!(stream.is_ok());
        assert_eq!(opening.spent(), 0);
    }

    /// A transport with frames that notes how much came at once.
    struct Framed(Vec<usize>);

    impl AsyncRead for Framed {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Framed {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.push(data.len());
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Framed {
        fn max_piece(&self) -> usize {
            1_000
        }
    }

    #[tokio::test]
    async fn a_large_write_becomes_full_frames() {
        let mut stream = LayerStream::new(Box::new(Transparent), Framed(Vec::new()));
        stream.write_all(&vec![1; 128 * 1024]).await.unwrap();
        let mut expected = vec![1_000; 131];
        expected.push(72);
        assert_eq!(stream.wire.io.0, expected);
        // Short ones go as they come, nothing waits for more.
        for size in [5, 999, 1] {
            stream.write_all(&vec![1; size]).await.unwrap();
            assert_eq!(stream.wire.io.0.last(), Some(&size));
        }
    }

    /// The server takes nothing, so everything on the way fills up.
    #[tokio::test]
    async fn no_pipe_ends_in_a_piece_of_a_frame() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let shared = Shared::new(Box::new(OneEach::default()));
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
        let connector = connector(&listener);
        let stream = shared.open(&connector, Alpn::Default, &opening);
        let mut stream = LayerStream::new(Box::new(Transparent), stream.await.unwrap());
        let cx = &mut Context::from_waker(Waker::noop());
        let data = vec![1; 20_000];
        let mut count = 0;
        while let Poll::Ready(taken) = Pin::new(&mut stream).poll_write(cx, &data) {
            assert_eq!(taken.unwrap(), 16_367);
            count += 1;
        }
        assert!(count >= 4);
        let id = stream.wire.io.id;
        let mut sizes = Vec::new();
        {
            let mut state = locked(&shared.state);
            let entry = state.streams.get_mut(id).unwrap();
            while let Some(chunk) = entry.pipes.up.pop() {
                sizes.push(chunk.len());
            }
        }
        assert_eq!(sizes, [16_367; 4]);
        // There is room again.
        let next = Pin::new(&mut stream).poll_write(cx, &data);
        assert!(matches!(next, Poll::Ready(Ok(16_367))));
    }

    /// Takes a piece of every stream when told about the network.
    #[derive(Default)]
    struct TakesOnSignal {
        inner: OneEach,
        is_told: bool,
    }

    impl Multiplexer for TakesOnSignal {
        fn max_piece(&self) -> usize {
            self.inner.max_piece()
        }

        fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
            self.inner.advance(env, streams, links);
            if std::mem::take(&mut self.is_told) {
                for (_, entry) in streams.iter_mut() {
                    entry.pipes.up.pop();
                }
            }
        }

        fn network_changed(&mut self, _now: Instant) {
            self.is_told = true;
        }
    }

    /// It sleeps though there is room for a few bytes, and wakes up by itself.
    #[tokio::test]
    async fn a_writer_wakes_up_when_a_piece_was_taken() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let shared = Shared::new(Box::new(TakesOnSignal::default()));
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
        let connector = connector(&listener);
        let stream = shared.open(&connector, Alpn::Default, &opening);
        let mut stream = stream.await.unwrap();
        stream.write_all(&vec![1; 4 * 16_367]).await.unwrap();
        let mut writer = tokio::spawn(async move {
            stream.write_all(&vec![1; 16_367]).await.unwrap();
            stream
        });
        let quiet = Duration::from_millis(50);
        let written = tokio::time::timeout(quiet, &mut writer).await;
        assert!(written.is_err(), "there was no room");
        shared.network_changed();
        let written = tokio::time::timeout(Duration::from_secs(5), writer).await;
        written.expect("the writer woke up").unwrap();
    }

    /// What is kept to be sent again after an application wrote `parts`.
    async fn kept(parts: &[&[u8]], opening: Opening) -> Option<Vec<u8>> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let shared = Shared::new(Box::new(OneEach::default()));
        let connector = connector(&listener);
        let stream = shared.open(&connector, Alpn::Default, &opening).await;
        let stream = stream.unwrap().replayable();
        let mut stream = LayerStream::new(Box::new(Transparent), stream).reporting(&opening);
        for part in parts {
            stream.write_all(part).await.unwrap();
        }
        let id = stream.wire.io.id;
        let mut state = locked(&shared.state);
        let entry = state.streams.get_mut(id).unwrap();
        entry.replay.as_ref().map(|kept| kept.to_vec())
    }

    #[tokio::test]
    async fn only_a_harmless_first_write_is_kept() {
        let opening = || Opening::silent(Instant::now() + Duration::from_secs(10), 1);
        let hello = &record(&hello(&[(0, b"name")]))[..];
        assert_eq!(kept(&[hello], opening()).await.as_deref(), Some(hello));
        // One with a post-quantum key is far below a frame.
        let large = &record(&super::super::harmless::tests::hello(&[(51, &[7; 1_250])]))[..];
        assert_eq!(kept(&[large], opening()).await.as_deref(), Some(large));
        let nots: [&[&[u8]]; 6] = [
            &[&hello[..10], &hello[10..]],
            &[hello, hello],
            &[b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"],
            &[b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n"],
            &[b"POST / HTTP/1.1\r\nHost: a\r\n\r\n"],
            &[b"own data"],
        ];
        for parts in nots {
            assert_eq!(kept(parts, opening()).await, None, "{parts:?}");
        }
        // The application may say that its own data can come twice. There is a limit, and only
        // the first write counts.
        let allowed = || opening().with_replayable_start();
        let own: &[u8] = b"own data";
        assert_eq!(kept(&[own], allowed()).await.as_deref(), Some(own));
        assert_eq!(kept(&[own, own], allowed()).await, None);
        assert_eq!(kept(&[&[1; MAX_START + 1]], allowed()).await, None);
    }

    /// A connection opened beside a silent one is for the stream that waits. The others work and
    /// may need what they have left later.
    #[tokio::test]
    async fn a_stream_that_waits_pays_before_one_that_is_open() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let connector = connector(&listener);
        let shared = Shared::new(Box::new(OneEach::default()));
        let opening =
            |handshakes| Opening::silent(Instant::now() + Duration::from_secs(10), handshakes);
        let (working, waiting) = (opening(5), opening(1));
        let first = shared.open(&connector, Alpn::Default, &working).await;
        let _first = first.unwrap();
        let second = shared.open(&connector, Alpn::Default, &waiting).await;
        let _second = second.unwrap();
        assert_eq!((working.spent(), waiting.spent()), (1, 1));
    }
}
