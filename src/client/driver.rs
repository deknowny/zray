//! The tokio driver: moves bytes between sockets and machines, passes time and randomness in.
//!
//! No tasks for a connection of its own ([`LayerStream`]): it runs inside the caller's reads
//! and writes. A multiplexer is shared by many callers, so it has one task ([`Shared`]). A stream of one
//! gets a task when its caller has ended and gone before a layer could send everything.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::mem::{Discriminant, discriminant};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker, ready};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::runtime::Handle;
use tokio::time::Sleep;
use zray_machine::{
    DatagramCodec, DialError, Duplex, Env, Layer, LinkEntry, LinkId, LinkState, Links, MOST_ALONE,
    Multiplexer, Opening, Packet, PacketDuplex, PacketLayer, Progress, Random, Reason, Stage,
    StreamEntry, StreamId, StreamState, Streams, Target, Transparent, Upload,
};
use zray_outbound::{BoxFuture, Stream, UdpReceiver, UdpSender, UdpSession};

use super::ceiling::{Place, Share};
use super::harmless::{MAX_START, is_harmless};
use super::parting::{Ours, Parting};
use super::security::{Alpn, Connector, SecureStream, wrong_protocol};
use super::unread::{Account, Home, LOOK, Reader, Unread};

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
    env_at(Instant::now(), random)
}

/// The machine's times run out by `now`.
fn env_at(now: Instant, random: &mut SystemRandom) -> Env<'_> {
    Env {
        now,
        unix_time: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default(),
        random,
    }
}

/// What all queues between the application and a connection hold together, be it shared or its own.
/// Each of them alone would hold as much, and an upload that waits fills them all.
const MOST_HELD: usize = 64 * 1024;
/// The largest piece of a write to a shared one. It stays in memory until its last byte has left.
const SHARED_PIECE: usize = 32 * 1024;

/// How much of a write of `size` bytes goes into `room` now. With frames there is none unless a whole
/// piece fits, not only the last byte: the few that still fit would travel as a tiny frame.
fn accepted(room: usize, is_empty: bool, size: usize, piece: usize) -> usize {
    let count = size.min(piece);
    if piece != usize::MAX && room < count && !is_empty {
        return 0;
    }
    count.min(room)
}

/// What a machine's wire can be put on.
pub trait Below: AsyncRead + AsyncWrite + Unpin + Send + 'static {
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
    /// How much written waits here, where that counts together with what waits above. Wakes when it
    /// changes.
    fn queued(&self, _cx: &mut Context<'_>) -> Option<usize> {
        None
    }
    /// See [`Layer::max_piece`].
    fn max_piece(&self) -> usize {
        usize::MAX
    }
    /// The application's end waits no longer: from now on writes are taken whatever room there is. So the
    /// little that is left goes down with the end, and whoever leaves then does not take it along. No
    /// limit of a queue holds here, nor [`Below::max_piece`]: nobody comes back to write what a limit
    /// would leave over, and nothing follows, so it stays with what the pipes above could hold.
    fn take_all(&mut self) {}
    /// What was written before an end goes on its way also when this is dropped.
    fn outlives_us(&self) -> bool {
        false
    }
    /// The application has gone, but a layer still has to send something: the stream goes on with the one
    /// returned, and dropping this one does nothing to it. `None`: it goes with this one.
    fn detach(&mut self) -> Option<Self>
    where
        Self: Sized,
    {
        None
    }
    /// Nothing written waits here for room further down.
    fn is_drained(&self) -> bool {
        true
    }
    /// See [`Layer::is_closed`].
    fn is_closed(&self) -> bool {
        false
    }
    /// What became of the upload if the server has ended the stream. Waits while the server may
    /// still say so, see [`Upload`].
    fn poll_upload(&self, _cx: &mut Context<'_>) -> Poll<Upload> {
        Poll::Ready(Upload::Untold)
    }
    /// The most that one read brings.
    fn most_at_once(&self) -> usize {
        SMALL_READ_SIZE
    }
    /// How much of an upload may wait above this, in all queues together; else each of them counts alone.
    /// Only for a connection of its own: what waits above a shared one is not measured there.
    fn most_above(&self) -> usize {
        usize::MAX
    }
    /// Nothing has come for a while: gives back the read buffers that are empty.
    fn release(&mut self) {}
    /// The application has just taken some of the answer. The one that it has not read for the longest is
    /// the first to go, see [`Unread`].
    fn note_read(&self) {}
    /// It has taken all there was and wants more.
    fn note_wait(&self) {}
    /// The answer was given up for others because nobody read it. What came before may still be read, but
    /// there is no use in writing.
    fn is_given_up(&self) -> bool {
        false
    }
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

    fn take_all(&mut self) {
        Self::take_all(self);
    }

    fn outlives_us(&self) -> bool {
        true
    }

    fn detach(&mut self) -> Option<Self> {
        Self::detach(self)
    }

    fn is_drained(&self) -> bool {
        Self::is_drained(self)
    }

    fn poll_upload(&self, cx: &mut Context<'_>) -> Poll<Upload> {
        Self::poll_upload(self, cx)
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

    fn most_above(&self) -> usize {
        MOST_HELD
    }

    fn release(&mut self) {
        Self::release(self);
    }
}

impl Below for tokio::io::DuplexStream {}

/// For tests: a connection that takes a record at a time and has all of it at once, as TLS does. What the
/// network does not take of it waits here, and until it has, nothing more is taken.
#[cfg(test)]
#[derive(Debug)]
pub(super) struct Recorded {
    io: tokio::io::DuplexStream,
    /// `None`: everything goes right to the network.
    record: Option<BytesMut>,
}

#[cfg(test)]
impl Recorded {
    pub(super) fn new(io: tokio::io::DuplexStream, has_records: bool) -> Self {
        let record = has_records.then(BytesMut::new);
        Self { io, record }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(record) = self.record.as_mut().filter(|one| !one.is_empty()) {
            let count = ready!(Pin::new(&mut self.io).poll_write(cx, record))?;
            let _ = record.split_to(count);
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
impl AsyncRead for Recorded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

#[cfg(test)]
impl AsyncWrite for Recorded {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        let Some(record) = &mut this.record else {
            return Pin::new(&mut this.io).poll_write(cx, data);
        };
        let count = data.len().min(16 * 1024);
        record.extend_from_slice(&data[..count]);
        if let Poll::Ready(Err(error)) = this.poll_drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_drain(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
impl Below for Recorded {}

impl<S: Below> Stream for LayerStream<S> {
    fn max_piece(&self) -> usize {
        self.piece()
    }

    fn upload_error(&self) -> Option<io::Error> {
        self.loss().filter(|_| !self.is_goodbye())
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

    fn is_closed(&self) -> bool {
        self.layer.is_closed() || self.wire.io.is_closed()
    }

    // No `take_all`: only a UDP session stands on one of these, and its end is never let through.

    fn poll_upload(&self, cx: &mut Context<'_>) -> Poll<Upload> {
        if self.layer.has_lost() {
            return Poll::Ready(Upload::Cut);
        }
        self.wire.io.poll_upload(cx)
    }

    fn most_above(&self) -> usize {
        self.wire.io.most_above()
    }

    fn release(&mut self) {
        self.wire.release();
    }

    fn note_read(&self) {
        self.wire.io.note_read();
    }

    fn note_wait(&self) {
        self.wire.io.note_wait();
    }

    fn is_given_up(&self) -> bool {
        self.wire.io.is_given_up()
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

/// So late a timer goes off only in a busy runtime, or after the process was frozen.
const LATE: Duration = Duration::from_millis(250);

/// How long the end of a connection that refuses our writes may take to show itself to the reader.
const REFUSAL_LIMIT: Duration = Duration::from_secs(1);

/// How long the application's end waits while nothing of its data moves. Not longer: the target may take
/// no more until somebody reads its answer, and the application may read only after its end.
const STILL_LIMIT: Duration = Duration::from_secs(2);

/// What an application may say after the server's end without expecting that anybody hears it, such as
/// TLS's goodbye. If more than that is lost, it was an upload.
const GOODBYE: usize = 16 * 1024;

/// How long the writer's error waits for somebody to read the answer. Every read begins it anew.
const UNREAD_LIMIT: Duration = Duration::from_secs(30);

/// How long what an application has left waits for a layer that cannot send it yet.
const ALONE_LIMIT: Duration = Duration::from_secs(10);

/// Waits until nothing has moved for [`STILL_LIMIT`].
#[derive(Debug, Default)]
struct Stillness(Option<(u64, Pin<Box<Sleep>>)>);

impl Stillness {
    /// `moves`: another number whenever something has moved.
    fn poll(&mut self, moves: u64, cx: &mut Context<'_>) -> Poll<()> {
        if self.0.as_ref().is_none_or(|(before, _)| *before != moves) {
            self.0 = Some((moves, Box::pin(tokio::time::sleep(STILL_LIMIT))));
        }
        match &mut self.0 {
            Some((_, sleep)) if !sleep.is_elapsed() => sleep.as_mut().poll(cx),
            _ => Poll::Ready(()),
        }
    }
}

/// A socket and the bytes in between.
#[derive(Debug)]
pub(super) struct Wire<S> {
    io: S,
    pipes: Duplex,
    writing: BytesMut,
    /// How much `io` has taken.
    written: u64,
    /// How much of it has gone on to the system.
    flushed: u64,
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
    pub(super) fn new(io: S) -> Self {
        Self {
            read_size: io.most_at_once(),
            io,
            pipes: Duplex::default(),
            writing: BytesMut::new(),
            written: 0,
            flushed: 0,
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

    /// The same for a connection that many share, whose pipes live in [`Links`]. `true`: something
    /// changed. What came before a refused write is with the system already, and nothing comes after it.
    /// So all of that is read at once, however much it is, and nobody gets to ask for anything here in
    /// between.
    pub(super) fn pump_shared(
        &mut self,
        pipes: &mut Duplex,
        cx: &mut Context<'_>,
    ) -> Result<bool, DialError> {
        let before = pipes.version();
        std::mem::swap(&mut self.pipes, pipes);
        let mut result = self.write(cx);
        let mut is_refused = result.is_err();
        if !is_refused {
            result = self.read(cx);
            // What went before may be the last of somebody's upload. It may have left although there is no
            // room for more, and TLS sends on what it has while it reads, too. How the connection ended
            // says more than a refusal then.
            if let Err(error) = self.flush(cx)
                && result.is_ok()
                && !self.pipes.down.is_ended()
            {
                (result, is_refused) = (Err(error), true);
            }
        }
        if is_refused {
            self.pipes.down.limit(usize::MAX);
            let rest = std::future::poll_fn(|cx| Poll::Ready(self.read(cx)));
            // A task that has used up its turn would hear that there is nothing, and there is no other
            // turn. How the reading ends says nothing new.
            let _ = pin!(tokio::task::unconstrained(rest)).poll(cx);
        }
        std::mem::swap(&mut self.pipes, pipes);
        match result {
            Ok(()) => Ok(pipes.version() != before),
            Err(error) => Err(DialError::from_io(self.stage, &error)),
        }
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
                // Whoever looks at the pipe judges by it what has left. This may still wait here, or in
                // TLS, when the server ends a stream or the connection breaks.
                let Some(chunk) = self.pipes.up.pop_held() else {
                    break;
                };
                self.writing = chunk;
            }
            match Pin::new(&mut self.io).poll_write(cx, &self.writing) {
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(count)) => {
                    let _ = self.writing.split_to(count);
                    // Neither TLS nor a socket takes more until what it took before has gone on. Only a
                    // socket that cuts the first packets may still have the last of them.
                    self.pass_on();
                    self.written += count as u64;
                    if self.writing.is_empty() {
                        // Even an empty rest would keep the whole chunk in memory.
                        self.writing = BytesMut::new();
                    }
                }
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Pending => return Ok(()),
            }
        }
        self.flush(cx)?;
        if self.pipes.up.is_finished() && !self.is_shut && !self.needs_flush() {
            self.is_shut = Pin::new(&mut self.io).poll_shutdown(cx)?.is_ready();
        }
        Ok(())
    }

    fn flush(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.needs_flush() && Pin::new(&mut self.io).poll_flush(cx)?.is_ready() {
            self.pass_on();
        }
        Ok(())
    }

    /// All that `io` has taken is with the system.
    const fn pass_on(&mut self) {
        if self.needs_flush() {
            self.pipes.up.passed_on(self.written - self.flushed);
            self.flushed = self.written;
        }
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
                // Nobody reads any more, and the application may go on sending for long.
                self.release();
                self.silence = None;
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

    const fn needs_flush(&self) -> bool {
        self.flushed < self.written
    }

    /// Everything accepted so far is with the socket.
    fn is_flushed(&self) -> bool {
        self.writing.is_empty() && self.pipes.up.is_empty() && !self.needs_flush()
    }

    fn is_drained(&self) -> bool {
        self.is_flushed() && self.io.is_drained()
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
    /// Nobody may have looked since then.
    fn is_due(&self, now: Instant) -> bool {
        self.at.is_some_and(|at| now >= at)
    }

    /// The runtime knows it, too, and has asked the sockets since. `false`: it wakes the task then.
    fn has_gone_off(&mut self, cx: &mut Context<'_>) -> bool {
        let (Some(sleep), Some(at)) = (&mut self.sleep, self.at) else {
            return true;
        };
        // To ask alone would not do: a task that has done much may have a timer that wakes nobody.
        if sleep.as_mut().poll(cx).is_pending() {
            return false;
        }
        // The runtime asks the sockets before it looks at its timers. But when a process is frozen, Linux ends the
        // wait for the sockets without an answer, and the timers go off all the same. The next one goes off only
        // after the next wait. Once, or nothing would move in a runtime that is always so late: another freeze
        // within that millisecond is not covered.
        let now = Instant::now();
        let is_first = sleep.deadline() == tokio::time::Instant::from_std(at);
        if !is_first || now.saturating_duration_since(at) < LATE {
            return true;
        }
        let soon = now + Duration::from_millis(1);
        sleep.as_mut().reset(soon.into());
        sleep.as_mut().poll(cx).is_ready()
    }

    /// `true`: the time has come, call the machine again. It stays due until another one is asked for.
    fn poll(&mut self, at: Option<Instant>, cx: &mut Context<'_>) -> bool {
        let Some(at) = at else {
            self.at = None;
            self.sleep.take_if(|sleep| sleep.is_elapsed());
            return false;
        };
        let sleep = self
            .sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at.into())));
        if self.at != Some(at) {
            sleep.as_mut().reset(at.into());
            self.at = Some(at);
        }
        sleep.as_mut().poll(cx).is_ready()
    }
}

/// A connection of its own: a layer between the caller and a stream.
pub struct LayerStream<S: Below> {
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
    /// The server took all the application wrote and ended the stream before the application did.
    is_taken: bool,
    /// The server had closed the connection before the application ended, and all it had written was with
    /// the stream below by then. What the layer still says at the end is nobody's loss.
    is_closed_before: bool,
    /// The application's own end went through, and the server had not said whether it took all, or some
    /// of it was still here.
    is_in_doubt: bool,
    /// All the application had written was taken when the server ended the stream.
    is_whole: bool,
    /// How many bytes it has written after that; `usize::MAX` if they are no last words any more.
    late: usize,
    /// The reader has got the end of the answer, or an error.
    has_told_end: bool,
    /// The writer has got its error.
    has_told_writer: bool,
    /// The writer's error waits for the reader.
    is_error_waiting: bool,
    /// The reader has taken data and has not come back for more: it may not have passed it on yet.
    is_held: bool,
    /// How many reads took data.
    reads: u64,
    /// Ends [`UNREAD_LIMIT`] after the last read, or after the writer's error began to wait.
    patience: Option<Pin<Box<Sleep>>>,
    /// The application's end waits for this.
    ending: Stillness,
    /// It has waited long enough.
    is_let_through: bool,
    /// The layer has not had its turn yet, see [`Self::read_before_time_counts`].
    is_put_off: bool,
    /// The time of this turn, from before the socket was asked. The whole turn goes by it: the process may be frozen
    /// at any point, and of what has come meanwhile the runtime hears only after the turn.
    now: Instant,
    /// The end of the answer does, if some of the application's data is still here.
    leaving: Stillness,
    /// An error does, while the reader may still hold a part of the answer.
    holding: Stillness,
    share: Option<Share>,
    /// Where what the application leaves goes on, see [`Self::go_on_alone`]. `None` if it does so already or
    /// cannot. The application may be dropped outside of any runtime.
    runtime: Option<Handle>,
}

/// The application has ended its side and is gone. Trojan and Shadowsocks would tell the end only after a
/// quiet answer, but nobody waits for one any more, and without the end the stream below counts as given
/// up. So it is told now, behind all of the data. A layer whose handshake is not over cannot send that data
/// yet: then the stream goes on alone until it has.
impl<S: Below> Drop for LayerStream<S> {
    fn drop(&mut self) {
        // A layer that has just panicked is not asked again: a second panic would end the process.
        let has_failed = self.failed.is_some() || self.wire.refusal.is_some();
        let has_failed = has_failed || std::thread::panicking();
        if has_failed || !self.app.up.is_ended() || !self.wire.io.outlives_us() {
            return;
        }
        self.wire.io.take_all();
        let cx = &mut Context::from_waker(Waker::noop());
        loop {
            let before = self.app.version() + self.wire.pipes.version();
            let mut random = SystemRandom;
            let env = &mut env_now(&mut random);
            let result = self.layer.advance(env, &mut self.app, &mut self.wire.pipes);
            // Nobody reads it, and it must not hold back the layer.
            self.app.down.skip(self.app.down.len());
            if result.is_err() || self.wire.write(cx).is_err() {
                return;
            }
            if self.app.version() + self.wire.pipes.version() == before {
                break;
            }
        }
        if self.layer.has_lost() {
            return;
        }
        if self.is_all_sent() {
            self.wire.pipes.up.finish();
            let _ = self.wire.write(cx);
        } else if !self.layer.is_open() || self.layer.wake_at().is_some() {
            self.go_on_alone();
        }
        // Else something is missing, and the end would be a lie. The stream is given up, as without this.
    }
}

impl<S: Below> std::fmt::Debug for LayerStream<S> {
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
        let runtime = io.outlives_us().then(Handle::try_current);
        Self {
            runtime: runtime.and_then(Result::ok),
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
            is_taken: false,
            is_closed_before: false,
            is_in_doubt: false,
            is_whole: false,
            late: 0,
            has_told_end: false,
            has_told_writer: false,
            is_error_waiting: false,
            is_held: false,
            reads: 0,
            patience: None,
            ending: Stillness::default(),
            is_let_through: false,
            is_put_off: false,
            now: Instant::now(),
            leaving: Stillness::default(),
            holding: Stillness::default(),
            share: None,
        }
    }

    /// What the stream keeps counts there, and at the limit a write waits.
    #[must_use]
    pub(super) fn under(mut self, share: Option<Share>) -> Self {
        self.share = share;
        self
    }

    /// The layer has given everything of the application's to the wire.
    fn is_all_sent(&self) -> bool {
        self.app.up.is_empty() && !self.layer.holds()
    }

    /// The application has gone, and the layer waits: for the server's part of a handshake, or for the time of
    /// its next piece. What it holds goes on in a task.
    fn go_on_alone(&mut self) {
        let Some(runtime) = self.runtime.take() else {
            return;
        };
        let Some(io) = self.wire.io.detach() else {
            return;
        };
        let layer = std::mem::replace(&mut self.layer, Box::new(Transparent));
        let mut rest = Self::new(layer, io);
        rest.app = std::mem::take(&mut self.app);
        rest.wire.pipes = std::mem::take(&mut self.wire.pipes);
        rest.wire.writing = std::mem::take(&mut self.wire.writing);
        rest.share = self.share.take();
        // Once is enough.
        rest.runtime = None;
        runtime.spawn(rest.alone());
    }

    /// Runs until the layer has sent everything or nothing can come of it any more. `drop` does the rest: it
    /// tells the end only if nothing is missing before it.
    async fn alone(mut self) {
        let sending = std::future::poll_fn(|cx| {
            BothWakers::store(&self.wakers.reader, cx.waker());
            BothWakers::store(&self.wakers.writer, cx.waker());
            self.drive();
            let unread = self.app.down.len();
            if unread > 0 {
                // Nobody reads it, and it must not hold back the layer.
                self.app.down.skip(unread);
                cx.waker().wake_by_ref();
            }
            if self.is_all_sent() || self.layer.has_lost() || self.refusal().is_some() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        let _ = tokio::time::timeout(ALONE_LIMIT, sending).await;
    }

    /// What was written and waits here.
    fn kept(&self) -> usize {
        self.app.up.len() + self.wire.pipes.up.len() + self.wire.writing.len()
    }

    /// How much of a write of `size` bytes is taken now.
    fn accepted(&self, size: usize) -> usize {
        let waker = Waker::from(self.wakers.clone());
        let up = &self.app.up;
        let most = size.min(SHARED_PIECE).min(self.piece());
        let shared_room = self
            .share
            .as_ref()
            .map_or(usize::MAX, |share| share.room(most, &waker));
        let Some(below) = self.wire.io.queued(&mut Context::from_waker(&waker)) else {
            // A piece larger than [`SHARED_PIECE`] may find too little room and yet no place in the line at the
            // ceiling. Then something is kept, and the socket that takes it wakes the writer.
            let kept = self.kept();
            let room = up
                .room()
                .min(self.wire.io.most_above().saturating_sub(kept));
            return accepted(room.min(shared_room), kept == 0, size, self.piece());
        };
        let queued = self.kept() + below;
        let room = up.room().min(MOST_HELD.saturating_sub(queued));
        let room = room.min(shared_room);
        accepted(room, queued == 0, size.min(SHARED_PIECE), self.piece())
    }

    /// See [`Layer::max_piece`].
    fn piece(&self) -> usize {
        self.layer.max_piece(self.wire.io.max_piece())
    }

    /// The stream does not wait for the server's end for ever after the application's.
    #[must_use]
    pub(crate) fn parting(mut self, parting: Parting) -> Self {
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
        if self.has_turn() {
            self.drive_layer();
        }
        self.tell_share();
    }

    /// The writer waits for something else than room from now on.
    fn stop_asking(&self) {
        if let Some(share) = &self.share {
            share.stop_asking();
        }
    }

    fn tell_share(&self) {
        if let Some(share) = &self.share {
            share.set(Place::Above, self.kept());
        }
    }

    /// `false`: the layer's turn is put off, and both halves are woken for it.
    fn has_turn(&mut self) -> bool {
        self.is_put_off = false;
        let now = Instant::now();
        if self.timer.is_due(now) {
            let waker = Waker::from(self.wakers.clone());
            if !self.read_before_time_counts(&mut Context::from_waker(&waker)) {
                return false;
            }
        }
        self.now = now;
        true
    }

    fn drive_layer(&mut self) {
        let waker = Waker::from(self.wakers.clone());
        let cx = &mut Context::from_waker(&waker);
        while self.failed.is_none() {
            let before = self.app.version() + self.wire.pipes.version();
            let mut random = SystemRandom;
            let now = self.now;
            let env = &mut env_at(now, &mut random);
            let unread = self.app.down.len();
            let result = if self.parting.as_ref().is_some_and(Parting::is_over) {
                while self.wire.pipes.down.pop().is_some() {}
                self.wire.pump(cx)
            } else {
                let known = (self.layer.is_closed(), self.layer.has_lost());
                let result = self.layer.advance(env, &mut self.app, &mut self.wire.pipes);
                if known != (self.layer.is_closed(), self.layer.has_lost()) {
                    // One half has found it, and it is the other that has to hear of it.
                    self.wakers.wake_by_ref();
                }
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
            if self.timer.poll(wake_at, cx) {
                // It counts in the next turn, see [`Self::read_before_time_counts`].
                cx.waker().wake_by_ref();
            }
            return;
        }
    }

    /// A time has run out, perhaps while nobody read here: whoever copies stops when the application takes
    /// no more. What the server said meanwhile lies in the socket, and it must not pass for silence. So the
    /// layer gets that first. `false`: not now.
    fn read_before_time_counts(&mut self, cx: &mut Context<'_>) -> bool {
        if self.failed.is_some() || self.parting.as_ref().is_some_and(Parting::is_over) {
            return true;
        }
        if !self.timer.has_gone_off(cx) {
            self.is_put_off = true;
            return false;
        }
        let before = self.wire.pipes.down.version();
        let is_wanted = self.app.down.is_ended() || self.app.down.room() > 0;
        if let Err(error) = self.wire.pump_past_refusal(cx, is_wanted) {
            self.failed = Some(error);
            self.wakers.wake_by_ref();
            return false;
        }
        if self.wire.pipes.down.version() != before {
            // The answer goes on, even if the layer can do nothing with this piece alone.
            self.refused_until = None;
            if let Some(parting) = &mut self.parting {
                parting.begin_anew();
            }
        }
        // A task that has done much is told that there is nothing to read, whatever there is.
        self.is_put_off = !tokio::task::coop::has_budget_remaining();
        if self.is_put_off {
            cx.waker().wake_by_ref();
        }
        !self.is_put_off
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

    fn failure(&self) -> Option<io::Error> {
        self.failed.clone().map(DialError::into_io)
    }

    /// What the writer hears; the reader first gets what came before.
    fn refusal(&self) -> Option<io::Error> {
        let wire = &self.wire;
        let refusal = [&self.failed, &wire.refusal, &wire.broken];
        let refusal = refusal.into_iter().flatten().next().cloned();
        // The reader may never come as far as that.
        let refusal = refusal.or_else(|| wire.io.is_given_up().then(DialError::unread));
        refusal.map(DialError::into_io)
    }

    /// Before something is written, or the application ends: see `is_whole`.
    fn note_whole(&mut self) {
        self.is_whole |= self.has_passed_on()
            && !self.app.up.is_ended()
            && matches!(self.poll_told(), Poll::Ready(Upload::Taken));
    }

    /// If anything is lost, it is only the application's last words to a server that has left.
    fn is_goodbye(&self) -> bool {
        self.is_whole
            && self.late <= GOODBYE
            && (self.app.down.is_ended() || self.refusal().is_none())
    }

    /// Why nothing more of the upload arrives.
    fn loss(&self) -> Option<io::Error> {
        self.refusal().or_else(|| {
            matches!(self.poll_told(), Poll::Ready(Upload::Cut)).then(|| self.cut_error())
        })
    }

    /// What a cut upload is to be called. The task of the connection may have given the answer up since
    /// that was asked, and then this is all it was cut for.
    fn cut_error(&self) -> io::Error {
        let is_given_up = self.wire.io.is_given_up();
        let error = if is_given_up {
            DialError::unread()
        } else {
            cut()
        };
        error.into_io()
    }

    /// Why nothing that is written now arrives. After a server's close what was written before it is no
    /// loss, so only a write asks this.
    fn write_error(&self) -> Option<io::Error> {
        self.loss()
            .or_else(|| Below::is_closed(self).then(|| self.cut_error()))
    }

    /// The writer's error waits here until the reader has the whole answer: many applications stop
    /// reading at the first error of either half. If nobody reads, it does not wait for ever, and not at
    /// all if that is the reason.
    fn poll_heard(&mut self) -> Poll<()> {
        if self.has_told_writer || self.wire.io.is_given_up() {
            return Poll::Ready(());
        }
        self.is_error_waiting = true;
        let may_come = self.failed.is_none() && !self.app.down.is_ended();
        if !self.has_told_end && (may_come || !self.app.down.is_empty()) {
            let patience = self
                .patience
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(UNREAD_LIMIT)));
            let waker = Waker::from(self.wakers.clone());
            ready!(patience.as_mut().poll(&mut Context::from_waker(&waker)));
        } else {
            ready!(self.poll_passed_on());
        }
        self.is_error_waiting = false;
        Poll::Ready(())
    }

    /// Waits until the reader has passed on what it took. Who copies drops that at an error, tokio's
    /// `copy` for one.
    fn poll_passed_on(&mut self) -> Poll<()> {
        if self.is_held {
            let waker = Waker::from(self.wakers.clone());
            let cx = &mut Context::from_waker(&waker);
            ready!(self.holding.poll(self.reads, cx));
            self.is_held = false;
        }
        Poll::Ready(())
    }

    fn wake_writer(&mut self) {
        if std::mem::take(&mut self.is_error_waiting) {
            let waker = locked(&self.wakers.writer).take();
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }

    /// What the reader gets after the whole answer. Of a loss the writer hears, unless it has been told
    /// that all is well.
    fn poll_end(&mut self) -> Poll<io::Result<()>> {
        if self.is_in_doubt && !self.is_goodbye() {
            self.poll_loss()
        } else {
            Poll::Ready(Ok(()))
        }
    }

    /// What the application's end says once its data is with the stream below. If the reader has had its
    /// end already, nobody else can tell of a loss any more.
    fn poll_let_go(&mut self) -> Poll<io::Result<()>> {
        self.is_in_doubt = true;
        if self.has_told_end
            && let Err(error) = ready!(self.poll_end())
        {
            self.has_told_writer = true;
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }

    /// Everything the application has written so far is with the stream below.
    fn has_passed_on(&self) -> bool {
        self.app.up.is_empty() && self.wire.is_flushed()
    }

    /// Everything the application wrote before its end is with the stream below.
    fn has_passed(&self) -> bool {
        self.app.up.is_finished() && self.wire.is_flushed()
    }

    /// What the reader hears at the end of the answer if the application's own end came before.
    fn poll_loss(&mut self) -> Poll<io::Result<()>> {
        // Asked once: it may change at any time.
        match self.poll_told() {
            Poll::Ready(Upload::Awaited) | Poll::Pending => Poll::Pending,
            Poll::Ready(Upload::Cut) => Poll::Ready(Err(self.cut_error())),
            Poll::Ready(_) if self.has_passed() && self.wire.is_drained() => Poll::Ready(Ok(())),
            Poll::Ready(_) => {
                let waker = Waker::from(self.wakers.clone());
                let moves = Below::moves(self);
                let still = self.leaving.poll(moves, &mut Context::from_waker(&waker));
                still.map(|()| Err(self.cut_error()))
            }
        }
    }

    /// See [`Below::poll_upload`].
    fn poll_told(&self) -> Poll<Upload> {
        let waker = Waker::from(self.wakers.clone());
        Below::poll_upload(self, &mut Context::from_waker(&waker))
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
            this.wire.io.note_read();
            this.is_held = true;
            this.reads += 1;
            this.patience = None;
            this.wake_writer();
            return Poll::Ready(Ok(()));
        }
        // With an empty buffer it has passed on all it had.
        let was_held = this.is_held;
        this.is_held &= before > 0;
        let end = if this.app.down.is_finished() && !(this.is_withheld() && this.app.up.is_ended())
        {
            ready!(this.poll_end())
        } else if let Some(error) = this.failure() {
            Err(error)
        } else {
            if was_held && !this.is_held {
                this.wake_writer();
            }
            this.wire.io.note_wait();
            return Poll::Pending;
        };
        if end.is_err() {
            ready!(this.poll_passed_on());
        }
        this.has_told_end = true;
        this.wake_writer();
        Poll::Ready(end)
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
        // Nobody may come again soon, so what is taken has to go out now. Hence this is asked before, and only once.
        if !data.is_empty() && !this.has_turn() {
            return Poll::Pending;
        }
        // Nobody reads any more, so a server's close may have come unnoticed.
        if this.accepted(data.len()) == 0 || this.has_told_end {
            this.drive();
        }
        this.note_whole();
        if this.loss().is_some() || (Below::is_closed(this) && !data.is_empty()) {
            // The stream may have failed for a reason that is worth more, and there may be more to read.
            this.drive();
            let late = this.late.saturating_add(data.len());
            if this.is_goodbye() && late <= GOODBYE && !this.has_told_end {
                this.late = late;
                return Poll::Ready(Ok(data.len()));
            }
            if let Some(error) = this.write_error() {
                this.late = usize::MAX;
                ready!(this.poll_heard());
                this.has_told_writer = true;
                return Poll::Ready(Err(error));
            }
        }
        let count = this.accepted(data.len());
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
        if this.has_told_end {
            this.late = usize::MAX;
        } else if this.is_whole {
            this.late = this.late.saturating_add(count);
        }
        if count > 0 {
            this.drive_layer();
            this.tell_share();
        } else {
            this.drive();
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        BothWakers::store(&this.wakers.writer, cx.waker());
        this.stop_asking();
        this.drive();
        // Asked once: it may change at any time.
        let told = this.poll_told();
        let is_cut = told == Poll::Ready(Upload::Cut);
        let refusal = this.refusal();
        if let Some(error) = refusal.or_else(|| is_cut.then(|| this.cut_error())) {
            if this.is_goodbye() {
                return Poll::Ready(Ok(()));
            }
            if this.poll_heard().is_pending() {
                if this.has_told_end {
                    return Poll::Pending;
                }
                // Whoever flushes and then reads must not wait. The next call that asks hears of it.
                this.is_in_doubt = true;
                return Poll::Ready(Ok(()));
            }
            this.has_told_writer = true;
            return Poll::Ready(Err(error));
        }
        if this.app.up.is_empty() && this.wire.is_flushed() {
            told.map(|_| Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        BothWakers::store(&this.wakers.writer, cx.waker());
        this.stop_asking();
        this.drive();
        this.note_whole();
        // What the layer says at our end comes too late for the server. That is no loss, so it is asked
        // about the application's data first.
        if this.app.down.is_ended() && !this.app.up.is_ended() && !this.is_withheld() {
            match this.poll_told() {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(upload) => {
                    this.is_taken = upload == Upload::Taken && this.wire.is_flushed();
                }
            }
        }
        this.is_closed_before |= Below::is_closed(this)
            && this.has_passed_on()
            && !this.app.up.is_ended()
            && this.loss().is_none()
            && !this.is_withheld();
        this.app.up.finish();
        this.drive();
        if this.is_closed_before {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = this.refusal() {
            if this.is_goodbye() && !this.is_withheld() {
                return Poll::Ready(Ok(()));
            }
            ready!(this.poll_heard());
            this.has_told_writer = true;
            return Poll::Ready(Err(error));
        }
        // The layer has not heard of the end yet, and it may have last words.
        if this.is_put_off {
            return Poll::Pending;
        }
        // The server has ended without a word: an error follows when all of ours has left.
        if this.is_withheld() && this.app.down.is_ended() {
            return Poll::Pending;
        }
        let has_passed = this.has_passed();
        if has_passed && this.is_taken {
            return Poll::Ready(Ok(()));
        }
        if this.is_let_through && this.has_told_end {
            return this.poll_let_go();
        }
        // Asked once: it may change at any time.
        match this.poll_told() {
            Poll::Ready(Upload::Cut) => {
                if this.is_goodbye() {
                    return Poll::Ready(Ok(()));
                }
                ready!(this.poll_heard());
                this.has_told_writer = true;
                Poll::Ready(Err(this.cut_error()))
            }
            Poll::Ready(upload) if has_passed => {
                // Open: the layer tells our end late, as Trojan and Shadowsocks do, and below nobody knows
                // of it yet.
                if matches!(upload, Upload::Untold | Upload::Awaited | Upload::Open) {
                    return this.poll_let_go();
                }
                Poll::Ready(Ok(()))
            }
            // Nobody could tell the reader of a loss.
            Poll::Ready(Upload::Untold) => Poll::Pending,
            _ if this.is_let_through => Poll::Ready(Ok(())),
            _ => {
                let waker = Waker::from(this.wakers.clone());
                let moves = Below::moves(this);
                ready!(this.ending.poll(moves, &mut Context::from_waker(&waker)));
                this.is_let_through = true;
                // The application may leave at once, and only what is below stays. If the layer has not told
                // the end by then, it does when this is dropped. If it still holds something, as VLESS with
                // encryption does until its handshake is over and its padding has left, it goes on alone then.
                this.wire.io.take_all();
                this.drive();
                this.poll_let_go()
            }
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
            let was_ended = self.app.down.is_ended();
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
            if self.app.down.is_ended() && !was_ended {
                // One half has found it, and the other may wait for room.
                self.wakers.wake_by_ref();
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
            if stream.wire.io.is_given_up() {
                return Poll::Ready(Err(DialError::unread()));
            }
            if stream.app.down.is_ended() {
                let detail = "the server ended the UDP session";
                let error = DialError::new(Stage::Proxy, Reason::Closed, detail);
                return Poll::Ready(Err(error));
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
                stream.wire.io.note_read();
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
    unread: Unread,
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
    /// What wakes it without this state's lock.
    woken: Arc<Woken>,
    is_running: bool,
    handles: usize,
    /// How many streams have been [detached](Below::detach).
    alone: usize,
}

/// A stream's caller and what it was last woken for.
struct Waiting {
    wakers: Arc<BothWakers>,
    share: Option<Share>,
    unread: Account,
    seen: Option<Seen>,
    /// New connections are at the expense of one of these.
    opening: Opening,
}

/// What a stream's caller may wait for.
#[derive(PartialEq, Eq)]
struct Seen {
    version: u64,
    answer: u64,
    state: Discriminant<StreamState>,
    upload: Upload,
    has_link: bool,
}

impl Seen {
    fn of(entry: &StreamEntry) -> Self {
        Self {
            version: entry.version(),
            answer: entry.pipes.down.version(),
            state: discriminant(&entry.state),
            upload: entry.upload,
            has_link: entry.link.is_some(),
        }
    }

    /// Since `before` only a part of the upload has moved on, and more of the answer may still come.
    fn is_only_upload(&self, before: Option<&Self>, entry: &StreamEntry) -> bool {
        !entry.pipes.down.is_ended()
            && before.is_some_and(|before| {
                (self.answer, self.state, self.upload, self.has_link)
                    == (before.answer, before.state, before.upload, before.has_link)
            })
    }
}

impl MuxState {
    /// Tells the machine whose answers are to be given up. Which ones those were.
    fn ask_for_way(&mut self) -> BTreeSet<StreamId> {
        let chosen = std::mem::take(&mut *locked(&self.woken.chosen));
        for id in &chosen {
            if let Some(entry) = self.streams.get_mut(*id) {
                entry.gives_way = true;
            }
        }
        chosen
    }

    /// Wakes the callers whose streams changed. What it returns belongs to other connections and is woken
    /// without this state's lock. `asked`: see [`Self::ask_for_way`].
    #[must_use]
    fn wake_callers(&mut self, asked: &BTreeSet<StreamId>) -> Vec<Waker> {
        let mut others = Vec::new();
        for id in self.streams.take_changed() {
            let Some(waiting) = self.waiting.get_mut(&id) else {
                continue;
            };
            if let Some(entry) = self.streams.get(id) {
                if let Some(share) = &waiting.share {
                    share.set(Place::Shared, entry.pipes.up.len() + entry.kept);
                }
                let is_asked = asked.contains(&id);
                if is_asked && entry.state == StreamState::Failed(DialError::unread()) {
                    waiting.unread.give_up();
                } else {
                    if is_asked {
                        waiting.unread.spare();
                    }
                    // Of a stream that has failed nothing more comes.
                    others.append(&mut if matches!(entry.state, StreamState::Failed(_)) {
                        waiting.unread.close()
                    } else {
                        waiting.unread.set(entry.unread, entry.link)
                    });
                }
            }
            let entry = self.streams.get(id);
            let now = entry.map(Seen::of);
            if now != waiting.seen {
                let is_only_upload = now
                    .as_ref()
                    .zip(entry)
                    .is_some_and(|(now, entry)| now.is_only_upload(waiting.seen.as_ref(), entry));
                waiting.seen = now;
                // Under a full ceiling the caller would find no room, and be woken once more when there is some.
                if !is_only_upload || !waiting.share.as_ref().is_some_and(Share::waits) {
                    waiting.wakers.wake_by_ref();
                }
            }
        }
        others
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
                woken: Arc::new(Woken {
                    links: Mutex::default(),
                    chosen: Mutex::default(),
                    task: Mutex::new(Waker::noop().clone()),
                }),
                is_running: false,
                handles: 1,
                alone: 0,
            })),
            unread: Unread::default(),
        }
    }

    /// Its answers that nobody reads count there. Not for one that has streams already.
    #[must_use]
    pub(super) fn under(mut self, unread: Unread) -> Self {
        self.unread = unread;
        self
    }

    /// Opens a stream and waits until the server accepted it.
    #[cfg(test)]
    pub async fn open(
        &self,
        connector: &Arc<Connector>,
        alpn: Alpn,
        opening: &Opening,
    ) -> Result<SharedStream, DialError> {
        let stream = self.begin(connector, alpn, opening);
        stream.connected().await?;
        stream.room(opening.deadline).await?;
        stream.opened().await?;
        Ok(stream)
    }

    /// Begins to open a stream. What it needs next, in this order: [`SharedStream::connected`],
    /// [`SharedStream::room`] and [`SharedStream::opened`].
    #[must_use]
    pub fn begin(&self, connector: &Arc<Connector>, alpn: Alpn, opening: &Opening) -> SharedStream {
        let (stream, task) = {
            let mut state = locked(&self.state);
            let id = state.streams.add();
            let is_held = state.machine.holds_answers();
            if let Some(entry) = state.streams.get_mut(id) {
                entry.is_held = is_held;
            }
            let wakers = Arc::<BothWakers>::default();
            let unread = self.unread.account(state.woken.clone(), id);
            let reader = unread.reader();
            state.waiting.insert(
                id,
                Waiting {
                    wakers: wakers.clone(),
                    share: None,
                    unread,
                    seen: None,
                    opening: opening.clone(),
                },
            );
            let task = (!state.is_running).then(|| MuxTask {
                state: self.state.clone(),
                connector: connector.clone(),
                alpn,
                links: BTreeMap::new(),
                woken: state.woken.clone(),
                timer: Timer::default(),
                unread: self.unread.clone(),
                look: None,
            });
            state.is_running = true;
            state.wake_task();
            let stream = SharedStream {
                state: self.state.clone(),
                id,
                wakers,
                reader,
                max_piece: state.machine.max_piece(),
                takes_all: false,
                is_alone: false,
                is_given_away: false,
            };
            (stream, task)
        };
        if let Some(task) = task {
            // Not under the lock: a runtime that is going drops the task here and now.
            tokio::spawn(task);
        }
        stream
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

pub(crate) fn cut() -> DialError {
    DialError::upload_cut()
}

/// Whether a reader's error is only about the upload: then the whole answer came before it.
pub(crate) fn is_cut(error: &io::Error) -> bool {
    let inner = error.get_ref().and_then(|inner| inner.downcast_ref());
    inner == Some(&cut())
}

#[cfg(test)]
impl<S: Below> LayerStream<S> {
    /// How much of the upload is still with the layer.
    pub(crate) fn in_layer(&self) -> usize {
        self.app.up.len() + self.wire.pipes.up.len() + self.wire.writing.len()
    }

    /// Leaves `data` with the layer even if nothing finds room any more, as if the layer had made it.
    pub(crate) fn stuff(&mut self, data: &[u8]) {
        self.app.up.push_slice(data);
        self.drive();
    }
}

#[cfg(test)]
impl LayerStream<SharedStream> {
    /// How much of the upload is still with the layer, with the stream below and with the connections.
    pub(crate) fn left(&self) -> [usize; 3] {
        let mut state = locked(&self.wire.io.state);
        let entry = state.streams.get(self.wire.io.id);
        let stream = entry.map_or(0, |entry| entry.pipes.up.len());
        // `iter_mut` would count as a change, and the task would try the sockets again for that.
        let (ids, mut waits) = (state.links.ids().collect::<Vec<_>>(), 0);
        for id in ids {
            state.links.drive(id, |one| {
                waits += one.pipes.up.len();
                false
            });
        }
        [self.in_layer(), stream, waits]
    }

    /// The reader hears of a loss.
    pub(crate) const fn is_in_doubt(&self) -> bool {
        self.is_in_doubt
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
    reader: Arc<Reader>,
    max_piece: usize,
    /// See [`Below::take_all`].
    takes_all: bool,
    /// It came from [`Below::detach`].
    is_alone: bool,
    /// Another one has the stream now.
    is_given_away: bool,
}

impl Below for SharedStream {
    fn outlives_us(&self) -> bool {
        true
    }

    fn detach(&mut self) -> Option<Self> {
        let mut state = locked(&self.state);
        if self.is_given_away || state.alone >= MOST_ALONE {
            return None;
        }
        state.alone += 1;
        drop(state);
        self.is_given_away = true;
        Some(Self {
            state: self.state.clone(),
            id: self.id,
            wakers: self.wakers.clone(),
            reader: self.reader.clone(),
            max_piece: self.max_piece,
            takes_all: self.takes_all,
            is_alone: true,
            is_given_away: false,
        })
    }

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

    fn take_all(&mut self) {
        self.takes_all = true;
    }

    fn is_drained(&self) -> bool {
        let state = locked(&self.state);
        let entry = state.streams.get(self.id);
        entry.is_none_or(|entry| entry.pipes.up.is_empty())
    }

    fn poll_upload(&self, cx: &mut Context<'_>) -> Poll<Upload> {
        BothWakers::store(&self.wakers.writer, cx.waker());
        let state = locked(&self.state);
        let entry = state.streams.get(self.id);
        entry
            .map_or(Some(Upload::Untold), StreamEntry::known_upload)
            .map_or(Poll::Pending, Poll::Ready)
    }

    fn queued(&self, cx: &mut Context<'_>) -> Option<usize> {
        BothWakers::store(&self.wakers.writer, cx.waker());
        let state = locked(&self.state);
        // What a failed one holds is lost and never leaves. The next write must get as far as the
        // reason, also when nobody reads.
        let entry = state.streams.get(self.id);
        let entry = entry.filter(|entry| !matches!(entry.state, StreamState::Failed(_)));
        Some(entry.map_or(0, |entry| entry.pipes.up.len()))
    }

    fn max_piece(&self) -> usize {
        self.max_piece
    }

    fn note_read(&self) {
        self.reader.note();
    }

    fn note_wait(&self) {
        self.reader.note_wait();
    }

    fn is_given_up(&self) -> bool {
        self.reader.is_given_up()
    }
}

impl Drop for SharedStream {
    fn drop(&mut self) {
        let mut state = locked(&self.state);
        state.alone -= usize::from(self.is_alone);
        if self.is_given_away {
            return;
        }
        let waiting = state.waiting.remove(&self.id);
        if let Some(entry) = state.streams.get_mut(self.id) {
            entry.abandoned = true;
        }
        state.wake_task();
        drop(state);
        // The room that its answer had goes to others, and they are woken for it.
        drop(waiting);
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
    /// The stream is open, or as far as `is_enough` says.
    fn poll_opening(
        &self,
        cx: &mut Context<'_>,
        is_enough: impl Fn(&StreamEntry) -> bool,
    ) -> Poll<Result<(), DialError>> {
        BothWakers::store(&self.wakers.reader, cx.waker());
        let state = locked(&self.state);
        let Some(entry) = state.streams.get(self.id) else {
            return Poll::Ready(Err(stream_gone()));
        };
        match &entry.state {
            StreamState::Opening if !is_enough(entry) => Poll::Pending,
            StreamState::Opening | StreamState::Open => Poll::Ready(Ok(())),
            StreamState::Failed(error) => Poll::Ready(Err(error.clone())),
        }
    }

    /// Waits until only [`Self::room`] is missing, if it needs any.
    pub async fn connected(&self) -> Result<(), DialError> {
        let is_enough = |entry: &StreamEntry| !entry.is_held || entry.link.is_some();
        std::future::poll_fn(|cx| self.poll_opening(cx, is_enough)).await
    }

    /// Waits until there is memory for one more answer, see [`Unread`]. The server is not asked before, and
    /// this is not its time.
    pub async fn room(&self, deadline: Instant) -> Result<(), DialError> {
        let is_held = |entry: &StreamEntry| entry.is_held;
        if !locked(&self.state)
            .streams
            .get(self.id)
            .is_some_and(is_held)
        {
            return Ok(());
        }
        self.reader.ask();
        loop {
            let waiting = std::future::poll_fn(|cx| {
                // The connection may break meanwhile.
                if let Poll::Ready(result) = self.poll_opening(cx, |_| false) {
                    return Poll::Ready(result);
                }
                self.reader.poll_room(cx).map(Ok)
            });
            let until = deadline.min(Instant::now() + LOOK);
            match tokio::time::timeout_at(until.into(), waiting).await {
                Ok(result) => {
                    result?;
                    break;
                }
                Err(_) if Instant::now() >= deadline => return Err(DialError::no_room()),
                Err(_) => {
                    let others = self.reader.unread().look();
                    others.into_iter().for_each(Waker::wake);
                }
            }
        }
        let mut state = locked(&self.state);
        if let Some(entry) = state.streams.get_mut(self.id) {
            entry.is_held = false;
        }
        state.wake_task();
        Ok(())
    }

    /// Waits until the server accepted it.
    pub async fn opened(&self) -> Result<(), DialError> {
        std::future::poll_fn(|cx| self.poll_opening(cx, |_| false)).await
    }

    /// What the shared connection keeps of this stream counts there.
    pub(super) fn count(&self, share: Option<Share>) {
        if let Some(waiting) = locked(&self.state).waiting.get_mut(&self.id) {
            waiting.share = share;
        }
    }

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
        let kept = entry.pipes.up.len() + entry.kept;
        if let Some(share) = state
            .waiting
            .get(&self.id)
            .and_then(|one| one.share.as_ref())
        {
            share.set(Place::Shared, kept);
        }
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
            let count = if self.takes_all {
                data.len()
            } else {
                accepted(up.room(), up.is_empty(), data.len(), self.max_piece)
            };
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

/// What the task is woken for.
struct Woken {
    links: Mutex<BTreeSet<LinkId>>,
    /// Streams whose answers are to be given up, see [`Unread`].
    chosen: Mutex<BTreeSet<StreamId>>,
    task: Mutex<Waker>,
}

impl Home for Woken {
    fn choose(&self, stream: StreamId) -> Waker {
        locked(&self.chosen).insert(stream);
        locked(&self.task).clone()
    }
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
            match wire.pump_shared(&mut entry.pipes, cx) {
                Ok(has_moved) => changed |= has_moved,
                Err(error) => {
                    changed = true;
                    entry.state = LinkState::Failed(error);
                    self.progress = LinkProgress::Dead;
                }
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
    unread: Unread,
    /// See [`Self::look_again`].
    look: Option<Pin<Box<Sleep>>>,
}

impl MuxTask {
    /// While there is more unread than the limit, because all of it is in use, somebody has to look again: the
    /// application may stop to read, and then nothing comes or goes. Whom to wake for it, outside of all
    /// locks.
    fn look_again(&mut self, cx: &mut Context<'_>) -> Vec<Waker> {
        let mut others = Vec::new();
        while self.unread.is_over() {
            let look = self
                .look
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(LOOK)));
            if look.as_mut().poll(cx).is_pending() {
                return others;
            }
            self.look = None;
            others.append(&mut self.unread.look());
        }
        self.look = None;
        others
    }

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
                Some(opening) => {
                    let connection = connector.connect(alpn, opening).await?;
                    // The machine finds the same and gives the connection up, but cannot tell the
                    // opening. One that can do without a protocol takes any, the others are HTTP/2.
                    if alpn != Alpn::DefaultOrNone
                        && let Some(error) = wrong_protocol(connection.alpn.as_deref(), "h2")
                    {
                        opening.report(Progress::AttemptFailed(error));
                    }
                    Ok(connection)
                }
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
                    progress: if matches!(entry.state, LinkState::Failed(_)) {
                        // An earlier task had it.
                        LinkProgress::Dead
                    } else {
                        self.connect(streams, waiting, entry.is_renewal)
                    },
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

    /// A time has run out, perhaps while the process was frozen. What the server said meanwhile lies in the
    /// sockets, and what the system has sent since has made room there. Neither may pass for silence, so the
    /// sockets get their turn before the machine. What time it was before that; `None`: not now.
    fn pump_before_time_counts(
        &mut self,
        state: &mut MuxState,
        cx: &mut Context<'_>,
    ) -> Option<Instant> {
        let now = Instant::now();
        if !self.timer.is_due(now) {
            return Some(now);
        }
        // The runtime has not asked the sockets since. The timer wakes this task when it has.
        if !self.timer.has_gone_off(cx) {
            return None;
        }
        self.pump_links(&mut state.links, &state.streams, &state.waiting);
        // A task that has done much is told that there is nothing to read, whatever there is.
        let is_put_off = !tokio::task::coop::has_budget_remaining();
        if is_put_off {
            cx.waker().wake_by_ref();
        }
        (!is_put_off).then_some(now)
    }
}

impl Drop for MuxTask {
    /// Its runtime has ended, or the machine has panicked, and nobody moves these connections any more.
    /// Whoever has a stream hears of it, and the next stream gets a task and a connection of its own.
    fn drop(&mut self) {
        let mut guard = locked(&self.state);
        let state = &mut *guard;
        if !std::mem::take(&mut state.is_running) {
            return;
        }
        state.task = None;
        let error = DialError::runtime_ended();
        for (_, link) in state.links.iter_mut() {
            link.state = LinkState::Failed(error.clone());
        }
        for (_, stream) in state.streams.iter_mut() {
            stream.fail(&error);
        }
        // Nobody is left who could give their answers up.
        let closed = state.waiting.values().flat_map(|one| one.unread.close());
        let mut others: Vec<_> = closed.collect();
        locked(&state.woken.chosen).clear();
        others.append(&mut state.wake_callers(&BTreeSet::new()));
        drop(guard);
        others.into_iter().for_each(Waker::wake);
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
        // The whole turn goes by this time, see [`LayerStream::now`].
        let Some(now) = this.pump_before_time_counts(state, cx) else {
            return Poll::Pending;
        };
        // Only now: whoever is chosen later wakes this task again.
        let asked = state.ask_for_way();
        loop {
            let mut random = SystemRandom;
            let env = &mut env_at(now, &mut random);
            state
                .machine
                .advance(env, &mut state.streams, &mut state.links);
            if !this.pump_links(&mut state.links, &state.streams, &state.waiting) {
                break;
            }
        }
        if this.timer.poll(state.machine.wake_at(), cx) {
            // It counts in the next turn, see [`Self::pump_before_time_counts`].
            cx.waker().wake_by_ref();
        }
        let mut others = state.wake_callers(&asked);
        others.append(&mut this.look_again(cx));
        let is_over = state.handles == 0 && state.streams.is_empty();
        state.is_running = !is_over;
        drop(guard);
        others.into_iter().for_each(Waker::wake);
        if is_over {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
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
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zray_machine::Host;
    use zray_machine::quic::{QuicLinks, QuicMultiplexer};
    use zray_outbound::SystemDialer;
    use zray_quic::{Quic, Sockets};

    use super::super::ceiling::{ALWAYS, Ceiling};
    use super::super::harmless::tests::{hello, record};
    use super::super::protocol::late_end::LateEnd;
    use super::*;
    use crate::client::settings::Security;
    use crate::client::{Platform, ServerSettings};
    use crate::link::Link;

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
            // It may wait for somebody to read the answer.
            let ended = tokio::time::timeout(Duration::from_millis(50), stream.shutdown()).await;
            assert!(!matches!(ended, Ok(Ok(()))));
            let mut got = Vec::new();
            let end = stream.read_to_end(&mut got).await;
            assert_eq!((&got[..], end.is_ok()), (answer, is_ordinary), "{end:?}");
        }
    }

    /// A connection that is gone, with an answer that came before. It takes some of what is written,
    /// and gives as little at a time as a socket, and nothing to a task that has used up its turn.
    struct Gone {
        answer: BytesMut,
        takes: usize,
        /// And no more than that by one write.
        at_once: usize,
        /// It says so to whoever writes more, and not only to whoever reads.
        is_refusing: bool,
        /// What it took is with the system.
        is_flushed: bool,
        /// Nobody knows yet whether it is. That shows when it reads.
        late: Option<bool>,
    }

    impl AsyncRead for Gone {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if !tokio::task::coop::has_budget_remaining() {
                return Poll::Pending;
            }
            if let Some(is_flushed) = self.late.take() {
                self.is_flushed = is_flushed;
                if self.answer.is_empty() {
                    return Poll::Ready(Ok(()));
                }
            }
            if self.answer.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            let count = self.answer.len().min(buf.remaining()).min(16 * 1024);
            buf.put_slice(&self.answer.split_to(count));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Gone {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let count = self.takes.min(self.at_once).min(data.len());
            self.takes -= count;
            if count > 0 {
                Poll::Ready(Ok(count))
            } else if self.is_refusing {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            } else {
                Poll::Pending
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.late.is_some() {
                return Poll::Pending;
            }
            Poll::Ready(if self.is_flushed {
                Ok(())
            } else {
                Err(io::ErrorKind::BrokenPipe.into())
            })
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Gone {}

    /// Three times what a pipe holds has come before the connection refuses to take more. All of it
    /// gets through, also in a task that has used up its turn. What was refused has not left, nor has
    /// the last piece it took: only what came before that one is certain.
    #[tokio::test]
    async fn a_shared_connection_that_refuses_a_write_gives_all_that_came() {
        let answer: Vec<u8> = (0..200_000).map(|at| (at % 251) as u8).collect();
        // How much it takes of 100 bytes.
        for (takes, at_once, is_flushed, left) in [
            (0, 100, true, 0),
            (40, 100, true, 0),
            (80, 40, true, 40),
            (100, 100, false, 0),
            (100, 40, false, 80),
        ] {
            for is_tired in [false, true] {
                let what = format!(
                    "{takes} taken, {at_once} at once, flushed: {is_flushed}, tired: {is_tired}"
                );
                let mut wire = Wire::new(Gone {
                    answer: BytesMut::from(&answer[..]),
                    takes,
                    at_once,
                    is_refusing: true,
                    is_flushed,
                    late: None,
                });
                let mut pipes = Duplex::default();
                pipes.up.push_slice(&[7; 100]);
                let result = std::future::poll_fn(|cx| {
                    while is_tired && tokio::task::coop::has_budget_remaining() {
                        let _ = pin!(tokio::task::consume_budget()).poll(cx);
                    }
                    Poll::Ready(wire.pump_shared(&mut pipes, cx))
                })
                .await;
                assert_eq!(result.unwrap_err().reason, Reason::Closed, "{what}");
                let count = pipes.down.len();
                assert_eq!(count, answer.len(), "{what}");
                let came = pipes.down.take(count).unwrap();
                assert!(came[..] == answer[..], "{what}");
                assert_eq!(pipes.up.removed(), left, "{what}");
            }
        }
    }

    /// It is the reader who hears of the end, and some of ours still waits for room. What a socket took before
    /// has left.
    #[tokio::test]
    async fn what_waits_for_room_when_a_shared_connection_ends_has_not_left() {
        for (takes, at_once) in [(0, 100), (40, 100), (80, 40), (100, 100)] {
            let mut wire = Wire::new(Gone {
                answer: BytesMut::from(&[7; 20_000][..]),
                takes,
                at_once,
                is_refusing: false,
                is_flushed: true,
                late: None,
            });
            let mut pipes = Duplex::default();
            pipes.up.push_slice(&[7; 100]);
            let pumped = |cx: &mut Context<'_>| Poll::Ready(wire.pump_shared(&mut pipes, cx));
            let result = std::future::poll_fn(pumped).await;
            assert_eq!(result.unwrap_err().reason, Reason::Closed, "{takes}");
            assert_eq!(pipes.down.len(), 20_000, "{takes}");
            assert_eq!(pipes.up.removed(), takes as u64, "{takes}");
        }
    }

    /// TLS gets rid of its record while it reads, or does not, and the same read brings the server's end. The end
    /// is no error of ours either way.
    #[tokio::test]
    async fn what_leaves_while_a_shared_connection_reads_has_left() {
        for (is_through, left) in [(true, 100), (false, 0)] {
            let mut wire = Wire::new(Gone {
                answer: BytesMut::new(),
                takes: 100,
                at_once: 100,
                is_refusing: true,
                is_flushed: false,
                late: Some(is_through),
            });
            let mut pipes = Duplex::default();
            pipes.up.push_slice(&[7; 100]);
            let pumped = |cx: &mut Context<'_>| Poll::Ready(wire.pump_shared(&mut pipes, cx));
            assert_eq!(std::future::poll_fn(pumped).await, Ok(true), "{left}");
            assert!(pipes.down.is_ended(), "{left}");
            assert_eq!(pipes.up.removed(), left);
        }
    }

    /// It does not, and there is no end. As after a refused write, all that came gets through.
    #[tokio::test]
    async fn a_shared_connection_that_refuses_after_a_read_gives_all_that_came() {
        let mut wire = Wire::new(Gone {
            answer: BytesMut::from(&[7; 200_000][..]),
            takes: 100,
            at_once: 100,
            is_refusing: true,
            is_flushed: false,
            late: Some(false),
        });
        let mut pipes = Duplex::default();
        pipes.up.push_slice(&[7; 100]);
        let pumped = |cx: &mut Context<'_>| Poll::Ready(wire.pump_shared(&mut pipes, cx));
        let result = std::future::poll_fn(pumped).await;
        assert_eq!(result.unwrap_err().reason, Reason::Closed);
        assert_eq!(pipes.down.len(), 200_000);
        assert_eq!(pipes.up.removed(), 0);
    }

    /// Without a refusal it reads no more than there is room for.
    #[tokio::test]
    async fn a_shared_connection_that_works_is_read_as_far_as_there_is_room() {
        let mut wire = Wire::new(Gone {
            answer: BytesMut::from(&[7; 200_000][..]),
            takes: 100,
            at_once: 100,
            is_refusing: true,
            is_flushed: true,
            late: None,
        });
        let mut pipes = Duplex::default();
        pipes.up.push_slice(&[7; 100]);
        let pumped = |cx: &mut Context<'_>| Poll::Ready(wire.pump_shared(&mut pipes, cx));
        assert_eq!(std::future::poll_fn(pumped).await, Ok(true));
        assert_eq!(pipes.down.room(), 0);
        assert!(pipes.down.len() < 100_000);
        assert_eq!(pipes.up.removed(), 100);
    }

    /// Has the whole answer at once, and says of the upload one word after another, the last for ever.
    struct Doubted {
        answer: &'static [u8],
        says: Arc<std::sync::Mutex<VecDeque<Upload>>>,
    }

    impl AsyncRead for Doubted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            buf.put_slice(std::mem::take(&mut self.answer));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Doubted {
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

    impl Below for Doubted {
        fn poll_upload(&self, cx: &mut Context<'_>) -> Poll<Upload> {
            let mut says = self.says.lock().unwrap();
            let now = if says.len() > 1 {
                says.pop_front().unwrap()
            } else {
                says[0]
            };
            if matches!(now, Upload::Asked | Upload::Awaited) {
                cx.waker().wake_by_ref();
            }
            if now == Upload::Asked {
                return Poll::Pending;
            }
            Poll::Ready(now)
        }
    }

    /// The application's end was let through without the server's word. If that turns out to be a
    /// loss, the reader hears of it, after the whole answer.
    #[tokio::test]
    async fn a_loss_after_the_end_of_an_application_is_an_error_after_the_answer() {
        use Upload::{Asked, Awaited, Cut, Open, Taken, Untold};
        let lasts = [(Taken, true), (Untold, true), (Cut, false)];
        for (first, (last, is_whole)) in [Untold, Awaited, Open]
            .into_iter()
            .flat_map(|first| lasts.map(|last| (first, last)))
        {
            let says = Arc::new(std::sync::Mutex::new(VecDeque::from([first])));
            let doubted = Doubted {
                answer: b"answer",
                says: says.clone(),
            };
            let mut stream = LayerStream::new(Box::new(zray_machine::Transparent), doubted);
            stream.write_all(b"upload").await.unwrap();
            stream.shutdown().await.unwrap();
            *says.lock().unwrap() = [Awaited, Awaited, Asked, last].into();
            let mut got = Vec::new();
            let end = stream.read_to_end(&mut got).await;
            assert_eq!(
                (&got[..], end.is_ok()),
                (&b"answer"[..], is_whole),
                "{end:?}"
            );
        }
    }

    /// The server's word may change between any two looks at it, also within one call. Whenever it does, the
    /// writer or the reader hears of the loss.
    #[tokio::test(start_paused = true)]
    async fn a_loss_that_shows_between_two_looks_is_told() {
        // A flush looks once and the end three times; after that the reader does.
        for (flushes, looks) in [(false, 3), (true, 4)] {
            for before in 0..=looks {
                let what = format!("flushes: {flushes}, {before} looks before");
                let says = Arc::new(std::sync::Mutex::new(VecDeque::from([Upload::Untold])));
                let doubted = Doubted {
                    answer: b"answer",
                    says: says.clone(),
                };
                let mut stream = LayerStream::new(Box::new(Transparent), doubted);
                stream.write_all(b"upload").await.unwrap();
                let mut words = VecDeque::from(vec![Upload::Untold; before]);
                words.push_back(Upload::Cut);
                *says.lock().unwrap() = words;
                if flushes {
                    stream.flush().await.expect(&what);
                }
                let written = stream.shutdown().await;
                let mut got = Vec::new();
                let end = stream.read_to_end(&mut got).await;
                assert_eq!(got, b"answer", "{what}");
                let error = written.err().or(end.err()).expect(&what);
                assert!(is_cut(&error), "{what}: {error}");
            }
        }
    }

    /// Takes nothing, and lets so much wait above.
    struct Closed(usize);

    impl AsyncRead for Closed {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Closed {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Closed {
        fn most_above(&self) -> usize {
            self.0
        }
    }

    /// The queues above a connection of its own count together. Above any other each still holds as much
    /// as it may alone.
    #[tokio::test(start_paused = true)]
    async fn an_upload_that_waits_above_its_own_connection_is_bounded() {
        for (most, expected) in [(MOST_HELD, MOST_HELD), (usize::MAX, 2 * 64 * 1024)] {
            let mut stream = LayerStream::new(Box::new(Transparent), Closed(most));
            let mut taken = 0;
            let quiet = Duration::from_millis(100);
            while let Ok(count) = tokio::time::timeout(quiet, stream.write(&[7; 1_000])).await {
                taken += count.unwrap();
            }
            if most == usize::MAX {
                assert!(taken >= expected, "{taken}");
            } else {
                assert_eq!(taken, expected);
            }
        }
    }

    /// Has the whole answer at once and takes nothing.
    struct Stuck {
        answer: &'static [u8],
        says: Arc<std::sync::Mutex<Upload>>,
    }

    impl AsyncRead for Stuck {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            buf.put_slice(std::mem::take(&mut self.answer));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Stuck {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Stuck {
        fn poll_upload(&self, _cx: &mut Context<'_>) -> Poll<Upload> {
            Poll::Ready(*self.says.lock().unwrap())
        }
    }

    /// The end was let through with data still here. It does not leave after the answer either: the reader
    /// hears of that, and not only when somebody else gives up.
    #[tokio::test(start_paused = true)]
    async fn what_never_leaves_is_a_loss_soon_after_the_answer() {
        let says = Arc::new(std::sync::Mutex::new(Upload::Open));
        let stuck = Stuck {
            answer: b"answer",
            says: says.clone(),
        };
        let mut stream = LayerStream::new(Box::new(Transparent), stuck);
        stream.write_all(b"upload").await.unwrap();
        stream.shutdown().await.unwrap();
        *says.lock().unwrap() = Upload::Untold;
        let start = tokio::time::Instant::now();
        // With an empty buffer each time: whoever passes on what it got is given time for that.
        let mut buffer = [0; 16];
        assert_eq!(stream.read(&mut buffer).await.unwrap(), 6);
        assert_eq!(buffer[..6], *b"answer");
        let reading = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buffer));
        let end = reading.await.expect("the reader waits for ever");
        assert!(is_cut(&end.unwrap_err()));
        let took = start.elapsed();
        assert!((2_000..2_100).contains(&took.as_millis()), "{took:?}");
    }

    /// Its answer is given up while somebody asks what became of the upload: after so many times.
    struct GivenUp {
        after: AtomicUsize,
        is_given_up: AtomicBool,
        is_closed: bool,
    }

    impl AsyncRead for GivenUp {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for GivenUp {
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

    impl Below for GivenUp {
        fn poll_upload(&self, _cx: &mut Context<'_>) -> Poll<Upload> {
            let left = self.after.load(Ordering::Relaxed);
            if left > 0 {
                self.after.store(left - 1, Ordering::Relaxed);
                return Poll::Ready(Upload::Open);
            }
            self.is_given_up.store(true, Ordering::Relaxed);
            Poll::Ready(Upload::Cut)
        }

        fn is_closed(&self) -> bool {
            self.is_closed
        }

        fn is_given_up(&self) -> bool {
            self.is_given_up.load(Ordering::Relaxed)
        }
    }

    /// The task of the connection runs on another thread, so that may happen between any two questions.
    #[tokio::test(start_paused = true)]
    async fn a_writer_hears_why_whenever_the_answer_is_given_up() {
        for (does_write, is_closed) in [(true, true), (true, false), (false, true), (false, false)]
        {
            let mut heard = 0;
            for after in 0..8 {
                let below = GivenUp {
                    after: AtomicUsize::new(after),
                    is_given_up: AtomicBool::new(false),
                    is_closed,
                };
                let mut stream = LayerStream::new(Box::new(Transparent), below);
                let result = if does_write {
                    stream.write_all(b"upload").await
                } else {
                    stream.shutdown().await
                };
                let Err(error) = result else {
                    continue;
                };
                // Otherwise the server's close is all there is to tell.
                if stream.wire.io.is_given_up() {
                    let reason = DialError::from_io(Stage::Proxy, &error).reason;
                    assert_eq!(reason, Reason::Unread, "{does_write} {is_closed} {after}");
                    heard += 1;
                }
            }
            assert!(heard > 0, "{does_write} {is_closed}");
        }
    }

    /// The server has ended, and for twice [`STILL_LIMIT`] after the application's end nobody knows whether it took
    /// the last. Then that is lost. From half of that on only the end of the answer waits, but so many questions
    /// still get the word from before.
    struct Doubtful {
        ended: Option<tokio::time::Instant>,
        left: AtomicUsize,
    }

    impl AsyncRead for Doubtful {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Doubtful {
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

        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.ended.get_or_insert_with(tokio::time::Instant::now);
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Doubtful {
        fn poll_upload(&self, _cx: &mut Context<'_>) -> Poll<Upload> {
            let Some(ended) = self.ended else {
                return Poll::Ready(Upload::Open);
            };
            let waited = ended.elapsed();
            if waited >= 2 * STILL_LIMIT {
                return Poll::Ready(Upload::Cut);
            }
            let left = self.left.load(Ordering::Relaxed);
            if waited < STILL_LIMIT || left > 0 {
                if waited >= STILL_LIMIT {
                    self.left.store(left - 1, Ordering::Relaxed);
                }
                return Poll::Pending;
            }
            Poll::Ready(Upload::Awaited)
        }
    }

    /// The task of the connection runs on another thread, so its word may change between any two questions.
    /// When the reader has had its end, only the writer can still hear of a loss.
    #[tokio::test(start_paused = true)]
    async fn a_writer_hears_of_a_loss_whenever_the_word_about_it_changes() {
        for left in 0..8 {
            let below = Doubtful {
                ended: None,
                left: AtomicUsize::new(left),
            };
            let mut stream = LayerStream::new(Box::new(Transparent), below);
            stream.write_all(b"upload").await.unwrap();
            assert_eq!(stream.read_to_end(&mut Vec::new()).await.unwrap(), 0);
            let mut ending = std::pin::pin!(stream.shutdown());
            let end = loop {
                let asked = tokio::time::timeout(Duration::from_millis(100), ending.as_mut());
                if let Ok(end) = asked.await {
                    break end;
                }
            };
            assert!(end.as_ref().is_err_and(is_cut), "{left}: {end:?}");
        }
    }

    /// Takes a byte every 1.5 s. What it loses the reader would hear of.
    struct Slow {
        pause: Pin<Box<Sleep>>,
        taken: usize,
    }

    impl Slow {
        const PAUSE: Duration = Duration::from_millis(1_500);
    }

    impl AsyncRead for Slow {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Slow {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _data: &[u8],
        ) -> Poll<io::Result<usize>> {
            ready!(self.pause.as_mut().poll(cx));
            self.pause = Box::pin(tokio::time::sleep(Self::PAUSE));
            self.taken += 1;
            Poll::Ready(Ok(1))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Slow {
        fn poll_upload(&self, _cx: &mut Context<'_>) -> Poll<Upload> {
            Poll::Ready(Upload::Awaited)
        }
    }

    /// Only a standstill lets the end through before the data.
    #[tokio::test(start_paused = true)]
    async fn the_end_waits_for_an_upload_that_moves_slowly() {
        let slow = Slow {
            pause: Box::pin(tokio::time::sleep(Slow::PAUSE)),
            taken: 0,
        };
        let mut stream = LayerStream::new(Box::new(Transparent), slow);
        stream.write_all(&[7; 20]).await.unwrap();
        let ending = tokio::time::timeout(Duration::from_secs(60), stream.shutdown()).await;
        ending.expect("the end waits for ever").unwrap();
        assert_eq!(stream.wire.io.taken, 20);
    }

    /// Has the whole answer at once, and no room before it has to [take all](Below::take_all).
    struct Full {
        answer: &'static [u8],
        says: Upload,
        takes_all: bool,
        taken: usize,
        is_shut: bool,
    }

    impl AsyncRead for Full {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            buf.put_slice(std::mem::take(&mut self.answer));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Full {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.takes_all {
                return Poll::Pending;
            }
            self.taken += data.len();
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.is_shut = true;
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Full {
        fn take_all(&mut self) {
            self.takes_all = true;
        }

        /// It does not leave from there either.
        fn is_drained(&self) -> bool {
            self.taken == 0
        }

        fn poll_upload(&self, _cx: &mut Context<'_>) -> Poll<Upload> {
            match self.says {
                // See `StreamEntry::known_upload`.
                Upload::Asked if self.is_shut => Poll::Pending,
                known => Poll::Ready(known),
            }
        }
    }

    /// The application may leave after its end, so nothing stays with it: the stream below has the rest and
    /// the end. If the rest stays there after the answer, that is a loss as well.
    #[tokio::test(start_paused = true)]
    async fn an_end_that_is_let_through_leaves_nothing_behind() {
        for says in [Upload::Awaited, Upload::Asked] {
            let full = Full {
                answer: b"answer",
                says,
                takes_all: false,
                taken: 0,
                is_shut: false,
            };
            let mut stream = LayerStream::new(Box::new(Transparent), full);
            stream.write_all(&[7; 100_000]).await.unwrap();
            // Once is enough.
            for expected in [2_000, 0] {
                let started = tokio::time::Instant::now();
                stream.shutdown().await.unwrap();
                let took = started.elapsed().as_millis();
                assert!(
                    (expected..expected + 100).contains(&took),
                    "{says:?}: {took} ms"
                );
                let below = &stream.wire.io;
                assert_eq!((below.taken, below.is_shut), (100_000, true), "{says:?}");
            }
            stream.wire.io.says = Upload::Untold;
            let mut got = Vec::new();
            let limit = Duration::from_secs(10);
            let reading = tokio::time::timeout(limit, stream.read_to_end(&mut got));
            let end = reading.await.expect("the reader waits for ever");
            assert_eq!(got, b"answer");
            assert!(is_cut(&end.unwrap_err()), "{says:?}");
        }
    }

    /// The server has answered and ended. What is written after that is lost.
    struct Ended {
        answer: BytesMut,
        /// Of the upload until then.
        said: Upload,
        /// The connection broke after the answer.
        is_broken: bool,
    }

    impl Ended {
        fn stream(answer: &[u8], said: Upload) -> LayerStream<Self> {
            let ended = Self {
                answer: BytesMut::from(answer),
                said,
                is_broken: false,
            };
            LayerStream::new(Box::new(Transparent), ended)
        }

        fn broken(answer: &[u8]) -> LayerStream<Self> {
            let mut stream = Self::stream(answer, Upload::Untold);
            stream.wire.io.is_broken = true;
            stream
        }
    }

    /// What it writes, a flush and its end.
    async fn upload(stream: &mut LayerStream<Ended>, count: usize) -> io::Result<()> {
        stream.write_all(&vec![7; count]).await?;
        stream.flush().await?;
        stream.shutdown().await
    }

    impl AsyncRead for Ended {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.answer.is_empty() && self.is_broken {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            let count = buf.remaining().min(self.answer.len());
            buf.put_slice(&self.answer.split_to(count));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Ended {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.is_broken {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            self.said = Upload::Cut;
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Ended {
        fn poll_upload(&self, _cx: &mut Context<'_>) -> Poll<Upload> {
            Poll::Ready(self.said)
        }
    }

    /// `copy_bidirectional` gives up at the first error of either half, so an error of the writer must not
    /// come before the whole answer. A goodbye to a server that has left is no loss.
    #[tokio::test]
    async fn a_loss_does_not_cost_the_rest_of_the_answer() {
        let answer: Vec<u8> = (0..=250).cycle().take(1_000_000).collect();
        for (stream, late, is_ordinary) in [
            (Ended::stream(&answer, Upload::Taken), 24, true),
            (Ended::stream(&answer, Upload::Cut), 24, false),
            (Ended::stream(&answer, Upload::Taken), 100_000, false),
            (Ended::broken(&answer), 100_000, false),
        ] {
            let what = format!("{:?}, {late}", stream.wire.io.said);
            let mut stream = stream;
            let (mut near, far) = tokio::io::duplex(1_000);
            let copying =
                async move { tokio::io::copy_bidirectional(&mut near, &mut stream).await };
            let using = async move {
                let (mut reader, mut writer) = tokio::io::split(far);
                let mut got = vec![0; 10_000];
                reader.read_exact(&mut got).await.unwrap();
                let writing = async {
                    let _ = writer.write_all(&vec![21; late]).await;
                    let _ = writer.shutdown().await;
                };
                let ((), end) = tokio::join!(writing, reader.read_to_end(&mut got));
                end.unwrap();
                got
            };
            let both = async { tokio::join!(copying, using) };
            let both = tokio::time::timeout(Duration::from_secs(20), both).await;
            let (copied, got) = both.expect(&what);
            assert_eq!(got.len(), answer.len(), "{what}");
            assert!(got == answer, "{what}: other bytes");
            assert_eq!(copied.is_ok(), is_ordinary, "{what}: {copied:?}");
        }
    }

    /// Nobody reads: the error comes in the end, and the answer is still there.
    #[tokio::test(start_paused = true)]
    async fn the_writers_error_waits_30_s_for_the_reader() {
        for mut stream in [
            Ended::stream(b"answer", Upload::Cut),
            Ended::broken(b"answer"),
        ] {
            let started = tokio::time::Instant::now();
            upload(&mut stream, 300_000).await.unwrap_err();
            let waited = started.elapsed();
            assert!((29..32).contains(&waited.as_secs()), "{waited:?}");
            stream.write_all(b"more").await.unwrap_err();
            assert_eq!(started.elapsed(), waited, "the second error waits, too");
            let mut got = [0; 6];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"answer");
        }
    }

    /// There is no answer to wait for, and whoever wants to repeat must not wait. The reason is the real one.
    #[tokio::test(start_paused = true)]
    async fn without_an_answer_the_writer_hears_of_a_loss_at_once() {
        let started = tokio::time::Instant::now();
        let error = upload(&mut Ended::broken(b""), 300_000).await.unwrap_err();
        assert!(!is_cut(&error), "{error}");
        let error = upload(&mut Ended::stream(b"", Upload::Cut), 300_000).await;
        assert!(is_cut(&error.unwrap_err()));
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    /// An early answer to a request that was not wanted.
    #[tokio::test(start_paused = true)]
    async fn a_flush_does_not_wait_for_the_reader() {
        for mut stream in [
            Ended::stream(b"answer", Upload::Taken),
            Ended::broken(b"answer"),
        ] {
            let started = tokio::time::Instant::now();
            stream.write_all(&[7; 20_000]).await.unwrap();
            stream.flush().await.unwrap();
            let mut got = [0; 6];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"answer");
            assert_eq!(started.elapsed(), Duration::ZERO);
            assert!(
                stream.read(&mut got).await.is_err(),
                "nobody tells of the loss"
            );
        }
    }

    /// The time to read it begins with the loss, not with the last read before a long silence.
    #[tokio::test(start_paused = true)]
    async fn an_answer_after_a_long_silence_is_read_before_the_writers_error() {
        let (near, mut far) = tokio::io::duplex(100_000);
        let mut stream = LayerStream::new(Box::new(Transparent), near);
        far.write_all(b"first").await.unwrap();
        stream.read_exact(&mut [0; 5]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(40)).await;
        far.write_all(b"answer").await.unwrap();
        drop(far);
        let (mut reader, mut writer) = tokio::io::split(stream);
        let mut got = Vec::new();
        let writing = async {
            for _ in 0..3 {
                writer.write_all(b"upload").await?;
            }
            io::Result::Ok(())
        };
        // The writer goes first, and its error ends both.
        let both: io::Result<_> = tokio::try_join!(writing, reader.read_to_end(&mut got));
        both.unwrap_err();
        assert_eq!(got, b"answer");
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_few_last_words_are_no_loss() {
        for (count, is_ordinary) in [(16 * 1024, true), (17 * 1024, false)] {
            let mut stream = Ended::stream(b"answer", Upload::Taken);
            let written = upload(&mut stream, count).await;
            assert_eq!(written.is_ok(), is_ordinary, "{count}: {written:?}");
        }
    }

    /// Whoever reads on after an error need not wait, and asks for the reason: the local proxy does.
    #[tokio::test]
    async fn a_write_that_waits_for_the_reader_has_its_reason() {
        for count in [17 * 1024, 24] {
            let mut stream = Ended::stream(&[7; 100_000], Upload::Taken);
            stream.write_all(&[7; 24]).await.unwrap();
            assert!(Stream::upload_error(&stream).is_none(), "last words");
            let data = vec![7; count];
            let written =
                tokio::time::timeout(Duration::from_millis(50), stream.write(&data)).await;
            let is_waiting = written.is_err();
            assert_eq!(is_waiting, count > 24);
            assert_eq!(Stream::upload_error(&stream).is_some(), is_waiting);
        }
    }

    #[tokio::test]
    async fn a_write_after_the_end_that_was_read_is_an_error() {
        for said in [Upload::Taken, Upload::Cut] {
            let mut stream = Ended::stream(b"answer", said);
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"answer");
            let goodbye = stream.write_all(&[21; 24]).await;
            // Until then nobody knows that the server takes nothing.
            assert_eq!(goodbye.is_ok(), said == Upload::Taken);
            assert!(is_cut(&stream.write_all(b"more").await.unwrap_err()));
            assert!(is_cut(&stream.flush().await.unwrap_err()));
            assert!(is_cut(&stream.shutdown().await.unwrap_err()));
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

    /// Four bytes are a packet. Takes none from the application.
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
            if wire.down.is_finished() {
                app.down.finish();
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

    /// The server has ended its side and still takes ours: nobody reads there any more.
    #[tokio::test]
    async fn packets_after_the_servers_end_are_refused() {
        let limit = Duration::from_secs(5);
        let target = Target::from(std::net::SocketAddr::from(([127, 0, 0, 1], 9)));
        // More than the queue holds: then the end shows only when somebody reads.
        for count in [0, 1, 70] {
            let (io, mut server) = tokio::io::duplex(4_096);
            server.write_all(&vec![7; 4 * count]).await.unwrap();
            server.shutdown().await.unwrap();
            let opening = Opening::silent(Instant::now() + limit, 1);
            let UdpSession {
                mut sender,
                mut receiver,
            } = packet_session(Box::new(Fours), io, &opening);
            let target = target.clone();
            let sending = tokio::spawn(async move {
                loop {
                    let sent = sender.send_to(Bytes::from_static(b"late"), &target).await;
                    if let Err(error) = sent {
                        break error;
                    }
                }
            });
            // Until the sender waits for room, if it has not heard of the end.
            tokio::task::yield_now().await;
            for _ in 0..count {
                let next = tokio::time::timeout(limit, receiver.recv_from()).await;
                assert!(next.expect("a packet").unwrap().is_some());
            }
            let next = tokio::time::timeout(limit, receiver.recv_from()).await;
            assert!(next.expect("an end").unwrap().is_none());
            let error = tokio::time::timeout(limit, sending).await;
            let error = error.expect("the sender hears of the end").unwrap();
            assert_eq!((error.stage, error.reason), (Stage::Proxy, Reason::Closed));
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

    /// The application reads nothing, and its pipe is full: all of its upload arrives nevertheless,
    /// and its end. The answer waits for as long as it takes.
    #[tokio::test]
    async fn an_upload_arrives_beside_an_unread_answer() {
        const SIZE: usize = 1_000_000;
        let (near, far) = tokio::io::duplex(16 * 1024);
        let mut stream =
            LayerStream::new(Box::new(Transparent), near).parting(Parting::new(true, true));
        let bytes = |seed: usize| -> Vec<u8> {
            let bytes = (0..SIZE).map(|place| (place / 7 + seed) as u8);
            bytes.collect()
        };
        let (question, answer) = (bytes(0), bytes(1));
        let (mut reader, mut writer) = tokio::io::split(far);
        let answering = tokio::spawn({
            let answer = answer.clone();
            async move {
                writer.write_all(&answer).await.unwrap();
                writer.shutdown().await.unwrap();
            }
        });
        let limit = Duration::from_secs(10);
        let upload = async {
            stream.write_all(&question).await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let mut arrived = Vec::new();
        let arriving = reader.read_to_end(&mut arrived);
        let both = async { tokio::join!(upload, arriving) };
        let (_, end) = tokio::time::timeout(limit, both)
            .await
            .expect("the upload hangs");
        end.unwrap();
        assert!(arrived == question);
        assert_eq!(stream.app.down.room(), 0);
        assert!(!answering.is_finished());
        let mut got = Vec::new();
        let reading = tokio::time::timeout(limit, stream.read_to_end(&mut got)).await;
        reading.expect("the answer hangs").unwrap();
        assert!(got == answer);
        answering.await.unwrap();
    }

    /// Tells the application's end late.
    struct EndsLate(LateEnd);

    impl Layer for EndsLate {
        fn advance(
            &mut self,
            env: &mut Env<'_>,
            app: &mut Duplex,
            wire: &mut Duplex,
        ) -> Result<(), DialError> {
            while let Some(chunk) = app.up.pop() {
                wire.up.push(chunk);
            }
            wire.down.forward(&mut app.down);
            self.0.advance(env, app, wire);
            Ok(())
        }

        fn wake_at(&self) -> Option<Instant> {
            self.0.wake_at()
        }
    }

    /// The application has sent its end and reads with long pauses. The rest of the answer lies in the
    /// socket all the time, so the server must not hear of the end yet: it could drop that rest.
    #[tokio::test]
    async fn the_end_waits_for_an_application_that_reads_slowly() {
        const QUIET: Duration = Duration::from_millis(300);
        let (near, mut far) = tokio::io::duplex(2_000_000);
        let layer = Box::new(EndsLate(LateEnd::after(QUIET)));
        let mut stream = LayerStream::new(layer, near);
        let sent: Vec<u8> = (0..1_000_000).map(|place| (place / 7) as u8).collect();
        far.write_all(&sent).await.unwrap();
        let server = tokio::spawn(async move {
            assert_eq!(far.read(&mut [0; 9]).await.unwrap(), 0);
            far.shutdown().await.unwrap();
        });
        let mut got = vec![0; READ_SIZE];
        stream.read_exact(&mut got).await.unwrap();
        // The server is told only later, and this does not wait for it.
        let _ = tokio::time::timeout(Duration::from_millis(1), stream.shutdown()).await;
        for _ in 0..5 {
            tokio::time::sleep(3 * QUIET).await;
            let mut more = vec![0; READ_SIZE];
            stream.read_exact(&mut more).await.unwrap();
            got.extend(more);
            assert!(!server.is_finished(), "told after {} bytes", got.len());
        }
        stream.read_to_end(&mut got).await.unwrap();
        assert!(got == sent);
        server.await.unwrap();
    }

    /// Fails once it is told to, when all that came before has been read.
    struct Breaks {
        io: tokio::io::DuplexStream,
        is_broken: Arc<AtomicBool>,
    }

    impl AsyncRead for Breaks {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let result = Pin::new(&mut self.io).poll_read(cx, buf);
            if result.is_pending() && self.is_broken.load(Ordering::Relaxed) {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            result
        }
    }

    impl AsyncWrite for Breaks {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.io).poll_write(cx, data)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    impl Below for Breaks {}

    /// What the server says while nobody reads.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Meanwhile {
        More,
        End,
        Break,
    }

    /// The application has sent its end and heard a part of the answer. Then nobody reads for longer than
    /// the server may be silent, because the application's own client takes no more. What the server
    /// says in that time is what the application gets.
    #[tokio::test]
    async fn what_came_while_nobody_read_is_no_silence() {
        const PATIENCE: Duration = Duration::from_secs(3);
        let mut cases = tokio::task::JoinSet::new();
        for (is_end_answered, tells_late, meanwhile) in [true, false]
            .into_iter()
            .flat_map(|answered| [true, false].map(|late| (answered, late)))
            .flat_map(|(answered, late)| {
                use Meanwhile::{Break, End, More};
                [More, End, Break].map(|meanwhile| (answered, late, meanwhile))
            })
        {
            cases.spawn(async move {
                let what = format!("answered {is_end_answered}, late {tells_late}, {meanwhile:?}");
                let (io, mut far) = tokio::io::duplex(100_000);
                let is_broken = Arc::new(AtomicBool::new(false));
                let near = Breaks {
                    io,
                    is_broken: is_broken.clone(),
                };
                let layer: Box<dyn Layer> = if tells_late {
                    Box::new(EndsLate(LateEnd::after(PATIENCE)))
                } else {
                    Box::new(Transparent)
                };
                let parting = Parting::new(is_end_answered, true).patient_for(PATIENCE);
                let mut stream = LayerStream::new(layer, near).parting(parting);
                far.write_all(b"one").await.unwrap();
                let mut got = [0; 9];
                assert_eq!(stream.read(&mut got).await.unwrap(), 3, "{what}");
                let soon = Duration::from_millis(100);
                let _ = tokio::time::timeout(soon, stream.shutdown()).await;
                let silent = tokio::time::timeout(soon, stream.read(&mut got)).await;
                assert!(silent.is_err(), "{what}: {silent:?}");
                match meanwhile {
                    Meanwhile::More => far.write_all(b"more").await.unwrap(),
                    Meanwhile::End => far.shutdown().await.unwrap(),
                    Meanwhile::Break => is_broken.store(true, Ordering::Relaxed),
                }
                tokio::time::sleep(PATIENCE * 2).await;
                let read = stream.read(&mut got).await;
                match meanwhile {
                    Meanwhile::More => {
                        assert_eq!(read.unwrap(), 4, "{what}");
                        // The server has not heard of the end: it might drop the rest.
                        if tells_late {
                            let told = tokio::time::timeout(soon, far.read(&mut [0; 9])).await;
                            assert!(told.is_err(), "{what}: {told:?}");
                        }
                        far.write_all(b"rest").await.unwrap();
                        far.shutdown().await.unwrap();
                        let mut rest = Vec::new();
                        stream.read_to_end(&mut rest).await.unwrap();
                        assert_eq!(rest, b"rest", "{what}");
                    }
                    Meanwhile::End => assert_eq!(read.expect(&what), 0),
                    Meanwhile::Break => {
                        let error = read.expect_err(&what);
                        assert!(!error.to_string().contains("silent"), "{what}: {error}");
                    }
                }
            });
        }
        while let Some(case) = cases.join_next().await {
            case.unwrap();
        }
    }

    /// Takes nothing of an answer until four bytes of it are there. Says "bye" at the application's end.
    struct Gathers {
        wakes_at: Option<Instant>,
    }

    impl Layer for Gathers {
        fn advance(
            &mut self,
            env: &mut Env<'_>,
            app: &mut Duplex,
            wire: &mut Duplex,
        ) -> Result<(), DialError> {
            self.wakes_at = self.wakes_at.filter(|at| env.now < *at);
            while let Some(chunk) = app.up.pop() {
                wire.up.push(chunk);
            }
            if app.up.is_finished() && !wire.up.is_ended() {
                wire.up.push_slice(b"bye");
                wire.up.finish();
            }
            if wire.down.len() >= 4 {
                wire.down.forward(&mut app.down);
            }
            Ok(())
        }

        fn wake_at(&self) -> Option<Instant> {
            self.wakes_at
        }
    }

    /// The server takes nothing any more, nobody reads for a while, and what comes first then is only a
    /// part of a piece. The answer goes on all the same.
    #[tokio::test]
    async fn a_part_of_an_answer_after_a_refusal_is_waited_for() {
        /// Refuses every write.
        struct Refuses(tokio::io::DuplexStream);

        impl AsyncRead for Refuses {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for Refuses {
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

        impl Below for Refuses {}

        let (near, mut far) = tokio::io::duplex(1000);
        let mut stream = LayerStream::new(Box::new(Gathers { wakes_at: None }), Refuses(near));
        let _ = stream.write(b"upload").await;
        let soon = Duration::from_millis(50);
        let mut got = [0; 9];
        let read = tokio::time::timeout(soon, stream.read(&mut got)).await;
        assert!(read.is_err(), "{read:?}");
        tokio::time::sleep(REFUSAL_LIMIT + soon * 4).await;
        far.write_all(b"an").await.unwrap();
        let read = tokio::time::timeout(soon, stream.read(&mut got)).await;
        assert!(read.is_err(), "{read:?}");
        far.write_all(b"swer").await.unwrap();
        assert_eq!(stream.read(&mut got).await.unwrap(), 6);
    }

    /// Notes what has come when its time is over.
    struct Notes {
        at: Option<Instant>,
        seen: Seen,
    }

    impl Layer for Notes {
        fn advance(
            &mut self,
            env: &mut Env<'_>,
            _app: &mut Duplex,
            wire: &mut Duplex,
        ) -> Result<(), DialError> {
            if self.at.is_some_and(|at| env.now >= at) {
                self.at = None;
                locked(&self.seen)[1] = Some((wire.up.len(), wire.down.len()));
            }
            Ok(())
        }

        fn wake_at(&self) -> Option<Instant> {
            self.at
        }
    }

    /// It takes nothing, so it may be over before the layer has its turn. But the layer hears what has come before
    /// its time counts.
    #[tokio::test]
    async fn an_empty_write_after_a_long_pause_reads_first() {
        let soon = Duration::from_millis(500);
        for late in [LATE / 5, LATE * 2] {
            let (near, mut far) = tokio::io::duplex(1000);
            let seen = Arc::default();
            let layer = Notes {
                at: Some(Instant::now() + soon),
                seen: Arc::clone(&seen),
            };
            let mut stream = LayerStream::new(Box::new(layer), near);
            let read = tokio::time::timeout(soon / 50, stream.read(&mut [0; 9])).await;
            assert!(read.is_err(), "{read:?}");
            far.write_all(b"word").await.unwrap();
            tokio::time::sleep(soon + late).await;
            assert_eq!(stream.write(&[]).await.unwrap(), 0);
            let read = tokio::time::timeout(LATE, stream.read(&mut [0; 9])).await;
            assert!(read.is_err(), "{read:?}");
            assert_eq!(locked(&seen)[1], Some((0, 4)), "{late:?} late");
        }
    }

    /// One write comes after a time of the layer has run out, and nobody touches the stream again. Its task may
    /// have done much before.
    #[tokio::test]
    async fn what_is_written_late_does_not_stay_here() {
        let soon = Duration::from_millis(50);
        let mut cases = tokio::task::JoinSet::new();
        // Tokio lets a task do 128 things at a time.
        for done in 0..=130 {
            for pause in [soon * 2, LATE + soon * 2] {
                cases.spawn(async move {
                    let (near, mut far) = tokio::io::duplex(1000);
                    let layer = Gathers {
                        wakes_at: Some(Instant::now() + soon),
                    };
                    let mut stream = LayerStream::new(Box::new(layer), near);
                    let read = tokio::time::timeout(soon / 5, stream.read(&mut [0; 9])).await;
                    assert!(read.is_err(), "{read:?}");
                    let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
                    for _ in 0..done {
                        sender.send(()).unwrap();
                    }
                    tokio::time::sleep(pause).await;
                    for _ in 0..done {
                        receiver.recv().await.unwrap();
                    }
                    stream.write_all(b"upload").await.unwrap();
                    let mut got = [0; 6];
                    let come = tokio::time::timeout(soon * 40, far.read_exact(&mut got)).await;
                    assert!(
                        come.is_ok(),
                        "{pause:?} later, {done} done: nothing has come"
                    );
                    assert_eq!(&got, b"upload");
                    drop(stream);
                });
            }
        }
        while let Some(case) = cases.join_next().await {
            case.unwrap();
        }
    }

    /// A task that has done much ends the stream after a time of the layer has run out.
    #[tokio::test]
    async fn the_last_words_of_a_layer_leave_with_a_late_turn() {
        let (near, mut far) = tokio::io::duplex(1000);
        let soon = Duration::from_millis(50);
        let layer = Gathers {
            wakes_at: Some(Instant::now() + soon),
        };
        let mut stream = LayerStream::new(Box::new(layer), near);
        let read = tokio::time::timeout(soon / 5, stream.read(&mut [0; 9])).await;
        assert!(read.is_err(), "{read:?}");
        tokio::time::sleep(soon * 2).await;
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        for _ in 0..10_000 {
            sender.send(()).unwrap();
        }
        let mut is_first = true;
        std::future::poll_fn(|cx| {
            if std::mem::take(&mut is_first) {
                while tokio::task::coop::has_budget_remaining() {
                    assert!(receiver.poll_recv(cx).is_ready());
                }
            }
            Pin::new(&mut stream).poll_shutdown(cx)
        })
        .await
        .unwrap();
        drop(stream);
        let mut said = Vec::new();
        far.read_to_end(&mut said).await.unwrap();
        assert_eq!(said, b"bye");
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

    /// Takes nothing from its first streams, so many, until it is told about the network.
    struct Holds {
        inner: OneEach,
        piece: usize,
        held: u64,
    }

    impl Multiplexer for Holds {
        fn max_piece(&self) -> usize {
            self.piece
        }

        fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
            self.inner.advance(env, streams, links);
            for (id, entry) in streams.iter_mut() {
                if id.0 >= self.held {
                    entry.pipes.up.skip(usize::MAX);
                }
            }
        }

        fn network_changed(&mut self, _now: Instant) {
            self.held = 0;
        }
    }

    /// A stream of its own over the shared connection.
    async fn stream(shared: &Shared, listener: &TcpListener) -> LayerStream<SharedStream> {
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
        let below = shared
            .open(&connector(listener), Alpn::Default, &opening)
            .await;
        LayerStream::new(Box::new(Transparent), below.unwrap())
    }

    /// Writes `data` again and again until nothing is taken any more. How much was.
    async fn fill(stream: &mut LayerStream<SharedStream>, data: &[u8]) -> usize {
        let mut taken = 0;
        let quiet = Duration::from_millis(200);
        while let Ok(count) = tokio::time::timeout(quiet, stream.write(data)).await {
            let count = count.unwrap();
            assert!(count <= SHARED_PIECE, "{count}");
            taken += count;
        }
        taken
    }

    /// Tells `shared` about the network while a writer waits.
    async fn tell(shared: &Shared) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        shared.network_changed();
    }

    /// All queues above a shared connection hold together what one of them may, and whoever waits
    /// for room there goes on when some is taken.
    #[tokio::test]
    async fn the_queues_above_a_shared_connection_count_together() {
        const LARGE: usize = 1_000_000;
        for (piece, size, held) in [
            (usize::MAX, LARGE, MOST_HELD),
            (16_367, LARGE, 4 * 16_367),
            (usize::MAX, 100, MOST_HELD),
            (16_367, 100, MOST_HELD / 100 * 100),
            (16_367, 1, MOST_HELD),
        ] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let shared = Shared::new(Box::new(Holds {
                inner: OneEach::default(),
                piece,
                held: 1,
            }));
            let mut stream = stream(&shared, &listener).await;
            let data = vec![7; size];
            assert_eq!(fill(&mut stream, &data).await, held, "{piece}, {size}");
            let rest = async {
                for _ in 0..(200_000 / size).max(1) {
                    stream.write_all(&data).await.unwrap();
                }
            };
            let both = async { tokio::join!(rest, tell(&shared)) };
            let both = tokio::time::timeout(Duration::from_secs(5), both).await;
            both.expect("the writer was woken");
        }
    }

    /// What one stream cannot get rid of takes no room from the others, neither while its writer
    /// waits nor after it is gone.
    #[tokio::test]
    async fn a_full_stream_does_not_hold_up_the_others() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let shared = Shared::new(Box::new(Holds {
            inner: OneEach::default(),
            piece: 16_367,
            held: 1,
        }));
        let data = vec![7; 1_000_000];
        let limit = Duration::from_secs(5);
        let mut full = stream(&shared, &listener).await;
        fill(&mut full, &data).await;
        let mut beside = stream(&shared, &listener).await;
        let waiting = full.write_all(&data);
        let written = tokio::time::timeout(limit, async {
            tokio::select! {
                _ = waiting => panic!("nothing takes it"),
                written = beside.write_all(&data) => written,
            }
        });
        written.await.expect("room of its own").unwrap();
        drop(full);
        let mut later = stream(&shared, &listener).await;
        for stream in [&mut beside, &mut later] {
            let written = tokio::time::timeout(limit, stream.write_all(&data)).await;
            written.expect("room of its own").unwrap();
        }
    }

    /// Takes nothing, sends without end, and fails when told about the network.
    #[derive(Default)]
    struct Drowns {
        inner: OneEach,
        is_over: bool,
    }

    impl Multiplexer for Drowns {
        fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
            self.inner.advance(env, streams, links);
            for (_, entry) in streams.iter_mut() {
                while entry.pipes.down.room() > 0 {
                    entry.pipes.down.push_slice(&[7; READ_SIZE]);
                }
                if self.is_over {
                    entry.state = StreamState::Failed(stream_gone());
                }
            }
        }

        fn network_changed(&mut self, _now: Instant) {
            self.is_over = true;
        }
    }

    /// All of it waits in the shared part, so no write of ours meets the failure. Nobody reads the
    /// answer, so the error comes only after [`UNREAD_LIMIT`].
    #[tokio::test]
    async fn a_writer_without_room_hears_of_a_failure() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let shared = Shared::new(Box::new(Drowns::default()));
        let mut stream = stream(&shared, &listener).await;
        let data = vec![7; 1_000_000];
        assert_eq!(fill(&mut stream, &data).await, MOST_HELD);
        let both = async { tokio::join!(stream.write_all(&data), tell(&shared)) };
        // The connection is open and the failure comes from the machine, so nothing waits for the network.
        tokio::time::pause();
        let both = tokio::time::timeout(UNREAD_LIMIT + Duration::from_secs(5), both).await;
        assert!(both.expect("the writer was woken").0.is_err());
    }

    /// Frames of one size; takes 1000 bytes every millisecond.
    struct Sips {
        piece: usize,
        pause: Pin<Box<Sleep>>,
    }

    impl AsyncRead for Sips {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Sips {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.pause.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            let next = tokio::time::Instant::now() + Duration::from_millis(1);
            self.pause.as_mut().reset(next);
            Poll::Ready(Ok(data.len().min(1_000)))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Sips {
        fn max_piece(&self) -> usize {
            self.piece
        }

        fn most_above(&self) -> usize {
            MOST_HELD
        }
    }

    struct IsWoken(AtomicBool);

    impl std::task::Wake for IsWoken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    /// With frames a write waits for room for a whole one, and under a full ceiling there is seldom any.
    /// The writer is woken all the same, also when only the reader moves what waits.
    #[tokio::test(start_paused = true)]
    async fn a_writer_of_frames_under_a_full_ceiling_is_woken() {
        const LIMIT: usize = 1024 * 1024;
        let data = vec![7; 100_000];
        for piece in [1_000, 16_000, 40_000] {
            let ceiling = Ceiling::new(LIMIT);
            let full = ceiling.share();
            full.set(Place::Above, LIMIT);
            let new = || {
                let pause = Box::pin(tokio::time::sleep(Duration::ZERO));
                let stream = LayerStream::new(Box::new(Transparent), Sips { piece, pause });
                stream.under(Some(ceiling.share()))
            };
            let limit = Duration::from_secs(10);
            let mut stream = new();
            let written = tokio::time::timeout(limit, stream.write_all(&data)).await;
            written.expect("the writer was woken").unwrap();
            drop(stream);

            let mut stream = new();
            let is_woken = Arc::new(IsWoken(true.into()));
            let waker = Waker::from(is_woken.clone());
            let mut taken = 0;
            let both = std::future::poll_fn(|cx| {
                loop {
                    let mut buffer = [0; 1];
                    let mut buffer = ReadBuf::new(&mut buffer);
                    let read = Pin::new(&mut stream).poll_read(cx, &mut buffer);
                    assert!(read.is_pending());
                    if taken == data.len() {
                        return Poll::Ready(());
                    }
                    if !is_woken.0.swap(false, Ordering::Relaxed) {
                        return Poll::Pending;
                    }
                    let writer = &mut Context::from_waker(&waker);
                    let written = Pin::new(&mut stream).poll_write(writer, &data[taken..]);
                    if let Poll::Ready(count) = written {
                        taken += count.unwrap();
                        is_woken.0.store(true, Ordering::Relaxed);
                    }
                }
            });
            let both = tokio::time::timeout(limit, both).await;
            both.unwrap_or_else(|_| panic!("frames of {piece}: the writer sleeps"));
        }
    }

    /// Under a full ceiling a slow line takes an upload a little at a time. It still comes in large
    /// pieces, also without frames, and it does come.
    #[tokio::test]
    async fn an_upload_under_a_full_ceiling_comes_in_large_pieces() {
        const LIMIT: usize = 1024 * 1024;
        const SIZE: usize = 300_000;
        let ceiling = Ceiling::new(LIMIT);
        let full = ceiling.share();
        full.set(Place::Above, LIMIT);
        let (near, mut far) = tokio::io::duplex(100);
        let mut stream = LayerStream::new(Box::new(Transparent), near).under(Some(ceiling.share()));
        let writing = async {
            let data = vec![7; SIZE];
            let mut taken = 0;
            while taken < SIZE {
                let count = stream.write(&data[taken..]).await.unwrap();
                taken += count;
                assert!(count >= ALWAYS / 2 || taken == SIZE, "{count}");
                assert!(ceiling.kept() <= LIMIT + ALWAYS);
            }
            stream.flush().await.unwrap();
        };
        let reading = async {
            let mut all = vec![0; SIZE];
            far.read_exact(&mut all).await.unwrap();
        };
        let both = async { tokio::join!(writing, reading) };
        let both = tokio::time::timeout(Duration::from_secs(20), both).await;
        both.expect("the writer was woken");
    }

    /// Two hundred uploads that nothing leaves: they stay under the ceiling, a small message still goes
    /// out, and when the network takes something, everybody goes on.
    #[tokio::test]
    async fn all_uploads_stay_under_one_ceiling() {
        const LIMIT: usize = 4 * 1024 * 1024;
        const COUNT: usize = 200;
        for piece in [usize::MAX, 16_367] {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let connector = connector(&listener);
            // The system keeps only so many that nobody accepts, and the next ones wait in vain.
            tokio::spawn(async move {
                let mut accepted = Vec::new();
                while let Ok((stream, _)) = listener.accept().await {
                    accepted.push(stream);
                }
            });
            let shared = Shared::new(Box::new(Holds {
                inner: OneEach::default(),
                piece,
                held: u64::MAX,
            }));
            let ceiling = Ceiling::new(LIMIT);
            let open = async || {
                let share = Some(ceiling.share());
                // Every stream has a connection of its own here.
                let opening = Opening::silent(Instant::now() + Duration::from_secs(20), 1);
                let below = shared.open(&connector, Alpn::Default, &opening).await;
                let below = below.unwrap();
                below.count(share.clone());
                LayerStream::new(Box::new(Transparent), below).under(share)
            };
            let data: &[u8] = &[7; 300_000];
            let mut uploads = tokio::task::JoinSet::new();
            for _ in 0..COUNT {
                let mut stream = open().await;
                uploads.spawn(async move {
                    stream.write_all(data).await.unwrap();
                    stream.flush().await.unwrap();
                });
            }
            let mut most = 0;
            for _ in 0..50 {
                tokio::time::sleep(Duration::from_millis(10)).await;
                most = most.max(ceiling.kept());
            }
            println!("{piece}: {most} bytes at most");
            assert!(most > LIMIT / 2, "{most}");
            assert!(most <= LIMIT + COUNT * ALWAYS, "{most}");
            let mut small = open().await;
            let quick = tokio::time::timeout(Duration::from_secs(1), small.write_all(&[1; 1_000]));
            quick.await.expect("a small message waits").unwrap();
            shared.network_changed();
            let all = async { while uploads.join_next().await.transpose().unwrap().is_some() {} };
            let all = tokio::time::timeout(Duration::from_secs(20), all);
            all.await.expect("everybody goes on");
            drop(small);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(ceiling.kept(), 0);
        }
    }

    /// Takes 1 KiB from every stream each time it is told about the network.
    struct Sipping {
        inner: OneEach,
        due: usize,
    }

    impl Multiplexer for Sipping {
        fn max_piece(&self) -> usize {
            usize::MAX
        }

        fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
            self.inner.advance(env, streams, links);
            let due = std::mem::take(&mut self.due);
            for (_, entry) in streams.iter_mut() {
                entry.pipes.up.skip(due);
            }
        }

        fn network_changed(&mut self, _now: Instant) {
            self.due += 1024;
        }
    }

    #[derive(Default)]
    struct Calls(AtomicUsize);

    impl std::task::Wake for Calls {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Under a full ceiling a writer sleeps until it may keep more. What leaves meanwhile does not wake it,
    /// unless it waits for something else.
    #[tokio::test]
    async fn a_writer_under_a_full_ceiling_is_woken_for_room_only() {
        const LIMIT: usize = 1024 * 1024;
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let shared = Shared::new(Box::new(Sipping {
            inner: OneEach::default(),
            due: 0,
        }));
        let ceiling = Ceiling::new(LIMIT);
        let full = ceiling.share();
        full.set(Place::Above, LIMIT);
        let share = Some(ceiling.share());
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
        let connector = connector(&listener);
        let below = shared.open(&connector, Alpn::Default, &opening);
        let below = below.await.unwrap();
        below.count(share.clone());
        let mut stream = LayerStream::new(Box::new(Transparent), below).under(share);
        let calls = Arc::<Calls>::default();
        let waker = Waker::from(calls.clone());
        let write = |stream: &mut LayerStream<SharedStream>| {
            let mut taken = 0;
            while let Poll::Ready(count) =
                Pin::new(&mut *stream).poll_write(&mut Context::from_waker(&waker), &[7; 40_000])
            {
                taken += count.unwrap();
            }
            taken
        };
        // The task wakes whom it wakes in the turn in which the ceiling hears of it, and there is one thread.
        let sip = async || {
            let kept = ceiling.kept();
            shared.network_changed();
            let left = async {
                while ceiling.kept() + 1024 > kept {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            let left = tokio::time::timeout(Duration::from_secs(10), left);
            left.await.expect("nothing has left");
            calls.0.load(Ordering::Relaxed)
        };
        assert_eq!(write(&mut stream), ALWAYS);
        let before = sip().await;
        assert_eq!(write(&mut stream), 0);
        // 31 KiB are left. With 16 KiB of its own it gets as much again.
        let mut woken = Vec::new();
        for _ in 0..15 {
            woken.push(sip().await - before);
        }
        println!("woken: {woken:?}");
        assert_eq!(woken[..14], [0; 14]);
        assert_eq!(woken[14], 1);
        assert_eq!(write(&mut stream), ALWAYS / 2);
        // It has given up writing, and wants to know how the rest goes.
        let before = calls.0.load(Ordering::Relaxed);
        let flushed = Pin::new(&mut stream).poll_flush(&mut Context::from_waker(&waker));
        println!("flushed: {flushed:?}");
        assert!(sip().await > before);
        // It writes again, and another stream gives back a lot, twice. Once is enough to wake it.
        assert_eq!(write(&mut stream), 0);
        let before = calls.0.load(Ordering::Relaxed);
        full.set(Place::Above, LIMIT / 2);
        full.set(Place::Above, LIMIT / 4);
        assert_eq!(calls.0.load(Ordering::Relaxed), before + 1);
        assert!(write(&mut stream) > 0);
    }

    /// Waits until the writers have filled it, up to `least` or more, and wait themselves.
    async fn until_full(ceiling: &Ceiling, least: usize) {
        let mut before = 0;
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let now = ceiling.kept();
            if now >= least && now == before {
                return;
            }
            before = now;
        }
    }

    /// Where the room comes from that writers wait for.
    #[derive(Clone, Copy, Debug)]
    enum Room {
        /// From writers of other connections, who go in the middle of a write.
        Left,
        /// From other connections, whose network takes what waits there.
        Taken,
        /// Everywhere the network takes something, and half of the writers go.
        Both,
    }

    /// Four shared connections under one ceiling. Sixteen writers fill it, and sixteen others wait until these give
    /// room. Unless it comes from both, nothing of the others' own moves: only the ceiling can wake them.
    async fn many_connections_under_one_ceiling(room: Room) {
        const WRITERS: usize = 16;
        // If nothing moves, the first keep 64 KiB each, and only without that there is room for all of the others.
        // These keep 32 KiB then, and the rest is so small that it goes in at once or not at all.
        let (limit, size) = match room {
            Room::Left | Room::Taken => (1_280 * 1024, 48_000),
            Room::Both => (256 * 1024, 1_000_000),
        };
        let data: &'static [u8] = &[7; 1_000_000];
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let connector = connector(&listener);
        tokio::spawn(async move {
            let mut accepted = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                accepted.push(stream);
            }
        });
        let ceiling = Ceiling::new(limit);
        let connections = [(); 4].map(|()| {
            Shared::new(Box::new(Holds {
                inner: OneEach::default(),
                piece: usize::MAX,
                held: u64::MAX,
            }))
        });
        let (givers, takers) = match room {
            Room::Left | Room::Taken => connections.split_at(2),
            Room::Both => (&connections[..], &connections[..]),
        };
        let write = async |shared: &[Shared], size: usize| {
            let mut writers = tokio::task::JoinSet::new();
            for shared in shared.iter().cycle().take(WRITERS) {
                let share = Some(ceiling.share());
                let opening = Opening::silent(Instant::now() + Duration::from_secs(20), 1);
                let below = shared.open(&connector, Alpn::Default, &opening).await;
                let below = below.unwrap();
                below.count(share.clone());
                let mut stream = LayerStream::new(Box::new(Transparent), below).under(share);
                writers.spawn(async move {
                    stream.write_all(&data[..size]).await.unwrap();
                    // Its account stays open.
                    stream
                });
            }
            writers
        };
        let mut first = write(givers, data.len()).await;
        until_full(&ceiling, limit / 2).await;
        let others = write(takers, size).await;
        until_full(&ceiling, limit).await;
        match room {
            Room::Left => first.shutdown().await,
            Room::Taken => givers.iter().for_each(Shared::network_changed),
            Room::Both => {
                connections.iter().for_each(Shared::network_changed);
                tokio::time::sleep(Duration::from_millis(1)).await;
                first.shutdown().await;
            }
        }
        let others = others.join_all().await;
        let first = first.join_all().await;
        connections.iter().for_each(Shared::network_changed);
        while ceiling.kept() > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        drop((first, others));
    }

    /// Several threads move the connections, so one gives room to the writers of the others while they do the same
    /// for its own. Nobody waits for ever.
    #[test]
    fn connections_on_many_threads_share_a_ceiling() {
        for room in [Room::Left, Room::Taken, Room::Both].repeat(4) {
            let (done, is_done) = std::sync::mpsc::channel();
            // Threads that wait for each other's locks would never let the runtime end.
            std::thread::spawn(move || {
                let mut runtime = tokio::runtime::Builder::new_multi_thread();
                let runtime = runtime.worker_threads(4).enable_all().build().unwrap();
                runtime.block_on(many_connections_under_one_ceiling(room));
                drop(runtime);
                done.send(()).unwrap();
            });
            let result = is_done.recv_timeout(Duration::from_secs(20));
            assert_eq!(result, Ok(()), "{room:?}: a lost wake or a deadlock");
        }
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

    fn runtime() -> tokio::runtime::Runtime {
        let mut builder = tokio::runtime::Builder::new_current_thread();
        builder.enable_all().build().unwrap()
    }

    /// The application goes on after the runtime that its first stream was opened in.
    #[test]
    fn the_end_of_a_runtime_is_the_end_of_its_streams_only() {
        const SOON: Duration = Duration::from_secs(5);
        let (world, first, second) = (runtime(), runtime(), runtime());
        let listener = TcpListener::bind(("127.0.0.1", 0));
        let listener = world.block_on(listener).unwrap();
        let shared = Shared::new(Box::new(OneEach::default()));
        let connector = connector(&listener);
        let opening = Opening::silent(Instant::now() + Duration::from_secs(20), 4);
        let open = || shared.open(&connector, Alpn::Default, &opening);
        let mut old = first.block_on(open()).unwrap();
        let reading = world.spawn(async move {
            let result = old.read(&mut [0]).await;
            (old, result)
        });
        world.block_on(tokio::task::yield_now());
        let gone = first.handle().clone();
        drop(first);
        let is_told = |error: &DialError| assert_eq!(error, &DialError::runtime_ended());
        let (mut old, result) = world
            .block_on(async { tokio::time::timeout(SOON, reading).await })
            .expect("the reader was not told")
            .unwrap();
        is_told(&DialError::from_io(Stage::Proxy, &result.unwrap_err()));
        // One that has ended already takes no task.
        let other = Shared::new(Box::new(OneEach::default()));
        let refused = gone.block_on(other.open(&connector, Alpn::Default, &opening));
        is_told(&refused.err().unwrap());

        let new = second.block_on(async { tokio::time::timeout(SOON, open()).await });
        let _new = new.expect("nobody opens it").unwrap();
        let old = second.block_on(old.write(b"more"));
        assert!(old.is_err(), "the old one goes on over a new connection");
        // One for each of those that opened.
        for is_there in [true, true, false] {
            let accepted = async {
                let limit = Duration::from_millis(200);
                tokio::time::timeout(limit, listener.accept()).await
            };
            assert_eq!(world.block_on(accepted).is_ok(), is_there);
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

    /// Begins one more connection when told that the process slept.
    #[derive(Default)]
    struct RenewsOnSignal {
        inner: OneEach,
        is_told: bool,
    }

    impl Multiplexer for RenewsOnSignal {
        fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
            self.inner.advance(env, streams, links);
            if std::mem::take(&mut self.is_told) {
                links.renew();
            }
        }

        fn revive(&mut self, _now: Instant) {
            self.is_told = true;
        }
    }

    #[tokio::test]
    async fn a_connection_begun_after_waking_up_needs_nobody_to_pay() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let shared = Shared::new(Box::new(RenewsOnSignal::default()));
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
        let _stream = shared
            .open(&connector(&listener), Alpn::Default, &opening)
            .await
            .unwrap();
        let _first = listener.accept().await.unwrap();
        // The only opening has nothing left.
        assert_eq!(opening.spent(), 1);
        shared.revive();
        let limit = Duration::from_secs(5);
        let second = tokio::time::timeout(limit, listener.accept()).await;
        assert!(second.expect("one more connection").is_ok());
        assert_eq!(opening.spent(), 1);
    }

    /// A process that is stopped for a while, as systems do to applications in the background. Linux ends the wait
    /// for the sockets then without an answer, and only a real stop shows that.
    #[cfg(target_os = "linux")]
    mod stopped {
        use std::io::Write;
        use std::net::SocketAddr;
        use std::process::{Child, Command, Stdio};

        use super::*;

        const ASKED: &str = "ZRAY_TEST_STOPPED";
        /// After so long a time of the connection runs out.
        const TIME: Duration = Duration::from_secs(3);
        const TIMES: usize = 20;

        /// What runs in the process that is stopped: one connection, shared or not.
        #[tokio::test]
        #[ignore = "the other test runs it in a process of its own"]
        async fn child() {
            let Ok(asked) = std::env::var(ASKED) else {
                return;
            };
            let (kind, port) = asked.split_once(' ').unwrap();
            let server = SocketAddr::from((Ipv4Addr::LOCALHOST, port.parse().unwrap()));
            let at = Some(Instant::now() + TIME);
            let seen = Arc::default();
            let mut stream: Box<dyn AsyncRead + Unpin> = if kind == "shared" {
                let platform = Platform::new(Arc::new(SystemDialer));
                let connector = Connector::new(server.into(), &Security::None, &platform);
                let connector = Arc::new(connector.unwrap());
                let shared = Shared::new(Box::new(Watches {
                    inner: OneEach::default(),
                    at,
                    has_sent: true,
                    seen: Arc::clone(&seen),
                }));
                let opening = Opening::silent(Instant::now() + TIME, 1);
                let stream = shared.open(&connector, Alpn::Default, &opening);
                Box::new(stream.await.unwrap())
            } else {
                let near = tokio::net::TcpStream::connect(server).await.unwrap();
                let seen = Arc::clone(&seen);
                Box::new(LayerStream::new(Box::new(Notes { at, seen }), near))
            };
            let noted = async {
                loop {
                    if let Some((_, came)) = locked(&seen)[1] {
                        break came;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            let mut part = [0; 9];
            let came = tokio::select! {
                came = noted => came,
                read = stream.read(&mut part) => unreachable!("nobody hands it on: {read:?}"),
            };
            assert_eq!(came, 4, "what had come when the time counted");
        }

        /// When a check fails in between, no stopped process stays behind.
        struct Ends(Option<Child>);

        impl Drop for Ends {
            fn drop(&mut self) {
                if let Some(mut child) = self.0.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }

        /// `Err`: what the process says of it.
        fn stop(kind: &str) -> Result<(), String> {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let name = format!("{}::child", module_path!().split_once("::").unwrap().1);
            let child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--ignored", "--nocapture"])
                .env(ASKED, format!("{kind} {port}"))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let id = child.id().to_string();
            let mut child = Ends(Some(child));
            let mut far = loop {
                if let Ok((far, _)) = listener.accept() {
                    break far;
                }
                let ended = child.0.as_mut().unwrap().try_wait().unwrap();
                assert!(ended.is_none(), "the process has ended: {ended:?}");
                std::thread::sleep(Duration::from_millis(10));
            };
            let tell = |signal: &str| {
                let told = Command::new("kill").args([signal, &id]).status();
                assert!(told.unwrap().success(), "{signal}");
            };
            // By then it has nothing to do but to wait.
            std::thread::sleep(TIME / 10);
            tell("-STOP");
            far.write_all(b"word").unwrap();
            std::thread::sleep(TIME + TIME / 10);
            tell("-CONT");
            let output = child.0.take().unwrap().wait_with_output().unwrap();
            if output.status.success() {
                return Ok(());
            }
            let said = [output.stdout, output.stderr].concat();
            Err(String::from_utf8_lossy(&said).into_owned())
        }

        #[test]
        fn a_stopped_process_hears_before_its_time_counts() {
            let mut wrong = Vec::new();
            for kind in ["shared", "own"] {
                let results = std::thread::scope(|scope| {
                    let all: Vec<_> = (0..TIMES)
                        .map(|_| scope.spawn(move || stop(kind)))
                        .collect();
                    let results = all.into_iter().map(|one| one.join().unwrap());
                    results.collect::<Vec<_>>()
                });
                let failed: Vec<_> = results.into_iter().filter_map(Result::err).collect();
                println!("{kind}: {} of {TIMES} wrong", failed.len());
                wrong.extend(failed.into_iter().next());
            }
            assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        }
    }

    /// The timer runs, but whoever set it was out of its budget and has not told it whom to wake.
    #[tokio::test]
    async fn a_timer_that_knows_no_task_still_wakes_it() {
        let (mut timer, mut is_first) = (Timer::default(), true);
        let turns = std::future::poll_fn(move |cx| {
            if std::mem::take(&mut is_first) {
                let soon = Duration::from_millis(1);
                let nobody = &mut Context::from_waker(Waker::noop());
                assert!(!timer.poll(Some(Instant::now() + soon), nobody));
                // The runtime looks at its timers only after this turn.
                std::thread::sleep(soon * 5);
                assert!(timer.is_due(Instant::now()));
            }
            if timer.has_gone_off(cx) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        let turns = tokio::time::timeout(Duration::from_secs(1), tokio::spawn(turns)).await;
        turns.expect("the timer wakes the task").unwrap();
    }

    /// What waits to go out and what has come: before a time, and when that is over.
    type Seen = Arc<Mutex<[Option<(usize, usize)>; 2]>>;

    /// Has much to send, and notes it.
    struct Watches {
        inner: OneEach,
        at: Option<Instant>,
        has_sent: bool,
        seen: Seen,
    }

    impl Multiplexer for Watches {
        fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
            self.inner.advance(env, streams, links);
            let link = self.inner.0.values().next();
            let (Some(at), Some(link)) = (self.at, link.and_then(|id| links.get_mut(*id))) else {
                return;
            };
            if matches!(link.state, LinkState::Open { .. })
                && !std::mem::replace(&mut self.has_sent, true)
            {
                for _ in 0..1_000 {
                    link.pipes.up.push_slice(&[7; 16 * 1024]);
                }
            }
            let is_over = env.now >= at;
            locked(&self.seen)[usize::from(is_over)] =
                Some((link.pipes.up.len(), link.pipes.down.len()));
            if is_over {
                self.at = None;
            }
        }

        fn wake_at(&self) -> Option<Instant> {
            self.at
        }
    }

    /// The process freezes, and a time runs out meanwhile. The machine does not judge by it before it has what
    /// came, and before the system was offered what waits.
    #[tokio::test]
    async fn after_a_freeze_the_sockets_come_before_the_time() {
        use std::io::{Read, Write};

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let at = Instant::now() + Duration::from_secs(3);
        let seen = Arc::default();
        let shared = Shared::new(Box::new(Watches {
            inner: OneEach::default(),
            at: Some(at),
            has_sent: false,
            seen: Arc::clone(&seen),
        }));
        let _stream = stream(&shared, &listener).await;
        let mut far = listener.accept().await.unwrap().0.into_std().unwrap();
        // Everything on the way fills up.
        tokio::time::sleep(Duration::from_millis(300)).await;
        // Everything runs on this thread, so nothing of ours does until the next `await`.
        far.set_nonblocking(false).unwrap();
        let quiet = Duration::from_millis(50);
        far.set_read_timeout(Some(quiet)).unwrap();
        far.write_all(b"word").unwrap();
        let mut part = vec![0; 1 << 20];
        while far.read(&mut part).is_ok() {}
        // So long that it counts as a freeze. Windows needs that here: one wait for the sockets tells one thing of
        // each, that something has come, and only the next one tells that there is room.
        std::thread::sleep((at + LATE * 2).saturating_duration_since(Instant::now()));
        tokio::time::sleep(LATE).await;
        let seen = *locked(&seen);
        let [Some((before, 0)), Some((after, 4))] = seen else {
            panic!("{seen:?}");
        };
        assert!(after < before, "{seen:?}");
    }

    impl Below for tokio::net::TcpStream {}

    /// Sends words, one in each round. The process is frozen after the first, until a time is long over.
    struct FreezesOnce {
        inner: OneEach,
        words: usize,
        asks: Option<std::sync::mpsc::Sender<()>>,
        at: Option<Instant>,
        seen: Seen,
    }

    impl FreezesOnce {
        fn round(&mut self, now: Instant, pipes: &mut Duplex) {
            if self.at.is_some_and(|at| now >= at) {
                self.at = None;
                locked(&self.seen)[1] = Some((pipes.up.len(), pipes.down.len()));
            } else if self.words > 0 {
                self.words -= 1;
                pipes.up.push_slice(b"word");
            }
            if let Some(asks) = self.asks.take() {
                let time = Duration::from_millis(100);
                self.at = Some(now + time);
                asks.send(()).unwrap();
                std::thread::sleep(time + LATE * 2);
            }
        }
    }

    impl Layer for FreezesOnce {
        fn advance(
            &mut self,
            env: &mut Env<'_>,
            _app: &mut Duplex,
            wire: &mut Duplex,
        ) -> Result<(), DialError> {
            self.round(env.now, wire);
            Ok(())
        }

        fn wake_at(&self) -> Option<Instant> {
            self.at
        }
    }

    impl Multiplexer for FreezesOnce {
        fn advance(&mut self, env: &mut Env<'_>, streams: &mut Streams, links: &mut Links) {
            self.inner.advance(env, streams, links);
            let link = self.inner.0.values().next();
            if let Some(link) = link.and_then(|id| links.get_mut(*id))
                && matches!(link.state, LinkState::Open { .. })
            {
                self.round(env.now, &mut link.pipes);
            }
        }

        fn wake_at(&self) -> Option<Instant> {
            self.at
        }
    }

    /// The process is frozen in the middle of a turn, and the turn goes on for some rounds after that. All of it goes
    /// by the time from before: what came meanwhile is in the socket, and the runtime has not heard of it yet.
    #[tokio::test]
    async fn a_freeze_in_the_middle_of_a_turn_is_no_silence() {
        let mut all = Vec::new();
        for (is_shared, words) in [(false, 1), (false, 3), (true, 1), (true, 3)] {
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let server = listener.local_addr().unwrap();
            let (asks, asked) = std::sync::mpsc::channel();
            let far = std::thread::spawn(move || {
                let mut far = listener.accept().unwrap().0;
                asked.recv().unwrap();
                std::io::Write::write_all(&mut far, b"answer").unwrap();
                far
            });
            let seen: Seen = Arc::default();
            let machine = Box::new(FreezesOnce {
                inner: OneEach::default(),
                words,
                asks: Some(asks),
                at: None,
                seen: Arc::clone(&seen),
            });
            let mut stream: Box<dyn AsyncRead + Unpin> = if is_shared {
                let platform = Platform::new(Arc::new(SystemDialer));
                let connector = Connector::new(server.into(), &Security::None, &platform);
                let connector = Arc::new(connector.unwrap());
                let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
                let shared = Shared::new(machine);
                let stream = shared.open(&connector, Alpn::Default, &opening);
                Box::new(stream.await.unwrap())
            } else {
                let near = tokio::net::TcpStream::connect(server).await.unwrap();
                Box::new(LayerStream::new(machine, near))
            };
            let noted = async {
                loop {
                    if let Some(seen) = locked(&seen)[1] {
                        break seen;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            let mut part = [0; 9];
            let seen = tokio::select! {
                seen = noted => seen,
                read = stream.read(&mut part) => unreachable!("nobody hands it on: {read:?}"),
            };
            all.push((is_shared, words, seen));
            drop(far.join().unwrap());
        }
        let right = all.iter().all(|(.., seen)| *seen == (0, 6));
        assert!(right, "shared, words, left and come: {all:?}");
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

    /// What the stream has, the machine may still leave there.
    #[tokio::test]
    async fn a_stream_is_drained_when_the_machine_has_taken_everything() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let shared = Shared::new(Box::new(TakesOnSignal::default()));
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
        let connector = connector(&listener);
        let stream = shared.open(&connector, Alpn::Default, &opening);
        let mut stream = stream.await.unwrap();
        stream.write_all(&[1; 1_000]).await.unwrap();
        assert!(!stream.is_drained());
        shared.network_changed();
        let taking = async {
            while !stream.is_drained() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let taken = tokio::time::timeout(Duration::from_secs(5), taking).await;
        taken.expect("the machine has taken it");
    }

    /// Opens streams over QUIC and takes nothing from them.
    struct TakesNothing;

    impl QuicMultiplexer<Quic> for TakesNothing {
        fn advance(&mut self, _: &mut Env<'_>, streams: &mut Streams, _: &mut QuicLinks<Quic>) {
            for (_, entry) in streams.iter_mut() {
                entry.state = StreamState::Open;
            }
        }

        fn close_code(&self) -> u32 {
            0
        }
    }

    /// Over HTTP/3 the end of an application leaves nothing behind either.
    #[tokio::test]
    async fn a_stream_over_quic_takes_the_rest_too() {
        let no_connections = |_: IpAddr, _: Instant| -> Result<(Quic, Sockets), DialError> {
            unreachable!("the machine asks for none")
        };
        let host = Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let dialer = Arc::new(SystemDialer);
        let machine = Box::new(TakesNothing);
        let shared = zray_quic_tokio::Shared::new(machine, host, dialer, no_connections);
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
        let mut stream = shared.open(&opening).await.unwrap();
        Below::take_all(&mut stream);
        let rest = vec![7; 1_000_000];
        let writing = tokio::time::timeout(Duration::from_secs(5), stream.write_all(&rest)).await;
        writing.expect("it waits for room").unwrap();
        assert!(!Below::is_drained(&stream));
    }

    /// How much a machine took, and once the application is gone whether its streams had ended.
    type Taken = Arc<Mutex<(usize, Option<bool>)>>;

    /// Takes everything from its streams.
    struct TakesAll(Taken);

    impl TakesAll {
        fn take(&self, streams: &mut Streams) {
            let mut seen = locked(&self.0);
            for (_, entry) in streams.iter_mut() {
                (entry.state, entry.upload) = (StreamState::Open, Upload::Open);
                while let Some(data) = entry.pipes.up.pop() {
                    seen.0 += data.len();
                }
                if entry.abandoned {
                    seen.1.get_or_insert(entry.pipes.up.is_ended());
                }
            }
        }
    }

    impl Multiplexer for TakesAll {
        fn advance(&mut self, _: &mut Env<'_>, streams: &mut Streams, _: &mut Links) {
            self.take(streams);
        }
    }

    impl QuicMultiplexer<Quic> for TakesAll {
        fn advance(&mut self, _: &mut Env<'_>, streams: &mut Streams, _: &mut QuicLinks<Quic>) {
            self.take(streams);
        }

        fn close_code(&self) -> u32 {
            0
        }
    }

    /// `count` streams of [`TakesAll`] over a shared TCP connection, and as many over QUIC.
    async fn taken(
        count: usize,
    ) -> (
        (Vec<SharedStream>, Taken),
        (Vec<zray_quic_tokio::SharedStream>, Taken),
    ) {
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
        let (one, other) = (Arc::default(), Arc::default());
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let connector = connector(&listener);
        let shared = Shared::new(Box::new(TakesAll(Arc::clone(&one))));
        let no_connections = |_: IpAddr, _: Instant| -> Result<(Quic, Sockets), DialError> {
            unreachable!("the machine asks for none")
        };
        let host = Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let machine = Box::new(TakesAll(Arc::clone(&other)));
        let dialer = Arc::new(SystemDialer);
        let quic = zray_quic_tokio::Shared::new(machine, host, dialer, no_connections);
        let (mut over_tcp, mut over_quic) = (Vec::new(), Vec::new());
        for _ in 0..count {
            let stream = shared.open(&connector, Alpn::Default, &opening).await;
            over_tcp.push(stream.unwrap());
            over_quic.push(quic.open(&opening).await.unwrap());
        }
        ((over_tcp, one), (over_quic, other))
    }

    /// A layer that takes nothing before its handshake is over. `None`: it never is.
    struct Later {
        opens_at: Option<Instant>,
        is_open: bool,
    }

    impl Layer for Later {
        fn advance(
            &mut self,
            env: &mut Env<'_>,
            app: &mut Duplex,
            wire: &mut Duplex,
        ) -> Result<(), DialError> {
            self.is_open |= self.opens_at.is_some_and(|at| env.now >= at);
            if self.is_open {
                app.up.forward(&mut wire.up);
            }
            Ok(())
        }

        fn wake_at(&self) -> Option<Instant> {
            self.opens_at.filter(|_| !self.is_open)
        }

        fn is_open(&self) -> bool {
            self.is_open
        }
    }

    /// An application writes 1000 bytes, ends and goes, in a runtime or outside of any, before the layer's
    /// handshake is over. What the machine gets, whether the end was there when it could forget the stream,
    /// and how long that took.
    async fn left_to_a_layer<S: Below>(
        (mut streams, seen): (Vec<S>, Taken),
        opens_after: Option<Duration>,
        is_outside: bool,
    ) -> ((usize, Option<bool>), Duration) {
        let layer = Later {
            opens_at: opens_after.map(|after| Instant::now() + after),
            is_open: false,
        };
        let mut stream = LayerStream::new(Box::new(layer), streams.pop().unwrap());
        stream.write_all(&[7; 1_000]).await.unwrap();
        // It does not wait for `shutdown` to return.
        let _ = tokio::time::timeout(Duration::from_millis(10), stream.shutdown()).await;
        let gone = tokio::time::Instant::now();
        if is_outside {
            std::thread::spawn(move || drop(stream)).join().unwrap();
        } else {
            drop(stream);
        }
        while locked(&seen).1.is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let seen = *locked(&seen);
        (seen, gone.elapsed())
    }

    /// The application has been told that all is well, so its data goes on without it, and then the end.
    #[tokio::test]
    async fn what_waits_for_a_handshake_goes_on_without_the_application() {
        for is_outside in [false, true] {
            let after = Some(Duration::from_millis(300));
            let (over_tcp, over_quic) = taken(1).await;
            let (seen, _) = left_to_a_layer(over_tcp, after, is_outside).await;
            assert_eq!(seen, (1_000, Some(true)), "TCP, outside: {is_outside}");
            let (seen, _) = left_to_a_layer(over_quic, after, is_outside).await;
            assert_eq!(seen, (1_000, Some(true)), "QUIC, outside: {is_outside}");
        }
    }

    /// But not for ever, and an end would be a lie then.
    #[tokio::test(start_paused = true)]
    async fn what_waits_for_a_handshake_is_given_up_in_the_end() {
        let (over_tcp, over_quic) = taken(1).await;
        let limits = ALONE_LIMIT..ALONE_LIMIT + Duration::from_millis(100);
        let (seen, after) = left_to_a_layer(over_tcp, None, false).await;
        assert_eq!(seen, (0, Some(false)));
        assert!(limits.contains(&after), "TCP: {after:?}");
        let (seen, after) = left_to_a_layer(over_quic, None, false).await;
        assert_eq!(seen, (0, Some(false)));
        assert!(limits.contains(&after), "QUIC: {after:?}");
    }

    /// All but the last of `streams` go on alone. Nobody waits for them, so there may not be more.
    fn go_on<S: Below>(mut streams: Vec<S>) {
        let mut last = streams.pop().unwrap();
        let alone = streams.iter_mut().map(|one| one.detach().unwrap());
        let mut alone: Vec<S> = alone.collect();
        assert!(streams[0].detach().is_none(), "one goes on twice");
        assert!(last.detach().is_none(), "there are too many");
        alone.pop();
        assert!(last.detach().is_some(), "there is room again");
    }

    #[tokio::test]
    async fn only_so_many_go_on_without_their_applications() {
        let ((over_tcp, _), (over_quic, _)) = taken(MOST_ALONE + 1).await;
        go_on(over_tcp);
        go_on(over_quic);
    }

    /// Trojan tells the end late, and the application goes right after its `shutdown`. The streams of HTTP/3
    /// are these, not those of the simulated tests.
    #[tokio::test]
    async fn a_late_end_is_told_to_a_stream_over_quic() {
        const SIZE: usize = 100_000;
        let link = "trojan://secret@192.0.2.1:443?security=tls&sni=front.test&type=xhttp&path=/p#x";
        let ServerSettings::Stream(server) = Link::parse(link).unwrap().settings else {
            panic!("not a stream server");
        };
        let target = Target::new(Host::parse("chat.example"), 443);
        let layer = crate::client::protocol::protocol(&server).unwrap();
        let layer = layer.tcp(&target).unwrap();
        let no_connections = |_: IpAddr, _: Instant| -> Result<(Quic, Sockets), DialError> {
            unreachable!("the machine asks for none")
        };
        let host = Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let seen = Arc::<Mutex<(usize, Option<bool>)>>::default();
        let machine = Box::new(TakesAll(seen.clone()));
        let dialer = Arc::new(SystemDialer);
        let shared = zray_quic_tokio::Shared::new(machine, host, dialer, no_connections);
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
        let mut stream = LayerStream::new(layer, shared.open(&opening).await.unwrap());
        let sending = async {
            stream.write_all(&vec![7; SIZE]).await.unwrap();
            stream.shutdown().await.unwrap();
            drop(stream);
            while locked(&seen).1.is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let sent = tokio::time::timeout(Duration::from_secs(5), sending).await;
        sent.expect("the stream is dropped");
        // Trojan's own head is 77 bytes.
        assert_eq!(*locked(&seen), (SIZE + 77, Some(true)));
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
