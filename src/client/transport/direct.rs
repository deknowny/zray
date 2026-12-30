//! For tests: a stream right on its multiplexer, without sockets and tasks, on tokio's clock. With
//! that clock paused, minutes take milliseconds.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, Sleep, timeout};
use zray_machine::{
    Env, Host, Layer, SeededRandom, StreamEntry, StreamId, StreamState, Streams, Target,
    Transparent, Upload,
};

use crate::client::ServerSettings;
use crate::client::driver::{Below, LayerStream};
use crate::client::parting::Parting;
use crate::client::settings::{Protocol, ShadowsocksMethod, ShadowsocksSettings, TrojanSettings};
use crate::link::Link;

/// A machine with its connections.
pub(super) trait Muxed: Send + Unpin + 'static {
    /// Whether all queues of a stream have one limit together, as over a shared TCP connection. Over
    /// QUIC each counts alone.
    const HAS_ONE_LIMIT: bool = true;

    /// One round; `true`: something moved.
    fn turn(&mut self, env: &mut Env<'_>, streams: &mut Streams, cx: &mut Context<'_>) -> bool;
}

/// How often the machine gets its turn if nothing happens.
const TICK: Duration = Duration::from_millis(20);

struct Inner<M> {
    muxed: M,
    streams: Streams,
    stream: StreamId,
    tick: Pin<Box<Sleep>>,
    /// Waits for the answer, whoever gives the machine its turns.
    reader: Option<Waker>,
}

/// And whether it has to [take all](Below::take_all), and whether another one [has the stream](Below::detach).
pub(super) struct Direct<M>(Arc<Mutex<Inner<M>>>, bool, bool);

impl<M> Drop for Direct<M> {
    fn drop(&mut self) {
        if self.2 {
            return;
        }
        let inner = &mut *self.0.lock().unwrap();
        if let Some(entry) = inner.streams.get_mut(inner.stream) {
            entry.abandoned = true;
        }
    }
}

impl<M: Muxed> Direct<M> {
    pub(super) fn new(muxed: M) -> Self {
        let mut streams = Streams::default();
        let inner = Inner {
            muxed,
            stream: streams.add(),
            streams,
            tick: Box::pin(tokio::time::sleep(TICK)),
            reader: None,
        };
        Self(Arc::new(Mutex::new(inner)), false, false)
    }

    fn run(&self, cx: &mut Context<'_>) -> MutexGuard<'_, Inner<M>> {
        run(&self.0, cx)
    }

    fn with<T>(&self, cx: &mut Context<'_>, act: impl FnOnce(&mut StreamEntry) -> T) -> T {
        let mut inner = self.run(cx);
        let id = inner.stream;
        let done = act(inner.streams.get_mut(id).unwrap());
        drop(inner);
        drop(self.run(cx));
        done
    }
}

fn run<'a, M: Muxed>(inner: &'a Mutex<Inner<M>>, cx: &mut Context<'_>) -> MutexGuard<'a, Inner<M>> {
    let mut inner = inner.lock().unwrap();
    let Inner {
        muxed,
        streams,
        tick,
        reader,
        ..
    } = &mut *inner;
    loop {
        let env = &mut Env {
            now: Instant::now().into_std(),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        while muxed.turn(env, streams, cx) {
            reader.take().into_iter().for_each(Waker::wake);
        }
        if tick.as_mut().poll(cx).is_pending() {
            return inner;
        }
        tick.as_mut().reset(Instant::now() + TICK);
    }
}

async fn idle<M: Muxed>(inner: &Mutex<Inner<M>>, time: Duration) {
    let begun = Instant::now();
    while begun.elapsed() < time {
        drop(run(inner, &mut Context::from_waker(Waker::noop())));
        tokio::time::sleep(TICK).await;
    }
}

impl<M: Muxed> AsyncRead for Direct<M> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let reading = self.with(cx, |entry| {
            if let Some(chunk) = entry.pipes.down.pop_up_to(buf.remaining()) {
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            match &entry.state {
                _ if entry.pipes.down.is_finished() => Poll::Ready(Ok(())),
                StreamState::Failed(error) => Poll::Ready(Err(error.clone().into_io())),
                _ => Poll::Pending,
            }
        });
        if reading.is_pending() {
            self.0.lock().unwrap().reader = Some(cx.waker().clone());
        }
        reading
    }
}

impl<M: Muxed> AsyncWrite for Direct<M> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.with(cx, |entry| {
            let count = if self.1 {
                data.len()
            } else {
                data.len().min(entry.pipes.up.room())
            };
            entry.pipes.up.push_slice(&data[..count]);
            if count == 0 && !data.is_empty() {
                Poll::Pending
            } else {
                Poll::Ready(Ok(count))
            }
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(cx, |entry| entry.pipes.up.finish());
        Poll::Ready(Ok(()))
    }
}

impl<M: Muxed> Below for Direct<M> {
    fn has_arrived(&self) -> bool {
        let inner = self.0.lock().unwrap();
        let entry = inner.streams.get(inner.stream).unwrap();
        entry.pipes.up.is_empty() && !entry.is_sending
    }

    fn moves(&self) -> u64 {
        let inner = self.0.lock().unwrap();
        let entry = inner.streams.get(inner.stream).unwrap();
        entry.pipes.up.version() + entry.moves
    }

    /// As in the real streams, or their common limit would not hold in these tests.
    fn queued(&self, cx: &mut Context<'_>) -> Option<usize> {
        if !M::HAS_ONE_LIMIT {
            return None;
        }
        let inner = self.run(cx);
        let entry = inner.streams.get(inner.stream).unwrap();
        let is_lost = matches!(entry.state, StreamState::Failed(_));
        Some(if is_lost { 0 } else { entry.pipes.up.len() })
    }

    fn take_all(&mut self) {
        self.1 = true;
    }

    fn outlives_us(&self) -> bool {
        true
    }

    fn detach(&mut self) -> Option<Self> {
        self.2 = true;
        Some(Self(self.0.clone(), self.1, false))
    }

    fn is_drained(&self) -> bool {
        let inner = self.0.lock().unwrap();
        let entry = inner.streams.get(inner.stream).unwrap();
        entry.pipes.up.is_empty()
    }

    fn poll_upload(&self, cx: &mut Context<'_>) -> Poll<Upload> {
        let inner = self.run(cx);
        let entry = inner.streams.get(inner.stream).unwrap();
        entry.known_upload().map_or(Poll::Pending, Poll::Ready)
    }
}

fn layer(change: impl FnOnce(&mut Protocol)) -> Box<dyn Layer> {
    let link = "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@192.0.2.1:443\
        ?encryption=none&security=tls&sni=front.test&type=xhttp&path=/p#x";
    let ServerSettings::Stream(mut server) = Link::parse(link).unwrap().settings else {
        panic!("not a stream server");
    };
    change(&mut server.protocol);
    let target = Target::new(Host::parse("chat.example"), 443);
    let protocol = crate::client::protocol::protocol(&server).unwrap();
    protocol.tcp(&target).unwrap()
}

/// A layer that tells the end at once, and two that tell it late. And how long what they say before the
/// data is.
pub(super) fn layers() -> [(&'static str, usize, Box<dyn Layer>); 3] {
    let trojan = Protocol::Trojan(TrojanSettings {
        password: "secret".to_owned(),
    });
    let shadowsocks = Protocol::Shadowsocks(ShadowsocksSettings {
        method: ShadowsocksMethod::None,
        password: String::new(),
    });
    [
        ("none", 0, Box::new(Transparent)),
        ("Trojan", 77, layer(|protocol| *protocol = trojan)),
        ("Shadowsocks", 16, layer(|protocol| *protocol = shadowsocks)),
    ]
}

/// VLESS itself, which tells the end at once, and how long its request is.
pub(super) fn vless() -> (&'static str, usize, Box<dyn Layer>) {
    ("VLESS", 35, layer(|_| ()))
}

/// An application on a stream right on its machine.
pub(super) struct Application<M: Muxed>(LayerStream<Direct<M>>, Arc<Mutex<Inner<M>>>);

/// For whatever should not take that long.
const PATIENCE: Duration = Duration::from_secs(60);

impl<M: Muxed> Application<M> {
    pub(super) fn new(muxed: M) -> Self {
        Self::over(muxed, Box::new(Transparent))
    }

    /// With a layer in between. Layers have a clock of their own, so tokio's must not be paused if it
    /// matters to this one.
    pub(super) fn over(muxed: M, layer: Box<dyn Layer>) -> Self {
        let direct = Direct::new(muxed);
        let inner = direct.0.clone();
        Self(LayerStream::new(layer, direct), inner)
    }

    pub(super) fn parting(mut self, parting: Parting) -> Self {
        self.0 = self.0.parting(parting);
        self
    }

    /// Writes until nobody has taken anything for a while, `limit` bytes at most. How much it was.
    pub(super) async fn fill(&mut self, limit: usize) -> usize {
        let mut sent = 0;
        while sent < limit {
            let part = [7; 1_000];
            let size = part.len().min(limit - sent);
            let writing = self.0.write(&part[..size]);
            match timeout(Duration::from_secs(5), writing).await {
                Ok(count) => sent += count.unwrap(),
                Err(_) => break,
            }
        }
        sent
    }

    /// Leaves so much more with the layer, whether there is room or not.
    pub(super) fn stuff(&mut self, size: usize) {
        self.0.stuff(&vec![7; size]);
        let left = self.0.in_layer();
        assert!(left >= size, "the layer has only {left} bytes");
    }

    /// Reads until it has `least` bytes.
    pub(super) async fn read_some(&mut self, least: usize) -> usize {
        let (mut got, mut part) = (0, [0; 4096]);
        while got < least {
            let read = timeout(PATIENCE, self.0.read(&mut part)).await;
            let count = read.expect("no answer").unwrap();
            assert!(count > 0, "an end after {got} bytes");
            got += count;
        }
        got
    }

    /// Writes all of it, in as few pieces as are taken.
    pub(super) async fn write(&mut self, data: &[u8]) {
        let writing = timeout(PATIENCE, self.0.write_all(data)).await;
        writing.expect("no room").unwrap();
    }

    /// Another upload on the same machine, all of it at once. Nobody reads its answer.
    pub(super) fn beside(&self, size: usize) {
        let streams = &mut self.1.lock().unwrap().streams;
        let id = streams.add();
        let up = &mut streams.get_mut(id).unwrap().pipes.up;
        up.push_slice(&vec![7; size]);
        up.finish();
    }

    /// How long its end takes. `Err`: longer than anybody waits.
    pub(super) async fn end(&mut self) -> Result<Duration, &'static str> {
        let begun = Instant::now();
        match timeout(PATIENCE, self.0.shutdown()).await {
            Ok(ended) => ended.map(|()| begun.elapsed()).map_err(|_| "an error"),
            Err(_) => Err("no end"),
        }
    }

    /// Everything there is to read, and how that ends.
    pub(super) async fn read(&mut self) -> (Vec<u8>, Result<(), String>) {
        let mut got = Vec::new();
        let end = match timeout(PATIENCE, self.0.read_to_end(&mut got)).await {
            Ok(end) => end.map(drop).map_err(|error| error.to_string()),
            Err(_) => Err("no end".to_owned()),
        };
        (got, end)
    }

    /// How much there is to read, how that ends, and how long the end takes after the last of it: a slow
    /// computer makes all of an answer late, but not its end after that.
    pub(super) async fn read_timed(&mut self) -> (usize, Result<(), String>, Duration) {
        let (mut got, mut last, mut part) = (0, Instant::now(), [0; 4096]);
        loop {
            let end = match timeout(PATIENCE, self.0.read(&mut part)).await {
                Ok(Ok(0)) => Ok(()),
                Ok(Ok(count)) => {
                    (got, last) = (got + count, Instant::now());
                    continue;
                }
                Ok(Err(error)) => Err(error.to_string()),
                Err(_) => Err("no end".to_owned()),
            };
            return (got, end, last.elapsed());
        }
    }

    /// What the machine and its connections are like now.
    pub(super) fn look<T>(&self, at: impl FnOnce(&mut M) -> T) -> T {
        at(&mut self.1.lock().unwrap().muxed)
    }

    /// Does nothing for so long. The machine goes on, as it does in a task of its own.
    pub(super) async fn idle(&self, time: Duration) {
        idle(&self.1, time).await;
    }

    /// Leaves. How long the machine keeps the stream after that.
    pub(super) async fn leave(self) -> Duration {
        let Self(stream, inner) = self;
        drop(stream);
        let begun = Instant::now();
        loop {
            let is_over = run(&inner, &mut Context::from_waker(Waker::noop()))
                .streams
                .is_empty();
            if is_over {
                return begun.elapsed();
            }
            tokio::time::sleep(TICK).await;
        }
    }

    /// The same, and the machine goes on for `rest` after it has let the stream go.
    pub(super) async fn leave_for(self, rest: Duration) -> Duration {
        let inner = self.1.clone();
        let stayed = self.leave().await;
        idle(&inner, rest).await;
        stayed
    }
}
