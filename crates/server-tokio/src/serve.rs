//! One client's connection.

use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::{Instant, Sleep, sleep_until, timeout};
use zray_machine::{Duplex, Target};
use zray_server::connection::{Connection, End, Step};
use zray_server::limits::Refused;
use zray_server::mux::Broken;
use zray_server::request::Order;
use zray_server::users::UserId;

pub use crate::dial::DialError;
use crate::dial::{dial, dial_udp};
use crate::inbound::{Entry, Inbound, Pass};
use crate::link;
use crate::memory::Share;
use crate::mux::Mux;
use crate::udp::Udp;

/// Why a connection is over.
#[derive(Debug, thiserror::Error)]
pub enum Over {
    #[error(transparent)]
    End(#[from] End),
    #[error(transparent)]
    Dial(#[from] DialError),
    #[error(transparent)]
    Limit(#[from] Refused),
    #[error(transparent)]
    Frames(#[from] Broken),
    #[error("the place was needed for another")]
    PushedOut,
    #[error("the client's connection broke")]
    Client(#[source] io::Error),
    #[error("the target's connection broke")]
    Target(#[source] io::Error),
}

impl Over {
    /// A short name for counting.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::End(End::Done) => "done",
            Self::End(End::SlowRequest) => "slow_request",
            Self::End(End::Refused(_)) => "bad_request",
            Self::End(End::Stranger) => "stranger",
            Self::End(End::Removed) => "removed",
            Self::End(End::Idle) => "idle",
            Self::End(End::NotRead) => "not_read",
            Self::Dial(error) => error.reason(),
            Self::Frames(_) => "bad_frames",
            Self::Limit(_) => "limit",
            Self::PushedOut => "pushed_out",
            Self::Client(_) => "client_broke",
            Self::Target(_) => "target_broke",
        }
    }
}

/// Serves the client until one of the two has to go. Everything is closed on return, or when the
/// future is dropped.
///
/// Once bytes may pass, only [`End::Done`] closes in the usual way. Anything else is a reset for
/// both sides: TCP has no other sign for an answer that was cut.
pub async fn serve(client: TcpStream, mut pass: Pass) -> Over {
    let over = match run(client, &mut pass).await {
        Ok(end) => Over::End(end),
        Err(over) => over,
    };
    pass.inbound.count_end(over.reason());
    over
}

async fn run(client: TcpStream, pass: &mut Pass) -> Result<End, Over> {
    let inbound = Arc::clone(&pass.inbound);
    let inbound = &*inbound;
    client.set_nodelay(true).map_err(Over::Client)?;
    let now = Instant::now().into_std();
    let mut relay = Relay {
        inbound,
        machine: Connection::new(inbound.settings().patience, now),
        client: Side::new(Some(client)),
        target: Side::new(None),
        udp: None,
        mux: None,
        share: inbound.share(),
        entry: None,
        removal: None,
        suspicion: None,
        broken: None,
        is_done: false,
    };
    let mut alarm = pin!(sleep_until(Instant::now()));
    let asked = poll_fn(|cx| {
        if Pin::new(&mut pass.eviction).poll(cx).is_ready() {
            return Poll::Ready(Err(Over::PushedOut));
        }
        relay.poll(alarm.as_mut(), cx)
    });
    let (target, is_udp) = match asked.await? {
        Go::Tcp(target) => (Some(target), false),
        Go::Udp(target) => (Some(target), true),
        Go::Mux => (None, false),
        Go::Close(end) => return Ok(end),
    };
    if let Some(user) = relay.machine.user() {
        pass.know(user.email())?;
        let (entry, removal) = inbound.enter(user.email());
        relay.entry = Some(entry);
        relay.removal = Some(removal);
    }
    let Some(names) = relay.entry.as_ref().map(|entry| entry.names.clone()) else {
        unreachable!("nobody unknown asks for a target");
    };
    if let Some(target) = target {
        let mut dialing = pin!(async {
            if is_udp {
                let socket = dial_udp(&target, inbound, &names).await?;
                Ok::<_, DialError>((None, Some(Udp::new(socket))))
            } else {
                Ok((Some(dial(&target, inbound, &names).await?), None))
            }
        });
        (relay.target.tcp, relay.udp) = poll_fn(|cx| {
            if relay.is_removed(cx) {
                return Poll::Ready(Err(Over::End(End::Removed)));
            }
            dialing
                .as_mut()
                .poll(cx)
                .map(|dialed| dialed.map_err(Over::Dial))
        })
        .await?;
    } else {
        relay.mux = Some(Mux::new(Arc::clone(&pass.inbound), names));
    }
    let now = Instant::now().into_std();
    let pipes = &mut relay.client.pipes;
    relay.machine.opened(now, &inbound.users(), pipes);
    match poll_fn(|cx| relay.poll(alarm.as_mut(), cx)).await? {
        Go::Close(End::Done) => {
            // The target may have left before the client was done.
            let last_bytes = inbound.settings().patience.last_bytes;
            let _ = timeout(last_bytes, poll_fn(|cx| relay.poll_rest(cx))).await;
            relay.is_done = true;
            Ok(End::Done)
        }
        // Datagrams have no other end, and without sessions nothing is cut.
        Go::Close(End::Idle) if is_udp || relay.mux.as_ref().is_some_and(Mux::is_empty) => {
            relay.is_done = true;
            Ok(End::Idle)
        }
        Go::Close(end) => Ok(end),
        Go::Tcp(_) | Go::Udp(_) | Go::Mux => unreachable!("the machine asks for a target once"),
    }
}

/// One of the two connections. In both pairs `up` leads from the client to the target.
#[derive(Debug)]
struct Side {
    /// The target has none until it is connected, and none for UDP.
    tcp: Option<TcpStream>,
    pipes: Duplex,
    /// The end was sent, or must not be.
    has_ended: bool,
}

impl Side {
    fn new(tcp: Option<TcpStream>) -> Self {
        Self {
            tcp,
            pipes: Duplex::default(),
            has_ended: false,
        }
    }
}

enum Go {
    Tcp(Target),
    Udp(Target),
    Mux,
    Close(End),
}

struct Relay<'a> {
    inbound: &'a Inbound,
    machine: Connection,
    client: Side,
    target: Side,
    /// In place of the target's connection.
    udp: Option<Udp>,
    /// In place of it for many.
    mux: Option<Mux>,
    share: Share,
    entry: Option<Entry<'a>>,
    removal: Option<oneshot::Receiver<()>>,
    /// Writing to the target failed like this, so if reading ends now it is not a proper end: the
    /// system tells of a reset once, to whoever comes first.
    suspicion: Option<io::Error>,
    /// The target broke, and the client only gets what was read before that.
    broken: Option<io::Error>,
    is_done: bool,
}

impl Drop for Relay<'_> {
    fn drop(&mut self) {
        // The machine answers the client when bytes may pass.
        if self.is_done || self.client.pipes.down.added() == 0 {
            return;
        }
        for tcp in [&self.client.tcp, &self.target.tcp].into_iter().flatten() {
            // A socket that refuses is broken already.
            let _ = tcp.set_zero_linger();
        }
    }
}

impl Relay<'_> {
    /// Whether the user was removed. Otherwise the task is woken up when that happens.
    fn is_removed(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(removal) = &mut self.removal else {
            return false;
        };
        let is_removed = Pin::new(removal).poll(cx).is_ready();
        if is_removed {
            self.removal = None;
        }
        is_removed
    }

    /// Moves bytes until nothing moves any more.
    fn poll(&mut self, mut alarm: Pin<&mut Sleep>, cx: &mut Context<'_>) -> Poll<Result<Go, Over>> {
        if self.is_removed(cx) {
            self.machine.remove();
        }
        loop {
            let version = self.version();
            let is_free = self.is_up_free();
            let mut is_held = false;
            if let Some(tcp) = &self.client.tcp {
                let up = &mut self.client.pipes.up;
                is_held =
                    link::read(tcp, up, is_free, &mut self.share, cx).map_err(Over::Client)?;
            }
            self.read_target(cx);
            let now = Instant::now().into_std();
            let (client, target) = (&mut self.client.pipes, &mut self.target.pipes);
            let find = |id: &UserId| self.inbound.users().find(id).cloned();
            let step = self.machine.advance(now, find, client, target);
            let traffic = self.machine.take_traffic();
            for presence in self.entry.iter().flat_map(|entry| &entry.meters) {
                presence.meter().add(traffic);
            }
            if self.target.pipes.down.is_empty()
                && self.client.pipes.down.is_empty()
                && let Some(error) = self.broken.take()
            {
                return Poll::Ready(Err(Over::Target(error)));
            }
            if !matches!(step, Step::Wait) {
                // It will not read for a while.
                self.share.quit();
                self.settle();
            }
            match step {
                Step::Close(end) => return Poll::Ready(Ok(Go::Close(end))),
                Step::Open(Order::Tcp(target)) => return Poll::Ready(Ok(Go::Tcp(target))),
                Step::Open(Order::Udp(target)) => return Poll::Ready(Ok(Go::Udp(target))),
                Step::Open(Order::Mux) => return Poll::Ready(Ok(Go::Mux)),
                Step::Wait => {}
            }
            let Side {
                tcp,
                pipes,
                has_ended,
            } = &mut self.client;
            if let Some(tcp) = tcp {
                link::write(tcp, &mut pipes.down, has_ended, cx).map_err(Over::Client)?;
            }
            self.write_target(cx);
            let mut has_freed = false;
            if let Some(mux) = &mut self.mux {
                let waiting = mux.waiting();
                let is_free = self.client.pipes.down.is_empty();
                let stream = &mut self.target.pipes;
                if mux.poll(now, stream, is_free, is_held, &mut self.share, cx)? {
                    self.machine.stir(now);
                }
                // Now the client may be read although the process is full.
                has_freed = waiting > 0 && mux.waiting() == 0;
            }
            self.settle();
            if has_freed || self.version() != version {
                continue;
            }
            let Some(at) = self.machine.wake_at() else {
                return Poll::Pending;
            };
            let of_sessions = self.mux.as_ref().and_then(Mux::wake_at);
            let at = Instant::from_std(of_sessions.map_or(at, |other| at.min(other)));
            if alarm.deadline() != at {
                alarm.as_mut().reset(at);
            }
            if alarm.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
        }
    }

    /// An error ends the bytes from the target, but not before the client has those read.
    fn read_target(&mut self, cx: &mut Context<'_>) {
        let is_free = self.client.pipes.down.is_empty() && self.target.pipes.down.is_empty();
        let share = &mut self.share;
        let down = &mut self.target.pipes.down;
        if down.is_ended() {
            return;
        }
        let read = match (&self.target.tcp, &mut self.udp) {
            (Some(tcp), _) => link::read(tcp, down, is_free, share, cx).map(drop),
            (None, Some(udp)) => udp
                .read(down, is_free, share, cx)
                .map(|lost| self.inbound.count_lost(lost)),
            (None, None) => return,
        };
        if let Err(error) = read {
            self.broken = Some(error);
            down.finish();
        } else if down.is_ended() {
            self.broken = self.suspicion.take();
        }
        if self.broken.is_some() {
            // The client must not take it for a proper end.
            self.client.has_ended = true;
        }
    }

    /// The target may have answered without listening to the end: from now on the client talks to
    /// nobody, and the answer goes on.
    fn write_target(&mut self, cx: &mut Context<'_>) {
        if let Some(udp) = &mut self.udp {
            self.inbound
                .count_lost(udp.write(&mut self.target.pipes.up));
            return;
        }
        let Side {
            tcp,
            pipes,
            has_ended,
        } = &mut self.target;
        let Some(tcp) = tcp else {
            return;
        };
        if let Err(error) = link::write(tcp, &mut pipes.up, has_ended, cx) {
            *has_ended = true;
            pipes.up.skip(pipes.up.len());
            pipes.up.finish();
            // On Linux a broken pipe is a reset that came after a proper end. Other systems may say
            // it of any reset; the server is meant for Linux.
            if !pipes.down.is_ended() && error.kind() != io::ErrorKind::BrokenPipe {
                self.suspicion = Some(error);
            }
        }
        if *has_ended {
            // Unread bytes would make a reset out of the client's end.
            let rest = &mut self.client.pipes.up;
            rest.skip(rest.len());
        }
    }

    /// Hears the client out: closed with bytes unread, a socket sends a reset, and that may
    /// destroy the last of the answer on its way.
    fn poll_rest(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let up = &mut self.client.pipes.up;
        let Some(tcp) = &self.client.tcp else {
            return Poll::Ready(());
        };
        loop {
            up.skip(up.len());
            self.share.settle(0);
            if up.is_ended() || link::read(tcp, up, true, &mut self.share, cx).is_err() {
                return Poll::Ready(());
            }
            if up.is_empty() && !up.is_ended() {
                return Poll::Pending;
            }
        }
    }

    /// Whether nothing from the client waits for a target. What is only the beginning of a request or
    /// of a frame needs the rest, whatever the others hold.
    fn is_up_free(&self) -> bool {
        let pipes = &self.target.pipes;
        match (&self.mux, &self.udp) {
            // Frames wait also for a client that does not read the answers.
            (Some(mux), _) => mux.waiting() == 0 && pipes.down.room() > 0,
            (None, Some(_)) => true,
            (None, None) => pipes.up.is_empty(),
        }
    }

    /// Tells how much is held now.
    fn settle(&mut self) {
        let pipes = [&self.client.pipes, &self.target.pipes];
        let in_pipes: usize = pipes
            .map(|pipes| pipes.up.len() + pipes.down.len())
            .iter()
            .sum();
        let in_mux = self.mux.as_ref().map_or(0, Mux::held);
        self.share.settle(in_pipes + in_mux);
    }

    const fn version(&self) -> u64 {
        self.client.pipes.version() + self.target.pipes.version()
    }
}
