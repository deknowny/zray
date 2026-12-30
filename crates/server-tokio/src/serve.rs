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
use crate::http::MEETING;
use crate::inbound::{Entry, Inbound, Pass};
use crate::link;
use crate::memory::Share;
use crate::mux::Mux;
use crate::sockets::Place;
use crate::tunnel::{Tunnel, Upload};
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

/// What stands for the client.
#[derive(Debug)]
pub(crate) enum Client {
    Tcp(TcpStream),
    Tunnel(Arc<Tunnel>),
}

/// Serves the client until one of the two has to go. Everything is closed on return, or when the
/// future is dropped.
///
/// Once bytes may pass, only [`End::Done`] closes in the usual way, and silence where nothing can be
/// cut: with datagrams, or with Mux without sessions, once the client has all. Anything else is a
/// reset for each side that was not sent everything and its end: TCP has no other sign for what was
/// cut.
pub async fn serve(client: TcpStream, mut pass: Pass) -> Over {
    serve_client(Client::Tcp(client), &mut pass).await
}

pub(crate) async fn serve_client(client: Client, pass: &mut Pass) -> Over {
    let over = match run(client, pass).await {
        Ok(end) => Over::End(end),
        Err(over) => over,
    };
    pass.inbound.count_end(over.reason());
    over
}

async fn run(client: Client, pass: &mut Pass) -> Result<End, Over> {
    let inbound = Arc::clone(&pass.inbound);
    let inbound = &*inbound;
    let (tcp, tunnel) = match client {
        Client::Tcp(tcp) => (Some(tcp), None),
        Client::Tunnel(tunnel) => (None, Some(tunnel)),
    };
    if let Some(tcp) = &tcp {
        tcp.set_nodelay(true).map_err(Over::Client)?;
    }
    let now = Instant::now().into_std();
    let mut relay = Relay {
        inbound,
        machine: Connection::new(inbound.settings().patience, now),
        client: Side::new(tcp),
        tunnel,
        target: Side::new(None),
        udp: None,
        mux: None,
        place: None,
        share: inbound.share(),
        entry: None,
        removal: None,
        suspicion: None,
        broken: None,
        taken_at: now,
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
        if let (Some(tunnel), Some(early)) = (&relay.tunnel, &entry.early) {
            tunnel.know(Arc::clone(early));
        }
        relay.entry = Some(entry);
        relay.removal = Some(removal);
    }
    let (Some(means), Some(user)) = (
        relay.entry.as_ref().map(|entry| entry.means.clone()),
        relay.machine.user().map(|user| *user.id()),
    ) else {
        unreachable!("nobody unknown asks for a target");
    };
    if let Some(target) = target {
        let mut dialing = pin!(async {
            if is_udp {
                let (socket, place) = dial_udp(&target, inbound, &means).await?;
                Ok::<_, DialError>((None, Some(Udp::new(socket, place)), None))
            } else {
                let (tcp, place) = dial(&target, inbound, &means).await?;
                Ok((Some(tcp), None, Some(place)))
            }
        });
        (relay.target.tcp, relay.udp, relay.place) = poll_fn(|cx| {
            if relay.is_removed(cx) {
                return Poll::Ready(Err(Over::End(End::Removed)));
            }
            if let Some(tunnel) = &relay.tunnel {
                // It goes on taking what comes early.
                tunnel.attend(cx).map_err(Over::Client)?;
                relay.settle();
            }
            dialing
                .as_mut()
                .poll(cx)
                .map(|dialed| dialed.map_err(Over::Dial))
        })
        .await?;
    } else {
        relay.mux = Some(Mux::new(Arc::clone(&pass.inbound), means, user));
    }
    let now = Instant::now().into_std();
    relay.taken_at = now;
    let pipes = &mut relay.client.pipes;
    relay.machine.opened(now, &inbound.users(), pipes);
    match poll_fn(|cx| relay.poll(alarm.as_mut(), cx)).await? {
        Go::Close(End::Done) => {
            // The target may have left before the client was done.
            let within = match &relay.tunnel {
                Some(tunnel) if !tunnel.has_met() => MEETING,
                _ => inbound.settings().patience.last_bytes,
            };
            let resting = poll_fn(|cx| {
                if relay.is_removed(cx) {
                    return Poll::Ready(true);
                }
                relay.poll_rest(cx).map(|()| false)
            });
            if matches!(timeout(within, resting).await, Ok(true)) {
                return Ok(End::Removed);
            }
            relay.is_done = true;
            Ok(End::Done)
        }
        // The target was done first, and silence is the only end that pieces have.
        Go::Close(End::Idle) if relay.tunnel.as_ref().is_some_and(|tunnel| tunnel.end_up()) => {
            relay.is_done = true;
            Ok(End::Idle)
        }
        // Datagrams have no other end, and without sessions nothing is cut, unless the client has not
        // taken what was said before.
        Go::Close(End::Idle) if is_udp || relay.mux.as_ref().is_some_and(Mux::is_empty) => {
            relay.is_done = relay.target.pipes.down.is_empty() && relay.is_down_free();
            Ok(End::Idle)
        }
        Go::Close(end) => Ok(end),
        Go::Tcp(_) | Go::Udp(_) | Go::Mux => unreachable!("the machine asks for a target once"),
    }
}

/// One of the two connections. In both pairs `up` leads from the client to the target.
#[derive(Debug)]
struct Side {
    /// The target has none until it is connected, and none for UDP. A client may have a tunnel.
    tcp: Option<TcpStream>,
    pipes: Duplex,
    /// The end was sent, or must not be.
    has_ended: bool,
    /// It must not be.
    is_cut: bool,
}

impl Side {
    fn new(tcp: Option<TcpStream>) -> Self {
        Self {
            tcp,
            pipes: Duplex::default(),
            has_ended: false,
            is_cut: false,
        }
    }

    /// Whether the system has all for this side, and a proper end behind it.
    const fn is_whole(&self) -> bool {
        self.has_ended && !self.is_cut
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
    /// In place of the client's connection.
    tunnel: Option<Arc<Tunnel>>,
    target: Side,
    /// In place of the target's connection.
    udp: Option<Udp>,
    /// In place of it for many.
    mux: Option<Mux>,
    /// Of the target's TCP socket.
    place: Option<Place>,
    share: Share,
    entry: Option<Entry<'a>>,
    removal: Option<oneshot::Receiver<()>>,
    /// Writing to the target failed like this, so if reading ends now it is not a proper end: the
    /// system tells of a reset once, to whoever comes first.
    suspicion: Option<io::Error>,
    /// The target broke. What was read before that is still written to the client, but the reset
    /// behind it may overtake a part.
    broken: Option<io::Error>,
    /// When the target last took something, or was connected.
    taken_at: std::time::Instant,
    is_done: bool,
}

impl Drop for Relay<'_> {
    fn drop(&mut self) {
        // The machine answers the client when bytes may pass.
        let is_whole = self.is_done || self.client.pipes.down.added() == 0;
        if let Some(tunnel) = &self.tunnel {
            tunnel.close(is_whole);
        }
        if is_whole {
            return;
        }
        for side in [&self.client, &self.target] {
            // From a side that was sent all a reset would only take some of it away.
            if let Some(tcp) = &side.tcp
                && !side.is_whole()
            {
                // A socket that refuses is broken already.
                let _ = tcp.set_zero_linger();
            }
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
            let up = &mut self.client.pipes.up;
            if let Some(tunnel) = &self.tunnel {
                is_held = tunnel.read(up, is_free, cx).map_err(Over::Client)?;
            } else if let Some(tcp) = &self.client.tcp {
                is_held =
                    link::read(tcp, up, is_free, &mut self.share, cx).map_err(Over::Client)?;
            }
            self.read_target(cx);
            let now = Instant::now().into_std();
            if let Some(tunnel) = &self.tunnel
                && self.machine.wake_at().is_some_and(|at| at <= now)
                && let Some(at) = tunnel.moved_at()
            {
                // What a request has taken goes on to the client long after.
                self.machine.stir(at);
            }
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
            // The target first: when it speaks to nobody, it counts whether it takes something.
            if self.write_target(cx) {
                self.taken_at = now;
            }
            self.write_client(cx).map_err(Over::Client)?;
            let mut has_freed = false;
            let is_free = self.mux.is_some() && self.is_down_free();
            if let Some(mux) = &mut self.mux {
                let waiting = mux.waiting();
                let stream = &mut self.target.pipes;
                if mux.poll(now, stream, is_free, is_held, &mut self.share, cx)? {
                    self.machine.stir(now);
                    self.taken_at = now;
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
            let of_pieces = self.tunnel.as_ref().and_then(|tunnel| tunnel.hear_out(now));
            let others = of_sessions.into_iter().chain(of_pieces);
            let at = Instant::from_std(others.fold(at, std::time::Instant::min));
            if alarm.deadline() != at {
                alarm.as_mut().reset(at);
            }
            if alarm.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
        }
    }

    fn write_client(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let is_up_done = self.client.pipes.up.is_finished()
            && self.target.pipes.up.is_finished()
            && self.mux.as_ref().is_none_or(|mux| mux.waiting() == 0);
        let Side {
            tcp,
            pipes,
            has_ended,
            ..
        } = &mut self.client;
        if let Some(tunnel) = &self.tunnel {
            // The target is done, and the client may still bring something.
            let may_wait = pipes.down.is_ended() && !*has_ended && !is_up_done;
            let entry = self.entry.as_ref().filter(|_| may_wait);
            if entry.is_some_and(|entry| !entry.is_half_free()) && tunnel.hurry() {
                self.inbound.count_end("http_hurried");
            }
            let upload = Upload {
                is_done: is_up_done,
                taken_at: self.taken_at,
            };
            tunnel.write(&mut pipes.down, has_ended, upload, cx)
        } else if let Some(tcp) = tcp {
            link::write(tcp, &mut pipes.down, has_ended, cx)
        } else {
            Ok(())
        }
    }

    /// An error ends the bytes from the target, but those read before go to the client first.
    fn read_target(&mut self, cx: &mut Context<'_>) {
        let is_free = self.target.pipes.down.is_empty() && self.is_down_free();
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
            self.client.is_cut = true;
        }
    }

    /// The target may have answered without listening to the end: from now on the client talks to
    /// nobody, and the answer goes on. Returns whether the target took something.
    fn write_target(&mut self, cx: &mut Context<'_>) -> bool {
        let before = self.target.pipes.up.removed();
        if let Some(udp) = &mut self.udp {
            self.inbound
                .count_lost(udp.write(&mut self.target.pipes.up));
            return self.target.pipes.up.removed() != before;
        }
        let Side {
            tcp,
            pipes,
            has_ended,
            is_cut,
        } = &mut self.target;
        let Some(tcp) = tcp else {
            return false;
        };
        if let Err(error) = link::write(tcp, &mut pipes.up, has_ended, cx) {
            *has_ended = true;
            *is_cut = true;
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
        !self.target.is_cut && self.target.pipes.up.removed() != before
    }

    /// Tells the client the end, if there was no turn for that yet, and hears it out: closed with bytes
    /// unread, a socket sends a reset, and that may destroy the last of the answer on its way.
    /// A tunnel does the latter by itself, but there has to be somebody to tell it to.
    fn poll_rest(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.write_client(cx).is_err() {
            return Poll::Ready(());
        }
        if let Some(tunnel) = &self.tunnel {
            let is_told = self.client.has_ended && tunnel.has_met();
            if is_told || tunnel.fault().is_some() {
                return Poll::Ready(());
            }
            self.settle();
            return Poll::Pending;
        }
        let client = &mut self.client;
        let Some(tcp) = &client.tcp else {
            return Poll::Ready(());
        };
        let up = &mut client.pipes.up;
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

    /// The same for the client.
    fn is_down_free(&self) -> bool {
        let tunnel = self.tunnel.as_ref();
        self.client.pipes.down.is_empty() && tunnel.is_none_or(|tunnel| tunnel.is_down_free())
    }

    /// Tells how much is held now.
    fn settle(&mut self) {
        let pipes = [&self.client.pipes, &self.target.pipes];
        let in_pipes: usize = pipes
            .map(|pipes| pipes.up.len() + pipes.down.len())
            .iter()
            .sum();
        let in_mux = self.mux.as_ref().map_or(0, Mux::held);
        let in_tunnel = self.tunnel.as_ref().map_or(0, |tunnel| tunnel.held());
        self.share.settle(in_pipes + in_mux + in_tunnel);
    }

    const fn version(&self) -> u64 {
        self.client.pipes.version() + self.target.pipes.version()
    }
}
