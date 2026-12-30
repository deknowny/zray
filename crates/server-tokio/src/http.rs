//! XHTTP behind a proxy: many HTTP connections, of which every one carries requests of different
//! people, and the tunnels that they belong to.
//!
//! An upload in pieces has no end of its own. So a client that leaves between two pieces looks to the
//! target like one that has said all.

use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::IpAddr;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::BytesMut;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, Sleep, sleep, timeout, timeout_at};
use zray_machine::Pipe;
use zray_server::http1::{self, Follows, Head, Reader};
use zray_server::xhttp::{self, Ask, Mode, Offer};

use crate::accept::{PAUSE, is_of_one};
use crate::inbound::{Inbound, Pass, locked};
use crate::link::{self, Gathered};
use crate::memory::Share;
use crate::serve::{Client, serve_client};
use crate::tunnel::{Fault, Taken, Tunnel, Way};

/// By the protocol's description, for the other half of a tunnel.
pub(crate) const MEETING: Duration = Duration::from_secs(30);

/// Between two requests. Longer than common proxies keep a connection that nobody uses: one that this
/// side closes first may be just the one a request is on its way over.
const BETWEEN: Duration = Duration::from_secs(5 * 60);

/// A session whose tunnel is over is remembered: a piece that comes once more must not open another.
const REMEMBERED: Duration = Duration::from_secs(60);

/// Connections of a proxy that nobody uses, and those that are just being closed.
const SPARE: usize = 64;

/// For the proxy to take the last answer of a connection.
const LAST: Duration = Duration::from_secs(5);

/// How a quiet upload says that it is alive, by the protocol's description: after so many seconds, at
/// random.
const BEAT: (Duration, Duration) = (Duration::from_secs(20), Duration::from_secs(80));

#[derive(Clone, Debug)]
pub struct Settings {
    /// With a slash at both ends.
    pub path: String,
    pub mode: Mode,
    /// Pieces that may wait at a time for others before them, or come once more, of all tunnels of
    /// users together, and of one user half as many. Each has a connection. Tunnels that have not shown
    /// a user yet have a quarter as many places of their own. That is also where a tunnel of a user
    /// begins, if its first piece is not the first to come: with those places taken it breaks.
    pub early: usize,
    /// A proxy of our own is in front, and says in `X-Forwarded-For` who has come.
    pub is_behind_proxy: bool,
}

impl Settings {
    pub(crate) fn is_sound(&self) -> bool {
        let is_path = self.path.starts_with('/') && self.path.ends_with('/');
        is_path
            && self
                .path
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && !b"?#".contains(&byte))
            && self.early > 0
    }

    pub(crate) fn early_of_user(&self) -> usize {
        self.early.div_ceil(2).min(Semaphore::MAX_PERMITS)
    }

    const fn early_unknown(&self) -> usize {
        self.early.div_ceil(4)
    }

    /// Of a tunnel two can be needed at a time that do not wait for others: the way down, and the
    /// piece whose turn it is. So there is always a connection for the one that all wait for.
    pub(crate) const fn connections(&self, tunnels: usize) -> usize {
        tunnels
            .saturating_mul(2)
            .saturating_add(self.early)
            .saturating_add(self.early_unknown())
            .saturating_add(SPARE)
    }
}

/// Serves a proxy, until the future is dropped. All tunnels end with it.
pub(crate) async fn accept(listener: TcpListener, inbound: Arc<Inbound>, settings: Settings) {
    let limit = settings.connections(inbound.settings().limits.connections);
    let places = Arc::new(Semaphore::new(limit.min(Semaphore::MAX_PERMITS)));
    let early = |places: usize| Arc::new(Semaphore::new(places.min(Semaphore::MAX_PERMITS)));
    let tunnels = Arc::new(Tunnels {
        early: early(settings.early),
        early_unknown: early(settings.early_unknown()),
        inbound,
        settings,
        sessions: Mutex::default(),
    });
    let mut open = JoinSet::new();
    loop {
        // Nobody closes this semaphore.
        let Ok(place) = Arc::clone(&places).acquire_owned().await else {
            return;
        };
        match listener.accept().await {
            Ok((tcp, address)) => {
                let connection = Connection::new(tcp, address.ip(), Arc::clone(&tunnels));
                open.spawn(async move {
                    let _place = place;
                    connection.serve().await;
                });
            }
            Err(error) if is_of_one(&error) => {}
            Err(_) => sleep(PAUSE).await,
        }
        while open.try_join_next().is_some() {}
    }
}

#[derive(Debug)]
struct Tunnels {
    inbound: Arc<Inbound>,
    settings: Settings,
    early: Arc<Semaphore>,
    early_unknown: Arc<Semaphore>,
    sessions: Mutex<Sessions>,
}

/// The place of a request that is not needed for its tunnel to go on.
#[derive(Debug)]
struct Spare {
    _own: Option<OwnedSemaphorePermit>,
    _together: OwnedSemaphorePermit,
}

#[derive(Debug, Default)]
struct Sessions {
    /// `None`: it is over.
    by_name: HashMap<String, Option<Arc<Tunnel>>>,
    /// The oldest first.
    over: VecDeque<(Instant, String)>,
    serving: JoinSet<()>,
}

impl Sessions {
    fn spawn(&mut self, serving: impl Future<Output = ()> + Send + 'static) {
        while self.serving.try_join_next().is_some() {}
        self.serving.spawn(serving);
    }

    fn end(&mut self, name: String, is_remembered: bool, most: usize) {
        let now = Instant::now();
        if is_remembered {
            if let Some(tunnel) = self.by_name.get_mut(&name) {
                *tunnel = None;
                self.over.push_back((now + REMEMBERED, name));
            }
        } else {
            self.by_name.remove(&name);
        }
        while self.over.len() > most || self.over.front().is_some_and(|(until, _)| *until <= now) {
            if let Some((_, name)) = self.over.pop_front() {
                self.by_name.remove(&name);
            }
        }
    }
}

impl Tunnels {
    /// The tunnel of a session. The first request for it takes a place like any connection does.
    fn join(self: &Arc<Self>, session: &str, address: IpAddr) -> Result<Arc<Tunnel>, Fault> {
        let mut sessions = locked(&self.sessions);
        if let Some(tunnel) = sessions.by_name.get(session) {
            return tunnel.clone().ok_or(Fault::Over);
        }
        // The gate counts those it refuses.
        let pass = self.inbound.admit(address).map_err(|_| Fault::Over)?;
        let tunnel = Arc::<Tunnel>::default();
        let name = session.to_owned();
        sessions
            .by_name
            .insert(name.clone(), Some(Arc::clone(&tunnel)));
        let running = run(
            Arc::clone(&tunnel),
            pass,
            Some((name, Arc::downgrade(self))),
        );
        sessions.spawn(running);
        Ok(tunnel)
    }

    /// A place for a request that is not needed for its tunnel to go on.
    fn spare(&self, tunnel: &Tunnel) -> Option<Spare> {
        let take = |places: &Arc<Semaphore>| Arc::clone(places).try_acquire_owned().ok();
        Some(if let Some(own) = tunnel.early() {
            Spare {
                _own: Some(take(&own)?),
                _together: take(&self.early)?,
            }
        } else {
            Spare {
                _own: None,
                _together: take(&self.early_unknown)?,
            }
        })
    }

    /// One that lives in a single request.
    fn single(&self, address: IpAddr) -> Result<Arc<Tunnel>, Fault> {
        let pass = self.inbound.admit(address).map_err(|_| Fault::Over)?;
        let tunnel = Arc::<Tunnel>::default();
        let running = run(Arc::clone(&tunnel), pass, None);
        locked(&self.sessions).spawn(running);
        Ok(tunnel)
    }
}

async fn run(tunnel: Arc<Tunnel>, mut pass: Pass, session: Option<(String, Weak<Tunnels>)>) {
    let inbound = Arc::clone(&pass.inbound);
    {
        let mut serving = pin!(serve_client(Client::Tunnel(Arc::clone(&tunnel)), &mut pass));
        let is_over = timeout(MEETING, serving.as_mut()).await.is_ok();
        if !is_over {
            if !tunnel.has_met() {
                tunnel.fail(Fault::Alone);
            }
            serving.await;
        }
    }
    if let Some(reason) = tunnel.fault().and_then(Fault::reason) {
        inbound.count_end(reason);
    }
    if let Some((name, tunnels)) = session
        && let Some(tunnels) = tunnels.upgrade()
    {
        // Strangers do not get their names remembered, and there is an end to those of users.
        let most = inbound.settings().limits.connections.saturating_mul(4);
        locked(&tunnels.sessions).end(name, tunnel.early().is_some(), most);
    }
    // The answer may still be on its way. Until then the place is not free: memory and a connection of
    // the proxy go with it.
    poll_fn(|cx| tunnel.poll_left(cx)).await;
    drop(pass);
}

/// Why a connection of the proxy is closed.
enum Close {
    /// It ended between requests, or broke.
    Gone,
    /// All was said, but the rest of the request will not be read.
    Said,
    /// As the sign for an answer that was cut: there is no other.
    Cut,
    /// The request is not served, and nobody hears why.
    Refused,
}

impl From<io::Error> for Close {
    fn from(_: io::Error) -> Self {
        Self::Gone
    }
}

/// An upload that has begun. Whatever happens to its request, the tunnel hears of it.
struct Bringing {
    tunnel: Arc<Tunnel>,
    way: Way,
    /// While it waits for others before it.
    early: Option<Spare>,
    is_done: bool,
}

impl Bringing {
    fn new(tunnel: &Arc<Tunnel>, way: Way) -> Self {
        Self {
            tunnel: Arc::clone(tunnel),
            way,
            early: None,
            is_done: false,
        }
    }

    fn finish(mut self) {
        self.tunnel.finish_up(self.way);
        self.is_done = true;
    }
}

impl Drop for Bringing {
    fn drop(&mut self) {
        if !self.is_done {
            self.tunnel.cut(self.way);
        }
    }
}

/// The same for the way down.
struct Taking {
    tunnel: Arc<Tunnel>,
    /// How long a target that speaks may be without taking anything of what the client has said.
    within: Duration,
    is_done: bool,
}

impl Taking {
    /// The proxy has all of it, and the end.
    fn finish(mut self) {
        self.tunnel.end_down();
        self.is_done = true;
    }
}

impl Drop for Taking {
    fn drop(&mut self) {
        if !self.is_done {
            self.tunnel.leave(self.within);
        }
    }
}

/// What one request does.
struct Work {
    // This order: a client that breaks off in the middle of an upload has cut it, and not just left.
    up: Option<Bringing>,
    down: Option<Taking>,
    /// Something is said from time to time.
    beats: bool,
    has_said_all: bool,
    /// The tunnel was over before the upload was.
    is_cut_short: bool,
    /// Runs once the relay is gone: before that the patience is the relay's.
    last: Option<Pin<Box<Sleep>>>,
}

impl Work {
    fn new(up: Option<Bringing>, down: Option<Taking>, beats: bool) -> Self {
        Self {
            up,
            down,
            beats,
            has_said_all: false,
            is_cut_short: false,
            last: None,
        }
    }
}

struct Connection {
    tcp: TcpStream,
    address: IpAddr,
    tunnels: Arc<Tunnels>,
    reader: Reader,
    from: Pipe,
    to: Pipe,
    /// What has left `to` and is not with the socket yet.
    writing: Gathered,
    has_ended: bool,
    /// The client sends no other request here.
    is_last: bool,
    /// Bytes of a tunnel whose relay has gone, still to be taken.
    behind: usize,
    share: Share,
}

impl Connection {
    fn new(tcp: TcpStream, address: IpAddr, tunnels: Arc<Tunnels>) -> Self {
        let share = tunnels.inbound.share();
        Self {
            tcp,
            address,
            tunnels,
            reader: Reader::default(),
            from: Pipe::default(),
            to: Pipe::default(),
            writing: Gathered::default(),
            has_ended: false,
            is_last: false,
            behind: 0,
            share,
        }
    }

    async fn serve(mut self) {
        if self.tcp.set_nodelay(true).is_err() {
            return;
        }
        let close = loop {
            if let Err(close) = self.request().await {
                break close;
            }
        };
        match close {
            Close::Gone | Close::Cut => return,
            Close::Said => {}
            Close::Refused => xhttp::refuse(&mut self.to),
        }
        let _ = timeout(LAST, self.say_last()).await;
    }

    /// One request, from its head to the last byte of the answer.
    async fn request(&mut self) -> Result<(), Close> {
        let Some(head) = self.head().await? else {
            return Err(Close::Gone);
        };
        self.is_last = head.is_last;
        let tunnels = Arc::clone(&self.tunnels);
        let ask = xhttp::read(&head, &tunnels.settings.path, tunnels.settings.mode);
        let ask = ask.map_err(|refusal| {
            tunnels.inbound.count_end(refusal.reason());
            Close::Refused
        })?;
        let address = self.client(&head);
        match ask {
            Ask::Down { .. } if !self.reader.is_between() => {
                // Nobody would read its body.
                tunnels.inbound.count_end("http_body");
                return Err(Close::Refused);
            }
            Ask::Down { session } => {
                let tunnel = self.joined(tunnels.join(session, address))?;
                let down = self.start_down(&tunnel)?;
                self.stream(Work::new(None, Some(down), false)).await?;
            }
            Ask::Up { session } => {
                let tunnel = self.joined(tunnels.join(session, address))?;
                let up = self.start_stream(&tunnel)?;
                self.stream(Work::new(Some(up), None, true)).await?;
            }
            Ask::Both => {
                let tunnel = self.joined(tunnels.single(address))?;
                let up = self.start_stream(&tunnel)?;
                let down = self.start_down(&tunnel)?;
                self.stream(Work::new(Some(up), Some(down), false)).await?;
            }
            Ask::Piece { session, number } => {
                let tunnel = self.joined(tunnels.join(session, address))?;
                self.piece(&tunnel, number).await?;
            }
        }
        if self.is_last {
            return Err(Close::Said);
        }
        Ok(())
    }

    fn start_down(&self, tunnel: &Arc<Tunnel>) -> Result<Taking, Close> {
        self.joined(tunnel.start_down())?;
        Ok(Taking {
            tunnel: Arc::clone(tunnel),
            within: self.tunnels.inbound.settings().patience.last_bytes,
            is_done: false,
        })
    }

    fn start_stream(&self, tunnel: &Arc<Tunnel>) -> Result<Bringing, Close> {
        self.joined(tunnel.start_up(Way::Stream))?;
        Ok(Bringing::new(tunnel, Way::Stream))
    }

    /// An answer that begins at once and goes on for as long as the tunnel.
    async fn stream(&mut self, work: Work) -> Result<(), Close> {
        xhttp::accept(&mut self.to, random(), Follows::Chunks, self.is_last);
        self.work(work).await
    }

    async fn piece(&mut self, tunnel: &Arc<Tunnel>, number: u64) -> Result<(), Close> {
        let way = Way::Piece(number);
        match self.joined(tunnel.start_up(way))? {
            Offer::Again => {
                let Some(_place) = self.tunnels.spare(tunnel) else {
                    return Err(Close::Refused);
                };
                let within = self.tunnels.inbound.settings().patience.request;
                let skipping = timeout(within, self.skip_body()).await;
                skipping.map_err(|_| Close::Gone)??;
            }
            Offer::Take => {
                let mut up = Bringing::new(tunnel, way);
                if !tunnel.has_turn(way) {
                    let Some(place) = self.tunnels.spare(tunnel) else {
                        tunnel.fail(Fault::TooManyEarly);
                        return Err(Close::Refused);
                    };
                    up.early = Some(place);
                }
                let brought = self.work(Work::new(Some(up), None, false)).await;
                brought.map_err(|close| match close {
                    // Nothing was said yet.
                    Close::Cut => Close::Refused,
                    other => other,
                })?;
            }
        }
        xhttp::accept(&mut self.to, random(), Follows::Nothing, self.is_last);
        self.flush().await
    }

    /// Something of a tunnel, or the refusal of its request.
    fn joined<T>(&self, joined: Result<T, Fault>) -> Result<T, Close> {
        joined.map_err(|fault| {
            // The others are the tunnel's own, which counts them when it is over.
            if fault == Fault::Twice {
                self.count(fault);
            }
            Close::Refused
        })
    }

    fn count(&self, fault: Fault) {
        if let Some(reason) = fault.reason() {
            self.tunnels.inbound.count_end(reason);
        }
    }

    /// Who is behind the proxy.
    fn client(&self, head: &Head) -> IpAddr {
        if !self.tunnels.settings.is_behind_proxy {
            return self.address;
        }
        // What the proxy itself has seen stands last.
        let last = head.values("x-forwarded-for").last();
        let last = last.and_then(|value| value.rsplit(|&byte| byte == b',').next());
        last.and_then(|address| std::str::from_utf8(address.trim_ascii()).ok())
            .and_then(|address| address.parse().ok())
            .unwrap_or(self.address)
    }

    /// The next head; `None`: there will be no other.
    async fn head(&mut self) -> Result<Option<Head>, Close> {
        let within = self.tunnels.inbound.settings().patience.request;
        let mut until = Instant::now() + BETWEEN;
        let mut has_begun = false;
        loop {
            match self.reader.head(&mut self.from) {
                Ok(Some(head)) => return Ok(Some(head)),
                Ok(None) if self.from.is_ended() => return Ok(None),
                Ok(None) => {}
                Err(fault) => {
                    self.count(fault.into());
                    let is_cut = fault == http1::Fault::Cut;
                    return Err(if is_cut { Close::Gone } else { Close::Refused });
                }
            }
            if !self.from.is_empty() && !std::mem::replace(&mut has_begun, true) {
                until = Instant::now() + within;
            }
            let filled = timeout_at(until, self.fill()).await;
            filled.map_err(|_| Close::Gone)??;
        }
    }

    async fn skip_body(&mut self) -> Result<(), Close> {
        loop {
            let skipped = self.reader.body(&mut self.from, usize::MAX);
            let is_empty = skipped.map_err(|_| Close::Gone)?.is_none();
            if self.reader.is_between() {
                return Ok(());
            }
            if is_empty {
                self.fill().await?;
            }
        }
    }

    /// Waits until more has come, or the end.
    async fn fill(&mut self) -> io::Result<()> {
        let before = self.from.version();
        poll_fn(|cx| {
            self.read(true, cx)?;
            if self.from.version() == before {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        })
        .await
    }

    fn read(&mut self, is_free: bool, cx: &mut Context<'_>) -> io::Result<bool> {
        let is_held = link::read(&self.tcp, &mut self.from, is_free, &mut self.share, cx)?;
        self.settle();
        Ok(is_held)
    }

    fn settle(&mut self) {
        let to = self.to.len() + self.writing.len();
        self.share.settle(self.from.len() + to + self.behind);
    }

    fn write(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        self.writing
            .write(&mut self.tcp, &mut self.to, &mut self.has_ended, cx)
    }

    /// Changes with everything that moves.
    const fn version(&self) -> u64 {
        self.from.version() + self.to.version() + self.writing.written()
    }

    /// The socket has all that was said.
    const fn is_written(&self) -> bool {
        self.to.is_empty() && self.writing.is_empty()
    }

    async fn flush(&mut self) -> Result<(), Close> {
        let writing = poll_fn(|cx| {
            self.write(cx)?;
            if self.is_written() {
                Poll::Ready(Ok::<_, io::Error>(()))
            } else {
                Poll::Pending
            }
        });
        timeout(LAST, writing).await.map_err(|_| Close::Gone)??;
        Ok(())
    }

    /// Writes what is left and the end, and hears the proxy out: closed with bytes unread, a socket
    /// sends a reset, and that may destroy the answer on its way.
    async fn say_last(&mut self) {
        self.to.finish();
        poll_fn(|cx| {
            loop {
                self.from.skip(usize::MAX);
                let before = self.from.version();
                if self.write(cx).is_err() || self.read(true, cx).is_err() || self.from.is_ended() {
                    return Poll::Ready(());
                }
                if self.from.version() == before {
                    return Poll::Pending;
                }
            }
        })
        .await;
    }

    /// Moves bytes between the request and its tunnel until the request is done.
    async fn work(&mut self, mut work: Work) -> Result<(), Close> {
        let mut beat = pin!(sleep(until_beat()));
        let done = poll_fn(|cx| self.poll_work(&mut work, beat.as_mut(), cx)).await;
        self.behind = 0;
        done
    }

    fn poll_work(
        &mut self,
        work: &mut Work,
        mut beat: Pin<&mut Sleep>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Close>> {
        loop {
            let before = self.version();
            let (was_full, written) = (!self.writing.is_empty(), self.writing.written());
            self.write(cx)?;
            if was_full
                && self.writing.written() != written
                && let Some(down) = &work.down
            {
                // The relay sees only that something was taken from the tunnel.
                down.tunnel.stir(Instant::now().into_std());
            }
            if let Some(down) = &work.down
                && !work.has_said_all
                && self.is_written()
            {
                match down.tunnel.take(&mut self.to, cx) {
                    Ok(Taken::Some) => continue,
                    Ok(Taken::End) => {
                        http1::write_end(&mut self.to);
                        work.has_said_all = true;
                        continue;
                    }
                    Ok(Taken::Nothing) => {}
                    Err(_) => return Poll::Ready(Err(Close::Cut)),
                }
            }
            self.bring(work, cx)?;
            if work.has_said_all && work.up.is_none() && self.is_written() {
                if let Some(down) = work.down.take() {
                    down.finish();
                }
                return Poll::Ready(if work.is_cut_short {
                    Err(Close::Said)
                } else {
                    Ok(())
                });
            }
            // Not more is taken from the system than has room behind. The beginning of a line waits for
            // no room but for its rest.
            let is_in_line = work.up.is_some() && self.reader.is_in_line();
            if (self.from.is_empty() || is_in_line) && !self.from.is_ended() {
                let up = work.up.as_ref();
                let is_free = up.is_none_or(|up| up.tunnel.is_free(up.way));
                let is_held = self.read(is_free, cx)?;
                if let Some(up) = up {
                    up.tunnel.hold(up.way, is_held);
                }
            }
            if self.from.is_finished() && work.up.is_none() {
                return Poll::Ready(Err(Close::Gone));
            }
            if self.version() != before {
                work.last = None;
                continue;
            }
            if work.beats && self.is_written() && beat.as_mut().poll(cx).is_ready() {
                let padding = vec![b'X'; 100 + random() % 901];
                http1::write_chunk(&mut self.to, BytesMut::from(&padding[..]));
                beat.as_mut().reset(Instant::now() + until_beat());
                continue;
            }
            if let Some(down) = &work.down
                && down.tunnel.is_over(cx)
            {
                self.behind = down.tunnel.left();
                let last = work
                    .last
                    .get_or_insert_with(|| Box::pin(sleep(down.within)));
                if last.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(Close::Cut));
                }
            }
            self.settle();
            return Poll::Pending;
        }
    }

    /// The way up of a request.
    fn bring(&mut self, work: &mut Work, cx: &Context<'_>) -> Result<(), Close> {
        let Some(up) = &mut work.up else {
            return Ok(());
        };
        if up.early.is_some() && up.tunnel.has_turn(up.way) {
            up.early = None;
        }
        let brought = up
            .tunnel
            .bring(up.way, &mut self.reader, &mut self.from, cx);
        if brought.is_err() {
            work.up = None;
            work.is_cut_short = true;
            // The answer may be whole all the same.
            return if work.down.is_some() {
                Ok(())
            } else {
                Err(Close::Cut)
            };
        }
        if self.reader.is_between() {
            if let Some(up) = work.up.take() {
                up.finish();
            }
            if work.down.is_none() {
                if work.beats {
                    http1::write_end(&mut self.to);
                }
                work.has_said_all = true;
            }
        }
        Ok(())
    }
}

/// For lengths and times that must not repeat. Nobody's secret depends on it.
fn random() -> usize {
    usize::try_from(RandomState::new().hash_one(0) >> 33).unwrap_or(0)
}

fn until_beat() -> Duration {
    BEAT.0 + Duration::from_secs(random() as u64 % (BEAT.1 - BEAT.0).as_secs())
}

#[cfg(test)]
mod tests {
    use zray_server::users::User;

    use super::*;
    use crate::inbound::tests::inbound;

    #[tokio::test(start_paused = true)]
    async fn a_half_that_stays_alone_is_given_up() {
        let id = "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f358";
        let inbound = inbound(User::new("a", id).unwrap());
        let pass = inbound.admit(IpAddr::from([192, 0, 2, 1])).unwrap();
        let tunnel = Arc::<Tunnel>::default();
        tunnel.start_down().unwrap();
        let running = tokio::spawn(run(Arc::clone(&tunnel), pass, None));
        sleep(MEETING - Duration::from_secs(1)).await;
        assert_eq!(tunnel.fault(), None);
        sleep(Duration::from_secs(2)).await;
        assert_eq!(tunnel.fault(), Some(Fault::Alone));
        assert_eq!(inbound.ended().get("http_alone"), Some(&1));
        // The place belongs to it until the request has gone.
        assert!(!running.is_finished());
        tunnel.leave(Duration::ZERO);
        running.await.unwrap();
    }
}
