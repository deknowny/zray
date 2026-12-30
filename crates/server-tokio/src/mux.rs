//! The sockets of one Mux connection.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::{BufMut, BytesMut};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::{AbortHandle, JoinSet};
use zray_machine::{Duplex, Host, Target};
use zray_server::egress::{Rules, Way};
use zray_server::mux::{Broken, Network};
use zray_server::sessions::{Ask, Key, PIECE, Sessions};
use zray_server::users::UserId;

use crate::dial::{DialError, Means, Names, bind_udp, dial, find};
use crate::inbound::Inbound;
use crate::link;
use crate::memory::Share;
use crate::outside::Outside;
use crate::sockets::{Place, Sockets};

const DNS: u16 = 53;
/// Names a session remembers the addresses of, and questions to the resolver it waits for.
const REMEMBERED: usize = 64;
/// The most that one of them costs, about, or a task that looks for a way.
const MEMORY: usize = 384;

pub struct Mux {
    inbound: Arc<Inbound>,
    means: Means,
    user: UserId,
    sessions: Sessions,
    links: BTreeMap<Key, Link>,
    /// Looks for ways and names, no more than one for a session. With it all of them end.
    tasks: JoinSet<Found>,
    /// Whether a target took something in this turn.
    is_heard: bool,
}

enum Link {
    Dialing(AbortHandle),
    Tcp(Tcp),
    /// And what looks for a name.
    Udp(Outside, Option<AbortHandle>),
}

enum Found {
    Tcp(Key, Result<(TcpStream, Place), DialError>),
    Name(Key, (String, u16), Option<SocketAddr>),
}

struct Tcp {
    tcp: TcpStream,
    _place: Place,
    /// It was told that this is all, or may be.
    has_ended: bool,
    /// Takes no more, but may still speak.
    is_deaf: bool,
}

impl Drop for Tcp {
    fn drop(&mut self) {
        if !self.has_ended || self.is_deaf {
            // What the target got is not all: it must not look like an end.
            let _ = self.tcp.set_zero_linger();
        }
    }
}

#[derive(Debug, Default)]
pub struct Udp {
    v4: Option<(UdpSocket, Place)>,
    v6: Option<(UdpSocket, Place)>,
    /// Only for the resolver, which may be on this machine: such a socket does not come from the
    /// outer address, and nobody else is heard through it.
    dns: Option<(UdpSocket, Place)>,
    /// `None`: it was not found, and the datagram that waits for it is lost.
    names: HashMap<(String, u16), Option<SocketAddr>>,
    /// Whom the client asked at port 53, by the number of the question. The resolver answers in
    /// their place.
    asked: VecDeque<(Option<[u8; 2]>, Target)>,
}

/// What became of the first datagram that waits.
enum Sent {
    Yes,
    Lost,
    /// The system has no room. It waits within the limits of its session, and what comes after it
    /// may be lost.
    NotYet,
    /// The same: first the address of this name has to be found.
    Nameless((String, u16)),
}

impl Mux {
    pub fn new(inbound: Arc<Inbound>, means: Means, user: UserId) -> Self {
        let settings = inbound.settings();
        Self {
            sessions: Sessions::new(settings.mux, settings.mux_patience),
            inbound,
            means,
            user,
            links: BTreeMap::new(),
            tasks: JoinSet::new(),
            is_heard: false,
        }
    }

    pub fn wake_at(&self) -> Option<Instant> {
        self.sessions.wake_at()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Bytes on their way to the targets that are not in the stream.
    pub fn waiting(&self) -> usize {
        self.sessions.held()
    }

    /// All that is held besides the stream.
    pub fn held(&self) -> usize {
        let remembered = self.links.values().map(|link| match link {
            Link::Udp(outside, looking) => {
                let held = outside.lock();
                let udp = held.udp.as_ref();
                let udp = udp.map_or(0, |udp| udp.names.len() + udp.asked.len());
                udp + usize::from(looking.is_some())
            }
            Link::Dialing(_) => 1,
            Link::Tcp(_) => 0,
        });
        self.waiting() + MEMORY * remembered.sum::<usize>()
    }

    /// Moves bytes between the stream of frames and the targets until nothing moves any more.
    /// Returns whether a target took something: what the client gets is seen in `stream`.
    /// `is_free`: nothing waits for the client behind `stream`. `is_held`: the process has no room
    /// for more from the client.
    pub fn poll(
        &mut self,
        now: Instant,
        stream: &mut Duplex,
        is_free: bool,
        is_held: bool,
        share: &mut Share,
        cx: &mut Context<'_>,
    ) -> Result<bool, Broken> {
        let moved = self.turn(now, stream, is_free, is_held, share, cx);
        // Also of what came before a broken frame.
        let counts = self.sessions.take_counts();
        self.inbound.count_mux(&counts);
        moved.map(|()| self.is_heard)
    }

    fn turn(
        &mut self,
        now: Instant,
        stream: &mut Duplex,
        is_free: bool,
        is_held: bool,
        share: &mut Share,
        cx: &mut Context<'_>,
    ) -> Result<(), Broken> {
        self.is_heard = false;
        self.sessions.hold(is_held);
        loop {
            let advanced = self.sessions.advance(now, stream);
            // Also before a broken frame sessions may have ended whose ports must be left.
            self.obey(now);
            advanced?;
            let mut has_moved = self.write(cx);
            // After everything that begins a task: only those that are there wake this one up.
            has_moved |= self.find(now, stream, cx);
            has_moved |= self.read(now, stream, is_free, share, cx);
            // Sessions may have ended here as well.
            self.obey(now);
            if !has_moved {
                return Ok(());
            }
        }
    }

    fn obey(&mut self, now: Instant) {
        while let Some(ask) = self.sessions.next_ask() {
            match ask {
                Ask::Open {
                    key,
                    network: Network::Tcp,
                    target,
                    ..
                } => {
                    let (inbound, means) = (Arc::clone(&self.inbound), self.means.clone());
                    let dialing =
                        async move { Found::Tcp(key, dial(&target, &inbound, &means).await) };
                    let dialing = self.tasks.spawn(dialing);
                    self.links.insert(key, Link::Dialing(dialing));
                }
                Ask::Open { key, resume, .. } => {
                    let outside = resume
                        .map_or_else(Outside::new, |resume| self.inbound.claim(self.user, resume));
                    self.links.insert(key, Link::Udp(outside, None));
                    self.sessions.opened(now, key);
                }
                Ask::Close(key) => match self.links.remove(&key) {
                    Some(Link::Dialing(dialing)) => dialing.abort(),
                    Some(Link::Udp(outside, looking)) => {
                        stop(looking);
                        self.inbound.forget(self.user, &outside);
                    }
                    Some(Link::Tcp(_)) | None => {}
                },
                Ask::Finish(key) => {
                    if let Some(Link::Tcp(mut tcp)) = self.links.remove(&key) {
                        tcp.has_ended = true;
                    }
                }
                Ask::Leave(key) => {
                    if let Some(Link::Udp(outside, looking)) = self.links.remove(&key) {
                        stop(looking);
                        self.inbound.leave(self.user, outside);
                    }
                }
            }
        }
    }

    /// Takes the ways that were found.
    fn find(&mut self, now: Instant, stream: &mut Duplex, cx: &mut Context<'_>) -> bool {
        let mut has_moved = false;
        while let Poll::Ready(Some(found)) = self.tasks.poll_join_next(cx) {
            has_moved = true;
            match found {
                Ok(Found::Tcp(key, dialed)) => {
                    let Some(link) = self.links.get_mut(&key) else {
                        continue;
                    };
                    match dialed {
                        Ok((tcp, place)) => {
                            *link = Link::Tcp(Tcp {
                                tcp,
                                _place: place,
                                has_ended: false,
                                is_deaf: false,
                            });
                            self.sessions.opened(now, key);
                        }
                        Err(error) => {
                            self.inbound.count_end(error.reason());
                            self.sessions.end(now, key, true, stream);
                        }
                    }
                }
                Ok(Found::Name(key, name, address)) => {
                    if let Some(Link::Udp(outside, looking)) = self.links.get_mut(&key) {
                        *looking = None;
                        if let Some(udp) = &mut outside.lock().udp {
                            if udp.names.len() >= REMEMBERED {
                                udp.names.clear();
                            }
                            udp.names.insert(name, address);
                        }
                    }
                }
                // Its session has gone.
                Err(_) => {}
            }
        }
        has_moved
    }

    /// Gives the targets what waits for them.
    fn write(&mut self, cx: &mut Context<'_>) -> bool {
        let mut has_moved = false;
        for (key, link) in &mut self.links {
            match link {
                Link::Dialing(_) => {}
                Link::Tcp(tcp) => {
                    let Some(pipe) = self.sessions.stream(*key) else {
                        continue;
                    };
                    let version = pipe.version();
                    if !tcp.is_deaf
                        && link::write(&mut tcp.tcp, pipe, &mut tcp.has_ended, cx).is_err()
                    {
                        tcp.is_deaf = true;
                    }
                    self.is_heard |= !tcp.is_deaf && pipe.version() != version;
                    if tcp.is_deaf {
                        pipe.skip(pipe.len());
                    }
                    has_moved |= pipe.version() != version;
                }
                Link::Udp(outside, looking) => {
                    let mut held = outside.lock();
                    let waker = held.waker.get_or_insert_with(|| cx.waker().clone());
                    waker.clone_from(cx.waker());
                    let Some(udp) = &mut held.udp else {
                        continue;
                    };
                    while let Some((peer, datagram)) = self.sessions.first_datagram(*key) {
                        let sent = udp.send(peer, datagram, &self.inbound, &self.means.sockets, cx);
                        match sent {
                            Sent::NotYet => break,
                            Sent::Nameless(name) => {
                                if looking.is_none() {
                                    let inbound = Arc::clone(&self.inbound);
                                    let names = self.means.names.clone();
                                    let task = look_for(*key, name, peer.clone(), inbound, names);
                                    *looking = Some(self.tasks.spawn(task));
                                }
                                break;
                            }
                            Sent::Lost => self.inbound.count_lost(1),
                            Sent::Yes => self.is_heard = true,
                        }
                        self.sessions.datagram(*key);
                        has_moved = true;
                    }
                }
            }
        }
        has_moved
    }

    /// Lets the targets speak, each once.
    fn read(
        &mut self,
        now: Instant,
        stream: &mut Duplex,
        is_free: bool,
        share: &mut Share,
        cx: &mut Context<'_>,
    ) -> bool {
        let mut has_moved = false;
        for key in self.sessions.turns(stream) {
            let is_free = is_free && stream.down.is_empty();
            match self.links.get_mut(&key) {
                Some(Link::Tcp(tcp)) => {
                    let mut buffer = BytesMut::new();
                    match read_piece(&tcp.tcp, &mut buffer, is_free, share, cx) {
                        Poll::Pending => continue,
                        Poll::Ready(Ok(0)) => {
                            // What it did not hear counts, see `Ask::Finish`.
                            self.sessions.end(now, key, tcp.is_deaf, stream);
                            if !self.means.sockets.is_half_free() && self.sessions.hurry(key) {
                                self.inbound.count_end("mux_hurried");
                            }
                        }
                        Poll::Ready(Ok(_)) => self.sessions.say(now, key, &buffer, stream),
                        Poll::Ready(Err(_)) => self.sessions.end(now, key, true, stream),
                    }
                    // The way down may be too full for the next one.
                    return true;
                }
                Some(Link::Udp(outside, _)) => {
                    let mut held = outside.lock();
                    let Some(udp) = &mut held.udp else {
                        // The client has come back for them over another connection.
                        self.sessions.end(now, key, false, stream);
                        has_moved = true;
                        continue;
                    };
                    let mut buffer = BytesMut::new();
                    while let Some((from, is_dns)) = udp.receive(&mut buffer, cx) {
                        has_moved = true;
                        let is_free = is_free && stream.down.is_empty();
                        // First there: what is taken from the process counts until the end of the
                        // turn.
                        if !self.sessions.has_room(buffer.len(), stream)
                            || !share.take_datagram(is_free, buffer.len())
                        {
                            self.inbound.count_lost(1);
                            continue;
                        }
                        let rules = &self.inbound.settings().rules;
                        match udp.peer(from, is_dns, &buffer, rules) {
                            Some(Peer::At(address)) => {
                                let peer = Some((address.ip(), address.port()));
                                self.sessions.say_datagram(now, key, peer, &buffer, stream);
                            }
                            Some(Peer::Home) => {
                                self.sessions.say_datagram(now, key, None, &buffer, stream);
                            }
                            None => self.inbound.count_lost(1),
                        }
                    }
                }
                Some(Link::Dialing(_)) | None => {}
            }
        }
        has_moved
    }
}

impl Drop for Mux {
    fn drop(&mut self) {
        for (key, link) in std::mem::take(&mut self.links) {
            if let Link::Udp(outside, _) = link {
                if self.sessions.comes_back(key) {
                    self.inbound.leave(self.user, outside);
                } else {
                    self.inbound.forget(self.user, &outside);
                }
            }
        }
    }
}

fn stop(looking: Option<AbortHandle>) {
    if let Some(looking) = looking {
        looking.abort();
    }
}

fn read_piece(
    tcp: &TcpStream,
    buffer: &mut BytesMut,
    is_free: bool,
    share: &mut Share,
    cx: &mut Context<'_>,
) -> Poll<io::Result<usize>> {
    while tcp.poll_read_ready(cx)?.is_ready() && share.take(is_free, cx) {
        buffer.reserve(PIECE);
        match tcp.try_read_buf(&mut (&mut *buffer).limit(PIECE)) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            read => return Poll::Ready(read),
        }
    }
    Poll::Pending
}

/// Whom a datagram is from.
enum Peer {
    At(SocketAddr),
    /// The target of the session, whose address the client does not know.
    Home,
}

impl Udp {
    /// Its session is over. Keeps only what the outside sees, and returns whether there is anything.
    pub fn quit(&mut self) -> bool {
        *self = Self {
            v4: self.v4.take(),
            v6: self.v6.take(),
            ..Self::default()
        };
        self.v4.is_some() || self.v6.is_some()
    }

    /// Sends the first datagram that waits. Every one is checked: each has a target of its own.
    fn send(
        &mut self,
        peer: &Target,
        datagram: &[u8],
        inbound: &Inbound,
        sockets: &Sockets,
        cx: &mut Context<'_>,
    ) -> Sent {
        let settings = inbound.settings();
        let address = match settings.rules.way(peer) {
            Ok(Way::Address(address)) => address,
            Ok(Way::Name(name, port)) => {
                let name = (name, port);
                match self.names.get(&name).copied() {
                    Some(Some(address)) => address,
                    Some(None) => {
                        // The next one may have more luck.
                        self.names.remove(&name);
                        return Sent::Lost;
                    }
                    None => return Sent::Nameless(name),
                }
            }
            Err(_) => return Sent::Lost,
        };
        let is_dns = peer.port == DNS && settings.rules.resolver.is_some();
        let socket = if is_dns {
            &mut self.dns
        } else if address.is_ipv4() {
            &mut self.v4
        } else {
            &mut self.v6
        };
        let socket = match socket {
            Some((socket, _)) => socket,
            None => {
                let Some(place) = sockets.take() else {
                    return Sent::Lost;
                };
                match bind_udp(address, settings.source) {
                    Ok(new) => &mut socket.insert((new, place)).0,
                    Err(_) => return Sent::Lost,
                }
            }
        };
        let mut is_again = false;
        loop {
            match socket.poll_send_ready(cx) {
                Poll::Pending => return Sent::NotYet,
                Poll::Ready(Err(_)) => return Sent::Lost,
                Poll::Ready(Ok(())) => {}
            }
            match socket.try_send_to(datagram, address) {
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) if is_again => return Sent::Lost,
                // It may have been about one sent before, and then this one was not even tried.
                Err(_) => is_again = true,
            }
        }
        if is_dns {
            if self.asked.len() >= REMEMBERED {
                self.asked.pop_front();
            }
            self.asked.push_back((number(datagram), peer.clone()));
        }
        Sent::Yes
    }

    /// The next datagram from anybody, and whether it came through the resolver's socket.
    fn receive(&self, buffer: &mut BytesMut, cx: &mut Context<'_>) -> Option<(SocketAddr, bool)> {
        let sockets = [(&self.v4, false), (&self.v6, false), (&self.dns, true)];
        for (socket, is_dns) in sockets {
            let Some((socket, _)) = socket else {
                continue;
            };
            while let Poll::Ready(Ok(())) = socket.poll_recv_ready(cx) {
                buffer.clear();
                buffer.reserve(1 << 16);
                // An error is about a datagram sent before.
                if let Ok((_, from)) = socket.try_recv_buf_from(buffer) {
                    return Some((from, is_dns));
                }
            }
        }
        None
    }

    /// Whom the client should take it from; `None`: it should not get it. Anybody may answer whom
    /// the client could ask.
    fn peer(
        &mut self,
        from: SocketAddr,
        is_dns: bool,
        datagram: &[u8],
        rules: &Rules,
    ) -> Option<Peer> {
        if is_dns {
            if rules.resolver != Some(from) {
                return None;
            }
            let number = number(datagram);
            let at = self.asked.iter().position(|(asked, _)| *asked == number)?;
            let (_, target) = self.asked.remove(at)?;
            return Some(match target.host {
                Host::Ip(address) => Peer::At(SocketAddr::new(address, target.port)),
                Host::Domain(_) => Peer::Home,
            });
        }
        let addresses = rules.choose([from.ip()], from.port()).ok()?;
        addresses.first().copied().map(Peer::At)
    }
}

/// The number of a DNS question, which the answer repeats.
fn number(datagram: &[u8]) -> Option<[u8; 2]> {
    datagram.first_chunk().copied()
}

async fn look_for(
    key: Key,
    name: (String, u16),
    target: Target,
    inbound: Arc<Inbound>,
    names: Names,
) -> Found {
    let deadline = tokio::time::Instant::now() + inbound.settings().dial_within;
    let found = find(&target, &inbound, &names, deadline)
        .await
        .unwrap_or_default();
    // There is no second try as with a stream, and IPv4 is where more machines have a way.
    let address = found.iter().find(|address| address.is_ipv4());
    Found::Name(key, name, address.or(found.first()).copied())
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use zray_server::users::User;

    use super::*;
    use crate::inbound::tests::inbound;

    const ID: &str = "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f358";

    /// A session of UDP with a datagram for a name.
    fn opened() -> Vec<u8> {
        let head = [0, 20, 0, 1, 1, 1, 2, 1, 187, 2, 11];
        [&head[..], b"example.com", &[0, 3], b"one"].concat()
    }

    #[tokio::test]
    async fn a_name_is_not_looked_for_after_the_end_of_its_session() {
        let inbound = inbound(User::new("a", ID).unwrap());
        let user = *inbound.users().iter().next().unwrap().id();
        let (entry, _removal) = inbound.enter("a");
        // Nobody finds a name for as long as this place is taken.
        let place = Arc::clone(&entry.means.names.own);
        let place = place.try_acquire_owned().unwrap();
        let mut mux = Mux::new(Arc::clone(&inbound), entry.means.clone(), user);
        let (mut stream, mut share) = (Duplex::default(), inbound.share());
        let now = Instant::now();
        let mut turn = async |mux: &mut Mux, sent: &[u8]| {
            stream.up.push_slice(sent);
            poll_fn(|cx| {
                mux.poll(now, &mut stream, true, false, &mut share, cx)
                    .unwrap();
                Poll::Ready(())
            })
            .await;
        };
        for _ in 0..100 {
            // Each time the number goes to a new session, and the one before is over.
            turn(&mut mux, &opened()).await;
            assert!(mux.held() >= MEMORY);
            tokio::task::yield_now().await;
        }
        assert!(mux.tasks.len() < 5, "{}", mux.tasks.len());
        drop(place);
    }
}
