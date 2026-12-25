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
use zray_machine::{Duplex, Host, Pipe, Target};
use zray_server::egress::{Rules, Way};
use zray_server::mux::{Broken, Network};
use zray_server::sessions::{Ask, Key, PIECE, Sessions};

use crate::dial::{DialError, Names, bind_udp, dial, find};
use crate::inbound::Inbound;
use crate::link;
use crate::memory::Share;

const DNS: u16 = 53;
/// Names a session remembers the addresses of, and questions to the resolver it waits for.
const REMEMBERED: usize = 64;
/// The most that one of them costs, about.
const MEMORY: usize = 384;

pub struct Mux {
    inbound: Arc<Inbound>,
    names: Names,
    sessions: Sessions,
    links: BTreeMap<Key, Link>,
    /// Looks for ways and names. With it all of them end.
    tasks: JoinSet<Found>,
    /// Whether a target took something in this turn.
    is_heard: bool,
}

enum Link {
    Dialing(AbortHandle),
    Tcp(Tcp),
    Udp(Box<Udp>),
}

enum Found {
    Tcp(Key, Result<TcpStream, DialError>),
    Name(Key, (String, u16), Option<SocketAddr>),
}

struct Tcp {
    tcp: TcpStream,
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

#[derive(Default)]
struct Udp {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    /// Only for the resolver, which may be on this machine: such a socket does not come from the
    /// outer address, and nobody else is heard through it.
    dns: Option<UdpSocket>,
    /// `None`: it was not found, and the datagram that waits for it is lost.
    names: HashMap<(String, u16), Option<SocketAddr>>,
    is_looking: bool,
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
    pub fn new(inbound: Arc<Inbound>, names: Names) -> Self {
        let settings = inbound.settings();
        Self {
            sessions: Sessions::new(settings.mux, settings.mux_patience),
            inbound,
            names,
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
            Link::Udp(udp) => udp.names.len() + udp.asked.len(),
            Link::Dialing(_) | Link::Tcp(_) => 0,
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
        self.is_heard = false;
        self.sessions.hold(is_held);
        loop {
            self.sessions.advance(now, stream)?;
            self.obey(now);
            let mut has_moved = self.write(cx);
            // After everything that begins a task: only those that are there wake this one up.
            has_moved |= self.find(now, stream, cx);
            has_moved |= self.read(now, stream, is_free, share, cx);
            // Sessions may have ended here as well.
            self.obey(now);
            if !has_moved {
                break;
            }
        }
        let counts = self.sessions.take_counts();
        self.inbound.count_mux(&counts);
        Ok(self.is_heard)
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
                    let (inbound, names) = (Arc::clone(&self.inbound), self.names.clone());
                    let dialing =
                        async move { Found::Tcp(key, dial(&target, &inbound, &names).await) };
                    let dialing = self.tasks.spawn(dialing);
                    self.links.insert(key, Link::Dialing(dialing));
                }
                Ask::Open { key, .. } => {
                    self.links.insert(key, Link::Udp(Box::default()));
                    self.sessions.opened(now, key);
                }
                Ask::Close(key) => {
                    if let Some(Link::Dialing(dialing)) = self.links.remove(&key) {
                        dialing.abort();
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
                        Ok(tcp) => {
                            *link = Link::Tcp(Tcp {
                                tcp,
                                has_ended: false,
                                is_deaf: false,
                            });
                            self.sessions.opened(now, key);
                        }
                        Err(error) => {
                            self.inbound.count_end(error.reason());
                            self.sessions.end(key, true, stream);
                        }
                    }
                }
                Ok(Found::Name(key, name, address)) => {
                    if let Some(Link::Udp(udp)) = self.links.get_mut(&key) {
                        udp.is_looking = false;
                        if udp.names.len() >= REMEMBERED {
                            udp.names.clear();
                        }
                        udp.names.insert(name, address);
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
                Link::Udp(udp) => {
                    while let Some((peer, datagram)) = self.sessions.first_datagram(*key) {
                        let sent = udp.send(peer, datagram, &self.inbound, cx);
                        match sent {
                            Sent::NotYet => break,
                            Sent::Nameless(name) => {
                                if !udp.is_looking {
                                    udp.is_looking = true;
                                    let inbound = Arc::clone(&self.inbound);
                                    let names = self.names.clone();
                                    let peer = peer.clone();
                                    let looking = look_for(*key, name, peer, inbound, names);
                                    self.tasks.spawn(looking);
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
                            // It has all that was sent, and the last of it may still be on its way.
                            let is_empty = |pipe: &mut Pipe| pipe.is_empty();
                            tcp.has_ended |= self.sessions.stream(key).is_some_and(is_empty);
                            self.sessions.end(key, tcp.is_deaf, stream);
                        }
                        Poll::Ready(Ok(_)) => self.sessions.say(now, key, &buffer, stream),
                        Poll::Ready(Err(_)) => self.sessions.end(key, true, stream),
                    }
                    // The way down may be too full for the next one.
                    return true;
                }
                Some(Link::Udp(udp)) => {
                    let mut buffer = BytesMut::new();
                    while let Some((from, is_dns)) = udp.receive(&mut buffer, cx) {
                        has_moved = true;
                        let is_free = is_free && stream.down.is_empty();
                        if !share.take_datagram(is_free, buffer.len()) {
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
    /// Sends the first datagram that waits. Every one is checked: each has a target of its own.
    fn send(
        &mut self,
        peer: &Target,
        datagram: &[u8],
        inbound: &Inbound,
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
            Some(socket) => socket,
            None => match bind_udp(address, settings.source) {
                Ok(new) => socket.insert(new),
                Err(_) => return Sent::Lost,
            },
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
            let Some(socket) = socket else {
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
