//! The UDP sockets under a [`Quic`](crate::Quic) on tokio: a new one for every new
//! [`Path::socket`](crate::Path), and for a while the ones before it.

use std::fmt;
use std::future::poll_fn;
use std::io::{self, Read as _};
use std::net::IpAddr;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use socket2::SockRef;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout_at};

use crate::Transmit;

/// Above any datagram of a path with an MTU of 1500.
const DATAGRAM: usize = 2048;

/// How long a socket is still read after a newer one took its place. The server learns of the
/// new one half a round trip later, and what it sent until then needs the other half; the rest
/// is for paths of a second and more. Time decides, not the first answer on the new socket:
/// that one may well overtake packets sent before it.
const LINGER: Duration = Duration::from_secs(3);

/// Old sockets at once. Several moves within [`LINGER`] mean that networks come and go, and
/// nothing arrives any more on the sockets of the networks that went.
const MOST_OLD: usize = 2;

/// A socket that reports errors is not asked again at once.
const AFTER_ERROR: Duration = Duration::from_millis(20);

/// So often [`Sockets::take_waiting`] asks one socket at most.
const MOST_WAITING: usize = 32;

/// Makes a non-blocking socket fit to reach an address (a phone binds it to an interface).
pub type Bind = Box<dyn Fn(IpAddr) -> io::Result<std::net::UdpSocket> + Send + Sync>;

pub struct Sockets {
    bind: Bind,
    server: IpAddr,
    /// With its number in [`Path::socket`](crate::Path).
    current: Option<(u64, UdpSocket)>,
    old: Vec<Old>,
    linger: Duration,
    buffer: Box<[u8]>,
}

struct Old {
    number: u64,
    socket: UdpSocket,
    until: Instant,
}

impl fmt::Debug for Sockets {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Sockets")
            .field("current", &self.current.as_ref().map(|(number, _)| number))
            .field("old", &self.old.len())
            .finish_non_exhaustive()
    }
}

impl Sockets {
    #[must_use]
    pub fn new(server: IpAddr, bind: Bind) -> Self {
        Self {
            bind,
            server,
            current: None,
            old: Vec::new(),
            linger: LINGER,
            buffer: vec![0; DATAGRAM].into_boxed_slice(),
        }
    }

    /// Sends one datagram. An error is as good as a loss for QUIC, which sends again; before
    /// anything has arrived it may be worth showing at once (no route, no permission).
    pub async fn send(&mut self, transmit: &Transmit) -> io::Result<()> {
        self.close_old();
        let number = transmit.path.socket;
        if self
            .current
            .as_ref()
            .is_none_or(|(known, _)| *known != number)
        {
            // If this fails, the socket there is stays, and the next datagram tries again.
            let socket = UdpSocket::from_std((self.bind)(self.server)?)?;
            if let Some((number, socket)) = self.current.replace((number, socket)) {
                if self.old.len() == MOST_OLD {
                    self.old.remove(0);
                }
                self.old.push(Old {
                    number,
                    socket,
                    until: Instant::now() + self.linger,
                });
            }
        }
        if let Some((_, socket)) = &self.current {
            let to = (self.server, transmit.path.port);
            socket.send_to(&transmit.datagram, to).await?;
        }
        Ok(())
    }

    /// A datagram that is already here, without waiting, and the number of its socket.
    pub fn try_receive(&mut self) -> Option<(u64, BytesMut)> {
        self.close_old();
        let (current, old) = (&self.current, &self.old);
        for (number, socket) in all(current.as_ref(), old) {
            while let Ok((length, from)) = socket.try_recv_from(&mut self.buffer) {
                if is_same(from.ip(), self.server) {
                    return Some((number, BytesMut::from(&self.buffer[..length])));
                }
            }
        }
        None
    }

    /// Hands over what waits in the sockets at this very moment, up to 32 datagrams of each. True: there may be more.
    ///
    /// It asks the system. [`Sockets::receive`] and [`Sockets::try_receive`] know only what the runtime has heard
    /// of, and that may be too little: when a process runs again after a freeze, the timers of the runtime can go
    /// off before it has asked for news of the sockets.
    pub fn take_waiting(&mut self, mut hand: impl FnMut(u64, BytesMut)) -> bool {
        let mut has_more = false;
        for (number, socket) in all(self.current.as_ref(), &self.old) {
            let socket = SockRef::from(socket);
            let (mut is_empty, mut has_read) = (false, false);
            for _ in 0..MOST_WAITING {
                // Two calls: one that gives both would need a buffer nobody has written to.
                match socket.peek_sender() {
                    Ok(from) => {
                        let Ok(length) = (&*socket).read(&mut self.buffer) else {
                            continue;
                        };
                        has_read = true;
                        let from = from.as_socket();
                        if from.is_some_and(|from| is_same(from.ip(), self.server)) {
                            hand(number, BytesMut::from(&self.buffer[..length]));
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        is_empty = true;
                        break;
                    }
                    // Windows tells of a datagram of ours that was refused before it gives what has come, and says so
                    // again and again until it is read. Elsewhere it is enough to have asked, and to read now would
                    // take a datagram whose sender nobody has seen.
                    Err(_) => {
                        if cfg!(windows) {
                            let _ = (&*socket).read(&mut self.buffer);
                        }
                    }
                }
            }
            // A socket that has only errors to tell is not asked again at once.
            has_more |= has_read && !is_empty;
        }
        has_more
    }

    /// The next datagram of the server and the number of its socket. Dropping the future loses nothing.
    pub async fn receive(&mut self) -> (u64, BytesMut) {
        loop {
            self.close_old();
            // They are in the order of their time.
            let close_at = self.old.first().map(|old| old.until);
            let arrival = poll_fn(|cx| self.poll_receive(cx));
            let result = match close_at {
                None => arrival.await,
                Some(at) => match timeout_at(at.into(), arrival).await {
                    Ok(result) => result,
                    Err(_) => continue,
                },
            };
            match result {
                Ok(arrival) => return arrival,
                Err(_) => sleep(AFTER_ERROR).await,
            }
        }
    }

    /// An error of one socket is reported only when the others have nothing.
    fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(u64, BytesMut)>> {
        let mut failure = None;
        for (number, socket) in all(self.current.as_ref(), &self.old) {
            loop {
                let mut into = ReadBuf::new(&mut self.buffer);
                match socket.poll_recv_from(cx, &mut into) {
                    Poll::Ready(Ok(from)) if is_same(from.ip(), self.server) => {
                        return Poll::Ready(Ok((number, BytesMut::from(into.filled()))));
                    }
                    // A stranger's.
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(error)) => {
                        failure = Some(error);
                        break;
                    }
                    Poll::Pending => break,
                }
            }
        }
        failure.map_or(Poll::Pending, |error| Poll::Ready(Err(error)))
    }

    fn close_old(&mut self) {
        if !self.old.is_empty() {
            let now = Instant::now();
            self.old.retain(|old| old.until > now);
        }
    }
}

/// An IPv4 address may come as an IPv6 one (`::ffff:192.0.2.1`), from either side.
fn is_same(from: IpAddr, server: IpAddr) -> bool {
    from.to_canonical() == server.to_canonical()
}

/// The current socket first: that is where nearly everything arrives.
fn all<'a>(
    current: Option<&'a (u64, UdpSocket)>,
    old: &'a [Old],
) -> impl Iterator<Item = (u64, &'a UdpSocket)> {
    let current = current.map(|(number, socket)| (*number, socket));
    let old = old.iter().map(|old| (old.number, &old.socket));
    current.into_iter().chain(old)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Path;
    use std::net::{Ipv4Addr, SocketAddr};

    const HOME: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// Our sockets, a server, and the addresses the server has seen after sending from the
    /// sockets 1 to `count`.
    async fn moved(linger: Duration, count: u64) -> (Sockets, UdpSocket, Vec<SocketAddr>) {
        let server = UdpSocket::bind((HOME, 0)).await.unwrap();
        let bind = |server| {
            let socket = std::net::UdpSocket::bind((server, 0))?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        };
        let mut sockets = Sockets::new(HOME, Box::new(bind));
        sockets.linger = linger;
        let mut seen = Vec::new();
        for socket in 1..=count {
            let path = Path {
                socket,
                port: server.local_addr().unwrap().port(),
            };
            let datagram = BytesMut::from(&b"ping"[..]);
            sockets.send(&Transmit { path, datagram }).await.unwrap();
            seen.push(server.recv_from(&mut [0; 16]).await.unwrap().1);
        }
        (sockets, server, seen)
    }

    /// A path of 400 ms: what was under way to the old socket comes after the first answer on
    /// the new one.
    #[tokio::test]
    async fn late_packets_of_the_old_socket_arrive() {
        let (mut sockets, server, seen) = moved(LINGER, 2).await;
        assert_ne!(seen[0], seen[1]);
        server.send_to(b"new", seen[1]).await.unwrap();
        assert_eq!(sockets.receive().await, (2, "new".into()));
        sleep(Duration::from_millis(400)).await;
        server.send_to(b"late", seen[0]).await.unwrap();
        assert_eq!(sockets.receive().await, (1, "late".into()));
    }

    /// quinn-proto keeps what came out of order in the memory it came in, and counts no more than the packet. If
    /// many datagrams shared a buffer, a byte of one of them would hold all of it.
    #[tokio::test]
    async fn a_datagram_has_memory_of_its_own() {
        // The middle one of three can grow once the others are gone if there is more behind it.
        let is_alone = |mut three: Vec<BytesMut>| {
            let mut middle = three.swap_remove(1);
            drop(three);
            !middle.try_reclaim(1)
        };
        let mut shared = BytesMut::from(&[0; 300][..]);
        let three = vec![shared.split_to(100), shared.split_to(100), shared];
        assert!(!is_alone(three), "this test would not see it");

        let (mut sockets, server, seen) = moved(LINGER, 1).await;
        let (mut waited, mut found) = (Vec::new(), Vec::new());
        for _ in 0..3 {
            server.send_to(&[0; 100], seen[0]).await.unwrap();
            waited.push(sockets.receive().await.1);
            server.send_to(&[0; 100], seen[0]).await.unwrap();
            // It may still count as readable from the last time; a try that finds nothing ends that.
            found.push(loop {
                let socket = &sockets.current.as_ref().unwrap().1;
                socket.readable().await.unwrap();
                if let Some((_, datagram)) = sockets.try_receive() {
                    break datagram;
                }
            });
        }
        drop(sockets);
        assert!(is_alone(waited));
        assert!(is_alone(found));
    }

    #[tokio::test]
    async fn old_sockets_are_few_and_close_while_nothing_happens() {
        let (mut sockets, _server, _) = moved(Duration::from_millis(100), 6).await;
        assert_eq!(sockets.old.len(), MOST_OLD);
        let wait = tokio::time::timeout(Duration::from_millis(400), sockets.receive());
        assert!(wait.await.is_err());
        assert!(sockets.old.is_empty());
    }

    #[tokio::test]
    async fn strangers_are_not_heard() {
        let (mut sockets, server, seen) = moved(LINGER, 1).await;
        sockets.server = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        server.send_to(b"x", seen[0]).await.unwrap();
        let wait = tokio::time::timeout(Duration::from_millis(100), sockets.receive());
        assert!(wait.await.is_err());
        assert_eq!(sockets.try_receive(), None);
        server.send_to(b"x", seen[0]).await.unwrap();
        std::thread::sleep(ARRIVES);
        assert_eq!(waiting(&mut sockets), (vec![], false));
    }

    /// So long a datagram takes on this machine at the very most.
    const ARRIVES: Duration = Duration::from_millis(100);

    fn waiting(sockets: &mut Sockets) -> (Vec<(u64, BytesMut)>, bool) {
        let mut all = Vec::new();
        let has_more = sockets.take_waiting(|socket, datagram| all.push((socket, datagram)));
        (all, has_more)
    }

    /// The runtime has had no turn since they came.
    #[tokio::test]
    async fn what_waits_is_there_before_the_runtime_knows() {
        let (mut sockets, server, seen) = moved(LINGER, 2).await;
        let server = server.into_std().unwrap();
        assert_eq!(waiting(&mut sockets), (vec![], false));
        for (datagram, to) in [(b"1", seen[1]), (b"2", seen[0]), (b"3", seen[1])] {
            server.send_to(datagram, to).unwrap();
        }
        std::thread::sleep(ARRIVES);
        assert_eq!(sockets.try_receive(), None);
        let all = [(2, "1"), (2, "3"), (1, "2")];
        let all = all.map(|(socket, data)| (socket, BytesMut::from(data)));
        assert_eq!(waiting(&mut sockets), (all.to_vec(), false));
        for _ in 0..=MOST_WAITING {
            server.send_to(b"x", seen[1]).unwrap();
        }
        std::thread::sleep(ARRIVES);
        let (first, has_more) = waiting(&mut sockets);
        assert_eq!((first.len(), has_more), (MOST_WAITING, true));
        assert_eq!(waiting(&mut sockets).0.len(), 1);
    }

    /// Whoever asks all the time asks at the very moment when something comes, too.
    #[tokio::test]
    async fn however_often_the_sockets_are_asked_nothing_is_lost() {
        const COUNT: usize = 200;
        let (mut sockets, server, seen) = moved(LINGER, 1).await;
        let (server, to) = (server.into_std().unwrap(), seen[0]);
        let (heard, next) = std::sync::mpsc::channel();
        let sending = std::thread::spawn(move || {
            let arrives = |_: &usize| {
                server.send_to(b"x", to).unwrap();
                next.recv_timeout(Duration::from_secs(2)).is_ok()
            };
            (0..COUNT).take_while(arrives).count()
        });
        while !sending.is_finished() {
            for _ in waiting(&mut sockets).0 {
                let _ = heard.send(());
            }
        }
        assert_eq!(sending.join().unwrap(), COUNT);
    }

    /// Windows tells of a datagram of ours that nobody wanted as an error of the next reading.
    #[tokio::test]
    async fn a_refusal_does_not_hide_what_comes_after_it() {
        let (mut sockets, server, seen) = moved(LINGER, 1).await;
        let server = server.into_std().unwrap();
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let nobody = socket.local_addr().unwrap();
        drop(socket);
        let ours = SockRef::from(&sockets.current.as_ref().unwrap().1);
        ours.send_to(b"x", &nobody.into()).unwrap();
        std::thread::sleep(ARRIVES);
        server.send_to(b"answer", seen[0]).unwrap();
        std::thread::sleep(ARRIVES);
        let answer = (1, BytesMut::from("answer"));
        assert_eq!(waiting(&mut sockets), (vec![answer], false));
    }

    /// The runtime does not see that something was read past it. Windows tells it only once that something has
    /// come, until it has looked for itself.
    #[tokio::test]
    async fn after_what_was_taken_the_next_datagram_still_wakes() {
        let (mut sockets, server, seen) = moved(LINGER, 1).await;
        let server = server.into_std().unwrap();
        for has_heard in [false, true, false, true] {
            let wait = tokio::time::timeout(ARRIVES, sockets.receive());
            assert!(wait.await.is_err());
            server.send_to(b"taken", seen[0]).unwrap();
            if has_heard {
                sleep(ARRIVES).await;
            } else {
                std::thread::sleep(ARRIVES);
            }
            let taken = (1, BytesMut::from("taken"));
            assert_eq!(waiting(&mut sockets), (vec![taken], false));
            let next = async {
                sleep(ARRIVES).await;
                server.send_to(b"next", seen[0]).unwrap();
            };
            let wait = tokio::time::timeout(ARRIVES * 50, sockets.receive());
            let (received, ()) = tokio::join!(wait, next);
            assert_eq!(received.expect("it wakes"), (1, "next".into()));
        }
    }

    #[tokio::test]
    async fn a_socket_that_cannot_be_opened_leaves_the_old_one() {
        let (mut sockets, server, seen) = moved(LINGER, 1).await;
        sockets.bind = Box::new(|_| Err(io::ErrorKind::PermissionDenied.into()));
        let path = Path { socket: 2, port: 9 };
        let datagram = BytesMut::from(&b"ping"[..]);
        let result = sockets.send(&Transmit { path, datagram }).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        server.send_to(b"still here", seen[0]).await.unwrap();
        assert_eq!(sockets.receive().await, (1, "still here".into()));
    }

    #[test]
    fn an_ipv4_server_is_known_in_its_ipv6_form() {
        let plain = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
        for (from, server) in [(plain, mapped), (mapped, plain), (mapped, mapped)] {
            assert!(is_same(from, server));
            assert!(!is_same(from, HOME));
        }
    }
}
