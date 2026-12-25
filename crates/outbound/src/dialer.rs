//! Sockets and name resolution, replaceable by the host.

use std::fmt::Debug;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::TcpStream;

use crate::{BoxFuture, DialError, Host, Reason, Stage, Target};

/// Makes the sockets to proxy servers.
pub trait Dialer: Send + Sync + Debug {
    /// Resolves a server's name, in the order to try.
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>>;

    /// Connects a TCP socket.
    fn connect(&self, address: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>>;

    /// Connects to a server without an address of ours: for a dialer behind a proxy that
    /// resolves names itself. `None`: resolve and connect as usual.
    fn connect_by_name<'a>(
        &'a self,
        _server: &'a Target,
    ) -> Option<BoxFuture<'a, io::Result<TcpStream>>> {
        None
    }

    /// Binds a non-blocking UDP socket on any port for a peer of `peer`'s family.
    fn bind_udp(&self, peer: IpAddr) -> io::Result<std::net::UdpSocket>;
}

/// The operating system's resolver and routes.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDialer;

impl Dialer for SystemDialer {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let mut addresses: Vec<IpAddr> = Vec::new();
            for address in tokio::net::lookup_host((host, 0)).await? {
                if !addresses.contains(&address.ip()) {
                    addresses.push(address.ip());
                }
            }
            Ok(addresses)
        })
    }

    fn connect(&self, address: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
        Box::pin(async move {
            let stream = TcpStream::connect(address).await?;
            stream.set_nodelay(true)?;
            Ok(stream)
        })
    }

    fn bind_udp(&self, peer: IpAddr) -> io::Result<std::net::UdpSocket> {
        let any = match peer {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let socket = std::net::UdpSocket::bind((any, 0))?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}

/// How long one address gets before the next one is tried as well.
pub const NEXT_ADDRESS_AFTER: Duration = Duration::from_millis(300);
/// Addresses tried at most.
const MAX_ADDRESSES: usize = 4;

/// The addresses in the order to try: the first stays the first, and from there on both versions
/// of IP take turns, so that a few of one that leads nowhere do not hide the other.
pub fn in_turns(addresses: Vec<IpAddr>) -> Vec<IpAddr> {
    let is_first_v6 = addresses.first().is_some_and(IpAddr::is_ipv6);
    let (same, other): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|ip| ip.is_ipv6() == is_first_v6);
    let (mut same, mut other) = (same.into_iter(), other.into_iter());
    let mut all = Vec::with_capacity(same.len() + other.len());
    while same.len() + other.len() > 0 {
        all.extend(same.next());
        all.extend(other.next());
    }
    all
}

/// Resolves `server` and connects to the first address that answers, within `limit`.
///
/// A new address joins every 300 ms or as soon as one fails (RFC 8305 in short), so a dead
/// IPv6 route does not cost the whole deadline.
pub async fn connect_tcp(
    dialer: &dyn Dialer,
    server: &Target,
    limit: Duration,
) -> Result<TcpStream, DialError> {
    match tokio::time::timeout(limit, connect_any(dialer, server)).await {
        Ok(result) => result,
        Err(_) => Err(DialError::new(
            Stage::Connect,
            Reason::Timeout,
            format!("no answer in {} ms", limit.as_millis()),
        )),
    }
}

async fn connect_any(dialer: &dyn Dialer, server: &Target) -> Result<TcpStream, DialError> {
    if let Some(connecting) = dialer.connect_by_name(server) {
        return connecting
            .await
            .map_err(|error| DialError::from_io(Stage::Connect, &error));
    }
    let mut addresses = match &server.host {
        Host::Ip(ip) => vec![*ip],
        Host::Domain(name) => dialer
            .resolve(name)
            .await
            .map_err(|error| DialError::new(Stage::Resolve, Reason::Dns, error.to_string()))?,
    };
    addresses = in_turns(addresses);
    addresses.truncate(MAX_ADDRESSES);
    let mut waiting = addresses.into_iter();
    let Some(first) = waiting.next() else {
        return Err(DialError::new(Stage::Resolve, Reason::Dns, "no addresses"));
    };
    let mut running = vec![dialer.connect(SocketAddr::new(first, server.port))];
    let mut next_at = Box::pin(tokio::time::sleep(NEXT_ADDRESS_AFTER));
    let mut last_error = None;
    loop {
        let event = std::future::poll_fn(|cx| {
            let mut index = 0;
            while index < running.len() {
                if let std::task::Poll::Ready(result) = running[index].as_mut().poll(cx) {
                    drop(running.swap_remove(index));
                    return std::task::Poll::Ready(Some(result));
                }
                index += 1;
            }
            if waiting.len() > 0 && next_at.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(None);
            }
            std::task::Poll::Pending
        })
        .await;
        match event {
            Some(Ok(stream)) => return Ok(stream),
            Some(Err(error)) => last_error = Some(error),
            None => {}
        }
        if let Some(ip) = waiting.next() {
            running.push(dialer.connect(SocketAddr::new(ip, server.port)));
            next_at
                .as_mut()
                .reset(tokio::time::Instant::now() + NEXT_ADDRESS_AFTER);
        } else if running.is_empty() {
            let error = last_error.unwrap_or_else(|| io::ErrorKind::NotConnected.into());
            return Err(DialError::from_io(Stage::Connect, &error));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Resolves to these addresses, hangs on all but the local one and keeps what was tried.
    #[derive(Debug)]
    struct Silent {
        addresses: &'static [&'static str],
        tried: std::sync::Mutex<Vec<String>>,
    }

    impl Silent {
        fn new(addresses: &'static [&'static str]) -> Self {
            Self {
                addresses,
                tried: std::sync::Mutex::default(),
            }
        }
    }

    impl Dialer for Silent {
        fn resolve<'a>(&'a self, _host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
            Box::pin(async {
                let addresses = self.addresses.iter();
                Ok(addresses.map(|ip| ip.parse().unwrap()).collect())
            })
        }

        fn connect(&self, address: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
            self.tried.lock().unwrap().push(address.ip().to_string());
            if address.ip().is_loopback() {
                SystemDialer.connect(address)
            } else {
                Box::pin(std::future::pending())
            }
        }

        fn bind_udp(&self, peer: IpAddr) -> io::Result<std::net::UdpSocket> {
            SystemDialer.bind_udp(peer)
        }
    }

    #[tokio::test]
    async fn a_silent_address_does_not_block_the_next_one() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = Target::new(Host::Domain("server.test".to_owned()), port);
        for addresses in [
            &["192.0.2.1", "127.0.0.1"][..],
            // Three of the other version do not stand in its way either.
            &["2001:db8::1", "2001:db8::2", "2001:db8::3", "127.0.0.1"],
        ] {
            let dialer = Silent::new(addresses);
            // However long the limit is, the next address has its turn after 300 ms.
            let start = std::time::Instant::now();
            connect_tcp(&dialer, &server, Duration::from_secs(30))
                .await
                .unwrap();
            assert!(start.elapsed() < Duration::from_secs(3));
            let tried = dialer.tried.into_inner().unwrap();
            assert_eq!(tried, [addresses[0], "127.0.0.1"]);
        }
    }

    #[test]
    fn both_versions_of_ip_take_turns() {
        let turns = |all: &[&str]| {
            let all = all.iter().map(|ip| ip.parse().unwrap()).collect();
            let all: Vec<_> = in_turns(all).iter().map(IpAddr::to_string).collect();
            all.join(" ")
        };
        assert_eq!(turns(&[]), "");
        assert_eq!(
            turns(&["::1", "::2", "::3", "1.1.1.1"]),
            "::1 1.1.1.1 ::2 ::3"
        );
        assert_eq!(
            turns(&["1.1.1.1", "1.1.1.2", "::1", "::2"]),
            "1.1.1.1 ::1 1.1.1.2 ::2"
        );
        assert_eq!(turns(&["1.1.1.1", "1.1.1.2"]), "1.1.1.1 1.1.1.2");
    }

    #[tokio::test]
    async fn failures_name_stage_and_reason() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = listener.local_addr().unwrap();
        drop(listener);
        let error = connect_tcp(&SystemDialer, &closed.into(), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(
            (error.stage, error.reason),
            (Stage::Connect, Reason::Refused)
        );

        let silent = Target::new(Host::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))), 443);
        let error = connect_tcp(&Silent::new(&[]), &silent, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(
            (error.stage, error.reason),
            (Stage::Connect, Reason::Timeout)
        );
    }
}
