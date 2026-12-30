//! The way to a target.

use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::spawn_blocking;
use tokio::time::{Instant, sleep_until, timeout_at};
use zray_machine::Target;
use zray_outbound::{NEXT_ADDRESS_AFTER, in_turns};
use zray_server::egress::{Closed, Way};

use crate::inbound::Inbound;
use crate::sockets::{Place, Sockets};

/// Addresses of one target that are tried at most.
const TRIED: usize = 4;

/// Why there is no connection to the target.
#[derive(Debug, thiserror::Error)]
pub enum DialError {
    #[error(transparent)]
    Closed(#[from] Closed),
    #[error("the name was not resolved")]
    Name(#[source] io::Error),
    #[error("cannot connect")]
    Connect(#[source] io::Error),
    #[error("not connected in time")]
    Slow,
    #[error("too many outside sockets")]
    Sockets,
}

impl DialError {
    /// A short name for counting.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Closed(_) => "closed_target",
            Self::Name(_) => "no_name",
            Self::Connect(_) => "no_connection",
            Self::Slow => "slow_target",
            Self::Sockets => "too_many_sockets",
        }
    }
}

/// What a connection needs of its user to find ways.
#[derive(Clone, Debug)]
pub struct Means {
    pub names: Names,
    pub sockets: Sockets,
}

/// Connects to the first address that answers, out of those the rules let through. The name is
/// asked for once: what was checked is what is connected to.
pub async fn dial(
    target: &Target,
    inbound: &Inbound,
    means: &Means,
) -> Result<(TcpStream, Place), DialError> {
    let settings = inbound.settings();
    let deadline = Instant::now() + settings.dial_within;
    let addresses = find(target, inbound, &means.names, deadline).await?;
    first(&addresses, deadline, |address| async move {
        let place = means.sockets.take().ok_or(DialError::Sockets)?;
        let tcp = connect(address, settings.source).await;
        Ok((tcp.map_err(DialError::Connect)?, place))
    })
    .await
}

/// The same for UDP. Nobody answers there, so it is the first address the system has a way to. The
/// socket takes and sends nothing but datagrams of that address, so all of them are checked.
pub async fn dial_udp(
    target: &Target,
    inbound: &Inbound,
    means: &Means,
) -> Result<(UdpSocket, Place), DialError> {
    let settings = inbound.settings();
    let deadline = Instant::now() + settings.dial_within;
    let addresses = find(target, inbound, &means.names, deadline).await?;
    first(&addresses, deadline, |address| async move {
        let place = means.sockets.take().ok_or(DialError::Sockets)?;
        let socket = connect_udp(address, settings.source).await;
        Ok((socket.map_err(DialError::Connect)?, place))
    })
    .await
}

/// The addresses of a target that the rules let through; there is at least one.
pub async fn find(
    target: &Target,
    inbound: &Inbound,
    names: &Names,
    deadline: Instant,
) -> Result<Vec<SocketAddr>, DialError> {
    let rules = &inbound.settings().rules;
    Ok(match rules.way(target)? {
        Way::Address(address) => vec![address],
        Way::Name(name, port) => {
            let resolved = timeout_at(deadline, look_up(names, name))
                .await
                .map_err(|_| DialError::Slow)?
                .map_err(DialError::Name)?;
            rules.choose(resolved, port)?
        }
    })
}

/// Places for looking for names: of one user, and of all.
#[derive(Clone, Debug)]
pub struct Names {
    pub own: Arc<Semaphore>,
    pub all: Arc<Semaphore>,
    pub waits: Arc<Waits>,
}

/// How many times a name had to wait for a place, of its user and among all.
#[derive(Debug, Default)]
pub struct Waits {
    pub own: AtomicU64,
    pub all: AtomicU64,
}

/// Asks the system's resolver, which keeps a thread for every name. The thread itself holds the
/// places among those that may: it goes on also when nobody waits for the answer any more. First
/// comes the user's own place, so whoever has too many names waits without a place that others need.
async fn look_up(names: &Names, name: String) -> io::Result<Vec<IpAddr>> {
    let mut places = Vec::with_capacity(2);
    for (places_of, waits) in [
        (&names.own, &names.waits.own),
        (&names.all, &names.waits.all),
    ] {
        if places_of.available_permits() == 0 {
            waits.fetch_add(1, Ordering::Relaxed);
        }
        let place = Arc::clone(places_of).acquire_owned().await;
        places.push(place.map_err(io::Error::other)?);
    }
    let looking = spawn_blocking(move || {
        let found = (name.as_str(), 0).to_socket_addrs();
        drop(places);
        found.map(|addresses| addresses.map(|address| address.ip()).collect())
    });
    looking.await?
}

/// The first address that answers. Another one joins when one fails or says nothing for a while, so
/// a silent one does not hold those behind it.
async fn first<T, F>(
    addresses: &[SocketAddr],
    deadline: Instant,
    connect: impl Fn(SocketAddr) -> F,
) -> Result<T, DialError>
where
    F: Future<Output = Result<T, DialError>>,
{
    let port = addresses.first().map_or(0, SocketAddr::port);
    let hosts = in_turns(addresses.iter().map(SocketAddr::ip).collect());
    let mut waiting = hosts
        .into_iter()
        .take(TRIED)
        .map(|host| SocketAddr::new(host, port));
    let mut running = Vec::new();
    let (mut is_due, mut last) = (true, None);
    let mut next_at = pin!(sleep_until(Instant::now()));
    let answer = poll_fn(|cx| {
        loop {
            let mut at = 0;
            while at < running.len() {
                let connecting: &mut Pin<Box<F>> = &mut running[at];
                match connecting.as_mut().poll(cx) {
                    Poll::Pending => at += 1,
                    Poll::Ready(Ok(connected)) => return Poll::Ready(Ok(connected)),
                    Poll::Ready(Err(error)) => {
                        last = Some(error);
                        is_due = true;
                        drop(running.swap_remove(at));
                    }
                }
            }
            if waiting.len() == 0 && !running.is_empty() {
                return Poll::Pending;
            }
            if !is_due && next_at.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            let Some(address) = waiting.next() else {
                return Poll::Ready(Err(last.take().unwrap_or(DialError::Slow)));
            };
            running.push(Box::pin(connect(address)));
            is_due = false;
            next_at.as_mut().reset(Instant::now() + NEXT_ADDRESS_AFTER);
        }
    });
    timeout_at(deadline, answer)
        .await
        .unwrap_or(Err(DialError::Slow))
}

async fn connect(address: SocketAddr, source: Option<IpAddr>) -> io::Result<TcpStream> {
    let tcp = bind_tcp(address, source)?.connect(address).await?;
    tcp.set_nodelay(true)?;
    Ok(tcp)
}

/// A socket for this target.
fn bind_tcp(target: SocketAddr, source: Option<IpAddr>) -> io::Result<TcpSocket> {
    let socket = if target.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if let Some(source) = source_for(target, source)? {
        leave_port(&socket);
        socket.bind(SocketAddr::new(source, 0))?;
    }
    Ok(socket)
}

/// Bound to an address, a socket takes a port for all targets at once, and an address has 28 thousand of
/// them. Left for the connect to choose, every target has as many.
#[cfg(target_os = "linux")]
fn leave_port(socket: &TcpSocket) {
    use nix::sys::socket::{setsockopt, sockopt::IpBindAddressNoPort};

    // A system that refuses still has the ports, only fewer.
    let _ = setsockopt(socket, IpBindAddressNoPort, &true);
}

/// Other systems have no such option, and the server is meant for Linux.
#[cfg(not(target_os = "linux"))]
fn leave_port(_: &TcpSocket) {}

async fn connect_udp(address: SocketAddr, source: Option<IpAddr>) -> io::Result<UdpSocket> {
    let socket = bind_udp(address, source)?;
    socket.connect(address).await?;
    // Until the runtime has seen that it is, the first datagram would be lost.
    socket.writable().await?;
    Ok(socket)
}

/// A socket for targets of the same kind as this one.
pub fn bind_udp(target: SocketAddr, source: Option<IpAddr>) -> io::Result<UdpSocket> {
    let any: IpAddr = if target.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let source = source_for(target, source)?.unwrap_or(any);
    let socket = std::net::UdpSocket::bind(SocketAddr::new(source, 0))?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

/// The address to come from, if it is not left to the system.
fn source_for(target: SocketAddr, source: Option<IpAddr>) -> io::Result<Option<IpAddr>> {
    match source {
        // The resolver may be on this machine, where the outer address has no business.
        Some(_) if target.ip().is_loopback() => Ok(None),
        Some(source) if source.is_ipv4() != target.is_ipv4() => {
            Err(io::ErrorKind::AddrNotAvailable.into())
        }
        source => Ok(source),
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::sync::Mutex;
    use std::time::Duration;

    use tokio::time::{sleep, timeout};

    use super::*;

    fn addresses(count: u8) -> Vec<SocketAddr> {
        (0..count)
            .map(|at| SocketAddr::from(([192, 0, 2, at], 443)))
            .collect()
    }

    fn refused() -> DialError {
        DialError::Connect(io::ErrorKind::ConnectionRefused.into())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_source_address_does_not_take_a_port_before_the_target_is_known() {
        for (target, source) in [("192.0.2.1:443", "127.0.0.1"), ("[2001:db8::1]:443", "::1")] {
            let source = source.parse().unwrap();
            let socket = bind_tcp(target.parse().unwrap(), Some(source)).unwrap();
            assert_eq!(socket.local_addr().unwrap(), SocketAddr::new(source, 0));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_address_does_not_hold_those_behind_it() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(9);
        let all = addresses(3);
        let connect = async |address: SocketAddr| match address {
            address if address == all[0] => pending().await,
            address if address == all[1] => Err(refused()),
            address => Ok(address),
        };
        assert_eq!(first(&all, deadline, connect).await.unwrap(), all[2]);
        assert_eq!(start.elapsed(), NEXT_ADDRESS_AFTER);

        // A slow one may still be the first to answer.
        let start = Instant::now();
        let connect = async |address: SocketAddr| {
            let is_first = address == all[0];
            sleep(NEXT_ADDRESS_AFTER * if is_first { 3 } else { 9 }).await;
            Ok(address)
        };
        assert_eq!(first(&all, deadline, connect).await.unwrap(), all[0]);
        assert_eq!(start.elapsed(), NEXT_ADDRESS_AFTER * 3);
    }

    #[tokio::test(start_paused = true)]
    async fn both_versions_of_ip_are_tried_and_not_too_many_addresses() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(9);
        let v6 = |at| SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, at], 443));
        let all = [&[v6(1), v6(2), v6(3), v6(4), v6(5)][..], &addresses(1)].concat();
        let tried = Mutex::new(Vec::new());
        let connect = async |address: SocketAddr| {
            tried.lock().unwrap().push(address);
            Err::<(), _>(refused())
        };
        let result = first(&all, deadline, connect).await;
        assert!(matches!(result, Err(DialError::Connect(_))));
        let expected = [v6(1), all[5], v6(2), v6(3)];
        assert_eq!(*tried.lock().unwrap(), expected);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    async fn who_has_too_many_names_takes_no_places_of_others() {
        let [own, all] = [0, 1].map(|places| Arc::new(Semaphore::new(places)));
        let waits = Arc::default();
        let names = Names { own, all, waits };
        let looking = look_up(&names, "localhost".to_owned());
        assert!(timeout(Duration::from_millis(50), looking).await.is_err());
        assert_eq!(names.all.available_permits(), 1);
        let waited = || {
            let waits = &names.waits;
            [&waits.own, &waits.all].map(|count| count.load(Ordering::Relaxed))
        };
        assert_eq!(waited(), [1, 0]);
        names.own.add_permits(1);
        let found = look_up(&names, "localhost".to_owned()).await.unwrap();
        assert!(!found.is_empty());
        assert_eq!(names.all.available_permits(), 1);
        assert_eq!(names.own.available_permits(), 1);
        assert_eq!(waited(), [1, 0]);
    }

    #[tokio::test(start_paused = true)]
    async fn many_silent_addresses_do_not_take_more_than_the_limit() {
        let start = Instant::now();
        let connect = async |_| pending::<Result<(), DialError>>().await;
        let deadline = start + Duration::from_secs(9);
        let result = first(&addresses(100), deadline, connect).await;
        assert!(matches!(result, Err(DialError::Slow)));
        assert_eq!(start.elapsed(), Duration::from_secs(9));
    }
}
