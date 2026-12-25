//! The way to a target.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::spawn_blocking;
use tokio::time::{Instant, timeout, timeout_at};
use zray_machine::Target;
use zray_server::egress::{Closed, Way};

use crate::inbound::Inbound;

/// An address gets at least so long, or a name with very many of them would leave none a chance.
const LEAST: Duration = Duration::from_secs(1);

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
        }
    }
}

/// Connects to the first address that answers, out of those the rules let through. The name is
/// asked for once: what was checked is what is connected to.
pub async fn dial(
    target: &Target,
    inbound: &Inbound,
    names: &Names,
) -> Result<TcpStream, DialError> {
    let settings = inbound.settings();
    let deadline = Instant::now() + settings.dial_within;
    let addresses = find(target, inbound, names, deadline).await?;
    in_turn(&addresses, deadline, |address| {
        connect(address, settings.source)
    })
    .await
}

/// The same for UDP. Nobody answers there, so it is the first address the system has a way to. The
/// socket takes and sends nothing but datagrams of that address, so all of them are checked.
pub async fn dial_udp(
    target: &Target,
    inbound: &Inbound,
    names: &Names,
) -> Result<UdpSocket, DialError> {
    let settings = inbound.settings();
    let deadline = Instant::now() + settings.dial_within;
    let addresses = find(target, inbound, names, deadline).await?;
    in_turn(&addresses, deadline, |address| {
        connect_udp(address, settings.source)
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

/// Each address gets an equal share of the time that is left: a silent one must not take that of
/// those behind it.
async fn in_turn<T, F>(
    addresses: &[SocketAddr],
    deadline: Instant,
    connect: impl Fn(SocketAddr) -> F,
) -> Result<T, DialError>
where
    F: Future<Output = io::Result<T>>,
{
    let mut last = DialError::Slow;
    for (address, waiting) in addresses.iter().zip((1..=addresses.len()).rev()) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let share = left / u32::try_from(waiting).unwrap_or(u32::MAX);
        match timeout(share.max(LEAST).min(left), connect(*address)).await {
            Ok(Ok(connected)) => return Ok(connected),
            Ok(Err(error)) => last = DialError::Connect(error),
            Err(_) => last = DialError::Slow,
        }
    }
    Err(last)
}

async fn connect(address: SocketAddr, source: Option<IpAddr>) -> io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if let Some(source) = source_for(address, source)? {
        socket.bind(SocketAddr::new(source, 0))?;
    }
    let tcp = socket.connect(address).await?;
    tcp.set_nodelay(true)?;
    Ok(tcp)
}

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

    use super::*;

    fn addresses(count: u16) -> Vec<SocketAddr> {
        (0..count)
            .map(|at| SocketAddr::from(([192, 0, 2, 1], 1000 + at)))
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_address_leaves_time_for_the_next() {
        let start = Instant::now();
        let connect = async |address: SocketAddr| match address.port() {
            1000 => pending().await,
            1001 => Err(io::ErrorKind::ConnectionRefused.into()),
            port => Ok(port),
        };
        let deadline = start + Duration::from_secs(9);
        let port = in_turn(&addresses(3), deadline, connect).await.unwrap();
        assert_eq!(port, 1002);
        assert_eq!(start.elapsed(), Duration::from_secs(3));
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
        let connect = async |_| pending::<io::Result<()>>().await;
        let deadline = start + Duration::from_secs(9);
        let result = in_turn(&addresses(100), deadline, connect).await;
        assert!(matches!(result, Err(DialError::Slow)));
        assert_eq!(start.elapsed(), Duration::from_secs(9));
    }
}
