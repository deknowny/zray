//! One server: a connection for all its streams, or two while the network loses much.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zray_outbound::{
    BoxFuture, BoxStream, DialError, Dialer, Host, Opening, Outbound, QuicTls, Reason, Stage,
    Target, UdpSession,
};

use crate::connection::{Connection, Parts};
use crate::dial::{Site, dial};
use crate::pool::{Pick, Pool};
use crate::stream::{ProxiedStream, Receiver, Sender, Session};

/// The outbound of a protocol over QUIC. All streams share one connection. It is made for the
/// first opening that needs it; a new one is made only for another opening.
pub struct Server {
    site: Site,
    make: Box<Make>,
    connections: Pool<Connection>,
    /// Held while connecting: openings that come meanwhile share the result.
    connecting: tokio::sync::Mutex<Option<Failure>>,
}

/// How long an opening waits for a connection beside one that is full of unread answers. Then it takes
/// that one after all: a small answer may still get through there.
const RELIEF: Duration = Duration::from_secs(3);

/// Makes what one attempt needs. Called once per attempt: nothing of an earlier one, such as
/// connection IDs, may be seen again. The deadline is that of the opening.
type Make = dyn Fn(IpAddr, Instant) -> Result<Parts, DialError> + Send + Sync;

/// The last connection that did not come about.
struct Failure {
    at: Instant,
    error: DialError,
}

impl fmt::Debug for Server {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Server").finish_non_exhaustive()
    }
}

/// The name to check the certificate for.
#[must_use]
pub fn server_name(tls: &QuicTls, host: &Host) -> String {
    tls.server_name.clone().unwrap_or_else(|| match host {
        Host::Ip(ip) => ip.to_string(),
        Host::Domain(name) => name.clone(),
    })
}

impl Server {
    pub fn new(
        host: Host,
        dialer: Arc<dyn Dialer>,
        make: impl Fn(IpAddr, Instant) -> Result<Parts, DialError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            site: Site { host, dialer },
            make: Box::new(make),
            connections: Pool::default(),
            connecting: tokio::sync::Mutex::new(None),
        }
    }

    /// A connection that is not known to be silent, or a new one at the opening's expense.
    /// True: it is new.
    async fn connection(&self, opening: &Opening) -> Result<(Arc<Connection>, bool), DialError> {
        loop {
            match self.connections.pick() {
                Pick::Use(connection) => return Ok((connection, false)),
                Pick::Wait([current, former], time) => {
                    let left = opening.remaining(Instant::now(), time);
                    if left.is_zero() {
                        let detail = "the server is silent";
                        return Err(DialError::new(Stage::Connect, Reason::Timeout, detail));
                    }
                    tokio::select! {
                        () = current.heard() => {}
                        () = former.heard() => {}
                        () = tokio::time::sleep(left) => {}
                    }
                    continue;
                }
                Pick::Dial | Pick::Relieve(_) => {}
            }
            let came = Instant::now();
            let left = opening.remaining(came, Duration::MAX);
            let mut failure = tokio::time::timeout(left, self.connecting.lock())
                .await
                .map_err(|_| {
                    let detail = "another opening is still connecting";
                    DialError::new(Stage::Connect, Reason::Timeout, detail)
                })?;
            match self.connections.pick() {
                Pick::Use(connection) => return Ok((connection, false)),
                Pick::Wait(..) => continue,
                Pick::Dial => {}
                Pick::Relieve(clogged) => {
                    self.connections.relief_begins();
                    let left = opening.remaining(Instant::now(), Duration::MAX) / 2;
                    let relief = tokio::time::timeout(left.min(RELIEF), self.connect(opening));
                    let Ok(Ok(relief)) = relief.await else {
                        self.connections.relief_failed();
                        return Ok((clogged, false));
                    };
                    let relief = Arc::new(relief);
                    self.connections.add(relief.clone());
                    return Ok((relief, true));
                }
            }
            if let Some(failure) = failure.as_ref().filter(|failure| failure.at >= came) {
                // It failed while we waited: one after another would only wait as long again.
                return Err(failure.error.clone());
            }
            let connection = match self.connect(opening).await {
                Ok(connection) => Arc::new(connection),
                Err(error) => {
                    // The bounds of one opening say nothing to the others.
                    if !matches!(error.reason, Reason::Timeout | Reason::BudgetSpent) {
                        *failure = Some(Failure {
                            at: Instant::now(),
                            error: error.clone(),
                        });
                    }
                    return Err(error);
                }
            };
            self.connections.add(connection.clone());
            return Ok((connection, true));
        }
    }

    async fn connect(&self, opening: &Opening) -> Result<Connection, DialError> {
        dial(&self.site, opening, |ip| async move {
            let parts = (self.make)(ip, opening.deadline)?;
            Connection::establish(parts, opening).await
        })
        .await
    }

    /// The stream is there as soon as it is asked for: what the application writes goes with the
    /// request and saves a round trip. Some servers even wait for it before they answer. That
    /// the target refused is the first read's error, as with VLESS.
    async fn open(&self, target: &Target, opening: &Opening) -> Result<ProxiedStream, DialError> {
        loop {
            let (connection, new) = self.connection(opening).await?;
            let stream = ProxiedStream::new(connection, target, opening);
            // Only an old connection that turned out dead or silent is worth another try.
            if new || stream.alive().await? {
                return Ok(stream);
            }
        }
    }
}

impl Outbound for Server {
    fn connect_tcp<'a>(
        &'a self,
        target: &'a Target,
        opening: &'a Opening,
    ) -> BoxFuture<'a, Result<BoxStream, DialError>> {
        Box::pin(async move { Ok(Box::new(self.open(target, opening).await?) as BoxStream) })
    }

    fn open_udp<'a>(
        &'a self,
        _first: &'a Target,
        _resume: [u8; 8],
        opening: &'a Opening,
    ) -> BoxFuture<'a, Result<UdpSession, DialError>> {
        Box::pin(async move {
            loop {
                let (connection, new) = self.connection(opening).await?;
                if !connection.relays_udp() {
                    let detail = "the server does not relay UDP";
                    return Err(DialError::new(Stage::Proxy, Reason::Unsupported, detail));
                }
                let session = Session::open(connection.clone());
                // Nothing answers the opening of a session, so a call could start on a
                // connection long dead.
                if new || connection.alive().await {
                    return Ok(UdpSession {
                        sender: Box::new(Sender(session.clone())),
                        receiver: Box::new(Receiver(session)),
                    });
                }
            }
        })
    }

    fn network_changed(&self) {
        for connection in self.connections.all() {
            connection.network_changed();
        }
    }

    fn revive(&self) {
        for connection in self.connections.all() {
            connection.revive();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::TcpStream;

    use super::*;
    use crate::connection::tests::Stuck;

    /// Its names are never found. How often it was asked.
    #[derive(Debug, Default)]
    struct Nowhere(AtomicUsize);

    impl Dialer for Nowhere {
        fn connect(&self, _: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
            unreachable!()
        }

        fn resolve<'a>(&'a self, _: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Box::pin(std::future::pending())
        }

        fn bind_udp(&self, _: IpAddr) -> io::Result<std::net::UdpSocket> {
            unreachable!()
        }
    }

    /// The application gives up while a connection opens beside the clogged one. The next opening takes
    /// the old one at once, and begins no other.
    #[tokio::test]
    async fn a_relief_that_nobody_waits_for_is_not_begun_again() {
        let nowhere = Arc::new(Nowhere::default());
        let host = Host::parse("proxy.invalid");
        let mut server = Server::new(host, nowhere.clone(), |_, _| unreachable!());
        server.connections = Pool::resting(Duration::from_millis(300));
        let stuck = Stuck::clogged();
        server.connections.add(stuck.connection.clone());
        tokio::time::sleep(Duration::from_millis(350)).await;
        let opening = Opening::silent(Instant::now() + Duration::from_secs(20), 1);
        let asked = || nowhere.0.load(Ordering::Relaxed);
        let given_up = Duration::from_millis(50);
        let first = tokio::time::timeout(given_up, server.connection(&opening)).await;
        assert!(first.is_err() && asked() == 1);
        let next = tokio::time::timeout(given_up, server.connection(&opening)).await;
        let (connection, is_new) = next.expect("it does not wait").unwrap();
        assert!(Arc::ptr_eq(&connection, &stuck.connection) && !is_new);
        assert_eq!(asked(), 1);
        // One that waits to the end of its patience gets the old one, too.
        tokio::time::sleep(Duration::from_millis(350)).await;
        let begun = Instant::now();
        let (connection, is_new) = server.connection(&opening).await.unwrap();
        assert!(Arc::ptr_eq(&connection, &stuck.connection) && !is_new);
        assert!(asked() == 2 && begun.elapsed() >= RELIEF);
    }
}
