//! The UDP sockets under a [`Quic`](crate::Quic) on tokio: opens one for every new
//! [`Path::socket`](crate::Path) and keeps reading the previous one until the server answers
//! on the new one.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};

use bytes::BytesMut;
use tokio::net::UdpSocket;

use crate::Transmit;

/// Above any datagram of a path with an MTU of 1500.
const DATAGRAM: usize = 2048;

/// Makes a non-blocking socket fit to reach an address (a phone binds it to an interface).
pub type Bind = Box<dyn Fn(IpAddr) -> io::Result<std::net::UdpSocket> + Send + Sync>;

pub struct Sockets {
    bind: Bind,
    server: IpAddr,
    number: Option<u64>,
    current: Option<UdpSocket>,
    previous: Option<UdpSocket>,
}

impl fmt::Debug for Sockets {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Sockets")
            .field("server", &self.server)
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

impl Sockets {
    #[must_use]
    pub fn new(server: IpAddr, bind: Bind) -> Self {
        Self {
            bind,
            server,
            number: None,
            current: None,
            previous: None,
        }
    }

    /// Sends one datagram. An error is as good as a loss for QUIC, which sends again; before
    /// anything has arrived it may be worth showing at once (no route, no permission).
    pub async fn send(&mut self, transmit: &Transmit) -> io::Result<()> {
        if self.number != Some(transmit.path.socket) {
            let socket = UdpSocket::from_std((self.bind)(self.server)?)?;
            self.previous = self.current.replace(socket);
            self.number = Some(transmit.path.socket);
        }
        let Some(socket) = &self.current else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        let to = SocketAddr::new(self.server, transmit.path.port);
        socket.send_to(&transmit.datagram, to).await.map(drop)
    }

    /// A datagram that is already here, without waiting.
    pub fn try_receive(&mut self) -> Option<BytesMut> {
        let socket = self.current.as_ref()?;
        let mut datagram = BytesMut::with_capacity(DATAGRAM);
        loop {
            // An error is the last one's business: `receive` meets it again or it is over.
            let (_, from) = socket.try_recv_buf_from(&mut datagram).ok()?;
            if from.ip().to_canonical() == self.server.to_canonical() {
                return Some(datagram);
            }
            datagram.clear();
        }
    }

    /// The next datagram of the server. Dropping the future loses nothing.
    pub async fn receive(&mut self) -> BytesMut {
        loop {
            let mut fresh = BytesMut::with_capacity(DATAGRAM);
            let mut late = BytesMut::with_capacity(DATAGRAM);
            let (from, datagram, on_current) = tokio::select! {
                from = receive_on(self.current.as_ref(), &mut fresh) => (from, fresh, true),
                from = receive_on(self.previous.as_ref(), &mut late) => (from, late, false),
            };
            match from {
                Ok(from) if from.ip().to_canonical() == self.server.to_canonical() => {
                    if on_current {
                        self.previous = None;
                    }
                    return datagram;
                }
                // A stranger.
                Ok(_) => {}
                // An ICMP answer to something sent before, or a socket whose network is gone.
                // Either may repeat at once, so other tasks get a turn.
                Err(_) => {
                    if !on_current {
                        self.previous = None;
                    }
                    tokio::task::yield_now().await;
                }
            }
        }
    }
}

async fn receive_on(socket: Option<&UdpSocket>, into: &mut BytesMut) -> io::Result<SocketAddr> {
    match socket {
        Some(socket) => socket.recv_buf_from(into).await.map(|(_, from)| from),
        None => std::future::pending().await,
    }
}
