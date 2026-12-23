//! A stream server's outbound: protocol over transport over security.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use tokio::net::UdpSocket;
use zray_machine::{
    DatagramCodec, DialError, Host, Layer, Opening, Progress, Reason, Stack, Stage, Target,
};
use zray_outbound::{BoxFuture, BoxStream, Dialer, Outbound, UdpSession};

use super::Platform;
use super::driver::{LayerStream, Shared, datagram_session, packet_session, within};
use super::protocol::{ProxyProtocol, Udp, protocol};
use super::security::{Alpn, Connector, Limits};
use super::settings::StreamServer;
use super::transport::{NewLayer, Plan, plan};

/// VLESS, Trojan, VMess or Shadowsocks over any transport.
pub struct StreamOutbound {
    protocol: Box<dyn ProxyProtocol>,
    transport: Transport,
    connector: Arc<Connector>,
    dialer: Arc<dyn Dialer>,
    limits: Limits,
}

enum Transport {
    Direct,
    Layer { alpn: Alpn, new: NewLayer },
    Shared { alpn: Alpn, shared: Shared },
}

impl fmt::Debug for StreamOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StreamOutbound")
            .field("protocol", &self.protocol)
            .field("server", self.connector.server())
            .finish_non_exhaustive()
    }
}

impl StreamOutbound {
    pub(super) fn new(server: &StreamServer, platform: &Platform) -> Result<Self, DialError> {
        Ok(Self {
            protocol: protocol(server)?,
            transport: match plan(server)? {
                Plan::Direct => Transport::Direct,
                Plan::Layer { alpn, new } => Transport::Layer { alpn, new },
                Plan::Multiplexer { alpn, machine } => Transport::Shared {
                    alpn,
                    shared: Shared::new(machine),
                },
            },
            connector: Arc::new(Connector::new(
                server.server.clone(),
                &server.security,
                platform,
            )?),
            dialer: platform.dialer.clone(),
            limits: platform.limits,
        })
    }

    async fn open_layer(
        &self,
        layer: Box<dyn Layer>,
        opening: &Opening,
    ) -> Result<BoxStream, DialError> {
        match &self.transport {
            Transport::Direct => {
                let connection = self.connector.connect(Alpn::Default, opening).await?;
                Ok(Box::new(
                    LayerStream::new(layer, connection.stream).reporting(opening),
                ))
            }
            Transport::Layer { alpn, new } => {
                let connection = self.connector.connect(*alpn, opening).await?;
                let stack = Box::new(Stack::new(layer, new()));
                let mut stream = LayerStream::new(stack, connection.stream).reporting(opening);
                self.transport_step(opening, stream.opened()).await?;
                Ok(Box::new(stream))
            }
            Transport::Shared { alpn, shared } => {
                let stream = self
                    .shared_step(opening, shared.open(&self.connector, *alpn, opening))
                    .await?;
                Ok(Box::new(LayerStream::new(layer, stream).reporting(opening)))
            }
        }
    }

    async fn open_packets(
        &self,
        layer: Box<dyn zray_machine::PacketLayer>,
        opening: &Opening,
    ) -> Result<UdpSession, DialError> {
        match &self.transport {
            Transport::Direct => {
                let connection = self.connector.connect(Alpn::Default, opening).await?;
                Ok(packet_session(layer, connection.stream, opening))
            }
            Transport::Layer { alpn, new } => {
                let connection = self.connector.connect(*alpn, opening).await?;
                let mut stream = LayerStream::new(new(), connection.stream);
                self.transport_step(opening, stream.opened()).await?;
                Ok(packet_session(layer, stream, opening))
            }
            Transport::Shared { alpn, shared } => {
                let stream = self
                    .shared_step(opening, shared.open(&self.connector, *alpn, opening))
                    .await?;
                Ok(packet_session(layer, stream, opening))
            }
        }
    }

    /// The transport's setup on a connection of its own: its failure is the attempt's.
    async fn transport_step<T>(
        &self,
        opening: &Opening,
        step: impl Future<Output = Result<T, DialError>>,
    ) -> Result<T, DialError> {
        let limit = opening.remaining(Instant::now(), self.limits.transport);
        let result = within(limit, Stage::Transport, "transport", step).await;
        if let Err(error) = &result {
            opening.report(Progress::AttemptFailed(error.clone()));
        }
        result
    }

    /// A shared stream may have to wait for a new connection first.
    async fn shared_step<T>(
        &self,
        opening: &Opening,
        step: impl Future<Output = Result<T, DialError>>,
    ) -> Result<T, DialError> {
        let limit = self.limits.connect + self.limits.handshake + self.limits.transport;
        let limit = opening.remaining(Instant::now(), limit);
        within(limit, Stage::Transport, "transport", step).await
    }

    async fn open_datagrams(
        &self,
        codec: Box<dyn DatagramCodec>,
        opening: &Opening,
    ) -> Result<UdpSession, DialError> {
        let server = self.connector.server();
        let ip = match &server.host {
            Host::Ip(ip) => *ip,
            Host::Domain(name) => {
                let resolve = async {
                    self.dialer.resolve(name).await.map_err(|error| {
                        DialError::new(Stage::Resolve, Reason::Dns, error.to_string())
                    })
                };
                within(
                    opening.remaining(Instant::now(), self.limits.connect),
                    Stage::Resolve,
                    "resolve",
                    resolve,
                )
                .await?
                .first()
                .copied()
                .ok_or_else(|| DialError::new(Stage::Resolve, Reason::Dns, "no addresses"))?
            }
        };
        let connected = async {
            let socket = UdpSocket::from_std(self.dialer.bind_udp(ip)?)?;
            socket.connect(SocketAddr::new(ip, server.port)).await?;
            Ok(socket)
        };
        let socket = connected
            .await
            .map_err(|error: std::io::Error| DialError::from_io(Stage::Connect, &error))?;
        Ok(datagram_session(codec, socket, opening))
    }
}

impl Outbound for StreamOutbound {
    fn connect_tcp<'a>(
        &'a self,
        target: &'a Target,
        opening: &'a Opening,
    ) -> BoxFuture<'a, Result<BoxStream, DialError>> {
        Box::pin(async move { self.open_layer(self.protocol.tcp(target)?, opening).await })
    }

    fn open_udp<'a>(
        &'a self,
        first: &'a Target,
        resume: [u8; 8],
        opening: &'a Opening,
    ) -> BoxFuture<'a, Result<UdpSession, DialError>> {
        Box::pin(async move {
            match self.protocol.udp(first, resume)? {
                Udp::Stream(layer) => self.open_packets(layer, opening).await,
                Udp::Datagrams(codec) => self.open_datagrams(codec, opening).await,
            }
        })
    }

    fn network_changed(&self) {
        if let Transport::Shared { shared, .. } = &self.transport {
            shared.network_changed();
        }
    }

    fn revive(&self) {
        if let Transport::Shared { shared, .. } = &self.transport {
            shared.revive();
        }
    }
}
