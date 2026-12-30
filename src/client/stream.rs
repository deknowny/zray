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
use super::ceiling::{Ceiling, Share};
use super::driver::{LayerStream, Shared, SharedStream, datagram_session, packet_session, within};
use super::parting::{Parting, is_end_answered, is_reach_told};
use super::protocol::{ProxyProtocol, Udp, protocol};
use super::security::{Alpn, Connector, Limits};
use super::settings::StreamServer;
use super::socket::Watch;
use super::transport::{NewLayer, Plan, h3, plan, xhttp};

/// VLESS, Trojan, VMess or Shadowsocks over any transport.
pub struct StreamOutbound {
    protocol: Box<dyn ProxyProtocol>,
    transport: Transport,
    connector: Arc<Connector>,
    dialer: Arc<dyn Dialer>,
    limits: Limits,
    ceiling: Option<Ceiling>,
    is_end_answered: bool,
    is_reach_told: bool,
}

enum Transport {
    Direct,
    Layer {
        alpn: Alpn,
        repeat_on: &'static [u16],
        new: NewLayer,
    },
    Shared {
        alpn: Alpn,
        shared: Shared,
    },
    /// The connector is not used.
    Quic(zray_quic_tokio::Shared),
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
            transport: match plan(server, &platform.limits)? {
                Plan::Direct => Transport::Direct,
                Plan::Layer {
                    alpn,
                    repeat_on,
                    new,
                } => Transport::Layer {
                    alpn,
                    repeat_on,
                    new,
                },
                Plan::Multiplexer { alpn, machine } => Transport::Shared {
                    alpn,
                    shared: Shared::new(machine).under(platform.unread.clone()),
                },
                Plan::Quic { machine } => Transport::Quic(h3::shared(machine, server, platform)?),
            },
            connector: Arc::new(
                Connector::new(server.server.clone(), &server.security, platform)?
                    .with_fragments(server.fragments.clone())
                    .with_watch(xhttp::is_split(server).then(Watch::default)),
            ),
            dialer: platform.dialer.clone(),
            limits: platform.limits,
            ceiling: platform.ceiling.clone(),
            is_end_answered: is_end_answered(server),
            is_reach_told: is_reach_told(server),
        })
    }

    const fn parting(&self) -> Parting {
        Parting::new(self.is_end_answered, self.is_reach_told)
    }

    fn share(&self) -> Option<Share> {
        self.ceiling.as_ref().map(Ceiling::share)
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
                    LayerStream::new(layer, connection.stream)
                        .under(self.share())
                        .reporting(opening)
                        .parting(self.parting()),
                ))
            }
            Transport::Layer { alpn, new, .. } => {
                let connection = self.connector.connect(*alpn, opening).await?;
                let stack = Box::new(Stack::new(layer, new()));
                let mut stream = LayerStream::new(stack, connection.stream)
                    .under(self.share())
                    .reporting(opening)
                    .parting(self.parting());
                self.transport_step(opening, stream.opened()).await?;
                Ok(Box::new(stream))
            }
            Transport::Shared { alpn, shared } => {
                let mut stream = self.open_shared(shared, *alpn, opening).await?;
                if self.may_resend(layer.as_ref()) {
                    stream = stream.replayable();
                }
                let share = self.share();
                stream.count(share.clone());
                Ok(Box::new(
                    LayerStream::new(layer, stream)
                        .under(share)
                        .reporting(opening)
                        .parting(self.parting()),
                ))
            }
            Transport::Quic(shared) => {
                let mut stream = self.shared_step(opening, shared.open(opening)).await?;
                if self.may_resend(layer.as_ref()) {
                    stream = stream.replayable();
                }
                Ok(Box::new(
                    LayerStream::new(layer, stream)
                        .reporting(opening)
                        .parting(self.parting()),
                ))
            }
        }
    }

    /// How long it waits for room is not the server's fault, so only the opening's deadline ends that.
    async fn open_shared(
        &self,
        shared: &Shared,
        alpn: Alpn,
        opening: &Opening,
    ) -> Result<SharedStream, DialError> {
        let stream = shared.begin(&self.connector, alpn, opening);
        self.shared_step(opening, stream.connected()).await?;
        stream.room(opening.deadline).await?;
        self.shared_step(opening, stream.opened()).await?;
        Ok(stream)
    }

    /// Whether a first write that got lost may go over another connection.
    fn may_resend(&self, layer: &dyn Layer) -> bool {
        self.limits.resend && layer.is_replayable()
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
            Transport::Layer { alpn, new, .. } => {
                let connection = self.connector.connect(*alpn, opening).await?;
                let mut stream = LayerStream::new(new(), connection.stream);
                self.transport_step(opening, stream.opened()).await?;
                Ok(packet_session(layer, stream, opening))
            }
            Transport::Shared { alpn, shared } => {
                let stream = self.open_shared(shared, *alpn, opening).await?;
                Ok(packet_session(layer, stream, opening))
            }
            Transport::Quic(shared) => {
                let stream = self.shared_step(opening, shared.open(opening)).await?;
                Ok(packet_session(layer, stream, opening))
            }
        }
    }

    /// Whether the transport would ask differently on one more connection, and there may be one.
    fn may_repeat(&self, error: &DialError, opening: &Opening) -> bool {
        let (Transport::Layer { repeat_on, .. }, Reason::HttpStatus(status)) =
            (&self.transport, &error.reason)
        else {
            return false;
        };
        repeat_on.contains(status) && opening.left() > 0 && Instant::now() < opening.deadline
    }

    async fn open_udp_once(
        &self,
        first: &Target,
        resume: [u8; 8],
        opening: &Opening,
    ) -> Result<UdpSession, DialError> {
        match self.protocol.udp(first, resume)? {
            Udp::Stream(layer) => self.open_packets(layer, opening).await,
            Udp::Datagrams(codec) => self.open_datagrams(codec, opening).await,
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
        Box::pin(async move {
            match self.open_layer(self.protocol.tcp(target)?, opening).await {
                Err(error) if self.may_repeat(&error, opening) => {
                    self.open_layer(self.protocol.tcp(target)?, opening).await
                }
                result => result,
            }
        })
    }

    fn open_udp<'a>(
        &'a self,
        first: &'a Target,
        resume: [u8; 8],
        opening: &'a Opening,
    ) -> BoxFuture<'a, Result<UdpSession, DialError>> {
        Box::pin(async move {
            match self.open_udp_once(first, resume, opening).await {
                Err(error) if self.may_repeat(&error, opening) => {
                    self.open_udp_once(first, resume, opening).await
                }
                result => result,
            }
        })
    }

    fn network_changed(&self) {
        match &self.transport {
            Transport::Shared { shared, .. } => shared.network_changed(),
            Transport::Quic(shared) => shared.network_changed(),
            Transport::Direct | Transport::Layer { .. } => {}
        }
    }

    fn revive(&self) {
        match &self.transport {
            Transport::Shared { shared, .. } => shared.revive(),
            Transport::Quic(shared) => shared.revive(),
            Transport::Direct | Transport::Layer { .. } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zray_outbound::SystemDialer;

    use super::*;
    use crate::client::{ServerSettings, outbound};
    use crate::link::Link;

    type Seen = Arc<Mutex<Vec<bool>>>;
    /// By whether the request has the header looked for, and how many came before it.
    type Answer = fn(bool, usize) -> &'static str;

    /// An HTTPUpgrade server, and which of the requests it saw had a key.
    async fn server(answer: Answer) -> (Arc<dyn Outbound>, Seen) {
        server_of("type=httpupgrade&path=/u", "Sec-WebSocket-Key", answer).await
    }

    /// A server for links with this `query`, and which of the requests it saw had `header`.
    async fn server_of(
        query: &str,
        header: &'static str,
        answer: Answer,
    ) -> (Arc<dyn Outbound>, Seen) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Seen::default();
        let requests = seen.clone();
        tokio::spawn(async move {
            // An accepted connection stays open.
            let mut open = Vec::new();
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(stream.read_u8().await.unwrap());
                }
                let has_it = String::from_utf8(head)
                    .unwrap()
                    .contains(&format!("\r\n{header}: "));
                let before = requests.lock().unwrap().len();
                requests.lock().unwrap().push(has_it);
                let head = format!("HTTP/1.1 {}\r\n\r\n", answer(has_it, before));
                stream.write_all(head.as_bytes()).await.unwrap();
                open.push(stream);
            }
        });
        let link = Link::parse(&format!(
            "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@127.0.0.1:{port}?{query}"
        ))
        .unwrap();
        let platform = Platform::new(Arc::new(SystemDialer));
        (outbound(&link.settings, &platform).unwrap(), seen)
    }

    fn target() -> Target {
        Target::new(Host::Domain("a.example".into()), 443)
    }

    async fn open(outbound: &Arc<dyn Outbound>, handshakes: u32) -> Result<(), DialError> {
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), handshakes);
        outbound.connect_tcp(&target(), &opening).await.map(drop)
    }

    #[test]
    fn nothing_is_sent_again_unless_the_application_says_so() {
        let link = Link::parse(
            "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@127.0.0.1:1?type=grpc&serviceName=p",
        )
        .unwrap();
        let ServerSettings::Stream(server) = &link.settings else {
            panic!("not a stream server");
        };
        let mut platform = Platform::new(Arc::new(SystemDialer));
        assert!(
            !platform.limits.resend,
            "off unless the application says otherwise"
        );
        for resend in [true, false] {
            platform.limits.resend = resend;
            let outbound = StreamOutbound::new(server, &platform).unwrap();
            let layer = outbound.protocol.tcp(&target()).unwrap();
            assert_eq!(outbound.may_resend(layer.as_ref()), resend);
        }
    }

    #[tokio::test]
    async fn a_server_that_wants_the_key_gets_it_and_is_remembered() {
        let answer = |has_key, _| if has_key { "101 a" } else { "400 a" };
        let (outbound, seen) = server(answer).await;
        open(&outbound, 3).await.unwrap();
        open(&outbound, 3).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), [false, true, true]);

        // UDP finds it out as well; without a handshake to spare it is the next opening's.
        let (outbound, seen) = server(answer).await;
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 3);
        outbound
            .open_udp(&target(), [0; 8], &opening)
            .await
            .unwrap();
        assert_eq!(*seen.lock().unwrap(), [false, true]);

        let (outbound, seen) = server(answer).await;
        let error = open(&outbound, 1).await.unwrap_err();
        assert_eq!(error.reason, Reason::HttpStatus(400));
        open(&outbound, 1).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), [false, true]);
    }

    /// Early data has left with the refused request, so nothing is sent again: the application hears of it.
    #[tokio::test]
    async fn early_data_that_a_server_refused_is_an_error() {
        for query in ["type=ws&path=/w", "type=ws&path=/w&ed=2048"] {
            let (outbound, seen) =
                server_of(query, "Sec-WebSocket-Extensions", |_, _| "400 a").await;
            let is_early = query.contains("ed=");
            if !is_early {
                // Nothing of the application's was sent: asked once more, and then it fails.
                let error = open(&outbound, 3).await.unwrap_err();
                assert_eq!(error.reason, Reason::HttpStatus(400));
                assert_eq!(*seen.lock().unwrap(), [true, false]);
                continue;
            }
            let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 3);
            let mut stream = outbound.connect_tcp(&target(), &opening).await.unwrap();
            stream.write_all(b"first").await.unwrap();
            stream.flush().await.unwrap();
            let refused = |error: std::io::Error| {
                let error = DialError::from_io(Stage::Proxy, &error);
                assert_eq!(error.reason, Reason::HttpStatus(400));
            };
            let read = tokio::time::timeout(Duration::from_secs(5), stream.read_u8()).await;
            refused(read.expect("an answer in time").unwrap_err());
            refused(stream.write_all(b"second").await.unwrap_err());
            assert_eq!(*seen.lock().unwrap(), [true]);
        }
    }

    #[tokio::test]
    async fn the_hop_interval_has_an_upper_limit() {
        let link = "hysteria2://a@127.0.0.1:1-2?hopInterval=18446744073709551615";
        let link = Link::parse(link).unwrap();
        let platform = Platform::new(Arc::new(SystemDialer));
        let outbound = outbound(&link.settings, &platform).unwrap();
        let opening = Opening::silent(Instant::now() + Duration::from_millis(100), 1);
        assert!(outbound.connect_tcp(&target(), &opening).await.is_err());
    }

    #[tokio::test]
    async fn no_key_where_none_is_wanted() {
        let (outbound, seen) = server(|has_key, _| if has_key { "400 a" } else { "101 a" }).await;
        open(&outbound, 3).await.unwrap();
        open(&outbound, 3).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), [false, false]);
    }

    #[tokio::test]
    async fn an_accidental_refusal_does_not_leave_the_key_on() {
        let answer = |has_key, before| match (has_key, before) {
            (false, 0) => "400 a",
            (false, _) => "101 a",
            (true, _) => "404 a",
        };
        let (outbound, seen) = server(answer).await;
        for status in [400, 404] {
            let error = open(&outbound, 1).await.unwrap_err();
            assert_eq!(error.reason, Reason::HttpStatus(status));
        }
        open(&outbound, 1).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), [false, true, false]);
    }

    #[tokio::test]
    async fn a_refusal_is_repeated_once_and_a_wrong_path_never() {
        let cases: [(Answer, &[bool]); 2] =
            [(|_, _| "400 a", &[false, true]), (|_, _| "404 a", &[false])];
        for (answer, expected) in cases {
            let (outbound, seen) = server(answer).await;
            let error = open(&outbound, 3).await.unwrap_err();
            assert!(matches!(error.reason, Reason::HttpStatus(400 | 404)));
            assert_eq!(*seen.lock().unwrap(), expected);
        }
    }
}
