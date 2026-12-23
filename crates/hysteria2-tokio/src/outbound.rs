//! The outbound: settings of a link in, streams and UDP sessions out.

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use zray_browser_tls::verify::ServerCertVerifier;
use zray_hysteria2::brutal::{BrutalConfig, Rate, Tuning};
use zray_hysteria2::chrome::{self, ChromeHello};
use zray_hysteria2::client::{Client, Credentials};
use zray_hysteria2::flight::ChromeFlight;
use zray_hysteria2::salamander::{self, Salamander};
use zray_outbound::{
    BoxFuture, BoxStream, DialError, Dialer, Host, Hysteria2Settings, Opening, Outbound, Progress,
    Reason, Stage, Target, UdpSession,
};
use zray_quic::congestion::BbrConfig;
use zray_quic::{Config, PacketMask, Quic, Sockets, TransportConfig};

use crate::connection::{Connection, Parts, with_env};
use crate::stream::{HyStream, Receiver, Sender, Session};
use crate::verifier::verifier;

/// Limits of a name lookup and of the server's connection to a target.
const RESOLVE: Duration = Duration::from_secs(5);
const TARGET: Duration = Duration::from_secs(15);
/// Addresses of the server's name tried in turn.
const MAX_ADDRESSES: usize = 3;
/// Time between port hops when the link does not say.
const HOP: Duration = Duration::from_secs(30);
/// No link makes it hop more often. Every hop leaves a mapping behind in the network's NAT, which
/// keeps it for two minutes or more (RFC 4787, section 4.3): at this rate a dozen of them per
/// connection, four at the usual one. It is also well above the time old sockets are still
/// read, so that hopping never has more than one of them open.
const MIN_HOP: Duration = Duration::from_secs(10);
/// Often enough for the mappings of mobile networks, rare enough for the battery.
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// Unacknowledged data kept: 100 Mbit/s over 300 ms.
const SEND_WINDOW: u64 = 4 * 1024 * 1024;
/// The first guess of the round-trip time: a mobile network and a server abroad.
const FIRST_RTT: Duration = Duration::from_millis(150);
/// Bytes of UDP waiting to be sent; older ones are dropped for newer ones.
const DATAGRAMS: usize = 256 * 1024;

/// A Hysteria 2 server. All streams share one QUIC connection. It is made for the first
/// opening that needs it; a new one is made only for another opening.
pub struct Hysteria2 {
    settings: Hysteria2Settings,
    dialer: Arc<dyn Dialer>,
    verifier: Arc<dyn ServerCertVerifier>,
    current: Mutex<Option<Arc<Connection>>>,
    /// Held while connecting: openings that come meanwhile share the result.
    connecting: tokio::sync::Mutex<Option<Failure>>,
}

/// The last connection that did not come about.
struct Failure {
    at: Instant,
    error: DialError,
}

impl fmt::Debug for Hysteria2 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hysteria2")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

fn unsupported(what: impl Into<String>) -> DialError {
    DialError::new(Stage::Proxy, Reason::Unsupported, what)
}

impl Hysteria2 {
    /// `certificates` is the ordinary check of the host. `allow_unverified`: a link may turn
    /// it off; without this such a link is refused here, before any packet.
    pub fn new(
        settings: Hysteria2Settings,
        dialer: Arc<dyn Dialer>,
        certificates: Arc<dyn ServerCertVerifier>,
        allow_unverified: bool,
    ) -> Result<Self, DialError> {
        if settings.tls.is_unverified() && !allow_unverified {
            return Err(DialError::new(
                Stage::Security,
                Reason::Unverified,
                "insecure: the link turns the certificate check off; the host has not allowed that",
            ));
        }
        let verifier = verifier(&settings.tls, certificates);
        if settings.tls.alpn.iter().any(|name| name != "h3") {
            return Err(unsupported("alpn: Hysteria 2 speaks only h3"));
        }
        if settings.salamander.as_deref() == Some("") {
            return Err(unsupported("obfs-password is empty"));
        }
        Ok(Self {
            settings,
            dialer,
            verifier,
            current: Mutex::new(None),
            connecting: tokio::sync::Mutex::new(None),
        })
    }

    /// The live connection.
    fn current(&self) -> Option<Arc<Connection>> {
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if current.as_ref().is_some_and(|c| c.error().is_some()) {
            *current = None;
        }
        current.clone()
    }

    /// The live connection, or a new one at the opening's expense. True: it is new.
    async fn connection(&self, opening: &Opening) -> Result<(Arc<Connection>, bool), DialError> {
        if let Some(connection) = self.current() {
            return Ok((connection, false));
        }
        let came = Instant::now();
        let left = opening.remaining(came, Duration::MAX);
        let mut failure = tokio::time::timeout(left, self.connecting.lock())
            .await
            .map_err(|_| {
                let detail = "another opening is still connecting";
                DialError::new(Stage::Connect, Reason::Timeout, detail)
            })?;
        if let Some(connection) = self.current() {
            return Ok((connection, false));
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
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Some(connection.clone());
        Ok((connection, true))
    }

    async fn connect(&self, opening: &Opening) -> Result<Connection, DialError> {
        let addresses = match &self.settings.host {
            Host::Ip(ip) => vec![*ip],
            Host::Domain(name) => {
                let limit = opening.remaining(Instant::now(), RESOLVE);
                tokio::time::timeout(limit, self.dialer.resolve(name))
                    .await
                    .map_err(|_| DialError::new(Stage::Resolve, Reason::Timeout, "no DNS answer"))?
                    .map_err(|e| DialError::new(Stage::Resolve, Reason::Dns, e.to_string()))?
            }
        };
        let mut last = DialError::new(Stage::Resolve, Reason::Dns, "no addresses");
        for (index, ip) in addresses.into_iter().take(MAX_ADDRESSES).enumerate() {
            if let Err(spent) = opening.begin(Instant::now()) {
                // What went wrong before says more than the end of the budget.
                return Err(if index == 0 { spent } else { last });
            }
            let result = match self.parts(ip, opening) {
                Ok(parts) => Connection::establish(parts, opening).await,
                Err(error) => Err(error),
            };
            match result {
                Ok(connection) => return Ok(connection),
                Err(error) => {
                    opening.report(Progress::AttemptFailed(error.clone()));
                    // A server that answers would say the same at its other address.
                    if error.stage != Stage::Connect {
                        return Err(error);
                    }
                    last = error;
                }
            }
        }
        Err(last)
    }

    fn parts(&self, ip: IpAddr, opening: &Opening) -> Result<Parts, DialError> {
        let settings = &self.settings;
        let name = settings
            .tls
            .server_name
            .clone()
            .unwrap_or_else(|| match &settings.host {
                Host::Ip(ip) => ip.to_string(),
                Host::Domain(name) => name.clone(),
            });
        let sent = (!settings.tls.disable_sni).then_some(name.as_str());
        let rate = Rate::default();
        let mask: Box<dyn PacketMask> = match &settings.salamander {
            Some(password) => Box::new(Salamander::new(password.as_bytes())),
            None => Box::new(ChromeFlight::default()),
        };
        let quic = with_env(|env| {
            let hello = ChromeHello::new(env, sent);
            let config = Config {
                verify_name: name.clone(),
                verifier: self.verifier.clone(),
                hello: Box::new(hello),
                transport: Arc::new(transport(&rate, settings.salamander.is_some())),
                first_id_len: 8,
                mask: Some(mask),
                ports: settings.ports.clone(),
                hop_interval: settings.hop_interval.unwrap_or(HOP).max(MIN_HOP),
                deadline: Some(opening.deadline),
                pace: rate.pace(),
            };
            Quic::new(config, env)
        })?;
        let dialer = self.dialer.clone();
        Ok(Parts {
            quic,
            client: Client::new(Credentials {
                auth: settings.auth.clone(),
                receive_rate: settings.download_bps.map(|bits| bits / 8),
            }),
            rate,
            upload: settings.upload_bps.map(|bits| bits / 8),
            sockets: Sockets::new(ip, Box::new(move |peer| dialer.bind_udp(peer))),
        })
    }

    async fn open(&self, target: &Target, opening: &Opening) -> Result<HyStream, DialError> {
        loop {
            let (connection, new) = self.connection(opening).await?;
            let stream = HyStream::new(connection.clone(), target, opening);
            let limit = opening.remaining(Instant::now(), TARGET);
            let error = match tokio::time::timeout(limit, stream.opened()).await {
                Ok(Ok(())) => return Ok(stream),
                Ok(Err(error)) => error,
                Err(_) => DialError::new(
                    Stage::Target,
                    Reason::Timeout,
                    "the server did not reach the target in time",
                ),
            };
            // Only an old connection that turned out dead is worth another handshake.
            if new || connection.error().is_none() {
                return Err(error);
            }
        }
    }
}

/// What the hello promises, and what stays inside.
fn transport(rate: &Rate, masked: bool) -> TransportConfig {
    let overhead = if masked { salamander::OVERHEAD } else { 0 };
    let mut transport = chrome::transport_config(overhead as u16);
    transport
        .datagram_send_buffer_size(DATAGRAMS)
        .send_window(SEND_WINDOW)
        .keep_alive_interval(Some(KEEP_ALIVE))
        .initial_rtt(FIRST_RTT)
        .allow_spin(false)
        .congestion_controller_factory(Arc::new(BrutalConfig {
            rate: rate.clone(),
            ordinary: Arc::new(BbrConfig::default()),
            tuning: Tuning::default(),
        }));
    transport
}

impl Outbound for Hysteria2 {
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
            let (connection, _) = self.connection(opening).await?;
            if !connection.relays_udp() {
                return Err(unsupported("the server does not relay UDP"));
            }
            let session = Session::open(connection);
            Ok(UdpSession {
                sender: Box::new(Sender(session.clone())),
                receiver: Box::new(Receiver(session)),
            })
        })
    }

    fn network_changed(&self) {
        if let Some(connection) = self.current() {
            connection.network_changed();
        }
    }

    fn revive(&self) {
        if let Some(connection) = self.current() {
            connection.revive();
        }
    }
}
