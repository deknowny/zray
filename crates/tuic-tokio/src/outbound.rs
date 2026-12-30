//! The outbound: settings of a link in, streams and UDP sessions out.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zray_browser_tls::verify::ServerCertVerifier;
use zray_machine::{CongestionControl, PortRange, TuicSettings, TuicUdpMode};
use zray_outbound::{
    BoxFuture, BoxStream, DialError, Dialer, Opening, Outbound, Reason, Stage, Target, UdpSession,
};
use zray_quic::bbr::BbrConfig;
use zray_quic::congestion::{ControllerFactory, CubicConfig, NewRenoConfig, Recovering};
use zray_quic::{Config, Quic, Sockets, TransportConfig};
use zray_quic_chrome::chrome::{self, ChromeHello};
use zray_quic_chrome::flight::ChromeFlight;
use zray_quic_tokio::{Parts, Server, server_name, verifier, with_env};
use zray_tuic::client::UdpMode;

use crate::protocol;

/// Often enough for the mappings of mobile networks, rare enough for the battery. While there
/// are streams the client itself is heard more often.
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// Unacknowledged data kept: 100 Mbit/s over 300 ms.
const SEND_WINDOW: u64 = 4 * 1024 * 1024;
/// The first guess of the round-trip time. Three times that is the wait for the first answer.
const FIRST_RTT: Duration = Duration::from_millis(100);
/// Bytes of UDP waiting to be sent; older ones are dropped for newer ones.
const DATAGRAMS: usize = 256 * 1024;

/// A TUIC v5 server. All streams share one QUIC connection, see [`Server`].
pub struct Tuic {
    settings: Arc<TuicSettings>,
    server: Server,
}

impl fmt::Debug for Tuic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Tuic")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl Tuic {
    /// `certificates` is the ordinary check of the host. `allow_unverified`: a link may turn
    /// it off; without this such a link is refused here, before any packet.
    pub fn new(
        settings: TuicSettings,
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
        if settings
            .tls
            .alpn
            .iter()
            .any(|name| !(1..=255).contains(&name.len()))
        {
            let detail = "alpn: a name has 1 to 255 bytes";
            return Err(DialError::new(Stage::Security, Reason::Unsupported, detail));
        }
        let verifier = verifier(&settings.tls, certificates);
        let settings = Arc::new(settings);
        let host = settings.server.host.clone();
        let attempt = Attempt {
            settings: settings.clone(),
            dialer: dialer.clone(),
            verifier,
        };
        let server = Server::new(host, dialer, move |ip, deadline| {
            attempt.parts(ip, deadline)
        });
        Ok(Self { settings, server })
    }
}

/// What every connection is made from.
struct Attempt {
    settings: Arc<TuicSettings>,
    dialer: Arc<dyn Dialer>,
    verifier: Arc<dyn ServerCertVerifier>,
}

impl Attempt {
    fn parts(&self, ip: IpAddr, deadline: Instant) -> Result<Parts, DialError> {
        let settings = &self.settings;
        let name = server_name(&settings.tls, &settings.server.host);
        let sent = (!settings.tls.disable_sni).then_some(name.as_str());
        let port = settings.server.port;
        let quic = with_env(|env| {
            let mut hello = ChromeHello::new(env, sent);
            if !settings.tls.alpn.is_empty() {
                hello = hello.offering(&settings.tls.alpn);
            }
            let seed = u64::from_ne_bytes(env.bytes());
            let config = Config {
                verify_name: name.clone(),
                verifier: self.verifier.clone(),
                hello: Box::new(hello),
                transport: Arc::new(transport(settings.congestion_control, seed)),
                first_id_len: 8,
                mask: Some(Box::new(ChromeFlight::default())),
                ports: vec![PortRange {
                    first: port,
                    last: port,
                }],
                hop_interval: Duration::MAX,
                insists: true,
                deadline: Some(deadline),
                pace: Arc::default(),
            };
            let mut quic = Quic::new(config, env)?;
            // Or a long upload keeps every new stream waiting.
            quic.keep_room(SEND_WINDOW);
            // Or a few answers that nobody reads stop all others.
            chrome::lend_room(&mut quic);
            Ok::<_, DialError>(quic)
        })?;
        let udp_mode = match settings.udp_mode {
            TuicUdpMode::Native => UdpMode::Datagrams,
            TuicUdpMode::Quic => UdpMode::Streams,
        };
        let dialer = self.dialer.clone();
        Ok(Parts {
            quic,
            protocol: Box::new(protocol::Tuic::new(
                settings.uuid,
                settings.password.clone(),
                udp_mode,
            )),
            sockets: Sockets::new(ip, Box::new(move |peer| dialer.bind_udp(peer))),
        })
    }
}

/// What the hello promises, and what stays inside.
fn transport(congestion_control: CongestionControl, seed: u64) -> TransportConfig {
    let controller: Arc<dyn ControllerFactory + Send + Sync> = match congestion_control {
        CongestionControl::Cubic => Arc::new(CubicConfig::default()),
        CongestionControl::NewReno => Arc::new(NewRenoConfig::default()),
        CongestionControl::Bbr => Arc::new(BbrConfig { seed }),
    };
    let mut transport = chrome::transport_config(0);
    transport
        .datagram_send_buffer_size(DATAGRAMS)
        .send_window(SEND_WINDOW)
        .keep_alive_interval(Some(KEEP_ALIVE))
        .initial_rtt(FIRST_RTT)
        .allow_spin(false)
        .congestion_controller_factory(Arc::new(Recovering(controller)));
    transport
}

impl Outbound for Tuic {
    fn connect_tcp<'a>(
        &'a self,
        target: &'a Target,
        opening: &'a Opening,
    ) -> BoxFuture<'a, Result<BoxStream, DialError>> {
        self.server.connect_tcp(target, opening)
    }

    fn open_udp<'a>(
        &'a self,
        first: &'a Target,
        resume: [u8; 8],
        opening: &'a Opening,
    ) -> BoxFuture<'a, Result<UdpSession, DialError>> {
        self.server.open_udp(first, resume, opening)
    }

    fn network_changed(&self) {
        self.server.network_changed();
    }

    fn revive(&self) {
        self.server.revive();
    }
}
