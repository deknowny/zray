//! The outbound: settings of a link in, streams and UDP sessions out.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zray_browser_tls::verify::ServerCertVerifier;
use zray_hysteria1::client::Credentials;
use zray_hysteria1::message::Rates;
use zray_hysteria1::xplus::{self, Xplus};
use zray_hysteria2::brutal::{BrutalConfig, Rate, Tuning};
use zray_outbound::{
    BoxFuture, BoxStream, DialError, Dialer, Hysteria1Settings, Opening, Outbound, Reason, Stage,
    Target, UdpSession,
};
use zray_quic::bbr::BbrConfig;
use zray_quic::congestion::Recovering;
use zray_quic::{Config, PacketMask, Quic, Sockets, TransportConfig};
use zray_quic_chrome::chrome::{self, ChromeHello};
use zray_quic_chrome::flight::ChromeFlight;
use zray_quic_tokio::{Parts, Server, server_name, verifier, with_env};

use crate::protocol::{Hysteria, Mask};

/// Time between port hops when the link does not say.
const HOP: Duration = Duration::from_secs(30);
/// No link makes it hop more often. Every hop leaves a mapping behind in the network's NAT, which
/// keeps it for two minutes or more (RFC 4787, section 4.3): at this rate a dozen of them per
/// connection, four at the usual one. It is also well above the time old sockets are still
/// read, so that hopping never has more than one of them open.
const MIN_HOP: Duration = Duration::from_secs(10);
/// The longest pause between hops.
const MAX_HOP: Duration = Duration::from_secs(24 * 3600);
/// Often enough for the mappings of mobile networks, rare enough for the battery.
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// Unacknowledged data kept: 100 Mbit/s over 300 ms.
const SEND_WINDOW: u64 = 4 * 1024 * 1024;
/// The first guess of the round-trip time. Three times that is the wait for the first answer.
const FIRST_RTT: Duration = Duration::from_millis(100);
/// Bytes of UDP waiting to be sent; older ones are dropped for newer ones.
const DATAGRAMS: usize = 256 * 1024;
/// What servers and clients speak unless told otherwise.
const ALPN: &str = "hysteria";
/// The largest datagram we ask for. The official server cuts its packets to this and not to what
/// the path carries: with Chrome's 65536 a larger one waits in its queue for ever, and all behind
/// it. The least a QUIC packet has room for, less its own bytes.
const DATAGRAM: u32 = 1150;

/// A Hysteria 1 server. All streams share one QUIC connection, see [`Server`].
pub struct Hysteria1 {
    settings: Arc<Hysteria1Settings>,
    server: Server,
}

impl fmt::Debug for Hysteria1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hysteria1")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

fn unsupported(what: impl Into<String>) -> DialError {
    DialError::new(Stage::Proxy, Reason::Unsupported, what)
}

impl Hysteria1 {
    /// `certificates` is the ordinary check of the host. `allow_unverified`: a link may turn
    /// it off; without this such a link is refused here, before any packet.
    pub fn new(
        settings: Hysteria1Settings,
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
        if settings
            .tls
            .alpn
            .iter()
            .any(|name| !(1..=255).contains(&name.len()))
        {
            return Err(unsupported("alpn: a name has 1 to 255 bytes"));
        }
        let settings = Arc::new(settings);
        let host = settings.host.clone();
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
    settings: Arc<Hysteria1Settings>,
    dialer: Arc<dyn Dialer>,
    verifier: Arc<dyn ServerCertVerifier>,
}

impl Attempt {
    fn parts(&self, ip: IpAddr, deadline: Instant) -> Result<Parts, DialError> {
        let settings = &self.settings;
        let name = server_name(&settings.tls, &settings.host);
        let sent = (!settings.tls.disable_sni).then_some(name.as_str());
        let rate = Rate::default();
        let mask: Box<dyn PacketMask> = match &settings.xplus {
            Some(password) => Box::new(Mask(Xplus::new(password.as_bytes()))),
            None => Box::new(ChromeFlight::default()),
        };
        let quic = with_env(|env| {
            let mut hello = ChromeHello::new(env, sent).datagrams_up_to(DATAGRAM);
            hello = if settings.tls.alpn.is_empty() {
                hello.offering(&[ALPN.to_owned()])
            } else {
                hello.offering(&settings.tls.alpn)
            };
            let ordinary = BbrConfig {
                seed: u64::from_ne_bytes(env.bytes()),
            };
            let config = Config {
                verify_name: name.clone(),
                verifier: self.verifier.clone(),
                hello: Box::new(hello),
                transport: Arc::new(transport(&rate, ordinary, settings.xplus.is_some())),
                first_id_len: 8,
                mask: Some(mask),
                ports: settings.ports.clone(),
                hop_interval: settings.hop_interval.unwrap_or(HOP).clamp(MIN_HOP, MAX_HOP),
                insists: true,
                deadline: Some(deadline),
                pace: rate.pace(),
            };
            let mut quic = Quic::new(config, env)?;
            // Or a long upload keeps every new stream waiting.
            quic.keep_room(SEND_WINDOW);
            // Or a few answers that nobody reads stop all others.
            chrome::lend_room(&mut quic);
            Ok::<_, DialError>(quic)
        })?;
        let dialer = self.dialer.clone();
        Ok(Parts {
            quic,
            protocol: Box::new(Hysteria::new(
                Credentials {
                    auth: settings.auth.clone(),
                    rates: Rates {
                        send: settings.upload_bps / 8,
                        receive: settings.download_bps / 8,
                    },
                },
                rate,
            )),
            sockets: Sockets::new(ip, Box::new(move |peer| dialer.bind_udp(peer))),
        })
    }
}

/// What the hello promises, and what stays inside.
fn transport(rate: &Rate, ordinary: BbrConfig, masked: bool) -> TransportConfig {
    let overhead = if masked { xplus::OVERHEAD } else { 0 };
    let mut transport = chrome::transport_config(overhead as u16);
    transport
        .datagram_send_buffer_size(DATAGRAMS)
        .send_window(SEND_WINDOW)
        .keep_alive_interval(Some(KEEP_ALIVE))
        .initial_rtt(FIRST_RTT)
        .allow_spin(false)
        .congestion_controller_factory(Arc::new(Recovering(Arc::new(BrutalConfig {
            rate: rate.clone(),
            ordinary: Arc::new(ordinary),
            tuning: Tuning::default(),
        }))));
    transport
}

impl Outbound for Hysteria1 {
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
