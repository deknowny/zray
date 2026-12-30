//! What a QUIC connection to a server of HTTP/3 is made of: Chrome's first flight and the link's
//! certificate check.
//!
//! We have captured only Chrome's hello over QUIC, so every known `fp` gets it, as from Xray
//! 26.11.9 with `chrome`, `firefox` and none. A link's `fragment` is about TCP and does nothing.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zray_browser_tls::verify::ServerCertVerifier;
use zray_machine::{DialError, PortRange};
use zray_outbound::Dialer;
use zray_quic::congestion::{CubicConfig, Recovering};
use zray_quic::{Config, Quic, Sockets, TransportConfig};
use zray_quic_chrome::chrome::{self, ChromeHello};
use zray_quic_chrome::flight::ChromeFlight;
use zray_quic_tokio::with_env;

use crate::client::Platform;
use crate::client::pins;
use crate::client::security::tls_profile;
use crate::client::settings::{Security, StreamServer};
use crate::client::unsupported;

/// Unacknowledged data kept: 100 Mbit/s over 300 ms.
const SEND_WINDOW: u64 = 4 * 1024 * 1024;
/// The first guess of the round-trip time. Three times that is the wait for the first answer.
const FIRST_RTT: Duration = Duration::from_millis(100);

/// Makes connections to one server.
#[derive(Debug)]
pub(crate) struct Attempts {
    name: String,
    port: u16,
    verifier: Arc<dyn ServerCertVerifier>,
    dialer: Arc<dyn Dialer>,
}

impl Attempts {
    pub(crate) fn new(server: &StreamServer, platform: &Platform) -> Result<Self, DialError> {
        let Security::Tls(tls) = &server.security else {
            return Err(unsupported("HTTP/3 without ordinary TLS"));
        };
        tls_profile(&tls.fingerprint)?;
        Ok(Self {
            name: tls.server_name.clone(),
            port: server.server.port,
            verifier: pins::verifier(tls, platform.certificates.clone()),
            dialer: platform.dialer.clone(),
        })
    }

    /// The name in the hello; an address is not sent.
    fn sent_name(&self) -> Option<&str> {
        let name = self.name.trim_matches(['[', ']']);
        name.parse::<IpAddr>().is_err().then_some(&*self.name)
    }

    /// One attempt to reach the server at `ip`.
    pub(crate) fn attempt(
        &self,
        ip: IpAddr,
        deadline: Instant,
    ) -> Result<(Quic, Sockets), DialError> {
        let quic = with_env(|env| {
            let hello = ChromeHello::new(env, self.sent_name());
            let config = Config {
                verify_name: self.name.clone(),
                verifier: self.verifier.clone(),
                hello: Box::new(hello),
                transport: Arc::new(transport()),
                first_id_len: 8,
                mask: Some(Box::new(ChromeFlight::default())),
                ports: vec![PortRange {
                    first: self.port,
                    last: self.port,
                }],
                hop_interval: Duration::MAX,
                // Once is enough, on purpose.
                insists: false,
                deadline: Some(deadline),
                pace: Arc::default(),
            };
            let mut quic = Quic::new(config, env)?;
            // One `POST` after another, as over TCP: a server passes only whole ones on.
            quic.keep_queue_short(SEND_WINDOW);
            Ok::<_, DialError>(quic)
        })?;
        let dialer = self.dialer.clone();
        let sockets = Sockets::new(ip, Box::new(move |peer| dialer.bind_udp(peer)));
        Ok((quic, sockets))
    }
}

/// What the hello promises, and what stays inside. No keep-alive: the pool asks connections that
/// are in use, the others may end.
fn transport() -> TransportConfig {
    let mut transport = chrome::transport_config(0);
    transport
        .send_window(SEND_WINDOW)
        .initial_rtt(FIRST_RTT)
        .allow_spin(false)
        .congestion_controller_factory(Arc::new(Recovering(Arc::new(CubicConfig::default()))));
    transport
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use zray_machine::Reason;
    use zray_outbound::SystemDialer;

    use super::*;
    use crate::client::settings::{ServerSettings, TlsSettings};
    use crate::link::Link;

    fn attempts(change: impl Fn(&mut TlsSettings)) -> Result<Attempts, DialError> {
        let mut server = server();
        let Security::Tls(tls) = &mut server.security else {
            panic!("not TLS");
        };
        change(tls);
        Attempts::new(&server, &platform())
    }

    fn platform() -> Platform {
        Platform::new(Arc::new(SystemDialer))
    }

    fn server() -> StreamServer {
        let link = "vless://00000000-0000-4000-8000-000000000001@example.com:443\
                    ?type=xhttp&security=tls&alpn=h3&sni=front.test#test";
        match Link::parse(link).unwrap().settings {
            ServerSettings::Stream(server) => *server,
            _ => panic!("not a stream server"),
        }
    }

    #[test]
    fn every_known_browser_is_chrome_and_others_are_refused() {
        for fingerprint in ["", "chrome", "firefox", "safari", "unsafe"] {
            attempts(|tls| tls.fingerprint = fingerprint.to_owned()).unwrap();
        }
        let error = attempts(|tls| tls.fingerprint = "netscape".to_owned()).unwrap_err();
        assert_eq!(error.reason, Reason::Unsupported);
        let mut plain = server();
        plain.security = Security::None;
        let error = Attempts::new(&plain, &platform()).unwrap_err();
        assert_eq!(error.reason, Reason::Unsupported);
    }

    #[test]
    fn an_address_is_verified_but_not_sent() {
        let named = attempts(|_| {}).unwrap();
        assert_eq!(named.sent_name(), Some("front.test"));
        for address in ["192.0.2.1", "2001:db8::1", "[2001:db8::1]"] {
            let numbered = attempts(|tls| tls.server_name = address.to_owned()).unwrap();
            assert_eq!(numbered.sent_name(), None);
        }
    }

    #[test]
    fn an_attempt_begins_without_a_packet() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let attempts = attempts(|_| {}).unwrap();
        assert!(
            attempts
                .attempt(Ipv4Addr::LOCALHOST.into(), deadline)
                .is_ok()
        );
    }
}
