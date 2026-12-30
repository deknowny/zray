//! The client side: a proxy server's typed settings turned into an [`Outbound`].
//!
//! ```text
//! link text -> crate::link -> ServerSettings -> outbound() -> Arc<dyn Outbound>
//!
//! protocol  (VLESS, Trojan, VMess, SS, AnyTLS)    client::protocol::*    sans-IO
//! transport (raw, ws, grpc, httpupgrade, xhttp)   client::transport::*   sans-IO
//! security  (none, TLS, REALITY)                  client::security       tokio, for now
//! cutting   (only if the link asks for it)        client::fragment       sans-IO
//! socket    (TCP through the host's Dialer)       zray_outbound::Dialer
//! ```
//!
//! Protocols and transports are machines without IO (`zray_machine`); [`driver`] runs them on
//! tokio and [`stream`] puts the layers of one server together. Hysteria 1 and 2 and TUIC
//! bring their own QUIC stack and skip the layers.

pub mod ceiling;
mod checked;
pub mod driver;
pub mod fragment;
mod harmless;
pub mod head;
pub(crate) mod parting;
mod pins;
pub mod probe;
pub mod protocol;
pub mod security;
pub mod settings;
pub mod socket;
pub mod socks_dialer;
pub mod stream;
pub mod transport;
mod unread;

use std::sync::{Arc, Mutex};

use zray_browser_tls::verify::{ServerCertVerifier, WebPkiVerifier};
use zray_opener::NetworkNotes;
use zray_outbound::{DialError, Dialer, Outbound, Reason, Stage};

pub use ceiling::Ceiling;
pub use security::{Alpn, Connection, Connector, Limits, Second, SecureStream};
pub use settings::{
    Protocol, RealitySettings, Security, ServerSettings, StreamServer, TlsSettings, Transport,
};
pub use unread::Unread;

/// Handshakes one opening may take when nobody decides otherwise: the browser's hello, a second
/// one in place of a lost or refused first, and one to spare.
pub const HANDSHAKES: u32 = 3;

/// What the host provides.
#[derive(Clone, Debug)]
pub struct Platform {
    pub dialer: Arc<dyn Dialer>,
    /// The ordinary certificate check: the system's on a phone, the bundled roots elsewhere.
    pub certificates: Arc<dyn ServerCertVerifier>,
    pub limits: Limits,
    /// What all servers showed about the present network. The host puts other notes in when the
    /// device moves to another network: only it can tell one from another.
    pub network: Arc<Mutex<NetworkNotes>>,
    /// Do not check the certificate of servers whose link turns the check off (`insecure=1`,
    /// [`ServerSettings::is_unverified`]). Turn it on only if the person using them agreed.
    /// Without it such a server is checked like any other, and a bad certificate is
    /// [`Reason::Unverified`].
    pub allow_unverified: bool,
    /// One limit for what all uploads keep in memory, also over several servers. `None`: each has
    /// only its own. Uploads over HTTP/3, Hysteria and TUIC count in part or not at all, UDP does not.
    pub ceiling: Option<Ceiling>,
    /// One limit for the answers over HTTP/2 that wait for the application. Beyond it those end with
    /// [`Reason::Unread`] that it does not read, and with twice as much new streams wait, which may end with
    /// [`Reason::NoRoom`]. All of a process share 64 MiB unless this says otherwise.
    pub unread: Unread,
}

impl Platform {
    /// The bundled roots and the usual limits.
    #[must_use]
    pub fn new(dialer: Arc<dyn Dialer>) -> Self {
        Self {
            dialer,
            certificates: Arc::new(WebPkiVerifier::mozilla()),
            limits: Limits::default(),
            network: Arc::default(),
            allow_unverified: false,
            ceiling: None,
            unread: Unread::default(),
        }
    }
}

/// Builds the outbound for a server. Nothing is connected yet.
pub fn outbound(
    settings: &ServerSettings,
    platform: &Platform,
) -> Result<Arc<dyn Outbound>, DialError> {
    if settings.is_unverified() && !platform.allow_unverified {
        let checked = settings.with_certificate_check();
        return Ok(Arc::new(checked::Checked(outbound(&checked, platform)?)));
    }
    match settings {
        ServerSettings::Stream(server) => {
            Ok(Arc::new(stream::StreamOutbound::new(server, platform)?))
        }
        ServerSettings::Hysteria1(settings) => Ok(Arc::new(zray_hysteria1_tokio::Hysteria1::new(
            settings.clone(),
            platform.dialer.clone(),
            platform.certificates.clone(),
            platform.allow_unverified,
        )?)),
        ServerSettings::Hysteria2(settings) => Ok(Arc::new(zray_hysteria2_tokio::Hysteria2::new(
            settings.clone(),
            platform.dialer.clone(),
            platform.certificates.clone(),
            platform.allow_unverified,
        )?)),
        ServerSettings::Tuic(settings) => Ok(Arc::new(zray_tuic_tokio::Tuic::new(
            settings.clone(),
            platform.dialer.clone(),
            platform.certificates.clone(),
            platform.allow_unverified,
        )?)),
    }
}

/// The error for something the settings ask for and this build does not have.
pub(crate) fn unsupported(what: &str) -> DialError {
    DialError::new(Stage::Proxy, Reason::Unsupported, what)
}
