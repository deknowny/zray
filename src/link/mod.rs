//! Share links (`vless://`, `vmess://`, `trojan://`, `ss://`, `anytls://`, `hysteria://`,
//! `hysteria2://`, `tuic://`) and subscriptions.
//!
//! A link either becomes complete typed settings or a [`LinkError`] naming the parameter that is
//! in the way: a parameter we do not know may change how the server must be spoken to, so it is
//! never dropped silently. Decoration (advertising, comments, tracking) is recognised and
//! listed in [`Link::ignored`].

mod fragments;
mod parameters;
mod stream;
mod subscription;
mod uri;

#[cfg(test)]
mod tests;

use std::time::Duration;

use uuid::Uuid;
use zray_outbound::{
    CongestionControl, Hysteria1Settings, Hysteria2Settings, PortRange, QuicTls, Target,
    TuicSettings, TuicUdpMode,
};

use crate::client::ServerSettings;
use parameters::Parameters;
use uri::Uri;

pub use subscription::{Subscription, parse_subscription};

/// A parsed link.
#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    /// The part after `#`, or VMess's `ps`.
    pub name: String,
    pub settings: ServerSettings,
    /// Parameters that do not affect the connection and were left out. A name that is none may be
    /// the end of a password with a bare `&`: it says only `(hidden)`.
    pub ignored: Vec<String>,
    /// The certificate is not checked ([`ServerSettings::is_unverified`]).
    pub unverified: bool,
}

/// Why a link cannot be used.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    #[error("not a share link")]
    NotALink,
    #[error("unsupported link type {0:?}")]
    UnknownScheme(String),
    #[error("malformed {0}")]
    Malformed(&'static str),
    #[error("missing parameter {0:?}")]
    Missing(&'static str),
    #[error("unknown parameter {0:?}")]
    UnknownParameter(String),
    #[error("bad value of parameter {name:?}: {value:?}")]
    BadValue { name: String, value: String },
    #[error("parameter {name:?} asks for something not supported: {value:?}")]
    Unsupported { name: String, value: String },
}

impl LinkError {
    fn bad(name: &str, value: &str) -> Self {
        Self::BadValue {
            name: name.to_owned(),
            value: shown(name, value),
        }
    }

    fn unsupported(name: &str, value: &str) -> Self {
        Self::Unsupported {
            name: name.to_owned(),
            value: shown(name, value),
        }
    }

    /// The stable machine-readable name of the error's kind.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::NotALink => "not_a_link",
            Self::UnknownScheme(_) => "unknown_scheme",
            Self::Malformed(_) => "malformed",
            Self::Missing(_) => "missing_parameter",
            Self::UnknownParameter(_) => "unknown_parameter",
            Self::BadValue { .. } => "bad_value",
            Self::Unsupported { .. } => "unsupported_parameter",
        }
    }
}

/// Enough of a foreign value to recognise it.
fn shorten(value: &str) -> String {
    value.chars().take(60).collect()
}

/// Parameters whose values are never secret.
const PUBLIC: [&str; 16] = [
    "alpn",
    "congestion_control",
    "eh",
    "flow",
    "fp",
    "headerType",
    "method",
    "mode",
    "packetEncoding",
    "protocol",
    "quicSecurity",
    "security",
    "spx",
    "type",
    "udp_relay_mode",
    "version",
];

/// The value of a parameter for an error, which ends up in logs: the rest may be a password, or
/// have one inside.
fn shown(name: &str, value: &str) -> String {
    if PUBLIC.contains(&name) {
        shorten(value)
    } else if name == "plugin" {
        // Its options come after the name.
        shorten(value.split(';').next().unwrap_or_default())
    } else {
        HIDDEN.to_owned()
    }
}

const HIDDEN: &str = "(hidden)";

/// The name of an unknown parameter for an error. A password with a bare `&` ends in what looks
/// like one: whatever is no usual name is not repeated. A password that looks like a name is.
pub(crate) fn shown_name(name: &str) -> String {
    let is_usual = |byte: u8| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte);
    if name.len() <= 32 && name.bytes().all(is_usual) {
        name.to_owned()
    } else {
        HIDDEN.to_owned()
    }
}

/// Whether it may be the scheme of a link. Other text before `://` may be anything, a password too.
fn is_scheme(text: &str) -> bool {
    let is_usual = |byte: u8| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte);
    text.len() <= 16
        && text.starts_with(|first: char| first.is_ascii_alphabetic())
        && text.bytes().all(is_usual)
}

/// Longer links are not links.
const MAX_LINK: usize = 64 * 1024;

impl Link {
    fn new(name: String, settings: ServerSettings, ignored: Vec<String>) -> Self {
        Self {
            unverified: settings.is_unverified(),
            name,
            settings,
            ignored,
        }
    }

    /// Parses one link.
    pub fn parse(text: &str) -> Result<Self, LinkError> {
        let text = text.trim();
        if text.len() > MAX_LINK {
            return Err(LinkError::Malformed("link: too long"));
        }
        let (scheme, rest) = text.split_once("://").ok_or(LinkError::NotALink)?;
        match scheme.to_ascii_lowercase().as_str() {
            "vless" => stream::vless(&Uri::parse(rest)?),
            "trojan" => stream::trojan(&Uri::parse(rest)?),
            "vmess" => stream::vmess(rest),
            "ss" => stream::shadowsocks(rest),
            "anytls" => stream::anytls(&Uri::parse(rest)?),
            "hysteria" => hysteria1(&Uri::parse(rest)?),
            "hysteria2" | "hy2" => hysteria2(&Uri::parse(rest)?),
            "tuic" => tuic(&Uri::parse(rest)?),
            other if is_scheme(other) => Err(LinkError::UnknownScheme(other.to_owned())),
            _ => Err(LinkError::NotALink),
        }
    }
}

/// The TLS parameters QUIC protocols share.
fn quic_tls(parameters: &mut Parameters) -> Result<QuicTls, LinkError> {
    // Here a fingerprint is the certificate's, not a browser.
    let names = ["pinSHA256", "pcs", "fingerprint", "tls_fingerprint"];
    let pin_sha256 = match stream::same(parameters, &names)? {
        Some(pin) => Some(stream::sha256_pin("pinSHA256", &pin)?),
        None => None,
    };
    Ok(QuicTls {
        server_name: stream::same(parameters, &["sni", "peer", "servername"])?,
        disable_sni: parameters.flag("disable_sni")?,
        alpn: parameters.list("alpn"),
        insecure: parameters.flag("insecure")? | parameters.flag("allowInsecure")?,
        pin_sha256,
    })
}

/// The ports of both Hysterias: one, or many to hop between.
fn hopping_ports(uri: &Uri, parameters: &mut Parameters) -> Result<Vec<PortRange>, LinkError> {
    if let Some(ports) = parameters.take("mport") {
        return port_ranges("mport", &ports);
    }
    match &uri.port {
        Some(ports) => port_ranges("port", ports),
        None => Ok(vec![PortRange {
            first: 443,
            last: 443,
        }]),
    }
}

fn hysteria1(uri: &Uri) -> Result<Link, LinkError> {
    let mut parameters = Parameters::from_query(&uri.query)?;
    let ports = hopping_ports(uri, &mut parameters)?;
    // The format has `auth`; many links have it where Hysteria 2 does, or call it a password.
    let user = Some(uri.user.clone()).filter(|user| !user.is_empty());
    let mut auth = user;
    for name in ["auth", "auth_str", "password"] {
        if let Some(other) = parameters.take(name) {
            if auth.as_ref().is_some_and(|auth| *auth != other) {
                return Err(LinkError::Malformed("auth: two different ones"));
            }
            auth = Some(other);
        }
    }
    always_tls(&mut parameters)?;
    // The others look like WeChat's video calls or like TCP.
    if let Some(protocol) = parameters.take("protocol")
        && protocol != "udp"
    {
        return Err(LinkError::unsupported("protocol", &protocol));
    }
    let password = parameters.take("obfsParam");
    let xplus = match parameters.take("obfs").as_deref() {
        None | Some("none") => None,
        Some("xplus") => Some(password.ok_or(LinkError::Missing("obfsParam"))?),
        Some(other) => return Err(LinkError::unsupported("obfs", other)),
    };
    let settings = Hysteria1Settings {
        host: uri.host.clone(),
        ports,
        hop_interval: parameters
            .number::<u64>("hopInterval")?
            .map(Duration::from_secs),
        auth: auth.unwrap_or_default(),
        tls: quic_tls(&mut parameters)?,
        xplus,
        upload_bps: megabits(&mut parameters, "upmbps")?.ok_or(LinkError::Missing("upmbps"))?,
        download_bps: megabits(&mut parameters, "downmbps")?
            .ok_or(LinkError::Missing("downmbps"))?,
    };
    Ok(Link::new(
        uri.name.clone(),
        ServerSettings::Hysteria1(settings),
        parameters.finish()?,
    ))
}

fn hysteria2(uri: &Uri) -> Result<Link, LinkError> {
    let mut parameters = Parameters::from_query(&uri.query)?;
    let ports = hopping_ports(uri, &mut parameters)?;
    let salamander = match parameters.take("obfs").as_deref() {
        None | Some("none") => {
            parameters.take("obfs-password");
            None
        }
        Some("salamander") => Some(
            parameters
                .take("obfs-password")
                .ok_or(LinkError::Missing("obfs-password"))?,
        ),
        Some(other) => return Err(LinkError::unsupported("obfs", other)),
    };
    always_tls(&mut parameters)?;
    // The hello inside QUIC is the QUIC stack's own.
    parameters.ignore("fp");
    stream::no_masks(&mut parameters)?;
    let settings = Hysteria2Settings {
        host: uri.host.clone(),
        ports,
        hop_interval: parameters
            .number::<u64>("hopInterval")?
            .map(Duration::from_secs),
        auth: uri.user.clone(),
        tls: quic_tls(&mut parameters)?,
        salamander,
        upload_bps: megabits(&mut parameters, "upmbps")?,
        download_bps: megabits(&mut parameters, "downmbps")?,
    };
    Ok(Link::new(
        uri.name.clone(),
        ServerSettings::Hysteria2(settings),
        parameters.finish()?,
    ))
}

/// What links say of a protocol that has no other security, and UDP that always goes through.
fn always_tls(parameters: &mut Parameters) -> Result<(), LinkError> {
    if let Some(security) = parameters.take("security")
        && security != "tls"
    {
        return Err(LinkError::bad("security", &security));
    }
    parameters.ignore("udp");
    Ok(())
}

fn megabits(parameters: &mut Parameters, name: &'static str) -> Result<Option<u64>, LinkError> {
    let Some(text) = parameters.take(name) else {
        return Ok(None);
    };
    let lower = text.to_ascii_lowercase();
    let number = lower.strip_suffix("mbps").unwrap_or(&lower).trim_end();
    let value: u32 = number.parse().map_err(|_| LinkError::bad(name, &text))?;
    Ok((value > 0).then(|| u64::from(value) * 1_000_000))
}

fn port_ranges(name: &str, text: &str) -> Result<Vec<PortRange>, LinkError> {
    let port = |text: &str| text.trim().parse::<u16>().ok().filter(|&port| port > 0);
    text.split(',')
        .map(|part| {
            let (first, last) = part.split_once('-').unwrap_or((part, part));
            match (port(first), port(last)) {
                (Some(first), Some(last)) if first <= last => Ok(PortRange { first, last }),
                _ => Err(LinkError::bad(name, text)),
            }
        })
        .collect()
}

fn tuic(uri: &Uri) -> Result<Link, LinkError> {
    let mut parameters = Parameters::from_query(&uri.query)?;
    let (uuid, password) = uri
        .user
        .split_once(':')
        .ok_or(LinkError::Malformed("user: expected uuid:password"))?;
    always_tls(&mut parameters)?;
    if let Some(version) = parameters.take("version")
        && version != "5"
    {
        return Err(LinkError::unsupported("version", &version));
    }
    let names = ["congestion_control", "congestion_controller"];
    let congestion_control = match stream::same(&mut parameters, &names)?.as_deref() {
        None | Some("cubic") => CongestionControl::Cubic,
        Some("new_reno") => CongestionControl::NewReno,
        Some("bbr") => CongestionControl::Bbr,
        Some(other) => return Err(LinkError::bad("congestion_control", other)),
    };
    let udp_mode = match parameters.take("udp_relay_mode").as_deref() {
        None | Some("native") => TuicUdpMode::Native,
        Some("quic") => TuicUdpMode::Quic,
        Some(other) => return Err(LinkError::bad("udp_relay_mode", other)),
    };
    // 0-RTT is an optimisation we do not use (replayable).
    parameters.ignore("reduce_rtt");
    let settings = TuicSettings {
        server: Target::new(uri.host.clone(), uri.required_port()?),
        uuid: *Uuid::parse_str(uuid)
            .map_err(|_| LinkError::Malformed("user: uuid"))?
            .as_bytes(),
        password: password.to_owned(),
        tls: quic_tls(&mut parameters)?,
        congestion_control,
        udp_mode,
    };
    Ok(Link::new(
        uri.name.clone(),
        ServerSettings::Tuic(settings),
        parameters.finish()?,
    ))
}
