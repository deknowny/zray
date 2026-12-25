//! Settings of the QUIC protocols as their links carry them. The link parser (`zray::link`)
//! fills them, `zray-quic` runs them.

use std::fmt;
use std::time::Duration;

use crate::{Host, Target};

/// An inclusive range of server ports (`443` is `443..=443`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

/// TLS inside QUIC.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuicTls {
    /// Name to verify and to send; `None`: the server's host.
    pub server_name: Option<String>,
    /// Do not send the name (TUIC's `disable_sni`).
    pub disable_sni: bool,
    /// ALPN from the link; empty: the protocol's default.
    pub alpn: Vec<String>,
    /// The link asks to accept any certificate. The host has to allow it too, unless a pin is
    /// set: then the pin decides ([`Self::is_unverified`]).
    pub insecure: bool,
    /// SHA-256 of the leaf certificate; when set, it must match.
    pub pin_sha256: Option<[u8; 32]>,
}

impl QuicTls {
    /// Nothing proves who the server is.
    #[must_use]
    pub const fn is_unverified(&self) -> bool {
        self.insecure && self.pin_sha256.is_none()
    }
}

/// Hysteria 1 (`hysteria://`).
#[derive(Clone, Eq, PartialEq)]
pub struct Hysteria1Settings {
    pub host: Host,
    /// At least one; more than one port means port hopping.
    pub ports: Vec<PortRange>,
    pub hop_interval: Option<Duration>,
    pub auth: String,
    pub tls: QuicTls,
    /// XPlus password.
    pub xplus: Option<String>,
    /// Bandwidth from the link in bits per second. The protocol has no other way.
    pub upload_bps: u64,
    pub download_bps: u64,
}

impl fmt::Debug for Hysteria1Settings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hysteria1Settings")
            .field("host", &self.host)
            .field("ports", &self.ports)
            .field("tls", &self.tls)
            .field("xplus", &self.xplus.is_some())
            .finish_non_exhaustive()
    }
}

/// Hysteria2 (`hysteria2://`, `hy2://`).
#[derive(Clone, Eq, PartialEq)]
pub struct Hysteria2Settings {
    pub host: Host,
    /// At least one; more than one port means port hopping.
    pub ports: Vec<PortRange>,
    pub hop_interval: Option<Duration>,
    /// The whole user info part (`user:password` for userpass servers).
    pub auth: String,
    pub tls: QuicTls,
    /// Salamander password.
    pub salamander: Option<String>,
    /// Bandwidth from the link in bits per second (Brutal); `None`: BBR.
    pub upload_bps: Option<u64>,
    pub download_bps: Option<u64>,
}

impl fmt::Debug for Hysteria2Settings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hysteria2Settings")
            .field("host", &self.host)
            .field("ports", &self.ports)
            .field("tls", &self.tls)
            .field("salamander", &self.salamander.is_some())
            .finish_non_exhaustive()
    }
}

/// TUIC's congestion control.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CongestionControl {
    #[default]
    Cubic,
    NewReno,
    Bbr,
}

/// How TUIC carries UDP.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TuicUdpMode {
    /// QUIC datagrams.
    #[default]
    Native,
    /// One unidirectional stream per packet.
    Quic,
}

/// TUIC v5 (`tuic://`).
#[derive(Clone, Eq, PartialEq)]
pub struct TuicSettings {
    pub server: Target,
    pub uuid: [u8; 16],
    pub password: String,
    pub tls: QuicTls,
    pub congestion_control: CongestionControl,
    pub udp_mode: TuicUdpMode,
}

impl fmt::Debug for TuicSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TuicSettings")
            .field("server", &self.server)
            .field("tls", &self.tls)
            .field("congestion_control", &self.congestion_control)
            .field("udp_mode", &self.udp_mode)
            .finish_non_exhaustive()
    }
}
