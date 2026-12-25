//! What a share link (or a config entry) says about a server, typed.
//!
//! `Debug` never prints credentials: settings end up in logs and reports.

use std::fmt;

use uuid::Uuid;
use zray_outbound::{Hysteria1Settings, Hysteria2Settings, Target, TuicSettings};

use crate::reality::{PublicKeyBytes, ShortId, SignatureKey};

/// A proxy server.
#[derive(Clone, Debug, PartialEq)]
pub enum ServerSettings {
    /// A protocol over a byte stream transport.
    Stream(Box<StreamServer>),
    Hysteria1(Hysteria1Settings),
    Hysteria2(Hysteria2Settings),
    Tuic(TuicSettings),
}

impl ServerSettings {
    /// The link turns the certificate check off and pins nothing instead: anybody on the way
    /// can pretend to be the server. Without the host's permission
    /// ([`super::Platform::allow_unverified`]) the certificate is checked all the same.
    #[must_use]
    pub fn is_unverified(&self) -> bool {
        match self {
            Self::Stream(server) => match &server.security {
                Security::Tls(tls) => {
                    tls.insecure && tls.pinned_sha256.is_empty() && tls.verify_names.is_empty()
                }
                Security::None | Security::Reality(_) => false,
            },
            Self::Hysteria1(settings) => settings.tls.is_unverified(),
            Self::Hysteria2(settings) => settings.tls.is_unverified(),
            Self::Tuic(settings) => settings.tls.is_unverified(),
        }
    }

    /// The same server with the ordinary certificate check.
    pub(crate) fn with_certificate_check(&self) -> Self {
        let mut settings = self.clone();
        match &mut settings {
            Self::Stream(server) => {
                if let Security::Tls(tls) = &mut server.security {
                    tls.insecure = false;
                }
            }
            Self::Hysteria1(settings) => settings.tls.insecure = false,
            Self::Hysteria2(settings) => settings.tls.insecure = false,
            Self::Tuic(settings) => settings.tls.insecure = false,
        }
        settings
    }
}

/// Protocol, transport and security of a stream server, chosen independently.
#[derive(Clone, Debug, PartialEq)]
pub struct StreamServer {
    pub server: Target,
    pub protocol: Protocol,
    pub transport: Transport,
    pub security: Security,
    /// How the first bytes to the server are cut, from the inside out; usually not at all.
    pub fragments: Vec<Fragment>,
}

/// Cuts the first writes of a connection to the server into pieces with pauses in between.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fragment {
    pub packets: Packets,
    /// Bytes of the first piece, the second and so on; the last entry is for all further ones,
    /// and it is never 0. Before it 0 is an empty piece.
    pub lengths: Vec<Span>,
    /// Milliseconds after each piece, in the same way. No entries: no pauses.
    pub delays: Vec<Span>,
    /// At most this many pieces, the last with all that is left; 0: any number.
    pub max_split: Span,
}

/// What a [`Fragment`] cuts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Packets {
    /// The first ClientHello, into TLS records. In one write, or each in its own even if the
    /// pauses turn out to be 0.
    Hello { in_one_write: bool },
    /// These writes, counted from 1.
    Writes { first: u32, last: u32 },
}

/// A random value for every use, both ends included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub low: u32,
    pub high: u32,
}

/// The proxy protocol and its credentials.
#[derive(Clone, Debug, PartialEq)]
pub enum Protocol {
    Vless(VlessSettings),
    Trojan(TrojanSettings),
    Vmess(VmessSettings),
    Shadowsocks(ShadowsocksSettings),
    AnyTls(AnyTlsSettings),
}

/// VLESS.
#[derive(Clone, PartialEq, Eq)]
pub struct VlessSettings {
    pub user: Uuid,
    /// `xtls-rprx-vision`; `None`: no flow.
    pub vision: Option<Vision>,
    /// The `encryption` string when it is not `none` (`mlkem768x25519plus...`), as written.
    pub encryption: Option<String>,
}

/// The Vision flow's variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vision {
    /// `-udp443`: do not refuse UDP to port 443 (plain Vision does, so that browsers fall back
    /// from QUIC to TCP).
    pub allow_udp443: bool,
}

impl fmt::Debug for VlessSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessSettings")
            .field("vision", &self.vision)
            .field("encryption", &self.encryption.is_some())
            .finish_non_exhaustive()
    }
}

/// Trojan.
#[derive(Clone, PartialEq, Eq)]
pub struct TrojanSettings {
    pub password: String,
}

impl fmt::Debug for TrojanSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrojanSettings")
            .finish_non_exhaustive()
    }
}

/// AnyTLS.
#[derive(Clone, PartialEq, Eq)]
pub struct AnyTlsSettings {
    pub password: String,
}

impl fmt::Debug for AnyTlsSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnyTlsSettings")
            .finish_non_exhaustive()
    }
}

/// VMess with an AEAD header (`alterId` 0).
#[derive(Clone, PartialEq, Eq)]
pub struct VmessSettings {
    pub user: Uuid,
    pub cipher: VmessCipher,
}

/// VMess body encryption.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VmessCipher {
    /// AES-128-GCM where the CPU has AES, ChaCha20-Poly1305 elsewhere.
    #[default]
    Auto,
    Aes128Gcm,
    Chacha20Poly1305,
    None,
    /// No body encryption and no chunks for TCP over TLS (`zero`).
    Zero,
}

impl fmt::Debug for VmessSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VmessSettings")
            .field("cipher", &self.cipher)
            .finish_non_exhaustive()
    }
}

/// Shadowsocks.
#[derive(Clone, PartialEq, Eq)]
pub struct ShadowsocksSettings {
    pub method: ShadowsocksMethod,
    /// The password, or for the 2022 methods the base64 keys joined by `:`.
    pub password: String,
}

/// Shadowsocks methods.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShadowsocksMethod {
    None,
    Aes128Gcm,
    Aes256Gcm,
    Chacha20IetfPoly1305,
    Xchacha20IetfPoly1305,
    Blake3Aes128Gcm2022,
    Blake3Aes256Gcm2022,
    Blake3Chacha20Poly1305_2022,
}

impl fmt::Debug for ShadowsocksSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShadowsocksSettings")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// How the protocol's bytes travel inside the secured connection.
#[derive(Clone, Debug, PartialEq)]
pub enum Transport {
    /// Nothing in between (`tcp`, `raw`).
    Raw,
    /// `headerType=http`: one HTTP/1.1 request and response in front of the raw bytes.
    RawHttp {
        hosts: Vec<String>,
        paths: Vec<String>,
    },
    WebSocket(WebSocketSettings),
    HttpUpgrade {
        host: String,
        path: String,
    },
    Grpc(GrpcSettings),
    Xhttp(XhttpSettings),
    /// HTTP/2 without gRPC framing (`http`, `h2`).
    Http2 {
        hosts: Vec<String>,
        path: String,
    },
}

/// WebSocket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSocketSettings {
    pub host: String,
    /// Path and query without the `ed` parameter.
    pub path: String,
    /// `ed`: up to this many first bytes travel in the handshake's `Sec-WebSocket-Protocol`.
    pub early_data: usize,
}

/// gRPC (the `gun` tunnel).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrpcSettings {
    /// As written: a name, or `/custom/path/Tun|TunMulti`.
    pub service_name: String,
    /// `:authority`; empty: the TLS server name, else the server's address.
    pub authority: String,
    pub multi: bool,
}

/// XHTTP (SplitHTTP).
#[derive(Clone, Debug, PartialEq)]
pub struct XhttpSettings {
    pub host: String,
    pub path: String,
    pub mode: XhttpMode,
    /// The `extra` JSON object as written; the transport types and checks it.
    pub extra: Option<serde_json::Map<String, serde_json::Value>>,
}

/// XHTTP's upload mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum XhttpMode {
    #[default]
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

/// What protects the connection.
#[derive(Clone, Debug, PartialEq)]
pub enum Security {
    None,
    Tls(TlsSettings),
    Reality(RealitySettings),
}

impl Security {
    /// The name in the ClientHello, if there is one.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Tls(tls) => Some(&tls.server_name),
            Self::Reality(reality) => Some(&reality.server_name),
        }
    }
}

/// TLS with a browser's hello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsSettings {
    /// The name to send and to verify; an IP address is verified but not sent.
    pub server_name: String,
    /// The link's ALPN; empty: the transport's or the browser's own.
    pub alpn: Vec<String>,
    /// The link's `fp`; empty: the default browser.
    pub fingerprint: String,
    /// Offer X25519MLKEM768, as browsers do. Links do not say it: a shorter hello without it is
    /// for servers and networks that did not take the full one.
    pub post_quantum: bool,
    /// The link asks to accept any certificate. The host has to allow it too, unless `pcs` or
    /// `vcn` is set: then they decide ([`ServerSettings::is_unverified`]).
    pub insecure: bool,
    /// `pcs`: SHA-256 of accepted certificates (the leaf, or a CA in the chain).
    pub pinned_sha256: Vec<[u8; 32]>,
    /// `vcn`: names to verify instead of `server_name`.
    pub verify_names: Vec<String>,
}

/// REALITY.
#[derive(Clone, PartialEq, Eq)]
pub struct RealitySettings {
    pub server_name: String,
    pub public_key: PublicKeyBytes,
    pub short_id: ShortId,
    /// The link's `fp`; empty: the default browser.
    pub fingerprint: String,
    /// Offer X25519MLKEM768, as browsers do. Links do not say it: a shorter hello without it is
    /// for servers and networks that did not take the full one.
    pub post_quantum: bool,
    /// `pqv`: the ML-DSA-65 key that must have signed the certificate too.
    pub mldsa65_verify: Option<SignatureKey>,
}

impl fmt::Debug for RealitySettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealitySettings")
            .field("server_name", &self.server_name)
            .field("fingerprint", &self.fingerprint)
            .field("post_quantum", &self.post_quantum)
            .field("mldsa65_verify", &self.mldsa65_verify.is_some())
            .finish_non_exhaustive()
    }
}
