//! Client fingerprints, each checked against fixtures in `tests/fixtures`.
//!
//! - [`Profile::Chrome`]: Chrome 159 (159.0.8154.113, macOS), captured with a local listener:
//!   143 first hellos, second hellos after a HelloRetryRequest (with and without a cookie) and
//!   resumptions, in a window and headless, with a new and a used browser profile.
//!   Chrome 159 on Windows and Linux sends the same hello.
//! - [`Profile::Edge`]: Edge 159 (159.0.4402.55, Windows), captured the same way: Chrome's hello
//!   without the trust anchor IDs.
//! - [`Profile::Firefox`]: Firefox 162 (Windows and Linux, the same hello), captured the same way:
//!   no GREASE, one fixed order, three key shares, ECH GREASE of a computed length.
//! - [`Profile::AndroidWebView`]: Android System WebView 153, described from observed hellos; the
//!   fixtures are synthetic. The template is the one captured from Edge 159, permuted per
//!   connection; on resumption the same plus a PSK. Chromium's build of WebView 160 was captured in
//!   an emulator and sends the same but for ECH GREASE, which
//!   Google's builds 149 and 153 were seen to send. JA4 t13d1516h2_8daaf6152771_806a8c22fdea.
//! - [`Profile::TelegramAndroid`]: the FakeTLS hello of Telegram for Android (512 bytes, fixed
//!   order, ALPS 0x4469). For MTProxy only.
//! - [`Profile::Safari`]: Safari 27.3 on macOS 27.3, captured with a local
//!   listener (first hellos and both kinds of retry; its resumption is not captured yet). Apple has
//!   one system TLS stack, so this is also the iOS profile.
//!
//! Every profile has a short variant (`post_quantum: false` in [`crate::hello::HelloOptions`] and
//! [`crate::ClientConfig`]): the same hello without the X25519MLKEM768 group and share, for
//! networks that lose hellos longer than one segment. No current browser sends it, so it is
//! derived from the full hello, not captured; the caller chooses it.
//!
//! A template lists the cipher suites and extensions in the browser's order with GREASE
//! placeholders; [`crate::hello`] fills in names, keys and GREASE values per connection.

use crate::{Error, rng};

/// Placeholder for a GREASE value (RFC 8701); each connection draws its own `0x?a?a`.
pub const GREASE: u16 = 0x0a0a;

/// Named groups.
pub mod group {
    pub const SECP256R1: u16 = 0x0017;
    pub const SECP384R1: u16 = 0x0018;
    pub const SECP521R1: u16 = 0x0019;
    pub const X25519: u16 = 0x001d;
    /// X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem): ML-KEM-768 first, then X25519.
    pub const X25519_MLKEM768: u16 = 0x11ec;
}

/// TLS 1.3 cipher suites.
pub mod suite {
    pub const AES_128_GCM_SHA256: u16 = 0x1301;
    pub const AES_256_GCM_SHA384: u16 = 0x1302;
    pub const CHACHA20_POLY1305_SHA256: u16 = 0x1303;
}

/// Signature schemes (RFC 8446 §4.2.3).
pub mod scheme {
    pub const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
    pub const ECDSA_SECP384R1_SHA384: u16 = 0x0503;
    pub const ECDSA_SECP521R1_SHA512: u16 = 0x0603;
    pub const RSA_PSS_RSAE_SHA256: u16 = 0x0804;
    pub const RSA_PSS_RSAE_SHA384: u16 = 0x0805;
    pub const RSA_PSS_RSAE_SHA512: u16 = 0x0806;
    pub const RSA_PKCS1_SHA256: u16 = 0x0401;
    pub const RSA_PKCS1_SHA384: u16 = 0x0501;
    pub const RSA_PKCS1_SHA512: u16 = 0x0601;
    pub const RSA_PKCS1_SHA1: u16 = 0x0201;
    pub const ECDSA_SHA1: u16 = 0x0203;
    pub const ED25519: u16 = 0x0807;
    pub const MLDSA44: u16 = 0x0904;
    pub const MLDSA65: u16 = 0x0905;
    pub const MLDSA87: u16 = 0x0906;
}

/// Extension type codes.
pub mod ext {
    pub const SERVER_NAME: u16 = 0x0000;
    pub const STATUS_REQUEST: u16 = 0x0005;
    pub const SUPPORTED_GROUPS: u16 = 0x000a;
    pub const EC_POINT_FORMATS: u16 = 0x000b;
    pub const SIGNATURE_ALGORITHMS: u16 = 0x000d;
    pub const ALPN: u16 = 0x0010;
    pub const SCT: u16 = 0x0012;
    pub const PADDING: u16 = 0x0015;
    pub const EXTENDED_MASTER_SECRET: u16 = 0x0017;
    pub const COMPRESS_CERTIFICATE: u16 = 0x001b;
    pub const SESSION_TICKET: u16 = 0x0023;
    pub const RECORD_SIZE_LIMIT: u16 = 0x001c;
    pub const DELEGATED_CREDENTIALS: u16 = 0x0022;
    pub const PRE_SHARED_KEY: u16 = 0x0029;
    pub const EARLY_DATA: u16 = 0x002a;
    pub const SUPPORTED_VERSIONS: u16 = 0x002b;
    pub const COOKIE: u16 = 0x002c;
    pub const PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
    pub const KEY_SHARE: u16 = 0x0033;
    /// ALPS (application_settings), Chrome's current codepoint.
    pub const APPLICATION_SETTINGS: u16 = 0x44cd;
    /// ALPS, the codepoint of Chromium before 133 (Android WebView in the field).
    pub const APPLICATION_SETTINGS_OLD: u16 = 0x4469;
    pub const ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
    pub const RENEGOTIATION_INFO: u16 = 0xff01;
}

/// Certificate compression algorithms (RFC 8879).
pub mod compression {
    pub const ZLIB: u16 = 0x0001;
    pub const BROTLI: u16 = 0x0002;
    pub const ZSTD: u16 = 0x0003;
}

/// One extension of a template.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extension {
    /// An empty GREASE extension; `last` is the second one, with one zero byte (BoringSSL).
    Grease {
        last: bool,
    },
    ServerName,
    ExtendedMasterSecret,
    RenegotiationInfo,
    SessionTicket,
    /// The same, but left out of a hello that offers a PSK (Firefox).
    SessionTicketUnlessResuming,
    SupportedGroups(&'static [u16]),
    EcPointFormats,
    Alpn,
    /// ALPS (codepoint) for the offered ALPN protocols among `h2`.
    ApplicationSettings(u16),
    StatusRequest,
    SignatureAlgorithms(&'static [u16]),
    SignedCertificateTimestamp,
    KeyShare(&'static [u16]),
    PskKeyExchangeModes,
    SupportedVersions(&'static [u16]),
    CompressCertificate(&'static [u16]),
    /// ECH GREASE (draft-ietf-tls-esni §6.2): a fake outer ECH extension.
    EchGrease(EchStyle),
    /// The largest record the browser takes (RFC 8449).
    RecordSizeLimit(u16),
    /// The schemes accepted from a delegated credential (RFC 9345).
    DelegatedCredentials(&'static [u16]),
    /// An extension whose bytes are the same in every hello of the browser (e.g. Chrome's
    /// trust anchor IDs): type and data verbatim from the capture.
    Fixed(u16, &'static [u8]),
    /// The server's cookie: only in a hello that answers a HelloRetryRequest carrying one, at
    /// this place in the order (Chrome permutes it with the rest).
    Cookie,
    /// RFC 7685 padding, BoringSSL's rule: a hello of 256..511 bytes grows to 512.
    Padding,
}

/// How a browser fills its ECH GREASE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EchStyle {
    /// BoringSSL in Chrome: AES-128-GCM and one of four payload lengths, drawn per connection.
    Chromium,
    /// NSS in Firefox: AES-128-GCM or ChaCha20-Poly1305, a payload as long as a real inner hello
    /// would be.
    Nss,
}

/// How GREASE values are drawn per connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GreaseStyle {
    /// BoringSSL in Chrome: independent per role, may repeat across roles; the two GREASE
    /// extensions always differ.
    Chromium,
    /// Apple's stack: all roles distinct (as in every Safari capture).
    Distinct,
}

/// The places of a hello that carry a GREASE value of their own, Chrome's signature algorithms
/// among them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GreaseRole {
    Cipher = 0,
    Group = 1,
    Extension1 = 2,
    Extension2 = 3,
    Version = 4,
    SignatureAlgorithm = 5,
}

/// A browser's ClientHello.
#[derive(Clone, Copy, Debug)]
pub struct Template {
    pub name: &'static str,
    /// The browser and version the template was compared with byte for byte; `None`: described,
    /// not captured.
    pub captured_from: Option<&'static str>,
    pub cipher_suites: &'static [u16],
    pub extensions: &'static [Extension],
    /// Chrome permutes every extension but the GREASE ones (and pre_shared_key, last); its
    /// templates list them by number.
    pub permute_extensions: bool,
    pub grease: GreaseStyle,
    /// The hybrid share and the X25519 share carry one X25519 key (Firefox); otherwise each has
    /// its own (Chrome, Safari).
    pub one_x25519_key: bool,
    /// Default ALPN.
    pub alpn: &'static [&'static str],
}

/// The ALPS protocols Chrome sets up (`h2`).
pub const ALPS_PROTOCOLS: &[&str] = &["h2"];

/// Chrome 159's trust anchor IDs extension (0xca34), verbatim: the IDs in ascending order.
const CHROME_TRUST_ANCHOR_IDS: &[u8] = &[
    0x00, 0xb8, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x06, 0x05, 0x82,
    0xdf, 0x13, 0x02, 0x0d, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x12, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x13, 0x05, 0x82, 0xdf, 0x13,
    0x02, 0x14, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07, 0x08, 0x83, 0x9a, 0x64, 0x8c,
    0x9b, 0x2d, 0x01, 0x08, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09, 0x08, 0x83, 0x9a,
    0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b, 0x08,
    0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01,
    0x0d, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b,
    0x2d, 0x01, 0x13, 0x04, 0xd6, 0x79, 0x09, 0x01, 0x04, 0xd6, 0x79, 0x09, 0x04, 0x04, 0xd6, 0x79,
    0x09, 0x05, 0x04, 0xd6, 0x79, 0x09, 0x06, 0x04, 0xd6, 0x79, 0x09, 0x07, 0x04, 0xd6, 0x79, 0x09,
    0x08, 0x04, 0xd6, 0x79, 0x09, 0x0a, 0x04, 0xd6, 0x79, 0x09, 0x0b, 0x04, 0xd6, 0x79, 0x09, 0x0c,
    0x04, 0xd6, 0x79, 0x09, 0x0d, 0x04, 0xd6, 0x79, 0x09, 0x0f,
];

/// The version of [`CHROME`]. Whatever else speaks for the same browser, such as HTTP headers,
/// takes it from here.
pub const CHROME_VERSION: u32 = 159;

/// Chrome 159: GREASE, the three TLS 1.3 suites, then ECDHE/RSA legacy suites; every
/// extension but the GREASE pair permuted per connection.
pub static CHROME: Template = Template {
    name: "chrome159",
    captured_from: Some("Chrome 159.0.8154.113, macOS"),
    cipher_suites: &[
        GREASE, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
        0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ],
    extensions: &[
        Extension::Grease { last: false },
        Extension::ServerName,
        Extension::StatusRequest,
        Extension::SupportedGroups(&[
            GREASE,
            group::X25519_MLKEM768,
            group::X25519,
            group::SECP256R1,
            group::SECP384R1,
        ]),
        Extension::EcPointFormats,
        Extension::SignatureAlgorithms(&[
            GREASE,
            scheme::MLDSA44,
            scheme::MLDSA65,
            scheme::MLDSA87,
            scheme::ECDSA_SECP256R1_SHA256,
            scheme::RSA_PSS_RSAE_SHA256,
            scheme::RSA_PKCS1_SHA256,
            scheme::ECDSA_SECP384R1_SHA384,
            scheme::RSA_PSS_RSAE_SHA384,
            scheme::RSA_PKCS1_SHA384,
            scheme::RSA_PSS_RSAE_SHA512,
            scheme::RSA_PKCS1_SHA512,
        ]),
        Extension::Alpn,
        Extension::SignedCertificateTimestamp,
        Extension::ExtendedMasterSecret,
        Extension::CompressCertificate(&[compression::BROTLI]),
        Extension::SessionTicket,
        Extension::SupportedVersions(&[GREASE, 0x0304, 0x0303]),
        Extension::Cookie,
        Extension::PskKeyExchangeModes,
        Extension::KeyShare(&[GREASE, group::X25519_MLKEM768, group::X25519]),
        Extension::ApplicationSettings(ext::APPLICATION_SETTINGS),
        Extension::Fixed(0xca34, CHROME_TRUST_ANCHOR_IDS),
        Extension::EchGrease(EchStyle::Chromium),
        Extension::RenegotiationInfo,
        Extension::Grease { last: true },
    ],
    permute_extensions: true,
    grease: GreaseStyle::Chromium,
    one_x25519_key: false,
    alpn: &["h2", "http/1.1"],
};

/// Edge 159: Chrome's hello without the trust anchor IDs (0xca34) extension, extensions permuted
/// per connection. JA4 t13d1516h2_8daaf6152771_806a8c22fdea.
const EDGE_159: Template = Template {
    name: "edge159",
    captured_from: Some("Edge 159.0.4402.55, Windows"),
    cipher_suites: &[
        GREASE, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
        0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ],
    extensions: &[
        Extension::Grease { last: false },
        Extension::ServerName,
        Extension::StatusRequest,
        Extension::SupportedGroups(&[
            GREASE,
            group::X25519_MLKEM768,
            group::X25519,
            group::SECP256R1,
            group::SECP384R1,
        ]),
        Extension::EcPointFormats,
        Extension::SignatureAlgorithms(&[
            GREASE,
            scheme::MLDSA44,
            scheme::MLDSA65,
            scheme::MLDSA87,
            scheme::ECDSA_SECP256R1_SHA256,
            scheme::RSA_PSS_RSAE_SHA256,
            scheme::RSA_PKCS1_SHA256,
            scheme::ECDSA_SECP384R1_SHA384,
            scheme::RSA_PSS_RSAE_SHA384,
            scheme::RSA_PKCS1_SHA384,
            scheme::RSA_PSS_RSAE_SHA512,
            scheme::RSA_PKCS1_SHA512,
        ]),
        Extension::Alpn,
        Extension::SignedCertificateTimestamp,
        Extension::ExtendedMasterSecret,
        Extension::CompressCertificate(&[compression::BROTLI]),
        Extension::SessionTicket,
        Extension::SupportedVersions(&[GREASE, 0x0304, 0x0303]),
        Extension::Cookie,
        Extension::PskKeyExchangeModes,
        Extension::KeyShare(&[GREASE, group::X25519_MLKEM768, group::X25519]),
        Extension::ApplicationSettings(ext::APPLICATION_SETTINGS),
        Extension::EchGrease(EchStyle::Chromium),
        Extension::RenegotiationInfo,
        Extension::Grease { last: true },
    ],
    permute_extensions: true,
    grease: GreaseStyle::Chromium,
    one_x25519_key: false,
    alpn: &["h2", "http/1.1"],
};

pub static EDGE: Template = EDGE_159;

/// Android System WebView: observed to send the hello Edge sends.
pub static ANDROID_WEBVIEW: Template = Template {
    name: "android-webview",
    captured_from: None,
    ..EDGE_159
};

/// Firefox 162: NSS's fixed order without GREASE, AES-128 and ChaCha20 before AES-256, key shares
/// for X25519MLKEM768, X25519 and P-256, delegated credentials, a record size limit.
///
/// After several failed connections in a row Firefox leaves compress_certificate out of its next
/// tries; the template is the hello of a first try.
pub static FIREFOX: Template = Template {
    name: "firefox162",
    captured_from: Some("Firefox 162.0, Windows and Linux"),
    cipher_suites: &[
        0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ],
    extensions: &[
        Extension::ServerName,
        Extension::ExtendedMasterSecret,
        Extension::RenegotiationInfo,
        Extension::SupportedGroups(&[
            group::X25519_MLKEM768,
            group::X25519,
            group::SECP256R1,
            group::SECP384R1,
            group::SECP521R1,
        ]),
        Extension::EcPointFormats,
        Extension::SessionTicketUnlessResuming,
        Extension::Alpn,
        Extension::StatusRequest,
        Extension::DelegatedCredentials(&[
            scheme::ECDSA_SECP256R1_SHA256,
            scheme::ECDSA_SECP384R1_SHA384,
            scheme::ECDSA_SECP521R1_SHA512,
            scheme::ECDSA_SHA1,
        ]),
        Extension::SignedCertificateTimestamp,
        Extension::KeyShare(&[group::X25519_MLKEM768, group::X25519, group::SECP256R1]),
        Extension::SupportedVersions(&[0x0304, 0x0303]),
        Extension::SignatureAlgorithms(&[
            scheme::ECDSA_SECP256R1_SHA256,
            scheme::ECDSA_SECP384R1_SHA384,
            scheme::ECDSA_SECP521R1_SHA512,
            scheme::RSA_PSS_RSAE_SHA256,
            scheme::RSA_PSS_RSAE_SHA384,
            scheme::RSA_PSS_RSAE_SHA512,
            scheme::RSA_PKCS1_SHA256,
            scheme::RSA_PKCS1_SHA384,
            scheme::RSA_PKCS1_SHA512,
            scheme::ECDSA_SHA1,
            scheme::RSA_PKCS1_SHA1,
        ]),
        Extension::Cookie,
        Extension::PskKeyExchangeModes,
        Extension::RecordSizeLimit(0x4001),
        Extension::CompressCertificate(&[
            compression::ZLIB,
            compression::BROTLI,
            compression::ZSTD,
        ]),
        Extension::EchGrease(EchStyle::Nss),
    ],
    permute_extensions: false,
    // No GREASE in the template.
    grease: GreaseStyle::Distinct,
    one_x25519_key: true,
    alpn: &["h2", "http/1.1"],
};

/// The FakeTLS hello of Telegram for Android: no post-quantum
/// share, 512 bytes padded by BoringSSL's rule, fixed extension order, TLS 1.3-1.0 in
/// supported_versions, ALPS on the old codepoint. JA4 t13d1516h2_8daaf6152771_e5627efa2ab1.
pub static TELEGRAM_ANDROID: Template = Template {
    name: "telegram-android-faketls",
    captured_from: None,
    cipher_suites: &[
        GREASE, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
        0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
    ],
    extensions: &[
        Extension::Grease { last: false },
        Extension::ServerName,
        Extension::ExtendedMasterSecret,
        Extension::RenegotiationInfo,
        Extension::SupportedGroups(&[GREASE, group::X25519, group::SECP256R1, group::SECP384R1]),
        Extension::EcPointFormats,
        Extension::SessionTicket,
        Extension::Alpn,
        Extension::StatusRequest,
        Extension::SignatureAlgorithms(&[
            scheme::ECDSA_SECP256R1_SHA256,
            scheme::RSA_PSS_RSAE_SHA256,
            scheme::RSA_PKCS1_SHA256,
            scheme::ECDSA_SECP384R1_SHA384,
            scheme::RSA_PSS_RSAE_SHA384,
            scheme::RSA_PKCS1_SHA384,
            scheme::RSA_PSS_RSAE_SHA512,
            scheme::RSA_PKCS1_SHA512,
        ]),
        Extension::SignedCertificateTimestamp,
        Extension::KeyShare(&[GREASE, group::X25519]),
        Extension::PskKeyExchangeModes,
        Extension::SupportedVersions(&[GREASE, 0x0304, 0x0303, 0x0302, 0x0301]),
        Extension::Cookie,
        Extension::CompressCertificate(&[compression::BROTLI]),
        Extension::ApplicationSettings(ext::APPLICATION_SETTINGS_OLD),
        Extension::Grease { last: true },
        Extension::Padding,
    ],
    permute_extensions: false,
    grease: GreaseStyle::Chromium,
    one_x25519_key: false,
    alpn: &["h2", "http/1.1"],
};

/// Safari 27 / iOS 26: Apple's fixed extension order, AES-256 first, legacy CBC suites,
/// X25519MLKEM768 first, zlib certificate compression. Short hellos are not padded.
pub static SAFARI: Template = Template {
    name: "safari27",
    captured_from: Some("Safari 27.3, macOS 27.3"),
    cipher_suites: &[
        GREASE, 0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
        0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
    ],
    extensions: &[
        Extension::Grease { last: false },
        Extension::ServerName,
        Extension::ExtendedMasterSecret,
        Extension::RenegotiationInfo,
        Extension::SupportedGroups(&[
            GREASE,
            group::X25519_MLKEM768,
            group::X25519,
            group::SECP256R1,
            group::SECP384R1,
            group::SECP521R1,
        ]),
        Extension::EcPointFormats,
        Extension::Alpn,
        Extension::StatusRequest,
        Extension::SignatureAlgorithms(&[
            scheme::ECDSA_SECP256R1_SHA256,
            scheme::RSA_PSS_RSAE_SHA256,
            scheme::RSA_PKCS1_SHA256,
            scheme::ECDSA_SECP384R1_SHA384,
            scheme::RSA_PSS_RSAE_SHA384,
            scheme::RSA_PSS_RSAE_SHA384,
            scheme::RSA_PKCS1_SHA384,
            scheme::RSA_PSS_RSAE_SHA512,
            scheme::RSA_PKCS1_SHA512,
            scheme::RSA_PKCS1_SHA1,
        ]),
        Extension::SignedCertificateTimestamp,
        Extension::KeyShare(&[GREASE, group::X25519_MLKEM768, group::X25519]),
        Extension::PskKeyExchangeModes,
        Extension::SupportedVersions(&[GREASE, 0x0304, 0x0303]),
        Extension::Cookie,
        Extension::CompressCertificate(&[compression::ZLIB]),
        Extension::Grease { last: true },
    ],
    permute_extensions: false,
    grease: GreaseStyle::Distinct,
    one_x25519_key: false,
    alpn: &["h2", "http/1.1"],
};

/// A browser profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    /// Android System WebView 153: Android's profile.
    AndroidWebView,
    /// The FakeTLS hello of Telegram for Android (512 bytes): MTProxy only.
    TelegramAndroid,
    /// Chrome 159 with X25519MLKEM768 (about 1.9 KB; some networks drop hellos this large):
    /// optional.
    Chrome,
    /// Edge 159: Chrome's hello without the trust anchor IDs.
    Edge,
    /// Firefox 162.
    Firefox,
    /// Safari 27 / iOS 26 (Apple's system TLS).
    Safari,
}

impl Profile {
    /// The platform browser: Safari on Apple platforms, Android WebView elsewhere (Android).
    #[must_use]
    pub const fn platform() -> Self {
        if cfg!(target_vendor = "apple") {
            Self::Safari
        } else {
            Self::AndroidWebView
        }
    }

    /// The browsers whose hello was captured.
    pub const CAPTURED: [Self; 4] = [Self::Chrome, Self::Edge, Self::Firefox, Self::Safari];

    /// One of the captured browsers, for links that ask for a random one. A person does not change
    /// the browser with every connection: draw once and keep the answer for the server.
    pub fn random(source: &mut dyn rng::Source) -> Result<Self, Error> {
        let last = Self::CAPTURED.len() as u64 - 1;
        Ok(Self::CAPTURED[rng::range(source, 0, last)? as usize])
    }

    /// Whether a current browser sends this very hello. The short variant (`post_quantum: false`)
    /// of a browser that always offers X25519MLKEM768 is not a real browser's: try it only after
    /// the full hello did not get through.
    #[must_use]
    pub fn is_real_browser(self, post_quantum: bool) -> bool {
        match self {
            Self::Chrome | Self::Edge | Self::Firefox | Self::Safari | Self::AndroidWebView => {
                post_quantum
            }
            // An application's own hello, whatever it imitates.
            Self::TelegramAndroid => false,
        }
    }

    /// Whether the profile's hello carries an X25519MLKEM768 share.
    #[must_use]
    pub fn has_post_quantum(self) -> bool {
        self.groups().contains(&group::X25519_MLKEM768)
    }

    /// The profile for an Xray/uTLS fingerprint name (`chrome`, `safari`, `ios`, `android`,
    /// `edge`, ...): other Chromium browsers map to Chrome, Apple's to Safari. `None`
    /// for families we do not reproduce (randomized).
    #[must_use]
    pub fn from_fingerprint(name: &str) -> Option<Self> {
        let name = name.to_ascii_lowercase();
        let family = name.trim_start_matches("hello");
        if family.starts_with("android") {
            Some(Self::AndroidWebView)
        } else if family.is_empty()
            || family.starts_with("chrome")
            || family.starts_with("360")
            || family.starts_with("qq")
        {
            Some(Self::Chrome)
        } else if family.starts_with("edge") {
            Some(Self::Edge)
        } else if family.starts_with("firefox") {
            Some(Self::Firefox)
        } else if family.starts_with("safari") || family.starts_with("ios") {
            Some(Self::Safari)
        } else {
            None
        }
    }

    /// The hello template.
    #[must_use]
    pub fn template(self) -> &'static Template {
        match self {
            Self::AndroidWebView => &ANDROID_WEBVIEW,
            Self::TelegramAndroid => &TELEGRAM_ANDROID,
            Self::Chrome => &CHROME,
            Self::Edge => &EDGE,
            Self::Firefox => &FIREFOX,
            Self::Safari => &SAFARI,
        }
    }

    /// The signature schemes the profile offers (GREASE removed): what CertificateVerify may
    /// use.
    #[must_use]
    pub fn signature_schemes(self) -> Vec<u16> {
        for extension in self.template().extensions {
            if let Extension::SignatureAlgorithms(schemes) = extension {
                return schemes
                    .iter()
                    .copied()
                    .filter(|scheme| *scheme != GREASE)
                    .collect();
            }
        }
        Vec::new()
    }

    /// The schemes the profile accepts from a delegated credential.
    #[must_use]
    pub fn delegated_schemes(self) -> &'static [u16] {
        for extension in self.template().extensions {
            if let Extension::DelegatedCredentials(schemes) = extension {
                return schemes;
            }
        }
        &[]
    }

    /// The supported groups the profile offers (GREASE removed).
    #[must_use]
    pub fn groups(self) -> Vec<u16> {
        for extension in self.template().extensions {
            if let Extension::SupportedGroups(groups) = extension {
                return groups
                    .iter()
                    .copied()
                    .filter(|group| *group != GREASE)
                    .collect();
            }
        }
        Vec::new()
    }

    /// The certificate compression algorithms the profile offers.
    #[must_use]
    pub fn certificate_compression(self) -> &'static [u16] {
        for extension in self.template().extensions {
            if let Extension::CompressCertificate(algorithms) = extension {
                return algorithms;
            }
        }
        &[]
    }

    /// The TLS 1.3 cipher suites in the profile's order.
    #[must_use]
    pub fn tls13_suites(self) -> Vec<u16> {
        self.template()
            .cipher_suites
            .iter()
            .copied()
            .filter(|suite| (0x1301..=0x1303).contains(suite))
            .collect()
    }
}
