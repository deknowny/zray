// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! Client fingerprints, each checked against fixtures in `tests/fixtures`.
//!
//! - [`Profile::Chrome`]: Chrome 153 (Chrome for Testing 153.0.8010.12), captured with a local
//!   listener. Optional: some networks drop its large ML-KEM hello.
//! - [`Profile::AndroidWebView`]: Android System WebView 153. Chrome's hello without desktop
//!   Chrome's trust anchor extensions, permuted per connection, X25519MLKEM768, ECH GREASE; on
//!   resumption the same plus a PSK. JA4 t13d1516h2_8daaf6152771_806a8c22fdea.
//! - [`Profile::TelegramAndroid`]: the FakeTLS hello of Telegram for Android (512 bytes, fixed
//!   order, ALPS 0x4469). For MTProxy only.
//! - [`Profile::Safari`]: Safari 27.2 on macOS 27.2.1, captured with a local listener. Apple has
//!   one system TLS stack, so this is also the iOS profile.
//!
//! A template lists the cipher suites and extensions in the browser's order with GREASE
//! placeholders; [`crate::hello`] fills in names, keys and GREASE values per connection.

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
    EchGrease,
    /// An extension whose bytes are the same in every hello of the browser (e.g. Chrome's
    /// trust anchor IDs): type and data verbatim from the capture.
    Fixed(u16, &'static [u8]),
    /// RFC 7685 padding, BoringSSL's rule: a hello of 256..511 bytes grows to 512.
    Padding,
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

/// GREASE roles (BoringSSL's `ssl_grease_index_t`, plus Chrome's signature algorithm GREASE).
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
#[derive(Debug)]
pub struct Template {
    pub name: &'static str,
    pub cipher_suites: &'static [u16],
    pub extensions: &'static [Extension],
    /// Chrome permutes every extension but the GREASE ones (and pre_shared_key, last).
    pub permute_extensions: bool,
    pub grease: GreaseStyle,
    /// Default ALPN.
    pub alpn: &'static [&'static str],
}

/// The ALPS protocols Chrome sets up (`h2`).
pub const ALPS_PROTOCOLS: &[&str] = &["h2"];

/// Chrome 153's trust anchor IDs extension (0xca34), verbatim.
const CHROME_TRUST_ANCHOR_IDS: &[u8] = &[
    0x00, 0xb8, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x06, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x13, 0x04, 0xd6,
    0x79, 0x09, 0x06, 0x04, 0xd6, 0x79, 0x09, 0x05, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x12, 0x04, 0xd6,
    0x79, 0x09, 0x0c, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b, 0x08, 0x83, 0x9a, 0x64,
    0x8c, 0x9b, 0x2d, 0x01, 0x07, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f, 0x05, 0x82, 0xdf, 0x13, 0x02,
    0x14, 0x04, 0xd6, 0x79, 0x09, 0x0a, 0x04, 0xd6, 0x79, 0x09, 0x01, 0x04, 0xd6, 0x79, 0x09, 0x04,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e, 0x04, 0xd6, 0x79, 0x09,
    0x0f, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b,
    0x2d, 0x01, 0x13, 0x04, 0xd6, 0x79, 0x09, 0x08, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01,
    0x08, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0d, 0x04, 0xd6, 0x79, 0x09, 0x07, 0x08, 0x83, 0x9a, 0x64,
    0x8c, 0x9b, 0x2d, 0x01, 0x0d, 0x04, 0xd6, 0x79, 0x09, 0x0d, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b,
    0x2d, 0x01, 0x0c, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09, 0x04, 0xd6, 0x79, 0x09,
    0x0b, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a,
];

/// Chrome 153: GREASE, the three TLS 1.3 suites, then ECDHE/RSA legacy suites; every
/// extension but the GREASE pair permuted per connection.
pub static CHROME: Template = Template {
    name: "chrome153",
    cipher_suites: &[
        GREASE, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
        0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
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
        ]),
        Extension::EcPointFormats,
        Extension::SessionTicket,
        Extension::Alpn,
        Extension::StatusRequest,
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
        Extension::SignedCertificateTimestamp,
        Extension::KeyShare(&[GREASE, group::X25519_MLKEM768, group::X25519]),
        Extension::PskKeyExchangeModes,
        Extension::SupportedVersions(&[GREASE, 0x0304, 0x0303]),
        Extension::CompressCertificate(&[compression::BROTLI]),
        Extension::ApplicationSettings(ext::APPLICATION_SETTINGS),
        Extension::Fixed(0xca34, CHROME_TRUST_ANCHOR_IDS),
        Extension::Fixed(0x12e0, &[0x00, 0x00]),
        Extension::EchGrease,
        Extension::Grease { last: true },
    ],
    permute_extensions: true,
    grease: GreaseStyle::Chromium,
    alpn: &["h2", "http/1.1"],
};

/// Android System WebView:
/// Chrome 153's hello without the trust anchor IDs (0xca34) and 0x12e0 extensions, extensions
/// permuted per connection. JA4 t13d1516h2_8daaf6152771_806a8c22fdea.
pub static ANDROID_WEBVIEW: Template = Template {
    name: "android-webview",
    cipher_suites: &[
        GREASE, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
        0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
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
        ]),
        Extension::EcPointFormats,
        Extension::SessionTicket,
        Extension::Alpn,
        Extension::StatusRequest,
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
        Extension::SignedCertificateTimestamp,
        Extension::KeyShare(&[GREASE, group::X25519_MLKEM768, group::X25519]),
        Extension::PskKeyExchangeModes,
        Extension::SupportedVersions(&[GREASE, 0x0304, 0x0303]),
        Extension::CompressCertificate(&[compression::BROTLI]),
        Extension::ApplicationSettings(ext::APPLICATION_SETTINGS),
        Extension::EchGrease,
        Extension::Grease { last: true },
    ],
    permute_extensions: true,
    grease: GreaseStyle::Chromium,
    alpn: &["h2", "http/1.1"],
};

/// The FakeTLS hello of Telegram for Android: no post-quantum
/// share, 512 bytes padded by BoringSSL's rule, fixed extension order, TLS 1.3-1.0 in
/// supported_versions, ALPS on the old codepoint. JA4 t13d1516h2_8daaf6152771_e5627efa2ab1.
pub static TELEGRAM_ANDROID: Template = Template {
    name: "telegram-android-faketls",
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
        Extension::CompressCertificate(&[compression::BROTLI]),
        Extension::ApplicationSettings(ext::APPLICATION_SETTINGS_OLD),
        Extension::Grease { last: true },
        Extension::Padding,
    ],
    permute_extensions: false,
    grease: GreaseStyle::Chromium,
    alpn: &["h2", "http/1.1"],
};

/// Safari 27 / iOS 26: Apple's fixed extension order, AES-256 first, legacy CBC suites,
/// X25519MLKEM768 first, zlib certificate compression, RFC 7685 padding for short hellos.
pub static SAFARI: Template = Template {
    name: "safari27",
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
        Extension::CompressCertificate(&[compression::ZLIB]),
        Extension::Grease { last: true },
        Extension::Padding,
    ],
    permute_extensions: false,
    grease: GreaseStyle::Distinct,
    alpn: &["h2", "http/1.1"],
};

/// A browser profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    /// Android System WebView 153: Android's profile.
    AndroidWebView,
    /// The FakeTLS hello of Telegram for Android (512 bytes): MTProxy only.
    TelegramAndroid,
    /// Chrome 153 with X25519MLKEM768 (about 1.9 KB; some networks drop hellos this large):
    /// optional.
    Chrome,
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

    /// Whether the profile's hello carries an X25519MLKEM768 share.
    #[must_use]
    pub fn has_post_quantum(self) -> bool {
        self.groups().contains(&group::X25519_MLKEM768)
    }

    /// The profile for an Xray/uTLS fingerprint name (`chrome`, `safari`, `ios`, `android`,
    /// `edge`, ...): the Chromium family maps to Chrome, Apple's to Safari. `None` for
    /// families we do not reproduce (Firefox, randomized).
    #[must_use]
    pub fn from_fingerprint(name: &str) -> Option<Self> {
        let name = name.to_ascii_lowercase();
        let family = name.trim_start_matches("hello");
        if family.starts_with("android") {
            Some(Self::AndroidWebView)
        } else if family.is_empty()
            || family.starts_with("chrome")
            || family.starts_with("edge")
            || family.starts_with("360")
            || family.starts_with("qq")
        {
            Some(Self::Chrome)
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
