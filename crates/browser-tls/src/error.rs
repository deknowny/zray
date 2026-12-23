// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! The crate's error type.

use std::fmt;

/// TLS alert descriptions this client sends or reports (RFC 8446 §6).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Alert {
    CloseNotify = 0,
    UnexpectedMessage = 10,
    BadRecordMac = 20,
    RecordOverflow = 22,
    HandshakeFailure = 40,
    BadCertificate = 42,
    UnsupportedCertificate = 43,
    CertificateExpired = 45,
    CertificateUnknown = 46,
    IllegalParameter = 47,
    UnknownCa = 48,
    DecodeError = 50,
    DecryptError = 51,
    ProtocolVersion = 70,
    InternalError = 80,
    MissingExtension = 109,
    UnsupportedExtension = 110,
    NoApplicationProtocol = 120,
}

/// Why a TLS operation failed.
#[derive(Debug)]
pub enum Error {
    /// The transport failed.
    Io(std::io::Error),
    /// The peer sent something malformed or out of order; `alert` is what we send back.
    Protocol { alert: Alert, reason: &'static str },
    /// The peer sent a fatal alert.
    PeerAlert(u8),
    /// The certificate chain or name did not verify.
    Certificate(String),
    /// The OS random source failed.
    Random,
    /// The hello's input (server name, ALPN, secret) is unusable.
    InvalidInput(&'static str),
}

impl Error {
    pub(crate) const fn protocol(alert: Alert, reason: &'static str) -> Self {
        Self::Protocol { alert, reason }
    }

    pub(crate) const fn decode(reason: &'static str) -> Self {
        Self::Protocol {
            alert: Alert::DecodeError,
            reason,
        }
    }

    /// The alert to send to the peer for this error, if any.
    #[must_use]
    pub fn alert(&self) -> Option<Alert> {
        match self {
            Self::Protocol { alert, .. } => Some(*alert),
            Self::Certificate(_) => Some(Alert::BadCertificate),
            Self::Random | Self::InvalidInput(_) => Some(Alert::InternalError),
            Self::Io(_) | Self::PeerAlert(_) => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "tls transport: {error}"),
            Self::Protocol { alert, reason } => write!(formatter, "tls: {reason} ({alert:?})"),
            Self::PeerAlert(code) => write!(formatter, "tls: peer alert {code}"),
            Self::Certificate(reason) => write!(formatter, "tls certificate: {reason}"),
            Self::Random => formatter.write_str("tls: OS random source failed"),
            Self::InvalidInput(reason) => write!(formatter, "tls: {reason}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Error> for std::io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Io(error) => error,
            Error::Certificate(_) => {
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, error)
            }
            other => std::io::Error::new(std::io::ErrorKind::InvalidData, other),
        }
    }
}
