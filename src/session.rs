// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Session metadata passed between inbound, outbound, and transport code.
//!
//! A session combines an IO object with the metadata needed to route or encode
//! it. The stream is generic so protocol code can operate over TCP streams,
//! in-memory test streams, framed transports, or custom transports.

use bytes::Bytes;
use uuid::Uuid;

use crate::error::{Result, ZrayError};
use crate::net::{Destination, Endpoint, Network};

/// Xray string value for VLESS Vision flow.
pub const XTLS_RPRX_VISION: &str = "xtls-rprx-vision";

/// User identity attached by an authenticated inbound or config-selected route.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct UserId {
    /// Xray-compatible UUID identity.
    pub uuid: Uuid,
}

/// Xray flow marker carried by protocols such as VLESS.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Flow {
    /// XTLS Vision flow used by VLESS + REALITY deployments.
    XtlsRprxVision,
    /// Unknown flow preserved for compatibility diagnostics.
    Unknown(String),
}

impl Flow {
    /// Parses an Xray-compatible flow string.
    pub fn parse_xray(value: &str) -> Result<Option<Self>> {
        match value {
            "" => Ok(None),
            XTLS_RPRX_VISION => Ok(Some(Self::XtlsRprxVision)),
            _ => Err(ZrayError::Protocol {
                protocol: "flow",
                reason: "flow is unknown",
            }),
        }
    }

    /// Returns the Xray-compatible flow string.
    pub fn as_xray_str(&self) -> &str {
        match self {
            Self::XtlsRprxVision => XTLS_RPRX_VISION,
            Self::Unknown(value) => value.as_str(),
        }
    }
}

/// Metadata describing a stream session after inbound protocol decoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionMetadata {
    /// Source endpoint observed by runtime code, if available.
    pub source: Option<Endpoint>,
    /// Destination requested by the client or route.
    pub destination: Destination,
    /// Network family of the session.
    pub network: Network,
    /// Authenticated or configured user identity.
    pub user: Option<UserId>,
    /// Optional protocol flow, for example `xtls-rprx-vision`.
    pub flow: Option<Flow>,
}

impl SessionMetadata {
    /// Creates metadata for a destination without source or user context.
    pub const fn new(destination: Destination) -> Self {
        Self {
            network: destination.network,
            destination,
            source: None,
            user: None,
            flow: None,
        }
    }
}

/// Generic stream plus routing and protocol metadata.
#[derive(Debug)]
pub struct Session<S> {
    /// Underlying stream. It may be raw TCP, a framed protocol stream, or a
    /// transport-wrapped stream such as REALITY.
    pub stream: S,
    /// Metadata extracted from config or the inbound protocol.
    pub metadata: SessionMetadata,
}

impl<S> Session<S> {
    /// Creates a session from a stream and metadata.
    pub const fn new(stream: S, metadata: SessionMetadata) -> Self {
        Self { stream, metadata }
    }

    /// Returns the requested destination.
    pub const fn target(&self) -> &Destination {
        &self.metadata.destination
    }

    /// Splits the session into its stream and metadata.
    pub fn into_parts(self) -> (S, SessionMetadata) {
        (self.stream, self.metadata)
    }
}

/// Datagram unit used by UDP-like protocol paths.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Datagram {
    /// Source endpoint, if it is known.
    pub source: Option<Endpoint>,
    /// Destination endpoint carried by the packet path.
    pub destination: Destination,
    /// Packet payload stored as cheaply cloneable bytes.
    pub payload: Bytes,
}

impl Datagram {
    /// Creates a datagram with no source endpoint.
    pub const fn new(destination: Destination, payload: Bytes) -> Self {
        Self {
            source: None,
            destination,
            payload,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xray_flow_strings() {
        assert_eq!(Flow::parse_xray("").unwrap(), None);
        assert_eq!(
            Flow::parse_xray("xtls-rprx-vision").unwrap(),
            Some(Flow::XtlsRprxVision)
        );
        assert!(Flow::parse_xray("unknown").is_err());
    }

    #[test]
    fn formats_xray_flow_strings() {
        assert_eq!(Flow::XtlsRprxVision.as_xray_str(), "xtls-rprx-vision");
        assert_eq!(Flow::Unknown("custom".to_owned()).as_xray_str(), "custom");
    }
}
