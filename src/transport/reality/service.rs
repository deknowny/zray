// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! REALITY client and server transport services.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use pin_project_lite::pin_project;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use zeroize::Zeroize;

use crate::error::{Result, ZrayError};
use crate::io::{RelayStats, StreamIo, copy_bidirectional};
use crate::transport::{ClientTransport, ServerTransport};

use super::accept::{AcceptedClientHello, accept_client_hello};
use super::browser_choice::BrowserChoice;
use super::client_hello::{ClientHello, ClientHelloMut};
use super::keys::{AuthKey, PrivateKey, PublicKeyBytes};
use super::metadata::ClientMetadata;
use super::short_id::ShortId;
use super::tls13;

const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_RECORD_HEADER_LEN: usize = 5;

/// REALITY client settings after config normalization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientSettings {
    /// Server name used for handshake verification and fingerprint behavior.
    pub server_name: String,
    /// Public key encoded as raw X25519 bytes.
    pub public_key: PublicKeyBytes,
    /// Optional short ID selected for this client.
    pub short_id: Option<ShortId>,
    /// Xray fingerprint name, for example `chrome`.
    pub fingerprint: Option<String>,
    /// Value of `spiderX`. Kept for the configuration round trip; the client never crawls.
    pub spider_x: Option<String>,
}

impl ClientSettings {
    /// The browser whose ClientHello this client sends.
    pub fn browser(&self) -> Result<BrowserChoice> {
        BrowserChoice::from_setting("fingerprint", self.fingerprint.as_deref()).map_err(|error| {
            tracing::warn!(%error, "reality fingerprint is unknown");
            ZrayError::Protocol {
                protocol: "reality",
                reason: "fingerprint is unknown",
            }
        })
    }
}

/// REALITY server settings after config normalization.
#[derive(Clone, Debug, Eq, PartialEq, Zeroize)]
pub struct ServerSettings {
    /// Private key encoded as raw X25519 bytes.
    pub private_key: PrivateKey,
    /// Accepted server names.
    #[zeroize(skip)]
    pub server_names: Vec<String>,
    /// Accepted short IDs.
    pub short_ids: Vec<ShortId>,
    /// Minimum accepted client version in Xray's three-byte version format.
    #[zeroize(skip)]
    pub min_client_version: Option<[u8; 3]>,
    /// Maximum accepted client version in Xray's three-byte version format.
    #[zeroize(skip)]
    pub max_client_version: Option<[u8; 3]>,
    /// Maximum accepted absolute client clock difference in seconds.
    #[zeroize(skip)]
    pub max_time_diff_secs: Option<u64>,
    /// Destination used by REALITY camouflage behavior.
    #[zeroize(skip)]
    pub destination: String,
    /// PROXY protocol version written to fallback targets. `0` disables it.
    #[zeroize(skip)]
    pub xver: u8,
}

/// Result of sealing REALITY metadata into a client ClientHello.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealedClientHello {
    /// Metadata written into the encrypted ClientHello session ID.
    pub metadata: ClientMetadata,
    /// Sealed 32-byte session ID value written to the ClientHello.
    pub sealed_session_id: [u8; 32],
}

/// Fallback target selected for a REALITY connection that was not accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RealityFallback {
    /// Destination configured by REALITY `dest` or `target`.
    pub destination: String,
    /// Stable reason describing why the REALITY path was not accepted.
    pub reason: &'static str,
    /// PROXY protocol version written to fallback targets. `0` disables it.
    pub xver: u8,
}

/// Parsed REALITY fallback destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FallbackDestination {
    /// Host name or IP address configured in REALITY `dest` or `target`.
    pub host: String,
    /// TCP port used by the camouflage destination.
    pub port: u16,
}

/// Server-side REALITY routing decision for an initial ClientHello.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RealityServerDecision {
    /// ClientHello authenticated and should continue as REALITY.
    Accepted(AcceptedClientHello),
    /// ClientHello should be proxied to the camouflage destination.
    Fallback(RealityFallback),
}

/// Server stream decision after reading the first TLS ClientHello record.
#[derive(Debug)]
pub enum RealityServerStreamDecision<S> {
    /// The connection authenticated as REALITY.
    Accepted {
        /// Stream with the consumed ClientHello record replayed first.
        stream: RealityStream<S>,
        /// Accepted ClientHello metadata.
        accepted: AcceptedClientHello,
    },
    /// The connection should be forwarded to the camouflage destination.
    Fallback {
        /// Stream with the consumed ClientHello record replayed first.
        stream: RealityStream<S>,
        /// Fallback metadata.
        fallback: RealityFallback,
    },
}

pin_project! {
    /// Stream wrapper that replays bytes consumed by REALITY negotiation.
    #[derive(Debug)]
    pub struct RealityStream<S> {
        #[pin]
        inner: S,
        prefix: Bytes,
        offset: usize,
    }
}

impl<S> RealityStream<S> {
    /// Creates a stream that yields `prefix` before reading the inner stream.
    pub const fn new(inner: S, prefix: Bytes) -> Self {
        Self {
            inner,
            prefix,
            offset: 0,
        }
    }

    /// Creates a stream without replay bytes.
    pub const fn passthrough(inner: S) -> Self {
        Self::new(inner, Bytes::new())
    }

    /// Returns bytes still waiting to be replayed.
    pub fn remaining_prefix_len(&self) -> usize {
        self.prefix.len().saturating_sub(self.offset)
    }

    /// Returns the wrapped stream and unread replay bytes.
    pub fn into_parts(self) -> (S, Bytes) {
        let prefix = self.prefix.slice(self.offset..);
        (self.inner, prefix)
    }
}

impl<S> AsyncRead for RealityStream<S>
where
    S: AsyncRead,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut this = self.project();
        if *this.offset < this.prefix.len() {
            let remaining = &this.prefix[*this.offset..];
            let copy_len = remaining.len().min(output.remaining());
            output.put_slice(&remaining[..copy_len]);
            *this.offset += copy_len;
            return Poll::Ready(Ok(()));
        }
        this.inner.as_mut().poll_read(cx, output)
    }
}

impl<S> AsyncWrite for RealityStream<S>
where
    S: AsyncWrite,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.project().inner.poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

impl RealityFallback {
    /// Parses the fallback destination into host and TCP port.
    pub fn parse_destination(&self) -> Result<FallbackDestination> {
        parse_fallback_destination(&self.destination)
    }
}

/// REALITY client transport.
#[derive(Clone, Debug)]
pub struct Client {
    settings: ClientSettings,
}

impl Client {
    /// Creates a REALITY client transport from typed settings.
    pub const fn new(settings: ClientSettings) -> Self {
        Self { settings }
    }

    /// Returns the immutable settings snapshot used by this transport.
    pub const fn settings(&self) -> &ClientSettings {
        &self.settings
    }

    /// The browser whose ClientHello this client sends.
    pub fn browser(&self) -> Result<BrowserChoice> {
        self.settings.browser()
    }

    /// Seals REALITY metadata into a TLS ClientHello handshake message.
    ///
    /// `client_private_key` must correspond to the X25519 key share already
    /// present in the ClientHello. The method validates this relationship before
    /// mutating the session ID, preventing accidental sealing with key material
    /// that the server cannot authenticate.
    pub fn seal_client_hello_at(
        &self,
        client_hello: &mut [u8],
        client_private_key: &PrivateKey,
        version: [u8; 3],
        unix_time: u32,
    ) -> Result<SealedClientHello> {
        let (auth_key, metadata) =
            self.prepare_client_metadata(client_hello, client_private_key, version, unix_time)?;
        let sealed_session_id =
            ClientHelloMut::parse(client_hello)?.seal_reality_metadata(&auth_key, metadata)?;
        tracing::debug!(
            version = ?metadata.version,
            unix_time = metadata.unix_time,
            "reality client hello sealed"
        );
        Ok(SealedClientHello {
            metadata,
            sealed_session_id,
        })
    }

    /// Seals REALITY metadata into a TLS record carrying a ClientHello.
    pub fn seal_client_hello_record_at(
        &self,
        record: &mut [u8],
        client_private_key: &PrivateKey,
        version: [u8; 3],
        unix_time: u32,
    ) -> Result<SealedClientHello> {
        let handshake_range = client_hello_record_payload_range(record)?;
        self.seal_client_hello_at(
            &mut record[handshake_range],
            client_private_key,
            version,
            unix_time,
        )
    }

    fn prepare_client_metadata(
        &self,
        client_hello: &[u8],
        client_private_key: &PrivateKey,
        version: [u8; 3],
        unix_time: u32,
    ) -> Result<(AuthKey, ClientMetadata)> {
        let hello = ClientHello::parse(client_hello)?;
        if !hello.supports_tls13()? {
            tracing::warn!(
                raw_len = hello.raw().len(),
                "client hello does not support tls 1.3"
            );
            return Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "client hello does not support tls 1.3",
            });
        }

        let Some(server_name) = hello.server_name()? else {
            tracing::warn!(
                raw_len = hello.raw().len(),
                "client hello has no server name"
            );
            return Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "client hello has no server name",
            });
        };
        if !self.settings.server_name.is_empty() && server_name != self.settings.server_name {
            tracing::warn!(
                server_name_len = server_name.len(),
                configured_len = self.settings.server_name.len(),
                "client hello server name is unexpected"
            );
            return Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "client hello server name is unexpected",
            });
        }

        let Some(key_share) = hello.peer_public_key()? else {
            tracing::warn!(raw_len = hello.raw().len(), "client hello has no key share");
            return Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "client hello has no key share",
            });
        };
        if key_share != client_private_key.public_key() {
            tracing::warn!(
                raw_len = hello.raw().len(),
                "client hello key share is unexpected"
            );
            return Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "client hello key share is unexpected",
            });
        }

        let short_id = self
            .settings
            .short_id
            .clone()
            .unwrap_or_else(|| ShortId::from_bytes(&[]).expect("empty short id is valid"));
        let shared_secret = client_private_key.diffie_hellman(&self.settings.public_key);
        let auth_key = AuthKey::derive(&shared_secret, hello.random());
        let metadata = ClientMetadata::new(version, unix_time, &short_id);
        Ok((auth_key, metadata))
    }
}

impl ClientTransport for Client {
    type Stream<S>
        = super::client_tls::RealityClientStream<S>
    where
        S: StreamIo + 'static;

    async fn wrap_client<S>(&self, stream: S, server_name: &str) -> Result<Self::Stream<S>>
    where
        S: StreamIo + 'static,
    {
        let stream = super::client_tls::connect(stream, self, server_name).await?;
        tracing::info!(
            has_fingerprint = self.settings.fingerprint.is_some(),
            has_spider_x = self.settings.spider_x.is_some(),
            "reality client stream established"
        );
        Ok(stream)
    }
}

/// REALITY server transport.
#[derive(Clone, Debug)]
pub struct Server {
    settings: ServerSettings,
}

impl Server {
    /// Creates a REALITY server transport from typed settings.
    pub const fn new(settings: ServerSettings) -> Self {
        Self { settings }
    }

    /// Returns the immutable settings snapshot used by this transport.
    pub const fn settings(&self) -> &ServerSettings {
        &self.settings
    }

    /// Verifies a parsed ClientHello against this server's REALITY settings.
    pub fn accept_client_hello(&self, hello: &ClientHello<'_>) -> Result<AcceptedClientHello> {
        accept_client_hello(&self.settings, hello)
    }

    /// Parses and verifies a TLS record carrying a REALITY ClientHello.
    pub fn accept_client_hello_record(&self, record: &[u8]) -> Result<AcceptedClientHello> {
        let hello = parse_client_hello_record(record)?;
        self.accept_client_hello(&hello)
    }

    /// Decides whether a TLS record is accepted as REALITY or sent to fallback.
    ///
    /// Incomplete record data remains an error because runtime code can still
    /// read more bytes. A complete ClientHello that fails REALITY policy becomes
    /// a fallback decision carrying the configured camouflage destination.
    pub fn decide_client_hello_record(&self, record: &[u8]) -> Result<RealityServerDecision> {
        let hello = match parse_client_hello_record(record) {
            Ok(hello) => hello,
            Err(ZrayError::Protocol { reason, .. })
                if matches!(
                    reason,
                    "client hello record is incomplete"
                        | "client hello record payload is incomplete"
                        | "client hello is too short"
                ) =>
            {
                return Err(ZrayError::Protocol {
                    protocol: "reality",
                    reason,
                });
            }
            Err(err) => {
                return Ok(RealityServerDecision::Fallback(
                    self.fallback_from_error(err),
                ));
            }
        };

        match self.accept_client_hello(&hello) {
            Ok(accepted) => Ok(RealityServerDecision::Accepted(accepted)),
            Err(err) => Ok(RealityServerDecision::Fallback(
                self.fallback_from_error(err),
            )),
        }
    }

    /// Reads the first TLS ClientHello record and returns a REALITY decision.
    ///
    /// The consumed record is replayed by the returned stream so the next layer
    /// can continue parsing TLS/VLESS data from the original byte boundary.
    pub async fn decide_stream<S>(&self, mut stream: S) -> Result<RealityServerStreamDecision<S>>
    where
        S: StreamIo + 'static,
    {
        let record = read_client_hello_record(&mut stream).await?;
        let decision = self.decide_client_hello_record(&record)?;
        let stream = RealityStream::new(stream, Bytes::from(record));
        match decision {
            RealityServerDecision::Accepted(accepted) => {
                tracing::debug!(
                    server_name_len = accepted.server_name.len(),
                    "reality stream accepted"
                );
                Ok(RealityServerStreamDecision::Accepted { stream, accepted })
            }
            RealityServerDecision::Fallback(fallback) => {
                tracing::debug!(
                    destination_len = fallback.destination.len(),
                    reason = fallback.reason,
                    "reality stream fallback"
                );
                Ok(RealityServerStreamDecision::Fallback { stream, fallback })
            }
        }
    }

    /// Connects to a fallback destination selected by REALITY policy.
    pub async fn connect_fallback(&self, fallback: &RealityFallback) -> Result<TcpStream> {
        self.connect_fallback_with_proxy_header(fallback, None)
            .await
    }

    /// Connects to a fallback destination and writes PROXY protocol metadata
    /// when `xver` requests it.
    pub async fn connect_fallback_with_proxy_header(
        &self,
        fallback: &RealityFallback,
        addresses: Option<(SocketAddr, SocketAddr)>,
    ) -> Result<TcpStream> {
        let destination = fallback.parse_destination()?;
        let mut stream = TcpStream::connect((destination.host.as_str(), destination.port))
            .await
            .map_err(|source| {
                tracing::warn!(
                    host_len = destination.host.len(),
                    port = destination.port,
                    "reality fallback connect failed"
                );
                ZrayError::io("reality fallback connect", source)
            })?;
        if let Some((source, destination)) = addresses {
            write_proxy_protocol_header(&mut stream, fallback.xver, source, destination).await?;
        } else if fallback.xver != 0 {
            tracing::warn!(
                xver = fallback.xver,
                "reality fallback proxy addresses are missing"
            );
            return Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "fallback proxy addresses are missing",
            });
        }
        tracing::debug!(
            host_len = destination.host.len(),
            port = destination.port,
            "reality fallback connected"
        );
        Ok(stream)
    }

    /// Relays a rejected REALITY stream to its configured camouflage target.
    pub async fn relay_fallback<S>(
        &self,
        mut stream: RealityStream<S>,
        fallback: RealityFallback,
    ) -> Result<RelayStats>
    where
        S: StreamIo + 'static,
    {
        let mut upstream = self.connect_fallback(&fallback).await?;
        copy_bidirectional(&mut stream, &mut upstream).await
    }

    /// Relays a rejected REALITY stream and writes PROXY protocol metadata
    /// before the replayed ClientHello when configured.
    pub async fn relay_fallback_with_proxy_addresses<S>(
        &self,
        mut stream: RealityStream<S>,
        fallback: RealityFallback,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Result<RelayStats>
    where
        S: StreamIo + 'static,
    {
        let mut upstream = self
            .connect_fallback_with_proxy_header(&fallback, Some((source, destination)))
            .await?;
        copy_bidirectional(&mut stream, &mut upstream).await
    }

    fn fallback_from_error(&self, err: ZrayError) -> RealityFallback {
        let reason = match err {
            ZrayError::Protocol { reason, .. } => reason,
            ZrayError::JsonConfig { .. } => "json config error",
            ZrayError::Io { .. } => "io error",
            ZrayError::Unimplemented { .. } => "component is unavailable",
            ZrayError::RouteNotFound => "route not found",
        };
        tracing::debug!(
            destination_len = self.settings.destination.len(),
            reason,
            "reality fallback selected"
        );
        RealityFallback {
            destination: self.settings.destination.clone(),
            reason,
            xver: self.settings.xver,
        }
    }
}

impl ServerTransport for Server {
    type Stream<S>
        = tls13::RealityTlsStream<S>
    where
        S: StreamIo + 'static;

    async fn wrap_server<S>(&self, stream: S) -> Result<Self::Stream<S>>
    where
        S: StreamIo + 'static,
    {
        let stream = tls13::accept(stream, self).await?;
        tracing::info!(
            server_names = self.settings.server_names.len(),
            short_ids = self.settings.short_ids.len(),
            "reality server stream established"
        );
        Ok(stream)
    }
}

/// Parses a TLS handshake record and returns its ClientHello handshake bytes.
///
/// The input must start at the TLS record header. The returned view borrows the
/// ClientHello handshake message inside that record.
pub fn parse_client_hello_record(record: &[u8]) -> Result<ClientHello<'_>> {
    if record.len() < TLS_RECORD_HEADER_LEN {
        tracing::debug!(
            record_len = record.len(),
            "reality client hello record is incomplete"
        );
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "client hello record is incomplete",
        });
    }
    if record[0] != TLS_RECORD_HANDSHAKE || record[1] != 3 {
        tracing::warn!(
            record_type = record[0],
            major = record[1],
            "reality client hello record is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "client hello record is invalid",
        });
    }

    let payload_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let end = TLS_RECORD_HEADER_LEN + payload_len;
    if record.len() < end {
        tracing::debug!(
            record_len = record.len(),
            payload_len,
            "reality client hello record payload is incomplete"
        );
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "client hello record payload is incomplete",
        });
    }

    let hello = ClientHello::parse(&record[TLS_RECORD_HEADER_LEN..end])?;
    tracing::debug!(payload_len, "reality client hello record parsed");
    Ok(hello)
}

fn client_hello_record_payload_range(record: &[u8]) -> Result<std::ops::Range<usize>> {
    if record.len() < TLS_RECORD_HEADER_LEN {
        tracing::debug!(
            record_len = record.len(),
            "reality client hello record is incomplete"
        );
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "client hello record is incomplete",
        });
    }
    if record[0] != TLS_RECORD_HANDSHAKE || record[1] != 3 {
        tracing::warn!(
            record_type = record[0],
            major = record[1],
            "reality client hello record is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "client hello record is invalid",
        });
    }

    let payload_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let end = TLS_RECORD_HEADER_LEN + payload_len;
    if record.len() < end {
        tracing::debug!(
            record_len = record.len(),
            payload_len,
            "reality client hello record payload is incomplete"
        );
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "client hello record payload is incomplete",
        });
    }
    Ok(TLS_RECORD_HEADER_LEN..end)
}

async fn read_client_hello_record<S>(stream: &mut S) -> Result<Vec<u8>>
where
    S: StreamIo + 'static,
{
    let mut header = [0; TLS_RECORD_HEADER_LEN];
    stream.read_exact(&mut header).await.map_err(|source| {
        tracing::warn!(
            header_len = header.len(),
            "reality record header read failed"
        );
        ZrayError::io("reality client hello record read", source)
    })?;
    if header[0] != TLS_RECORD_HANDSHAKE || header[1] != 3 {
        tracing::warn!(
            record_type = header[0],
            major = header[1],
            "reality client hello record is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "client hello record is invalid",
        });
    }

    let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut record = Vec::with_capacity(TLS_RECORD_HEADER_LEN + payload_len);
    record.extend_from_slice(&header);
    record.resize(TLS_RECORD_HEADER_LEN + payload_len, 0);
    stream
        .read_exact(&mut record[TLS_RECORD_HEADER_LEN..])
        .await
        .map_err(|source| {
            tracing::warn!(payload_len, "reality record payload read failed");
            ZrayError::io("reality client hello record read", source)
        })?;
    tracing::debug!(payload_len, "reality client hello record read");
    Ok(record)
}

async fn write_proxy_protocol_header<W>(
    writer: &mut W,
    xver: u8,
    source: SocketAddr,
    destination: SocketAddr,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    if xver == 0 {
        return Ok(());
    }
    let header = proxy_protocol_header(xver, source, destination)?;
    writer.write_all(&header).await.map_err(|source| {
        tracing::warn!(
            xver,
            header_len = header.len(),
            "proxy protocol header write failed"
        );
        ZrayError::io("proxy protocol header write", source)
    })?;
    tracing::debug!(
        xver,
        header_len = header.len(),
        "proxy protocol header written"
    );
    Ok(())
}

fn proxy_protocol_header(xver: u8, source: SocketAddr, destination: SocketAddr) -> Result<Vec<u8>> {
    match xver {
        0 => Ok(Vec::new()),
        1 => proxy_protocol_v1_header(source, destination),
        2 => proxy_protocol_v2_header(source, destination),
        _ => {
            tracing::warn!(xver, "proxy protocol version is invalid");
            Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "proxy protocol version is invalid",
            })
        }
    }
}

fn proxy_protocol_v1_header(source: SocketAddr, destination: SocketAddr) -> Result<Vec<u8>> {
    let family = match (source.ip(), destination.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => "TCP4",
        (IpAddr::V6(_), IpAddr::V6(_)) => "TCP6",
        _ => {
            tracing::warn!(xver = 1, "proxy protocol address families differ");
            return Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "proxy protocol address families differ",
            });
        }
    };
    Ok(format!(
        "PROXY {family} {} {} {} {}\r\n",
        source.ip(),
        destination.ip(),
        source.port(),
        destination.port()
    )
    .into_bytes())
}

fn proxy_protocol_v2_header(source: SocketAddr, destination: SocketAddr) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    out.push(0x21);
    match (source.ip(), destination.ip()) {
        (IpAddr::V4(source_ip), IpAddr::V4(destination_ip)) => {
            out.push(0x11);
            out.extend_from_slice(&12_u16.to_be_bytes());
            out.extend_from_slice(&source_ip.octets());
            out.extend_from_slice(&destination_ip.octets());
        }
        (IpAddr::V6(source_ip), IpAddr::V6(destination_ip)) => {
            out.push(0x21);
            out.extend_from_slice(&36_u16.to_be_bytes());
            out.extend_from_slice(&source_ip.octets());
            out.extend_from_slice(&destination_ip.octets());
        }
        _ => {
            tracing::warn!(xver = 2, "proxy protocol address families differ");
            return Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "proxy protocol address families differ",
            });
        }
    }
    out.extend_from_slice(&source.port().to_be_bytes());
    out.extend_from_slice(&destination.port().to_be_bytes());
    Ok(out)
}

fn parse_fallback_destination(input: &str) -> Result<FallbackDestination> {
    let (host, port) = if let Some(rest) = input.strip_prefix('[') {
        let Some((host, port)) = rest.split_once("]:") else {
            tracing::warn!(
                destination_len = input.len(),
                "reality fallback destination is invalid"
            );
            return Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "fallback destination is invalid",
            });
        };
        (host, port)
    } else {
        let Some((host, port)) = input.rsplit_once(':') else {
            tracing::warn!(
                destination_len = input.len(),
                "reality fallback destination is invalid"
            );
            return Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "fallback destination is invalid",
            });
        };
        (host, port)
    };
    if host.is_empty() {
        tracing::warn!(
            destination_len = input.len(),
            "reality fallback host is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "fallback host is invalid",
        });
    }
    let port = port.parse::<u16>().map_err(|_| {
        tracing::warn!(port_len = port.len(), "reality fallback port is invalid");
        ZrayError::Protocol {
            protocol: "reality",
            reason: "fallback port is invalid",
        }
    })?;
    Ok(FallbackDestination {
        host: host.to_owned(),
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::reality::{
        AuthKey, CLIENT_RANDOM_LEN, ClientHelloMut, ClientMetadata, SEALED_METADATA_LEN,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TEST_PRIVATE_KEY: &str = "SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg";
    const TEST_PUBLIC_KEY: &str = "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ";
    const EXTENSION_SERVER_NAME: u16 = 0;
    const EXTENSION_SUPPORTED_VERSIONS: u16 = 43;
    const EXTENSION_KEY_SHARE: u16 = 51;
    const NAMED_GROUP_X25519: u16 = 29;
    const TLS13_VERSION: u16 = 0x0304;

    #[test]
    fn parses_client_hello_from_tls_record() {
        let record = tls_record(sealed_client_hello(
            "www.google.com",
            &ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap(),
            0x66778899,
            [1, 8, 24],
        ));

        let hello = parse_client_hello_record(&record).unwrap();

        assert_eq!(hello.server_name().unwrap(), Some("www.google.com"));
        assert!(hello.supports_tls13().unwrap());
    }

    #[test]
    fn accepts_reality_client_hello_record() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let server = Server::new(server_settings(short_id.clone()));
        let record = tls_record(sealed_client_hello(
            "www.google.com",
            &short_id,
            0x66778899,
            [1, 8, 24],
        ));

        let accepted = server.accept_client_hello_record(&record).unwrap();

        assert_eq!(accepted.server_name, "www.google.com");
        assert_eq!(accepted.metadata.short_id, short_id.padded_bytes());
    }

    #[test]
    fn rejects_invalid_tls_record_header() {
        let err = parse_client_hello_record(&[0x17, 0x03, 0x03, 0, 0]).unwrap_err();

        assert!(matches!(
            err,
            ZrayError::Protocol {
                protocol: "reality",
                reason: "client hello record is invalid"
            }
        ));
    }

    #[test]
    fn client_seals_client_hello_record_accepted_by_server() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let client_private = PrivateKey::from_bytes([42; 32]);
        let client_public = client_private.public_key();
        let mut record = tls_record(client_hello_with_extensions(vec![
            server_name_extension("www.google.com"),
            supported_versions_extension(vec![TLS13_VERSION]),
            key_share_extension(client_public),
        ]));
        let client = Client::new(client_settings(short_id.clone()));
        let server = Server::new(server_settings(short_id.clone()));

        let sealed = client
            .seal_client_hello_record_at(&mut record, &client_private, [1, 8, 24], 0x66778899)
            .unwrap();
        let accepted = server.accept_client_hello_record(&record).unwrap();

        assert_eq!(sealed.metadata.short_id, short_id.padded_bytes());
        assert_eq!(accepted.metadata, sealed.metadata);
        assert_eq!(accepted.server_name, "www.google.com");
    }

    #[test]
    fn client_rejects_mismatched_client_hello_key_share() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let client_private = PrivateKey::from_bytes([42; 32]);
        let other_private = PrivateKey::from_bytes([43; 32]);
        let mut record = tls_record(client_hello_with_extensions(vec![
            server_name_extension("www.google.com"),
            supported_versions_extension(vec![TLS13_VERSION]),
            key_share_extension(other_private.public_key()),
        ]));
        let client = Client::new(client_settings(short_id));

        let err = client
            .seal_client_hello_record_at(&mut record, &client_private, [1, 8, 24], 0x66778899)
            .unwrap_err();

        assert!(matches!(
            err,
            ZrayError::Protocol {
                protocol: "reality",
                reason: "client hello key share is unexpected"
            }
        ));
    }

    #[test]
    fn client_settings_name_the_browser() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let mut settings = client_settings(short_id);
        settings.fingerprint = Some("Safari".to_owned());

        let browser = settings.browser().unwrap();

        assert_eq!(browser.name, "safari");
    }

    #[test]
    fn server_decision_accepts_valid_reality_record() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let server = Server::new(server_settings(short_id.clone()));
        let record = tls_record(sealed_client_hello(
            "www.google.com",
            &short_id,
            0x66778899,
            [1, 8, 24],
        ));

        let decision = server.decide_client_hello_record(&record).unwrap();

        match decision {
            RealityServerDecision::Accepted(accepted) => {
                assert_eq!(accepted.metadata.short_id, short_id.padded_bytes());
            }
            RealityServerDecision::Fallback(fallback) => {
                panic!("unexpected fallback: {fallback:?}");
            }
        }
    }

    #[test]
    fn server_decision_falls_back_for_rejected_reality_record() {
        let accepted_short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let client_short_id = ShortId::from_hex("aaaaaaaaaaaaaaaa").unwrap();
        let server = Server::new(server_settings(accepted_short_id));
        let record = tls_record(sealed_client_hello(
            "www.google.com",
            &client_short_id,
            0x66778899,
            [1, 8, 24],
        ));

        let decision = server.decide_client_hello_record(&record).unwrap();

        match decision {
            RealityServerDecision::Accepted(accepted) => {
                panic!("unexpected accept: {accepted:?}");
            }
            RealityServerDecision::Fallback(fallback) => {
                assert_eq!(fallback.destination, "www.google.com:443");
                assert_eq!(fallback.reason, "client short id is rejected");
            }
        }
    }

    #[test]
    fn server_decision_keeps_incomplete_record_as_error() {
        let server = Server::new(server_settings(
            ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap(),
        ));
        let err = server.decide_client_hello_record(&[0x16]).unwrap_err();

        assert!(matches!(
            err,
            ZrayError::Protocol {
                protocol: "reality",
                reason: "client hello record is incomplete"
            }
        ));
    }

    #[tokio::test]
    async fn server_stream_decision_replays_accepted_record() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let record = tls_record(sealed_client_hello(
            "www.google.com",
            &short_id,
            0x66778899,
            [1, 8, 24],
        ));
        let (mut client, server_stream) = tokio::io::duplex(1024);
        let written = record.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&written).await.unwrap();
            client.write_all(b"after").await.unwrap();
            client.shutdown().await.unwrap();
        });
        let server = Server::new(server_settings(short_id));

        let RealityServerStreamDecision::Accepted {
            mut stream,
            accepted,
        } = server.decide_stream(server_stream).await.unwrap()
        else {
            panic!("expected accepted stream");
        };
        let mut replayed = Vec::new();
        stream.read_to_end(&mut replayed).await.unwrap();
        writer.await.unwrap();

        assert_eq!(accepted.server_name, "www.google.com");
        assert_eq!(&replayed[..record.len()], record.as_slice());
        assert_eq!(&replayed[record.len()..], b"after");
    }

    #[tokio::test]
    async fn server_stream_decision_replays_fallback_record() {
        let accepted_short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let client_short_id = ShortId::from_hex("aaaaaaaaaaaaaaaa").unwrap();
        let record = tls_record(sealed_client_hello(
            "www.google.com",
            &client_short_id,
            0x66778899,
            [1, 8, 24],
        ));
        let (mut client, server_stream) = tokio::io::duplex(1024);
        let written = record.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&written).await.unwrap();
            client.shutdown().await.unwrap();
        });
        let server = Server::new(server_settings(accepted_short_id));

        let RealityServerStreamDecision::Fallback {
            mut stream,
            fallback,
        } = server.decide_stream(server_stream).await.unwrap()
        else {
            panic!("expected fallback stream");
        };
        let mut replayed = Vec::new();
        stream.read_to_end(&mut replayed).await.unwrap();
        writer.await.unwrap();

        assert_eq!(fallback.reason, "client short id is rejected");
        assert_eq!(replayed, record);
    }

    #[test]
    fn parses_fallback_destinations() {
        assert_eq!(
            parse_fallback_destination("www.google.com:443").unwrap(),
            FallbackDestination {
                host: "www.google.com".to_owned(),
                port: 443,
            }
        );
        assert_eq!(
            parse_fallback_destination("[::1]:8443").unwrap(),
            FallbackDestination {
                host: "::1".to_owned(),
                port: 8443,
            }
        );
        assert!(parse_fallback_destination("missing-port").is_err());
    }

    #[test]
    fn builds_proxy_protocol_headers() {
        let source: SocketAddr = "192.0.2.10:12345".parse().unwrap();
        let destination: SocketAddr = "198.51.100.20:443".parse().unwrap();

        let v1 = proxy_protocol_header(1, source, destination).unwrap();
        assert_eq!(
            std::str::from_utf8(&v1).unwrap(),
            "PROXY TCP4 192.0.2.10 198.51.100.20 12345 443\r\n"
        );

        let v2 = proxy_protocol_header(2, source, destination).unwrap();
        assert_eq!(&v2[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(v2[12], 0x21);
        assert_eq!(v2[13], 0x11);
        assert_eq!(u16::from_be_bytes([v2[14], v2[15]]), 12);
        assert_eq!(&v2[16..20], &[192, 0, 2, 10]);
        assert_eq!(&v2[20..24], &[198, 51, 100, 20]);
        assert_eq!(u16::from_be_bytes([v2[24], v2[25]]), 12345);
        assert_eq!(u16::from_be_bytes([v2[26], v2[27]]), 443);
    }

    #[tokio::test]
    #[ignore = "requires local tcp listener"]
    async fn relays_fallback_stream_to_configured_destination() {
        let accepted_short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let client_short_id = ShortId::from_hex("aaaaaaaaaaaaaaaa").unwrap();
        let record = tls_record(sealed_client_hello(
            "www.google.com",
            &client_short_id,
            0x66778899,
            [1, 8, 24],
        ));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let destination = listener.local_addr().unwrap();
        let target = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            received
        });
        let (mut client, server_stream) = tokio::io::duplex(2048);
        let written = record.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&written).await.unwrap();
            client.shutdown().await.unwrap();
        });
        let server = Server::new(ServerSettings {
            destination: destination.to_string(),
            xver: 1,
            ..server_settings(accepted_short_id)
        });

        let RealityServerStreamDecision::Fallback { stream, fallback } =
            server.decide_stream(server_stream).await.unwrap()
        else {
            panic!("expected fallback stream");
        };
        let source: SocketAddr = "192.0.2.10:12345".parse().unwrap();
        let local: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let stats = server
            .relay_fallback_with_proxy_addresses(stream, fallback, source, local)
            .await
            .unwrap();
        writer.await.unwrap();
        let received = target.await.unwrap();

        let expected_proxy = proxy_protocol_header(1, source, local).unwrap();
        assert_eq!(&received[..expected_proxy.len()], expected_proxy.as_slice());
        assert_eq!(&received[expected_proxy.len()..], record.as_slice());
        assert_eq!(stats.uplink, record.len() as u64);
    }

    fn client_settings(short_id: ShortId) -> ClientSettings {
        ClientSettings {
            server_name: "www.google.com".to_owned(),
            public_key: PublicKeyBytes::from_base64_url(TEST_PUBLIC_KEY).unwrap(),
            short_id: Some(short_id),
            fingerprint: Some("chrome".to_owned()),
            spider_x: Some("/".to_owned()),
        }
    }

    fn server_settings(short_id: ShortId) -> ServerSettings {
        ServerSettings {
            private_key: PrivateKey::from_base64_url(TEST_PRIVATE_KEY).unwrap(),
            server_names: vec!["www.google.com".to_owned()],
            short_ids: vec![short_id],
            min_client_version: Some([1, 8, 0]),
            max_client_version: Some([1, 9, 0]),
            max_time_diff_secs: None,
            destination: "www.google.com:443".to_owned(),
            xver: 0,
        }
    }

    fn tls_record(handshake: Vec<u8>) -> Vec<u8> {
        let mut record = Vec::with_capacity(TLS_RECORD_HEADER_LEN + handshake.len());
        record.push(TLS_RECORD_HANDSHAKE);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn sealed_client_hello(
        server_name: &str,
        short_id: &ShortId,
        unix_time: u32,
        version: [u8; 3],
    ) -> Vec<u8> {
        let mut raw = client_hello_with_extensions(vec![
            server_name_extension(server_name),
            supported_versions_extension(vec![TLS13_VERSION]),
            key_share_extension(PublicKeyBytes::from_base64_url(TEST_PUBLIC_KEY).unwrap()),
        ]);
        let private = PrivateKey::from_base64_url(TEST_PRIVATE_KEY).unwrap();
        let public = PublicKeyBytes::from_base64_url(TEST_PUBLIC_KEY).unwrap();
        let auth_key = AuthKey::derive(&private.diffie_hellman(&public), &client_random());
        let metadata = ClientMetadata::new(version, unix_time, short_id);

        ClientHelloMut::parse(&mut raw)
            .unwrap()
            .seal_reality_metadata(&auth_key, metadata)
            .unwrap();
        raw
    }

    fn client_hello_with_extensions(extensions: Vec<Vec<u8>>) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&client_random());
        body.push(SEALED_METADATA_LEN as u8);
        body.extend_from_slice(&[0; SEALED_METADATA_LEN]);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.push(0);
        let extensions_len: usize = extensions.iter().map(Vec::len).sum();
        body.extend_from_slice(&(extensions_len as u16).to_be_bytes());
        for extension in extensions {
            body.extend_from_slice(&extension);
        }

        let mut raw = vec![1];
        let len = body.len();
        raw.extend_from_slice(&[
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]);
        raw.extend_from_slice(&body);
        raw
    }

    fn server_name_extension(name: &str) -> Vec<u8> {
        let mut name_list = Vec::new();
        name_list.push(0);
        name_list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        name_list.extend_from_slice(name.as_bytes());

        let mut data = Vec::new();
        data.extend_from_slice(&(name_list.len() as u16).to_be_bytes());
        data.extend_from_slice(&name_list);

        extension(EXTENSION_SERVER_NAME, data)
    }

    fn key_share_extension(public_key: PublicKeyBytes) -> Vec<u8> {
        let mut list = Vec::new();
        list.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());
        list.extend_from_slice(&(public_key.as_bytes().len() as u16).to_be_bytes());
        list.extend_from_slice(public_key.as_bytes());

        let mut data = Vec::new();
        data.extend_from_slice(&(list.len() as u16).to_be_bytes());
        data.extend_from_slice(&list);

        extension(EXTENSION_KEY_SHARE, data)
    }

    fn supported_versions_extension(versions: Vec<u16>) -> Vec<u8> {
        let mut data = Vec::new();
        data.push((versions.len() * 2) as u8);
        for version in versions {
            data.extend_from_slice(&version.to_be_bytes());
        }
        extension(EXTENSION_SUPPORTED_VERSIONS, data)
    }

    fn extension(extension_type: u16, data: Vec<u8>) -> Vec<u8> {
        let mut extension = Vec::new();
        extension.extend_from_slice(&extension_type.to_be_bytes());
        extension.extend_from_slice(&(data.len() as u16).to_be_bytes());
        extension.extend_from_slice(&data);
        extension
    }

    fn client_random() -> [u8; CLIENT_RANDOM_LEN] {
        [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ]
    }
}
