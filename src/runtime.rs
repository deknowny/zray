// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Tokio runtime integration.
//!
//! Runtime code owns task supervision, cancellation, listener loops, and
//! non-blocking tracing guards. Protocol modules should not depend on this
//! module to remain usable as library components.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;
use tracing::warn;
use tracing_appender::non_blocking::WorkerGuard;

use crate::config::{Config, InboundConfig, InboundProtocol, OutboundProtocol};
use crate::error::{Result, ZrayError};
use crate::io::{DatagramIo, RelayStats, StreamIo, copy_bidirectional, poll_drain};
use crate::net::{Destination, Host, Network};
use crate::proxy::{
    AcceptContext, ConnectContext, InboundService, OutboundService, freedom, socks, vless,
};
use crate::session::{Flow, Session, SessionMetadata};
use crate::transport::{ClientTransport, ServerTransport, reality};

/// Shared shutdown token used by runtime-owned tasks.
#[derive(Clone, Debug)]
pub struct ShutdownToken {
    inner: CancellationToken,
}

/// Runtime-owned TCP stream after optional transport wrapping.
#[derive(Debug)]
pub enum RuntimeStream {
    /// Raw TCP stream.
    Tcp { stream: TcpStream },
    /// VLESS stream over raw TCP.
    VlessTcp {
        stream: vless::OutboundStream<TcpStream>,
    },
    /// REALITY TLS 1.3 stream.
    Reality {
        stream: reality::RealityClientStream<TcpStream>,
    },
    /// VLESS stream over REALITY TLS 1.3.
    VlessReality {
        stream: vless::OutboundStream<reality::RealityClientStream<TcpStream>>,
    },
}

/// Stream wrapper that prepends a buffered protocol header to the first body
/// write, so that both leave in one record.
#[derive(Debug)]
pub struct PendingHeaderStream<S> {
    inner: S,
    header: BytesMut,
    write_buffer: BytesMut,
}

impl<S> PendingHeaderStream<S> {
    /// Creates a stream that writes `header` before the first body bytes.
    pub fn new(inner: S, header: BytesMut) -> Self {
        Self {
            inner,
            header,
            write_buffer: BytesMut::new(),
        }
    }
}

impl<S> AsyncRead for PendingHeaderStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, output)
    }
}

impl<S> AsyncWrite for PendingHeaderStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        ready!(poll_drain(
            Pin::new(&mut this.inner),
            cx,
            &mut this.write_buffer
        ))?;
        if this.header.is_empty() {
            return Pin::new(&mut this.inner).poll_write(cx, input);
        }
        this.write_buffer = std::mem::take(&mut this.header);
        this.write_buffer.extend_from_slice(input);
        // What the transport does not take now goes before the next write.
        if let Poll::Ready(Err(error)) =
            poll_drain(Pin::new(&mut this.inner), cx, &mut this.write_buffer)
        {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(input.len()))
    }

    /// The header alone is not sent: it waits for the first body bytes.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        ready!(poll_drain(
            Pin::new(&mut this.inner),
            cx,
            &mut this.write_buffer
        ))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for RuntimeStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            RuntimeStream::Tcp { stream } => std::pin::Pin::new(stream).poll_read(cx, output),
            RuntimeStream::VlessTcp { stream } => std::pin::Pin::new(stream).poll_read(cx, output),
            RuntimeStream::Reality { stream } => std::pin::Pin::new(stream).poll_read(cx, output),
            RuntimeStream::VlessReality { stream } => {
                std::pin::Pin::new(stream).poll_read(cx, output)
            }
        }
    }
}

impl AsyncWrite for RuntimeStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        input: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            RuntimeStream::Tcp { stream } => std::pin::Pin::new(stream).poll_write(cx, input),
            RuntimeStream::VlessTcp { stream } => std::pin::Pin::new(stream).poll_write(cx, input),
            RuntimeStream::Reality { stream } => std::pin::Pin::new(stream).poll_write(cx, input),
            RuntimeStream::VlessReality { stream } => {
                std::pin::Pin::new(stream).poll_write(cx, input)
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            RuntimeStream::Tcp { stream } => std::pin::Pin::new(stream).poll_flush(cx),
            RuntimeStream::VlessTcp { stream } => std::pin::Pin::new(stream).poll_flush(cx),
            RuntimeStream::Reality { stream } => std::pin::Pin::new(stream).poll_flush(cx),
            RuntimeStream::VlessReality { stream } => std::pin::Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            RuntimeStream::Tcp { stream } => std::pin::Pin::new(stream).poll_shutdown(cx),
            RuntimeStream::VlessTcp { stream } => std::pin::Pin::new(stream).poll_shutdown(cx),
            RuntimeStream::Reality { stream } => std::pin::Pin::new(stream).poll_shutdown(cx),
            RuntimeStream::VlessReality { stream } => std::pin::Pin::new(stream).poll_shutdown(cx),
        }
    }
}

impl ShutdownToken {
    /// Creates a new uncancelled shutdown token.
    pub fn new() -> Self {
        Self {
            inner: CancellationToken::new(),
        }
    }

    /// Requests cancellation for all child tokens and waiters.
    pub fn cancel(&self) {
        self.inner.cancel();
    }

    /// Waits until shutdown is requested.
    pub async fn cancelled(&self) {
        self.inner.cancelled().await;
    }
}

impl Default for ShutdownToken {
    fn default() -> Self {
        Self::new()
    }
}

/// Runtime-owned process state.
#[derive(Debug)]
pub struct RuntimeState {
    /// Shutdown token shared by supervised tasks.
    pub shutdown: ShutdownToken,
    /// Shared runtime counters.
    pub stats: Arc<RuntimeStats>,
    /// Guard for non-blocking tracing output. It must live until shutdown.
    pub log_guard: Option<WorkerGuard>,
}

impl RuntimeState {
    /// Creates runtime state without logging initialized.
    pub fn new() -> Self {
        Self {
            shutdown: ShutdownToken::new(),
            stats: Arc::new(RuntimeStats::new()),
            log_guard: None,
        }
    }

    /// Installs the non-blocking tracing guard.
    pub fn with_log_guard(mut self, guard: WorkerGuard) -> Self {
        self.log_guard = Some(guard);
        self
    }

    /// Runs supervised runtime tasks.
    pub async fn run(&self) -> Result<()> {
        Err(ZrayError::unimplemented("runtime::RuntimeState::run"))
    }

    /// Runs TCP inbound listeners from a normalized config until shutdown.
    pub async fn run_config(&self, config: Config) -> Result<()> {
        run_config(self, config).await
    }
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self::new()
    }
}

/// Atomic counters maintained by runtime-owned connection paths.
#[derive(Debug)]
pub struct RuntimeStats {
    accepted_streams: AtomicU64,
    closed_streams: AtomicU64,
    active_streams: AtomicU64,
    uplink_bytes: AtomicU64,
    downlink_bytes: AtomicU64,
    route_misses: AtomicU64,
    protocol_errors: AtomicU64,
}

impl RuntimeStats {
    /// Creates zeroed runtime counters.
    pub const fn new() -> Self {
        Self {
            accepted_streams: AtomicU64::new(0),
            closed_streams: AtomicU64::new(0),
            active_streams: AtomicU64::new(0),
            uplink_bytes: AtomicU64::new(0),
            downlink_bytes: AtomicU64::new(0),
            route_misses: AtomicU64::new(0),
            protocol_errors: AtomicU64::new(0),
        }
    }

    /// Records an accepted stream and increments the active stream count.
    pub fn record_stream_accepted(&self) {
        self.accepted_streams.fetch_add(1, Ordering::Relaxed);
        self.active_streams.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a closed stream and saturates the active stream count at zero.
    pub fn record_stream_closed(&self) {
        self.closed_streams.fetch_add(1, Ordering::Relaxed);
        #[allow(deprecated)] // its new name needs a newer Rust than the oldest supported one
        let _ = self
            .active_streams
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_sub(1))
            });
    }

    /// Adds relay byte counters produced by a completed copy operation.
    pub fn record_relay(&self, stats: RelayStats) {
        self.uplink_bytes.fetch_add(stats.uplink, Ordering::Relaxed);
        self.downlink_bytes
            .fetch_add(stats.downlink, Ordering::Relaxed);
    }

    /// Records a routing miss.
    pub fn record_route_miss(&self) {
        self.route_misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a protocol-level rejection.
    pub fn record_protocol_error(&self) {
        self.protocol_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns a point-in-time copy of runtime counters.
    pub fn snapshot(&self) -> RuntimeStatsSnapshot {
        RuntimeStatsSnapshot {
            accepted_streams: self.accepted_streams.load(Ordering::Relaxed),
            closed_streams: self.closed_streams.load(Ordering::Relaxed),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            uplink_bytes: self.uplink_bytes.load(Ordering::Relaxed),
            downlink_bytes: self.downlink_bytes.load(Ordering::Relaxed),
            route_misses: self.route_misses.load(Ordering::Relaxed),
            protocol_errors: self.protocol_errors.load(Ordering::Relaxed),
        }
    }
}

impl Default for RuntimeStats {
    fn default() -> Self {
        Self::new()
    }
}

/// Point-in-time runtime counter values.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RuntimeStatsSnapshot {
    /// Total streams accepted by runtime-owned inbound paths.
    pub accepted_streams: u64,
    /// Total streams closed by runtime-owned paths.
    pub closed_streams: u64,
    /// Streams currently considered active.
    pub active_streams: u64,
    /// Bytes copied from inbound side to outbound side.
    pub uplink_bytes: u64,
    /// Bytes copied from outbound side to inbound side.
    pub downlink_bytes: u64,
    /// Routing lookups that produced no outbound route.
    pub route_misses: u64,
    /// Protocol-level rejections observed at runtime boundaries.
    pub protocol_errors: u64,
}

/// Runs supported runtime listeners from a normalized config.
pub async fn run_config(state: &RuntimeState, config: Config) -> Result<()> {
    let outbounds = Arc::new(OutboundManager::from_config(&config));
    let mut tasks = Vec::new();

    for inbound in config.inbounds {
        let outbounds = Arc::clone(&outbounds);
        let stats = Arc::clone(&state.stats);
        let shutdown = state.shutdown.clone();
        tasks.push(tokio::spawn(async move {
            run_inbound(inbound, outbounds, stats, shutdown).await
        }));
    }

    if tasks.is_empty() {
        warn!(inbound_count = 0, "runtime has no supported inbound");
        return Err(ZrayError::Protocol {
            protocol: "runtime",
            reason: "inbound is missing",
        });
    }

    tokio::select! {
        _ = state.shutdown.cancelled() => Ok(()),
        result = first_task_result(tasks) => result,
    }
}

async fn first_task_result(tasks: Vec<tokio::task::JoinHandle<Result<()>>>) -> Result<()> {
    for task in tasks {
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                warn!(task_joined = false, "runtime task failed");
                return Err(ZrayError::Protocol {
                    protocol: "runtime",
                    reason: "task failed",
                });
            }
        }
    }
    Ok(())
}

async fn run_inbound(
    inbound: InboundConfig,
    outbounds: Arc<OutboundManager>,
    stats: Arc<RuntimeStats>,
    shutdown: ShutdownToken,
) -> Result<()> {
    let bind = inbound_bind_addr(&inbound)?;
    match inbound.protocol {
        InboundProtocol::Socks(settings) => {
            run_socks_tcp_listener(settings, bind, outbounds, stats, shutdown).await
        }
        InboundProtocol::Vless { settings, reality } => {
            run_vless_tcp_listener(settings, reality, bind, outbounds, stats, shutdown).await
        }
    }
}

fn inbound_bind_addr(inbound: &InboundConfig) -> Result<SocketAddr> {
    let port = inbound.port.ok_or_else(|| {
        warn!(has_port = false, "inbound listen port is missing");
        ZrayError::Protocol {
            protocol: "runtime",
            reason: "inbound port is missing",
        }
    })?;
    let listen = inbound.listen.as_deref().unwrap_or("127.0.0.1");
    let ip = listen
        .parse::<IpAddr>()
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    Ok(SocketAddr::new(ip, port))
}

/// Runs one SOCKS TCP listener and dispatches accepted streams through the
/// configured outbound manager.
pub async fn run_socks_tcp_listener(
    settings: socks::Settings,
    bind: SocketAddr,
    outbounds: Arc<OutboundManager>,
    stats: Arc<RuntimeStats>,
    shutdown: ShutdownToken,
) -> Result<()> {
    let listener = TcpListener::bind(bind).await.map_err(|source| {
        warn!(bind = %bind, "socks tcp bind failed");
        ZrayError::io("socks tcp bind", source)
    })?;
    let inbound = Arc::new(socks::Inbound::new(settings));
    tracing::info!(bind = %bind, "socks listener started");

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            accepted = listener.accept() => {
                let (stream, peer) = accepted.map_err(|source| {
                    warn!(bind = %bind, "socks tcp accept failed");
                    ZrayError::io("socks tcp accept", source)
                })?;
                let inbound = Arc::clone(&inbound);
                let outbounds = Arc::clone(&outbounds);
                let stats = Arc::clone(&stats);
                let shutdown = shutdown.clone();
                tokio::spawn(async move {
                    stats.record_stream_accepted();
                    let result = handle_socks_tcp_stream(
                        inbound,
                        stream,
                        &outbounds,
                        &stats,
                        shutdown.clone(),
                    ).await;
                    if let Err(error) = result {
                        warn!(peer = %peer, error = %error, "socks stream failed");
                        stats.record_protocol_error();
                    }
                    stats.record_stream_closed();
                    drop(shutdown);
                });
            }
        }
    }
}

/// Runs one VLESS TCP listener and dispatches accepted streams through the
/// configured outbound manager.
pub async fn run_vless_tcp_listener(
    settings: vless::InboundSettings,
    reality: Option<reality::ServerSettings>,
    bind: SocketAddr,
    outbounds: Arc<OutboundManager>,
    stats: Arc<RuntimeStats>,
    shutdown: ShutdownToken,
) -> Result<()> {
    let listener = TcpListener::bind(bind).await.map_err(|source| {
        warn!(bind = %bind, "vless tcp bind failed");
        ZrayError::io("vless tcp bind", source)
    })?;
    let inbound = Arc::new(vless::Inbound::new(settings)?);
    let reality = reality.map(reality::Server::new).map(Arc::new);
    tracing::info!(
        bind = %bind,
        has_reality = reality.is_some(),
        "vless listener started"
    );

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            accepted = listener.accept() => {
                let (stream, peer) = accepted.map_err(|source| {
                    warn!(bind = %bind, "vless tcp accept failed");
                    ZrayError::io("vless tcp accept", source)
                })?;
                let inbound = Arc::clone(&inbound);
                let reality = reality.clone();
                let outbounds = Arc::clone(&outbounds);
                let stats = Arc::clone(&stats);
                let shutdown = shutdown.clone();
                tokio::spawn(async move {
                    stats.record_stream_accepted();
                    let result = handle_vless_tcp_stream(
                        inbound,
                        reality,
                        stream,
                        &outbounds,
                        &stats,
                    ).await;
                    if let Err(error) = result {
                        warn!(peer = %peer, error = %error, "vless stream failed");
                        stats.record_protocol_error();
                    }
                    stats.record_stream_closed();
                    drop(shutdown);
                });
            }
        }
    }
}

async fn handle_socks_tcp_stream(
    inbound: Arc<socks::Inbound>,
    stream: TcpStream,
    outbounds: &OutboundManager,
    stats: &RuntimeStats,
    shutdown: ShutdownToken,
) -> Result<RelayStats> {
    let udp_socket = if inbound.settings().udp_enabled {
        Some(bind_socks_udp_socket(&stream).await?)
    } else {
        None
    };
    let session = match udp_socket.as_ref() {
        Some(socket) => {
            inbound
                .accept_with_udp_bind(
                    stream,
                    AcceptContext { metadata: None },
                    socket
                        .local_addr()
                        .map_err(|source| ZrayError::io("socks udp local addr", source))?,
                )
                .await?
        }
        None => {
            inbound
                .accept(stream, AcceptContext { metadata: None })
                .await?
        }
    };
    if session.metadata.network == Network::Udp {
        let socket = udp_socket.ok_or(ZrayError::Protocol {
            protocol: "runtime",
            reason: "socks udp socket is missing",
        })?;
        return relay_socks_udp_session(session, socket, outbounds, stats, shutdown).await;
    }
    relay_stream(session, outbounds, stats).await
}

async fn bind_socks_udp_socket(stream: &TcpStream) -> Result<UdpSocket> {
    let tcp_local = stream
        .local_addr()
        .map_err(|source| ZrayError::io("socks tcp local addr", source))?;
    let bind = SocketAddr::new(tcp_local.ip(), 0);
    UdpSocket::bind(bind).await.map_err(|source| {
        warn!(bind = %bind, "socks udp bind failed");
        ZrayError::io("socks udp bind", source)
    })
}

async fn relay_socks_udp_session(
    mut session: Session<TcpStream>,
    socket: UdpSocket,
    outbounds: &OutboundManager,
    stats: &RuntimeStats,
    shutdown: ShutdownToken,
) -> Result<RelayStats> {
    let mut total = RelayStats::default();
    let mut control = [0; 1];
    let mut packet = vec![0; 65_536];
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(total),
            control_read = session.stream.read(&mut control) => {
                match control_read {
                    Ok(0) => return Ok(total),
                    Ok(_) => continue,
                    Err(source) => return Err(ZrayError::io("socks udp control read", source)),
                }
            }
            received = socket.recv_from(&mut packet) => {
                let (packet_len, peer) = received.map_err(|source| {
                    warn!(buffer_len = packet.len(), "socks udp recv failed");
                    ZrayError::io("socks udp recv", source)
                })?;
                let datagram = match socks::decode_udp_datagram(&packet[..packet_len]) {
                    Ok(datagram) => datagram,
                    Err(error) => {
                        warn!(peer = %peer, error = %error, "socks udp packet rejected");
                        stats.record_protocol_error();
                        continue;
                    }
                };
                let outbound_tag = match outbounds.default_tag() {
                    Some(tag) => tag,
                    None => {
                        warn!(peer = %peer, "socks udp outbound is missing");
                        stats.record_route_miss();
                        continue;
                    }
                };
                let mut outbound = outbounds
                    .connect_udp_tag(outbound_tag, &datagram.destination)
                    .await?;
                let uplink = datagram.payload.len() as u64;
                outbound.send_datagram(datagram).await?;
                let response = outbound.recv_datagram().await?;
                let downlink = response.payload.len() as u64;
                let encoded = socks::encode_udp_datagram(&response)?;
                socket.send_to(&encoded, peer).await.map_err(|source| {
                    warn!(packet_len = encoded.len(), peer = %peer, "socks udp send failed");
                    ZrayError::io("socks udp send", source)
                })?;
                let delta = RelayStats { uplink, downlink };
                total.uplink += delta.uplink;
                total.downlink += delta.downlink;
                stats.record_relay(delta);
            }
        }
    }
}

async fn handle_vless_tcp_stream(
    inbound: Arc<vless::Inbound>,
    reality: Option<Arc<reality::Server>>,
    stream: TcpStream,
    outbounds: &OutboundManager,
    stats: &RuntimeStats,
) -> Result<RelayStats> {
    match reality {
        Some(reality) => {
            let stream = reality.wrap_server(stream).await?;
            let session = inbound
                .accept_with_response(stream, AcceptContext { metadata: None }, Default::default())
                .await?;
            relay_vless_session(session, outbounds, stats).await
        }
        None => {
            let session = inbound
                .accept_with_response(stream, AcceptContext { metadata: None }, Default::default())
                .await?;
            relay_vless_session(session, outbounds, stats).await
        }
    }
}

async fn relay_vless_session<S>(
    session: Session<S>,
    outbounds: &OutboundManager,
    stats: &RuntimeStats,
) -> Result<RelayStats>
where
    S: StreamIo + 'static,
{
    if session.metadata.flow.as_ref() == Some(&Flow::XtlsRprxVision) {
        let user = session.metadata.user.clone().ok_or_else(|| {
            warn!(has_user = false, "vless vision session user is missing");
            ZrayError::Protocol {
                protocol: "runtime",
                reason: "vless vision session user is missing",
            }
        })?;
        let metadata = session.metadata;
        let is_mux = is_mux_destination(&metadata.destination);
        let stream = vless::OutboundStream::new_vision_body(session.stream, user);
        let session = Session::new(stream, metadata);
        if is_mux {
            relay_mux_stream(session, outbounds, stats).await
        } else {
            relay_stream(session, outbounds, stats).await
        }
    } else if is_mux_destination(&session.metadata.destination) {
        relay_mux_stream(session, outbounds, stats).await
    } else {
        relay_stream(session, outbounds, stats).await
    }
}

fn is_mux_destination(destination: &Destination) -> bool {
    matches!(
        &destination.host,
        Host::Domain(domain) if domain == "v1.mux.cool"
    )
}

/// Runtime-owned outbound registry built from normalized config.
#[derive(Clone, Debug)]
pub struct OutboundManager {
    outbounds: HashMap<String, RuntimeOutbound>,
    default_tag: Option<String>,
}

impl OutboundManager {
    /// Builds an outbound manager from normalized config entries.
    pub fn from_config(config: &Config) -> Self {
        let mut outbounds = HashMap::new();
        let mut default_tag = None;

        for (index, outbound) in config.outbounds.iter().enumerate() {
            let tag = outbound
                .tag
                .clone()
                .unwrap_or_else(|| format!("outbound:{index}"));
            if default_tag.is_none() {
                default_tag = Some(tag.clone());
            }
            let runtime = RuntimeOutbound::from_protocol(&outbound.protocol);
            outbounds.insert(tag, runtime);
        }

        Self {
            outbounds,
            default_tag,
        }
    }

    /// Returns the tag used for every session: the first configured outbound.
    pub fn default_tag(&self) -> Option<&str> {
        self.default_tag.as_deref()
    }

    /// Connects a TCP session through a tagged outbound.
    pub async fn connect_tag(
        &self,
        tag: &str,
        destination: &Destination,
        context: ConnectContext,
    ) -> Result<Session<RuntimeStream>> {
        let outbound = self.outbounds.get(tag).ok_or_else(|| {
            warn!(tag, "outbound tag is missing");
            ZrayError::RouteNotFound
        })?;
        outbound.connect(destination, context).await
    }

    /// Connects a TCP session through the default outbound.
    pub async fn connect_default(
        &self,
        destination: &Destination,
        context: ConnectContext,
    ) -> Result<Session<RuntimeStream>> {
        let tag = self.default_tag.as_deref().ok_or_else(|| {
            warn!(has_default = false, "default outbound is missing");
            ZrayError::RouteNotFound
        })?;
        self.connect_tag(tag, destination, context).await
    }

    /// Opens a UDP packet path through a tagged outbound.
    pub async fn connect_udp_tag(
        &self,
        tag: &str,
        destination: &Destination,
    ) -> Result<RuntimeDatagramIo> {
        let outbound = self.outbounds.get(tag).ok_or_else(|| {
            warn!(tag, "outbound tag is missing");
            ZrayError::RouteNotFound
        })?;
        outbound.connect_udp(destination).await
    }
}

/// Concrete runtime outbound implementations.
#[derive(Clone, Debug)]
// There are a few of these per process, so the size does not matter.
#[allow(clippy::large_enum_variant)]
pub enum RuntimeOutbound {
    /// Direct freedom outbound.
    Freedom(freedom::Outbound),
    /// VLESS outbound plus its configured upstream server endpoint.
    Vless {
        /// VLESS protocol encoder.
        outbound: vless::Outbound,
        /// Upstream VLESS server destination.
        server: Destination,
        /// Whether config requested REALITY transport wrapping.
        has_reality: bool,
    },
}

impl RuntimeOutbound {
    fn from_protocol(protocol: &OutboundProtocol) -> Self {
        match protocol {
            OutboundProtocol::Freedom(settings) => {
                Self::Freedom(freedom::Outbound::new(settings.clone()))
            }
            OutboundProtocol::Vless {
                settings,
                server,
                reality,
            } => Self::Vless {
                outbound: vless::Outbound::new(
                    settings.clone(),
                    reality.clone().map(reality::Client::new),
                ),
                server: server.clone(),
                has_reality: reality.is_some(),
            },
        }
    }

    async fn connect(
        &self,
        destination: &Destination,
        context: ConnectContext,
    ) -> Result<Session<RuntimeStream>> {
        match self {
            Self::Freedom(outbound) => {
                let session = outbound.connect(destination, context).await?;
                Ok(Session::new(
                    RuntimeStream::Tcp {
                        stream: session.stream,
                    },
                    session.metadata,
                ))
            }
            Self::Vless {
                outbound,
                server,
                has_reality,
            } => {
                let stream = connect_tcp_destination(server, "vless upstream connect").await?;
                if *has_reality {
                    let reality = outbound.reality().ok_or(ZrayError::Protocol {
                        protocol: "runtime",
                        reason: "reality client transport is missing",
                    })?;
                    let server_name = reality_server_name(reality, server);
                    let stream = reality.wrap_client(stream, &server_name).await?;
                    let session = outbound
                        .connect_stream_lazy(stream, destination.clone(), context)
                        .await?;
                    Ok(Session::new(
                        RuntimeStream::VlessReality {
                            stream: session.stream,
                        },
                        session.metadata,
                    ))
                } else {
                    let session = outbound
                        .connect_stream_lazy(stream, destination.clone(), context)
                        .await?;
                    Ok(Session::new(
                        RuntimeStream::VlessTcp {
                            stream: session.stream,
                        },
                        session.metadata,
                    ))
                }
            }
        }
    }

    async fn connect_udp(&self, destination: &Destination) -> Result<RuntimeDatagramIo> {
        match self {
            Self::Freedom(outbound) => outbound
                .connect_udp(destination)
                .await
                .map(RuntimeDatagramIo::Freedom),
            Self::Vless { .. } => {
                if destination.network != Network::Udp {
                    warn!(network = ?destination.network, "vless udp destination is invalid");
                    return Err(ZrayError::Protocol {
                        protocol: "runtime",
                        reason: "udp destination is invalid",
                    });
                }
                self.connect_xudp(destination).await
            }
        }
    }

    async fn connect_xudp(&self, _destination: &Destination) -> Result<RuntimeDatagramIo> {
        let Self::Vless {
            outbound,
            server,
            has_reality,
        } = self
        else {
            unreachable!("xudp is only available for vless outbound")
        };
        let mux_destination = Destination::tcp(Host::Domain("v1.mux.cool".to_owned()), 0);
        let stream = connect_tcp_destination(server, "vless xudp upstream connect").await?;
        if *has_reality {
            let reality = outbound.reality().ok_or(ZrayError::Protocol {
                protocol: "runtime",
                reason: "reality client transport is missing",
            })?;
            let server_name = reality_server_name(reality, server);
            let stream = reality.wrap_client(stream, &server_name).await?;
            let header = vless::encode_request_header(&outbound.request_header(mux_destination))?;
            let stream = PendingHeaderStream::new(stream, header);
            let stream = if outbound.settings().flow.as_ref() == Some(&Flow::XtlsRprxVision)
                || outbound.settings().user.flow.as_ref() == Some(&Flow::XtlsRprxVision)
            {
                vless::OutboundStream::new_vision(stream, outbound.settings().user.id.clone())
            } else {
                vless::OutboundStream::new(stream)
            };
            Ok(RuntimeDatagramIo::VlessRealityXudp(VlessXudpPacketIo::new(
                stream,
            )))
        } else {
            let header = vless::encode_request_header(&outbound.request_header(mux_destination))?;
            let stream = PendingHeaderStream::new(stream, header);
            let stream = if outbound.settings().flow.as_ref() == Some(&Flow::XtlsRprxVision)
                || outbound.settings().user.flow.as_ref() == Some(&Flow::XtlsRprxVision)
            {
                vless::OutboundStream::new_vision(stream, outbound.settings().user.id.clone())
            } else {
                vless::OutboundStream::new(stream)
            };
            Ok(RuntimeDatagramIo::VlessTcpXudp(VlessXudpPacketIo::new(
                stream,
            )))
        }
    }
}

/// Runtime-owned UDP packet path opened by an outbound.
#[derive(Debug)]
// One per UDP association; it is moved once, when the association opens.
#[allow(clippy::large_enum_variant)]
pub enum RuntimeDatagramIo {
    /// Direct freedom UDP packet path.
    Freedom(freedom::UdpPacketIo),
    /// VLESS UDP packets carried over one TCP stream.
    VlessTcp(VlessUdpPacketIo<vless::OutboundStream<TcpStream>>),
    /// XUDP packets carried over one VLESS TCP stream.
    VlessTcpXudp(VlessXudpPacketIo<vless::OutboundStream<PendingHeaderStream<TcpStream>>>),
    /// XUDP packets carried over one VLESS REALITY stream.
    VlessRealityXudp(
        VlessXudpPacketIo<
            vless::OutboundStream<PendingHeaderStream<reality::RealityClientStream<TcpStream>>>,
        >,
    ),
}

impl DatagramIo for RuntimeDatagramIo {
    async fn recv_datagram(&mut self) -> Result<crate::session::Datagram> {
        match self {
            Self::Freedom(inner) => inner.recv_datagram().await,
            Self::VlessTcp(inner) => inner.recv_datagram().await,
            Self::VlessTcpXudp(inner) => inner.recv_datagram().await,
            Self::VlessRealityXudp(inner) => inner.recv_datagram().await,
        }
    }

    async fn send_datagram(&mut self, datagram: crate::session::Datagram) -> Result<()> {
        match self {
            Self::Freedom(inner) => inner.send_datagram(datagram).await,
            Self::VlessTcp(inner) => inner.send_datagram(datagram).await,
            Self::VlessTcpXudp(inner) => inner.send_datagram(datagram).await,
            Self::VlessRealityXudp(inner) => inner.send_datagram(datagram).await,
        }
    }
}

/// VLESS UDP packet IO carried over one established VLESS stream.
#[derive(Debug)]
pub struct VlessUdpPacketIo<S> {
    stream: S,
    destination: Destination,
}

/// XUDP packet IO carried over one established VLESS Mux stream.
#[derive(Debug)]
pub struct VlessXudpPacketIo<S> {
    stream: S,
    opened: bool,
    last_destination: Option<Destination>,
}

impl<S> VlessXudpPacketIo<S> {
    /// Creates an XUDP packet path.
    pub const fn new(stream: S) -> Self {
        Self {
            stream,
            opened: false,
            last_destination: None,
        }
    }
}

impl<S> DatagramIo for VlessXudpPacketIo<S>
where
    S: StreamIo + 'static,
{
    async fn recv_datagram(&mut self) -> Result<crate::session::Datagram> {
        let frame = vless::xudp::read_frame(&mut self.stream).await?;
        let destination = frame
            .metadata
            .target
            .clone()
            .or_else(|| self.last_destination.clone())
            .ok_or_else(|| {
                warn!(has_target = false, "xudp response target is missing");
                ZrayError::Protocol {
                    protocol: "xudp",
                    reason: "response target is missing",
                }
            })?;
        self.last_destination = Some(destination.clone());
        Ok(crate::session::Datagram::new(destination, frame.payload))
    }

    async fn send_datagram(&mut self, datagram: crate::session::Datagram) -> Result<()> {
        let status = if self.opened {
            vless::xudp::XudpStatus::Keep
        } else {
            self.opened = true;
            vless::xudp::XudpStatus::New
        };
        self.last_destination = Some(datagram.destination.clone());
        let frame = vless::xudp::data_frame(
            0,
            status,
            Some(datagram.destination),
            Some([0; 8]),
            datagram.payload,
        );
        vless::xudp::write_frame(&mut self.stream, &frame).await?;
        self.stream
            .flush()
            .await
            .map_err(|source| ZrayError::io("xudp stream flush", source))
    }
}

impl<S> VlessUdpPacketIo<S> {
    /// Creates a VLESS UDP packet path for one destination.
    pub const fn new(stream: S, destination: Destination) -> Self {
        Self {
            stream,
            destination,
        }
    }
}

impl<S> DatagramIo for VlessUdpPacketIo<S>
where
    S: StreamIo + 'static,
{
    async fn recv_datagram(&mut self) -> Result<crate::session::Datagram> {
        let payload = vless::read_udp_packet(&mut self.stream).await?;
        Ok(crate::session::Datagram::new(
            self.destination.clone(),
            payload,
        ))
    }

    async fn send_datagram(&mut self, datagram: crate::session::Datagram) -> Result<()> {
        if datagram.destination != self.destination {
            warn!(
                expected_port = self.destination.port,
                actual_port = datagram.destination.port,
                "vless udp destination changed"
            );
            return Err(ZrayError::Protocol {
                protocol: "runtime",
                reason: "vless udp destination changed",
            });
        }
        vless::write_udp_packet(&mut self.stream, &datagram.payload).await
    }
}

fn reality_server_name(client: &reality::Client, server: &Destination) -> String {
    if !client.settings().server_name.is_empty() {
        return client.settings().server_name.clone();
    }
    match &server.host {
        Host::Domain(domain) => domain.clone(),
        Host::Ip(ip) => ip.to_string(),
    }
}

/// Connects a destination using a raw TCP socket.
pub async fn connect_tcp_destination(
    destination: &Destination,
    context: &'static str,
) -> Result<TcpStream> {
    if destination.network != Network::Tcp {
        warn!(network = ?destination.network, "tcp destination network is invalid");
        return Err(ZrayError::Protocol {
            protocol: "runtime",
            reason: "tcp destination is invalid",
        });
    }
    match &destination.host {
        Host::Ip(ip) => TcpStream::connect(SocketAddr::new(*ip, destination.port))
            .await
            .map_err(|source| ZrayError::io(context, source)),
        Host::Domain(domain) => TcpStream::connect((domain.as_str(), destination.port))
            .await
            .map_err(|source| ZrayError::io(context, source)),
    }
}

/// Relays a stream session through the default outbound.
pub async fn relay_stream<S>(
    mut session: Session<S>,
    outbounds: &OutboundManager,
    stats: &RuntimeStats,
) -> Result<RelayStats>
where
    S: StreamIo + 'static,
{
    let tag = outbounds.default_tag().ok_or(ZrayError::RouteNotFound)?;
    let destination = session.metadata.destination.clone();
    let mut outbound = outbounds
        .connect_tag(
            tag,
            &destination,
            ConnectContext {
                metadata: Some(session.metadata.clone()),
            },
        )
        .await?;
    let relay = copy_bidirectional(&mut session.stream, &mut outbound.stream).await?;
    stats.record_relay(relay);
    Ok(relay)
}

async fn relay_mux_stream<S>(
    mut session: Session<S>,
    outbounds: &OutboundManager,
    stats: &RuntimeStats,
) -> Result<RelayStats>
where
    S: StreamIo + 'static,
{
    let mut total = RelayStats::default();
    let mut recorded = RelayStats::default();
    let mut sessions: HashMap<u16, Session<RuntimeStream>> = HashMap::new();
    loop {
        let frame = match vless::mux::read_frame(&mut session.stream).await {
            Ok(frame) => frame,
            Err(ZrayError::Io { .. }) => return Ok(total),
            Err(error) => return Err(error),
        };
        match frame.metadata.status {
            vless::mux::MuxStatus::KeepAlive => {}
            vless::mux::MuxStatus::End => {
                if let Some(mut outbound) = sessions.remove(&frame.metadata.session_id) {
                    flush_mux_response(
                        &mut session.stream,
                        frame.metadata.session_id,
                        &mut outbound,
                        &mut total,
                    )
                    .await?;
                    record_mux_delta(stats, total, &mut recorded);
                    outbound
                        .stream
                        .shutdown()
                        .await
                        .map_err(|source| ZrayError::io("mux outbound shutdown", source))?;
                    vless::mux::write_frame(
                        &mut session.stream,
                        &vless::mux::end_frame(frame.metadata.session_id, false),
                    )
                    .await?;
                }
            }
            vless::mux::MuxStatus::Keep => {
                if let Some(outbound) = sessions.get_mut(&frame.metadata.session_id) {
                    relay_mux_payload(
                        &mut session.stream,
                        frame.metadata.session_id,
                        outbound,
                        &frame.payload,
                        &mut total,
                    )
                    .await?;
                    record_mux_delta(stats, total, &mut recorded);
                } else if let Some(destination) = frame.metadata.target.clone() {
                    if destination.network == Network::Udp {
                        relay_xudp_payload(
                            &mut session.stream,
                            frame.metadata.session_id,
                            destination,
                            &frame.payload,
                            outbounds,
                            &mut total,
                        )
                        .await?;
                        record_mux_delta(stats, total, &mut recorded);
                    } else {
                        warn!(
                            session_id = frame.metadata.session_id,
                            "mux keep frame has no active runtime session"
                        );
                        vless::mux::write_frame(
                            &mut session.stream,
                            &vless::mux::end_frame(frame.metadata.session_id, true),
                        )
                        .await?;
                    }
                } else {
                    warn!(
                        session_id = frame.metadata.session_id,
                        "mux keep frame has no active runtime session"
                    );
                    vless::mux::write_frame(
                        &mut session.stream,
                        &vless::mux::end_frame(frame.metadata.session_id, true),
                    )
                    .await?;
                }
            }
            vless::mux::MuxStatus::New => {
                let Some(destination) = frame.metadata.target.clone() else {
                    warn!(
                        session_id = frame.metadata.session_id,
                        "mux new frame target is missing"
                    );
                    vless::mux::write_frame(
                        &mut session.stream,
                        &vless::mux::end_frame(frame.metadata.session_id, true),
                    )
                    .await?;
                    continue;
                };
                if destination.network != Network::Tcp {
                    if destination.network == Network::Udp {
                        relay_xudp_payload(
                            &mut session.stream,
                            frame.metadata.session_id,
                            destination,
                            &frame.payload,
                            outbounds,
                            &mut total,
                        )
                        .await?;
                        record_mux_delta(stats, total, &mut recorded);
                        continue;
                    }
                    warn!(
                        session_id = frame.metadata.session_id,
                        network = ?destination.network,
                        "mux target network is unsupported"
                    );
                    vless::mux::write_frame(
                        &mut session.stream,
                        &vless::mux::end_frame(frame.metadata.session_id, true),
                    )
                    .await?;
                    continue;
                }
                let mut outbound = outbounds
                    .connect_default(
                        &destination,
                        ConnectContext {
                            metadata: Some(SessionMetadata::new(destination.clone())),
                        },
                    )
                    .await?;
                relay_mux_payload(
                    &mut session.stream,
                    frame.metadata.session_id,
                    &mut outbound,
                    &frame.payload,
                    &mut total,
                )
                .await?;
                sessions.insert(frame.metadata.session_id, outbound);
                record_mux_delta(stats, total, &mut recorded);
            }
        }
    }
}

async fn relay_xudp_payload<S>(
    mux_stream: &mut S,
    session_id: u16,
    destination: Destination,
    payload: &[u8],
    outbounds: &OutboundManager,
    total: &mut RelayStats,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    if payload.is_empty() {
        return Ok(());
    }
    let tag = outbounds.default_tag().ok_or(ZrayError::RouteNotFound)?;
    let mut outbound = outbounds.connect_udp_tag(tag, &destination).await?;
    outbound
        .send_datagram(crate::session::Datagram::new(
            destination,
            Bytes::copy_from_slice(payload),
        ))
        .await?;
    total.uplink += payload.len() as u64;
    let response = outbound.recv_datagram().await?;
    total.downlink += response.payload.len() as u64;
    let frame = vless::xudp::data_frame(
        session_id,
        vless::xudp::XudpStatus::Keep,
        Some(response.destination),
        None,
        response.payload,
    );
    vless::xudp::write_frame(mux_stream, &frame).await
}

fn record_mux_delta(stats: &RuntimeStats, total: RelayStats, recorded: &mut RelayStats) {
    let delta = RelayStats {
        uplink: total.uplink.saturating_sub(recorded.uplink),
        downlink: total.downlink.saturating_sub(recorded.downlink),
    };
    if delta.uplink != 0 || delta.downlink != 0 {
        stats.record_relay(delta);
        *recorded = total;
    }
}

async fn relay_mux_payload<S>(
    mux_stream: &mut S,
    session_id: u16,
    outbound: &mut Session<RuntimeStream>,
    payload: &[u8],
    total: &mut RelayStats,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    if !payload.is_empty() {
        outbound
            .stream
            .write_all(payload)
            .await
            .map_err(|source| ZrayError::io("mux outbound write", source))?;
        outbound
            .stream
            .flush()
            .await
            .map_err(|source| ZrayError::io("mux outbound flush", source))?;
        total.uplink += payload.len() as u64;
    }
    flush_mux_response(mux_stream, session_id, outbound, total).await
}

async fn flush_mux_response<S>(
    mux_stream: &mut S,
    session_id: u16,
    outbound: &mut Session<RuntimeStream>,
    total: &mut RelayStats,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut buf = [0; 16 * 1024];
    let mut read_any = false;
    loop {
        let wait = if read_any {
            Duration::from_millis(5)
        } else {
            Duration::from_millis(250)
        };
        let read = match tokio::time::timeout(wait, outbound.stream.read(&mut buf)).await {
            Ok(Ok(0)) => {
                vless::mux::write_frame(mux_stream, &vless::mux::end_frame(session_id, false))
                    .await?;
                return Ok(());
            }
            Ok(Ok(read)) => read,
            Ok(Err(source)) => return Err(ZrayError::io("mux outbound read", source)),
            Err(_) => return Ok(()),
        };
        read_any = true;
        total.downlink += read as u64;
        vless::mux::write_frame(
            mux_stream,
            &vless::mux::data_frame(
                session_id,
                vless::mux::MuxStatus::Keep,
                None,
                Bytes::copy_from_slice(&buf[..read]),
            ),
        )
        .await?;
    }
}

/// Relays one SOCKS UDP packet through a datagram outbound and encodes the
/// response back into SOCKS UDP wire format.
pub async fn relay_socks_udp_packet<I>(outbound: &mut I, packet: &[u8]) -> Result<BytesMut>
where
    I: DatagramIo,
{
    let datagram = socks::decode_udp_datagram(packet)?;
    outbound.send_datagram(datagram).await?;
    let response = outbound.recv_datagram().await?;
    socks::encode_udp_datagram(&response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::XrayConfig;
    use crate::net::{Destination, Host};
    use crate::proxy::vless::{
        VLESS_VERSION, VlessAddons, VlessRequestHeader, VlessRequestTarget, VlessResponseHeader,
        read_request_header, read_response_header, write_request_header, write_response_header,
    };
    use crate::proxy::{AcceptContext, InboundService};
    use crate::session::{Datagram, UserId};
    use crate::transport::ClientTransport;
    use crate::transport::reality::{
        Client as RealityClient, ClientSettings as RealityClientSettings, PublicKeyBytes, ShortId,
    };
    use bytes::Bytes;
    use std::thread;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    const PRIVATE_KEY: &str = "SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg";
    const PUBLIC_KEY: &str = "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ";

    #[test]
    fn runtime_stats_accumulate_from_multiple_threads() {
        let stats = Arc::new(RuntimeStats::new());
        let mut workers = Vec::new();
        for _ in 0..4 {
            let stats = Arc::clone(&stats);
            workers.push(thread::spawn(move || {
                for _ in 0..100 {
                    stats.record_stream_accepted();
                    stats.record_relay(RelayStats {
                        uplink: 7,
                        downlink: 11,
                    });
                    stats.record_stream_closed();
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }

        assert_eq!(
            stats.snapshot(),
            RuntimeStatsSnapshot {
                accepted_streams: 400,
                closed_streams: 400,
                active_streams: 0,
                uplink_bytes: 2800,
                downlink_bytes: 4400,
                route_misses: 0,
                protocol_errors: 0,
            }
        );
    }

    #[test]
    fn runtime_stats_active_streams_saturate_at_zero() {
        let stats = RuntimeStats::new();

        stats.record_stream_closed();
        stats.record_route_miss();
        stats.record_protocol_error();

        assert_eq!(
            stats.snapshot(),
            RuntimeStatsSnapshot {
                closed_streams: 1,
                route_misses: 1,
                protocol_errors: 1,
                ..RuntimeStatsSnapshot::default()
            }
        );
    }

    #[test]
    fn outbound_manager_builds_tagged_outbounds_from_config() {
        let config = Config::normalize(
            XrayConfig::from_json(
                r#"{
                    "outbounds": [{
                        "tag": "direct",
                        "protocol": "freedom",
                        "settings": { "domainStrategy": "UseIPv4" }
                    }]
                }"#,
            )
            .unwrap(),
        )
        .unwrap();

        let manager = OutboundManager::from_config(&config);

        assert_eq!(manager.default_tag(), Some("direct"));
        assert!(matches!(
            manager.outbounds.get("direct").unwrap(),
            RuntimeOutbound::Freedom(_)
        ));
    }

    #[tokio::test]
    async fn rejects_missing_outbound_tag() {
        let manager = OutboundManager {
            outbounds: HashMap::new(),
            default_tag: None,
        };
        let destination = Destination::tcp(Host::Domain("example.com".to_owned()), 443);

        assert!(matches!(
            manager
                .connect_tag("missing", &destination, ConnectContext { metadata: None })
                .await,
            Err(ZrayError::RouteNotFound)
        ));
    }

    #[tokio::test]
    async fn a_pending_header_loses_nothing_when_a_write_grows() {
        let (near, far) = duplex(50);
        let writer = PendingHeaderStream::new(near, BytesMut::from(&b"header"[..]));
        crate::io::growing_write::check(writer, far, b"header").await;
    }

    #[tokio::test]
    async fn relays_socks_udp_packet_through_datagram_io() {
        let destination = Destination::udp(Host::Domain("dns.example".to_owned()), 53);
        let packet = socks::encode_udp_datagram(&Datagram::new(
            destination.clone(),
            Bytes::from_static(b"query"),
        ))
        .unwrap();
        let mut outbound = EchoDatagramIo::default();

        let response = relay_socks_udp_packet(&mut outbound, &packet)
            .await
            .unwrap();
        let decoded = socks::decode_udp_datagram(&response).unwrap();

        assert_eq!(outbound.sent_destination, Some(destination.clone()));
        assert_eq!(decoded.destination, destination);
        assert_eq!(decoded.payload.as_ref(), b"query");
    }

    #[tokio::test]
    #[ignore = "requires local tcp listener"]
    async fn outbound_manager_connects_vless_over_tcp_server() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request_header(&mut stream).await.unwrap();
            assert_eq!(
                request.target,
                VlessRequestTarget::Destination(Destination::tcp(
                    Host::Domain("example.com".to_owned()),
                    80
                ))
            );
            write_response_header(
                &mut stream,
                &VlessResponseHeader::new(VLESS_VERSION, VlessAddons::default()),
            )
            .await
            .unwrap();
            let mut payload = [0; 5];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });
        let json = format!(
            r#"{{
                "outbounds": [{{
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {{
                        "vnext": [{{
                            "address": "127.0.0.1",
                            "port": {},
                            "users": [{{
                                "id": "00112233-4455-6677-8899-aabbccddeeff",
                                "encryption": "none"
                            }}]
                        }}]
                    }}
                }}]
            }}"#,
            server_addr.port()
        );
        let config = Config::normalize(XrayConfig::from_json(&json).unwrap()).unwrap();
        let manager = OutboundManager::from_config(&config);
        let destination = Destination::tcp(Host::Domain("example.com".to_owned()), 80);

        let mut session = manager
            .connect_tag("proxy", &destination, ConnectContext { metadata: None })
            .await
            .unwrap();
        session.stream.write_all(b"hello").await.unwrap();
        let mut received = [0; 5];
        session.stream.read_exact(&mut received).await.unwrap();

        server.await.unwrap();
        assert_eq!(&received, b"hello");
    }

    #[tokio::test]
    #[ignore = "requires local tcp listener"]
    async fn outbound_manager_connects_vless_udp_over_tcp_server() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request_header(&mut stream).await.unwrap();
            let destination = Destination::udp(Host::Domain("dns.example".to_owned()), 53);
            assert_eq!(request.target, VlessRequestTarget::Mux);
            write_response_header(
                &mut stream,
                &VlessResponseHeader::new(VLESS_VERSION, VlessAddons::default()),
            )
            .await
            .unwrap();
            let frame = vless::xudp::read_frame(&mut stream).await.unwrap();
            assert_eq!(frame.metadata.target, Some(destination.clone()));
            assert_eq!(frame.payload.as_ref(), b"query");
            vless::xudp::write_frame(
                &mut stream,
                &vless::xudp::data_frame(
                    frame.metadata.session_id,
                    vless::xudp::XudpStatus::Keep,
                    Some(destination),
                    None,
                    Bytes::from_static(b"answer"),
                ),
            )
            .await
            .unwrap();
        });
        let json = format!(
            r#"{{
                "outbounds": [{{
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {{
                        "vnext": [{{
                            "address": "127.0.0.1",
                            "port": {},
                            "users": [{{
                                "id": "00112233-4455-6677-8899-aabbccddeeff",
                                "encryption": "none"
                            }}]
                        }}]
                    }}
                }}]
            }}"#,
            server_addr.port()
        );
        let config = Config::normalize(XrayConfig::from_json(&json).unwrap()).unwrap();
        let manager = OutboundManager::from_config(&config);
        let destination = Destination::udp(Host::Domain("dns.example".to_owned()), 53);
        let mut packet_io = manager
            .connect_udp_tag("proxy", &destination)
            .await
            .unwrap();

        packet_io
            .send_datagram(Datagram::new(
                destination.clone(),
                Bytes::from_static(b"query"),
            ))
            .await
            .unwrap();
        let response = packet_io.recv_datagram().await.unwrap();

        server.await.unwrap();
        assert_eq!(response.destination, destination);
        assert_eq!(response.payload.as_ref(), b"answer");
    }

    #[tokio::test]
    #[ignore = "requires local tcp listener"]
    async fn outbound_manager_connects_vless_xudp_over_vision_mux_server() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let server_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request_header(&mut stream).await.unwrap();
            assert_eq!(request.addons, VlessAddons::vision());
            assert_eq!(request.target, VlessRequestTarget::Mux);
            write_response_header(
                &mut stream,
                &VlessResponseHeader::new(VLESS_VERSION, VlessAddons::default()),
            )
            .await
            .unwrap();
            let mut stream = vless::OutboundStream::new_vision_body(
                stream,
                UserId {
                    uuid: "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap(),
                },
            );
            let frame = vless::xudp::read_frame(&mut stream).await.unwrap();
            assert_eq!(frame.metadata.status, vless::xudp::XudpStatus::New);
            assert_eq!(frame.payload.as_ref(), b"query");
            vless::xudp::write_frame(
                &mut stream,
                &vless::xudp::data_frame(
                    frame.metadata.session_id,
                    vless::xudp::XudpStatus::Keep,
                    frame.metadata.target,
                    None,
                    Bytes::from_static(b"answer"),
                ),
            )
            .await
            .unwrap();
        });
        let json = format!(
            r#"{{
                "outbounds": [{{
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {{
                        "vnext": [{{
                            "address": "127.0.0.1",
                            "port": {},
                            "users": [{{
                                "id": "00112233-4455-6677-8899-aabbccddeeff",
                                "encryption": "none",
                                "flow": "xtls-rprx-vision"
                            }}]
                        }}]
                    }}
                }}]
            }}"#,
            server_addr.port()
        );
        let config = Config::normalize(XrayConfig::from_json(&json).unwrap()).unwrap();
        let manager = OutboundManager::from_config(&config);
        let destination = Destination::udp(Host::Domain("dns.example".to_owned()), 53);
        let mut packet_io = manager
            .connect_udp_tag("proxy", &destination)
            .await
            .unwrap();

        packet_io
            .send_datagram(Datagram::new(
                destination.clone(),
                Bytes::from_static(b"query"),
            ))
            .await
            .unwrap();
        let response = packet_io.recv_datagram().await.unwrap();

        server.await.unwrap();
        assert_eq!(response.destination, destination);
        assert_eq!(response.payload.as_ref(), b"answer");
    }

    #[tokio::test]
    #[ignore = "requires local tcp listener"]
    async fn relays_socks_connect_through_freedom_outbound() {
        let echo = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut payload = [0; 4];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });
        let config = Config::normalize(
            XrayConfig::from_json(
                r#"{
                    "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
                }"#,
            )
            .unwrap(),
        )
        .unwrap();
        let manager = OutboundManager::from_config(&config);
        let stats = RuntimeStats::new();
        let (mut client, server) = duplex(512);
        let socks = socks::Inbound::new(socks::Settings::default());
        let runtime_task = tokio::spawn(async move {
            let session = socks
                .accept(server, AcceptContext { metadata: None })
                .await
                .unwrap();
            relay_stream(session, &manager, &stats).await.unwrap()
        });

        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0; 2];
        client.read_exact(&mut method).await.unwrap();
        let mut request = vec![5, 1, 0, 1];
        let std::net::IpAddr::V4(ip) = echo_addr.ip() else {
            panic!("test listener must be ipv4");
        };
        request.extend_from_slice(&ip.octets());
        request.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();
        let mut received = [0; 4];
        client.read_exact(&mut received).await.unwrap();

        let relay = runtime_task.await.unwrap();
        echo_task.await.unwrap();
        assert_eq!(method, [5, 0]);
        assert_eq!(reply[1], 0);
        assert_eq!(&received, b"ping");
        assert_eq!(relay.uplink, 4);
        assert_eq!(relay.downlink, 4);
    }

    #[tokio::test]
    #[ignore = "requires local udp socket"]
    async fn run_config_relays_socks_udp_associate_through_freedom_outbound() {
        let echo = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0; 512];
            let (read, peer) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(&buf[..read], peer).await.unwrap();
        });
        let inbound_port = reserve_local_tcp_port();
        let json = format!(
            r#"{{
                "inbounds": [{{
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": {inbound_port},
                    "protocol": "socks",
                    "settings": {{
                        "auth": "noauth",
                        "udp": true
                    }}
                }}],
                "outbounds": [{{
                    "tag": "direct",
                    "protocol": "freedom"
                }}]
            }}"#
        );
        let config = Config::normalize(XrayConfig::from_json(&json).unwrap()).unwrap();
        let state = RuntimeState::new();
        let shutdown = state.shutdown.clone();
        let stats = Arc::clone(&state.stats);
        let runtime = tokio::spawn(async move { state.run_config(config).await });

        let mut control = connect_localhost_with_retry(inbound_port).await;
        control.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0; 2];
        control.read_exact(&mut method).await.unwrap();
        control
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0; 10];
        control.read_exact(&mut reply).await.unwrap();
        let relay_addr = std::net::SocketAddr::from((
            std::net::Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]),
            u16::from_be_bytes([reply[8], reply[9]]),
        ));
        let udp = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let packet = socks::encode_udp_datagram(&Datagram::new(
            Destination::udp(Host::Ip(echo_addr.ip()), echo_addr.port()),
            Bytes::from_static(b"pong"),
        ))
        .unwrap();
        udp.send_to(&packet, relay_addr).await.unwrap();
        let mut response = [0; 512];
        let (read, _) = udp.recv_from(&mut response).await.unwrap();
        let decoded = socks::decode_udp_datagram(&response[..read]).unwrap();
        control.shutdown().await.unwrap();

        shutdown.cancel();
        runtime.await.unwrap().unwrap();
        echo_task.await.unwrap();
        let snapshot = stats.snapshot();
        assert_eq!(method, [5, 0]);
        assert_eq!(reply[1], 0);
        assert_eq!(decoded.payload.as_ref(), b"pong");
        assert_eq!(snapshot.uplink_bytes, 4);
        assert_eq!(snapshot.downlink_bytes, 4);
    }

    #[tokio::test]
    #[ignore = "requires local tcp listener"]
    async fn run_config_relays_vless_inbound_through_freedom_outbound() {
        let echo = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut payload = [0; 4];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });
        let inbound_port = reserve_local_tcp_port();
        let json = format!(
            r#"{{
                "inbounds": [{{
                    "tag": "vless-in",
                    "listen": "127.0.0.1",
                    "port": {inbound_port},
                    "protocol": "vless",
                    "settings": {{
                        "decryption": "none",
                        "clients": [{{
                            "id": "00112233-4455-6677-8899-aabbccddeeff"
                        }}]
                    }}
                }}],
                "outbounds": [{{
                    "tag": "direct",
                    "protocol": "freedom"
                }}]
            }}"#
        );
        let config = Config::normalize(XrayConfig::from_json(&json).unwrap()).unwrap();
        let state = RuntimeState::new();
        let shutdown = state.shutdown.clone();
        let stats = Arc::clone(&state.stats);
        let runtime = tokio::spawn(async move { state.run_config(config).await });

        let mut client = connect_localhost_with_retry(inbound_port).await;
        let user = UserId {
            uuid: "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap(),
        };
        let request = VlessRequestHeader::new(
            user,
            VlessAddons::default(),
            VlessRequestTarget::Destination(Destination::tcp(
                Host::Ip(echo_addr.ip()),
                echo_addr.port(),
            )),
        );
        write_request_header(&mut client, &request).await.unwrap();
        let response = read_response_header(&mut client, VLESS_VERSION)
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut received = [0; 4];
        client.read_exact(&mut received).await.unwrap();
        client.shutdown().await.unwrap();

        shutdown.cancel();
        runtime.await.unwrap().unwrap();
        echo_task.await.unwrap();

        let snapshot = wait_for_closed_streams(&stats, 1).await;
        assert_eq!(
            response,
            VlessResponseHeader::new(VLESS_VERSION, VlessAddons::default())
        );
        assert_eq!(&received, b"ping");
        assert_eq!(snapshot.accepted_streams, 1);
        assert_eq!(snapshot.closed_streams, 1);
        assert_eq!(snapshot.uplink_bytes, 4);
        assert_eq!(snapshot.downlink_bytes, 4);
    }

    #[tokio::test]
    #[ignore = "requires local tcp listener"]
    async fn run_config_relays_vless_mux_frame_through_freedom_outbound() {
        let echo = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut payload = [0; 4];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });
        let inbound_port = reserve_local_tcp_port();
        let json = format!(
            r#"{{
                "inbounds": [{{
                    "tag": "vless-in",
                    "listen": "127.0.0.1",
                    "port": {inbound_port},
                    "protocol": "vless",
                    "settings": {{
                        "decryption": "none",
                        "clients": [{{
                            "id": "00112233-4455-6677-8899-aabbccddeeff"
                        }}]
                    }}
                }}],
                "outbounds": [{{
                    "tag": "direct",
                    "protocol": "freedom"
                }}]
            }}"#
        );
        let config = Config::normalize(XrayConfig::from_json(&json).unwrap()).unwrap();
        let state = RuntimeState::new();
        let shutdown = state.shutdown.clone();
        let runtime = tokio::spawn(async move { state.run_config(config).await });

        let mut client = connect_localhost_with_retry(inbound_port).await;
        let user = UserId {
            uuid: "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap(),
        };
        let request =
            VlessRequestHeader::new(user, VlessAddons::default(), VlessRequestTarget::Mux);
        write_request_header(&mut client, &request).await.unwrap();
        let response = read_response_header(&mut client, VLESS_VERSION)
            .await
            .unwrap();
        let frame = vless::mux::data_frame(
            11,
            vless::mux::MuxStatus::New,
            Some(Destination::tcp(Host::Ip(echo_addr.ip()), echo_addr.port())),
            Bytes::from_static(b"ping"),
        );
        vless::mux::write_frame(&mut client, &frame).await.unwrap();
        let data = vless::mux::read_frame(&mut client).await.unwrap();
        let end = vless::mux::read_frame(&mut client).await.unwrap();

        shutdown.cancel();
        runtime.await.unwrap().unwrap();
        echo_task.await.unwrap();

        assert_eq!(
            response,
            VlessResponseHeader::new(VLESS_VERSION, VlessAddons::default())
        );
        assert_eq!(data.metadata.session_id, 11);
        assert_eq!(data.metadata.status, vless::mux::MuxStatus::Keep);
        assert_eq!(data.payload.as_ref(), b"ping");
        assert_eq!(end.metadata.session_id, 11);
        assert_eq!(end.metadata.status, vless::mux::MuxStatus::End);
        assert!(!end.metadata.has_error);
    }

    #[tokio::test]
    #[ignore = "requires local tcp listener"]
    async fn run_config_relays_vless_reality_vision_inbound_through_freedom_outbound() {
        let echo = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut payload = [0; 4];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
        });
        let inbound_port = reserve_local_tcp_port();
        let json = format!(
            r#"{{
                "inbounds": [{{
                    "tag": "vless-in",
                    "listen": "127.0.0.1",
                    "port": {inbound_port},
                    "protocol": "vless",
                    "settings": {{
                        "decryption": "none",
                        "clients": [{{
                            "id": "00112233-4455-6677-8899-aabbccddeeff",
                            "flow": "xtls-rprx-vision"
                        }}]
                    }},
                    "streamSettings": {{
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {{
                            "dest": "www.google.com:443",
                            "serverNames": ["www.google.com"],
                            "privateKey": "{PRIVATE_KEY}",
                            "shortIds": ["5eed0f1a2b3c4d6e"],
                            "maxTimeDiff": 120
                        }}
                    }}
                }}],
                "outbounds": [{{
                    "tag": "direct",
                    "protocol": "freedom"
                }}]
            }}"#
        );
        let config = Config::normalize(XrayConfig::from_json(&json).unwrap()).unwrap();
        let state = RuntimeState::new();
        let shutdown = state.shutdown.clone();
        let runtime = tokio::spawn(async move { state.run_config(config).await });

        let user = vless::User {
            id: UserId {
                uuid: "00112233-4455-6677-8899-aabbccddeeff".parse().unwrap(),
            },
            email: None,
            flow: Some(Flow::XtlsRprxVision),
        };
        let outbound = vless::Outbound::new(
            vless::OutboundSettings {
                user,
                flow: Some(Flow::XtlsRprxVision),
            },
            None,
        );
        let reality = RealityClient::new(RealityClientSettings {
            server_name: "www.google.com".to_owned(),
            public_key: PublicKeyBytes::from_base64_url(PUBLIC_KEY).unwrap(),
            short_id: Some(ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap()),
            fingerprint: Some("chrome".to_owned()),
            spider_x: Some("/".to_owned()),
        });
        let stream = connect_localhost_with_retry(inbound_port).await;
        let stream = reality.wrap_client(stream, "www.google.com").await.unwrap();
        let mut session = outbound
            .connect_stream_lazy(
                stream,
                Destination::tcp(Host::Ip(echo_addr.ip()), echo_addr.port()),
                ConnectContext { metadata: None },
            )
            .await
            .unwrap();
        session.stream.write_all(b"ping").await.unwrap();
        let mut received = [0; 4];
        session.stream.read_exact(&mut received).await.unwrap();
        session.stream.shutdown().await.unwrap();

        shutdown.cancel();
        runtime.await.unwrap().unwrap();
        echo_task.await.unwrap();

        assert_eq!(&received, b"ping");
    }

    fn reserve_local_tcp_port() -> u16 {
        std::net::TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    async fn connect_localhost_with_retry(port: u16) -> tokio::net::TcpStream {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                Ok(stream) => return stream,
                Err(error) if tokio::time::Instant::now() < deadline => {
                    drop(error);
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
                Err(error) => panic!("failed to connect vless runtime listener: {error}"),
            }
        }
    }

    async fn wait_for_closed_streams(stats: &RuntimeStats, expected: u64) -> RuntimeStatsSnapshot {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let snapshot = stats.snapshot();
            if snapshot.closed_streams >= expected || tokio::time::Instant::now() >= deadline {
                return snapshot;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[derive(Default)]
    struct EchoDatagramIo {
        sent_destination: Option<Destination>,
        response: Option<Datagram>,
    }

    impl DatagramIo for EchoDatagramIo {
        async fn recv_datagram(&mut self) -> Result<Datagram> {
            Ok(self.response.take().unwrap())
        }

        async fn send_datagram(&mut self, datagram: Datagram) -> Result<()> {
            self.sent_destination = Some(datagram.destination.clone());
            self.response = Some(datagram);
            Ok(())
        }
    }
}
