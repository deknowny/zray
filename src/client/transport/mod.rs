//! Transports: how a proxied connection's bytes travel to the server.
//!
//! One file per transport, each a sans-IO machine behind a [`Plan`]: a [`Layer`] on a connection
//! of its own, or a [`Multiplexer`] that shares connections between many.

mod browser;
mod carrier;
mod deflate;
#[cfg(test)]
mod direct;
pub mod grpc;
mod h1;
mod h2;
pub(super) mod h3;
pub mod http2;
pub mod httpupgrade;
pub mod raw_http;
pub mod websocket;
pub mod xhttp;

use bytes::BytesMut;
pub(super) use h2::connection::{CONNECTION_WINDOW, STREAM_WINDOW};
pub(super) use h2::tunnels::{LINGER, LONGEST_LINGER, MOST_LEAVING, MOST_UNSENT};
use zray_machine::quic::QuicMultiplexer;
use zray_machine::{DialError, Layer, Multiplexer, Pipe};
use zray_quic::Quic;

use super::protocol::anytls;
use super::security::{Alpn, Limits};
use super::settings::{Protocol, StreamServer, Transport};

/// Makes a transport's layer for a new connection.
pub type NewLayer = Box<dyn Fn() -> Box<dyn Layer> + Send + Sync>;

/// How a transport uses connections to the server.
pub enum Plan {
    /// The protocol speaks on the secured connection itself; Vision may step below its TLS.
    Direct,
    /// Every proxied connection gets its own, with this layer in between.
    /// After one of the statuses in `repeat_on` a new layer asks differently: worth one more
    /// connection.
    Layer {
        alpn: Alpn,
        repeat_on: &'static [u16],
        new: NewLayer,
    },
    /// Proxied connections are streams of one multiplexer.
    Multiplexer {
        alpn: Alpn,
        machine: Box<dyn Multiplexer>,
    },
    /// The same over QUIC, with Chrome's first flight.
    Quic {
        machine: Box<dyn QuicMultiplexer<Quic>>,
    },
}

/// The plan for a server's transport. Of the limits it takes [`Limits::second`],
/// [`Limits::tries`] and [`Limits::silence`].
pub fn plan(server: &StreamServer, limits: &Limits) -> Result<Plan, DialError> {
    if let Protocol::AnyTls(settings) = &server.protocol {
        return anytls::plan(settings, server);
    }
    match &server.transport {
        Transport::Raw => Ok(Plan::Direct),
        Transport::RawHttp { hosts, paths } => raw_http::plan(hosts, paths),
        Transport::WebSocket(settings) => websocket::plan(settings, server),
        Transport::HttpUpgrade { host, path } => httpupgrade::plan(host, path, server),
        Transport::Grpc(settings) => grpc::plan(settings, server, limits),
        Transport::Xhttp(settings) => xhttp::plan(settings, server, limits),
        Transport::Http2 { hosts, path } => http2::plan(hosts, path, server, limits),
    }
}

/// Up to `limit` bytes for one frame. If enough for a full one waits, it is full, from however many
/// chunks; else it is the next chunk, as the application wrote it.
fn whole_piece(from: &mut Pipe, limit: usize) -> Option<BytesMut> {
    let first = from.pop_up_to(limit)?;
    if first.len() == limit || first.len() + from.len() < limit {
        return Some(first);
    }
    let mut piece = BytesMut::with_capacity(limit);
    piece.extend_from_slice(&first);
    while let Some(more) = from.pop_up_to(limit - piece.len()) {
        piece.extend_from_slice(&more);
    }
    Some(piece)
}
