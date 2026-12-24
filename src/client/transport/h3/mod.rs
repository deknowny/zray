//! HTTP/3 to the server: requests share QUIC connections as those of HTTP/2 share TCP ones.
//!
//! - [`connection`]: `zray_http3`'s connection for the pool and the tunnels of [`super::h2`].
//! - [`dial`]: what a QUIC connection to the server is made of.

mod connection;
mod dial;

use zray_machine::DialError;
use zray_machine::quic::QuicMultiplexer;
use zray_quic::Quic;
use zray_quic_tokio::Shared;

use crate::client::Platform;
use crate::client::settings::StreamServer;

/// A connection over the network.
pub(super) type Connection = connection::Connection<Quic>;

/// Runs `machine` over connections to the server.
pub(crate) fn shared(
    machine: Box<dyn QuicMultiplexer<Quic>>,
    server: &StreamServer,
    platform: &Platform,
) -> Result<Shared, DialError> {
    let attempts = dial::Attempts::new(server, platform)?;
    let host = server.server.host.clone();
    let make = move |ip, deadline| attempts.attempt(ip, deadline);
    Ok(Shared::new(machine, host, platform.dialer.clone(), make))
}
