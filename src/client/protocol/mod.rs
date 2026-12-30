//! Proxy protocols: each turns a target into sans-IO machines. One file per protocol.

mod address;
pub mod anytls;
pub(super) mod late_end;
mod sealed;
pub mod shadowsocks;
pub mod trojan;
pub mod vision;
pub mod vless;
pub(super) mod vless_encryption;
pub mod vmess;

use std::fmt::Debug;

use zray_machine::{DatagramCodec, DialError, Layer, PacketLayer, Target};

use super::settings::{Protocol, StreamServer};

/// The most that a protocol says of its own after the application's end, if it is so little that it
/// cannot be taken for an upload. Vision's last block may be long, so that does not count.
pub(crate) const fn last_words(protocol: &Protocol) -> usize {
    if matches!(protocol, Protocol::Vmess(_)) {
        vmess::MAX_END
    } else {
        0
    }
}

/// A protocol with its credentials.
pub trait ProxyProtocol: Send + Sync + Debug {
    /// The machine for one TCP connection to `target`.
    fn tcp(&self, target: &Target) -> Result<Box<dyn Layer>, DialError>;

    /// The machine for one UDP session; `first` is its first packet's target, `resume` names the
    /// local socket across reconnects (see `Outbound::open_udp`).
    fn udp(&self, first: &Target, resume: [u8; 8]) -> Result<Udp, DialError>;
}

/// How a protocol carries UDP.
pub enum Udp {
    /// Inside a stream of the transport.
    Stream(Box<dyn PacketLayer>),
    /// As datagrams to the server's own port, past the transport.
    Datagrams(Box<dyn DatagramCodec>),
}

/// The protocol of a server.
pub fn protocol(server: &StreamServer) -> Result<Box<dyn ProxyProtocol>, DialError> {
    match &server.protocol {
        Protocol::Vless(settings) => vless::protocol(settings, server),
        Protocol::Trojan(settings) => trojan::protocol(settings),
        Protocol::Vmess(settings) => vmess::protocol(settings),
        Protocol::Shadowsocks(settings) => shadowsocks::protocol(settings),
        Protocol::AnyTls(_) => Ok(anytls::protocol()),
    }
}
