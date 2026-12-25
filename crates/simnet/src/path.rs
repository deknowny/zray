//! What lies between the phone and one server.

use std::time::Duration;

/// The way to a server. It may be changed while connections are open.
#[derive(Clone, Debug)]
pub struct Path {
    /// One way.
    pub delay: Duration,
    /// Up to this much is added to a packet's delay; the order stays.
    pub jitter: Duration,
    /// Packets lost, of a thousand.
    pub loss: u32,
    /// The chance, of a thousand, that the packet after a lost one is lost too, when it is
    /// higher than `loss`: radio loses in runs.
    pub loss_run: u32,
    /// Packets, of a thousand, that arrive late, after the ones sent behind them.
    pub reorder: u32,
    /// Bytes per second, each way. A TCP connection gets no more than its send buffer of 128 KiB for every
    /// round trip, however fast the line is: some 21 Mbit/s with 50 ms.
    pub rate: Option<u64>,
    /// With `rate`: a packet that would wait longer than this is dropped.
    pub queue: Duration,
    /// The largest IP packet.
    pub mtu: usize,
    /// Nobody listens: a connection is refused, a datagram disappears.
    pub port_closed: bool,
    pub censor: Censor,
}

impl Default for Path {
    /// A good mobile network: 80 ms there and back, nothing lost.
    fn default() -> Self {
        Self {
            delay: Duration::from_millis(40),
            jitter: Duration::ZERO,
            loss: 0,
            loss_run: 0,
            reorder: 0,
            rate: None,
            queue: Duration::from_millis(300),
            mtu: 1500,
            port_closed: false,
            censor: Censor::default(),
        }
    }
}

/// Rules of the operator's box. It stands next to the phone: it sees what the phone sent before
/// the losses and what the server sent after them. It never answers, it only loses packets.
#[derive(Clone, Debug, Default)]
pub struct Censor {
    /// Nothing passes to or from this address.
    pub address_silent: bool,
    /// UDP does not pass.
    pub udp_silent: bool,
    /// A connection goes silent both ways after an allowance.
    pub freeze: Option<Freeze>,
    /// A TLS ClientHello that does not fit its first segment: from the second on, the
    /// connection is silent. The record is recognised by the first segment alone.
    pub cuts_big_hello: bool,
    /// A ClientHello this rule knows is lost with all that follows. It sees the first segment.
    pub hello_rule: Option<fn(&[u8]) -> bool>,
    pub handshakes: Option<HandshakeLimit>,
    /// The carrier's NAT forgets a mapping that was idle for this long: a TCP connection goes
    /// silent, a UDP socket gets another address.
    pub nat_idle: Option<Duration>,
}

/// A connection's allowance: the packet that would exceed it does not pass, nor any after.
/// Published measurements disagree on whether packets or bytes are counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freeze {
    /// Packets from the server that carry data.
    ServerPackets(u32),
    /// Packets both ways, bare acknowledgements included.
    AllPackets(u32),
    /// Bytes of data from the server, repeated ones included.
    ServerBytes(u64),
}

/// TLS handshakes with one server that the operator puts up with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeLimit {
    /// More unfinished ones than this at once: a ban.
    pub unfinished: Option<usize>,
    pub burst: Option<Burst>,
    /// Handshakes begun within this time after are lost.
    pub ban: Duration,
}

/// More than `count` handshakes within `window`, each begun sooner than `gap` after the one
/// before it: a ban.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Burst {
    pub count: usize,
    pub gap: Duration,
    pub window: Duration,
}
