//! What happened, in an order that repeats.

use std::fmt;
use std::time::Duration;

use crate::{ConnectionId, ServerId, Side, SocketId};

/// Everything that happened to every packet.
#[derive(Debug, Default)]
pub struct Trace {
    records: Vec<Record>,
    digest: Fnv,
}

impl Trace {
    pub(crate) fn add(&mut self, at: Duration, what: What) {
        let record = Record { at, what };
        self.digest.add(record.to_string().as_bytes());
        self.records.push(record);
    }

    #[must_use]
    pub fn records(&self) -> &[Record] {
        &self.records
    }

    /// One number for the whole run, contents of the packets included. Equal digests: the same
    /// run. Stable between processes and machines; not a cryptographic hash.
    #[must_use]
    pub const fn digest(&self) -> u64 {
        self.digest.0
    }
}

impl fmt::Display for Trace {
    /// One line per record.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for record in &self.records {
            writeln!(formatter, "{record}")?;
        }
        Ok(())
    }
}

/// One event and its time since the start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub at: Duration,
    pub what: What,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    /// A segment was sent, or cut on its arrival.
    Tcp {
        connection: ConnectionId,
        from: Side,
        /// `S`, `F`, `R` or `.`, and the place in the stream.
        flag: char,
        seq: u64,
        bytes: usize,
        ack: u64,
        /// Checksum of the payload.
        content: u32,
        fate: Fate,
    },
    /// A datagram was sent, or cut on its arrival.
    Datagram {
        socket: SocketId,
        from: Side,
        bytes: usize,
        content: u32,
        fate: Fate,
    },
    /// A server closed its door to new handshakes.
    Ban(ServerId),
    /// Something the world, a client or a test wanted to see here.
    Note(String),
}

/// What became of a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// Arrives at this time.
    Arrives(Duration),
    /// The network lost it.
    Lost,
    /// The queue was full.
    Overflowed,
    /// Somebody's rule.
    Cut(Cut),
}

/// Why a packet was not let through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    /// The phone has no network.
    Offline,
    /// The connection belongs to an address the phone no longer has.
    OldAddress,
    AddressSilent,
    UdpSilent,
    TooLarge,
    Frozen,
    BigHello,
    /// The censor's rule knew the hello.
    HelloRule,
    Banned,
    NatForgot,
    /// Nobody listens at the port.
    PortClosed,
}

impl fmt::Display for Record {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let micros = self.at.as_micros();
        write!(
            formatter,
            "{:>6}.{:06} ",
            micros / 1_000_000,
            micros % 1_000_000
        )?;
        match &self.what {
            What::Tcp {
                connection,
                from,
                flag,
                seq,
                bytes,
                ack,
                content,
                fate,
            } => write!(
                formatter,
                "tcp{} {from} {flag} {seq}+{bytes} ack {ack} {content:08x} {fate}",
                connection.0
            ),
            What::Datagram {
                socket,
                from,
                bytes,
                content,
                fate,
            } => write!(
                formatter,
                "udp{} {from} {bytes} {content:08x} {fate}",
                socket.0
            ),
            What::Ban(server) => write!(formatter, "server{} banned", server.0),
            What::Note(text) => write!(formatter, "-- {text}"),
        }
    }
}

impl fmt::Display for Fate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Nanoseconds: two runs must not differ below what a line shows.
            Self::Arrives(at) => write!(formatter, "-> {}", at.as_nanos()),
            Self::Lost => formatter.write_str("lost"),
            Self::Overflowed => formatter.write_str("overflowed"),
            Self::Cut(cut) => write!(formatter, "cut {cut:?}"),
        }
    }
}

/// FNV-1a.
#[derive(Debug)]
struct Fnv(u64);

impl Default for Fnv {
    fn default() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Fnv {
    fn add(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        }
    }
}

pub(crate) fn checksum(bytes: &[u8]) -> u32 {
    let mut fnv = Fnv::default();
    fnv.add(bytes);
    (fnv.0 ^ (fnv.0 >> 32)) as u32
}
