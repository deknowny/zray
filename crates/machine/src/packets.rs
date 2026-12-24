//! Datagrams on their way between two neighbouring machines.

use std::collections::VecDeque;

use bytes::Bytes;

use crate::Target;

/// A UDP session of a protocol that carries many of them.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SessionId(pub u32);

/// A datagram and its peer: where it goes, or where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub payload: Bytes,
    pub peer: Target,
}

/// One direction of datagrams. Like a socket buffer it is bounded by count.
#[derive(Debug)]
pub struct PacketPipe {
    packets: VecDeque<Packet>,
    capacity: usize,
    ended: bool,
    version: u64,
}

impl Default for PacketPipe {
    fn default() -> Self {
        Self::new(64)
    }
}

impl PacketPipe {
    #[must_use]
    pub const fn new(capacity: usize) -> Self {
        Self {
            packets: VecDeque::new(),
            capacity,
            ended: false,
            version: 0,
        }
    }

    #[must_use]
    pub fn room(&self) -> usize {
        if self.ended {
            0
        } else {
            self.capacity.saturating_sub(self.packets.len())
        }
    }

    pub fn push(&mut self, packet: Packet) {
        if !self.ended {
            self.packets.push_back(packet);
            self.version += 1;
        }
    }

    pub fn pop(&mut self) -> Option<Packet> {
        let packet = self.packets.pop_front()?;
        self.version += 1;
        Some(packet)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    pub fn finish(&mut self) {
        if !self.ended {
            self.ended = true;
            self.version += 1;
        }
    }

    /// The writer is done; packets may still wait.
    #[must_use]
    pub const fn is_ended(&self) -> bool {
        self.ended
    }

    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.ended && self.packets.is_empty()
    }

    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }
}

/// Both directions of datagrams.
#[derive(Debug, Default)]
pub struct PacketDuplex {
    pub up: PacketPipe,
    pub down: PacketPipe,
}

impl PacketDuplex {
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.up.version() + self.down.version()
    }
}
