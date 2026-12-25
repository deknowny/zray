//! Proxied UDP: UDPMessage in QUIC datagrams, with fragmentation.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};

use crate::varint;

/// Session ID, packet ID, fragment ID, fragment count.
const FIXED_HEAD: usize = 8;

/// Packets waiting for their fragments, over all sessions. A lost fragment is never sent again,
/// so what waits long is dead; the oldest goes first.
const MAX_PARTIAL: usize = 32;

/// And after so long it is dead in any case: its ID may come around again.
const PATIENCE: Duration = Duration::from_secs(10);

/// The largest UDP payload there is over IPv4. A packet that grows past it is dropped.
const MAX_PAYLOAD: usize = 65_507;

/// Longest address (`host:port`) we accept.
const MAX_ADDRESS: u64 = 1024;

/// The datagrams for one packet, none longer than `limit`; `None`: impossible, even in 255
/// fragments. `packet_id` matters only for fragmented packets: neighbours must differ.
#[must_use]
pub fn split(
    session: u32,
    packet_id: u16,
    address: &str,
    payload: &[u8],
    limit: usize,
) -> Option<Vec<Bytes>> {
    let mut encoded_address = Vec::with_capacity(address.len() + 2);
    varint::put(&mut encoded_address, address.len() as u64);
    encoded_address.extend_from_slice(address.as_bytes());

    let room = limit.checked_sub(FIXED_HEAD + encoded_address.len())?;
    let count = match (payload.len(), room) {
        (length, room) if length <= room => 1,
        (_, 0) => return None,
        (length, room) => u8::try_from(length.div_ceil(room)).ok()?,
    };
    let datagram = |index: u8, part: &[u8]| {
        let mut out = BytesMut::with_capacity(FIXED_HEAD + encoded_address.len() + part.len());
        out.extend_from_slice(&session.to_be_bytes());
        out.extend_from_slice(&packet_id.to_be_bytes());
        out.extend_from_slice(&[index, count]);
        out.extend_from_slice(&encoded_address);
        out.extend_from_slice(part);
        out.freeze()
    };
    if count == 1 {
        return Some(vec![datagram(0, payload)]);
    }
    Some(
        (0..count)
            .zip(payload.chunks(room))
            .map(|(index, part)| datagram(index, part))
            .collect(),
    )
}

/// A packet from the server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Received {
    pub session: u32,
    /// Who sent it (`host:port`).
    pub address: String,
    pub payload: Bytes,
}

/// Puts fragments together.
#[derive(Debug, Default)]
pub struct Reassembler {
    /// In the order they began.
    partial: VecDeque<Partial>,
}

#[derive(Debug)]
struct Partial {
    session: u32,
    packet_id: u16,
    since: Instant,
    missing: usize,
    /// Bytes in `parts`.
    size: usize,
    parts: Vec<Option<Bytes>>,
}

impl Reassembler {
    /// Takes a datagram; returns the packet it completes. Malformed ones are dropped, like
    /// anything else that gets broken on the way.
    pub fn push(&mut self, now: Instant, mut datagram: Bytes) -> Option<Received> {
        let head = datagram.first_chunk::<FIXED_HEAD>()?;
        let [s0, s1, s2, s3, p0, p1, index, count] = *head;
        let session = u32::from_be_bytes([s0, s1, s2, s3]);
        let packet_id = u16::from_be_bytes([p0, p1]);
        let mut rest = &datagram[FIXED_HEAD..];
        let length = varint::take(&mut rest).filter(|length| *length <= MAX_ADDRESS)?;
        let address = std::str::from_utf8(rest.get(..length as usize)?)
            .ok()?
            .to_owned();
        let payload_at = datagram.len() - rest.len() + length as usize;
        datagram.advance(payload_at);

        if count == 1 {
            return Some(Received {
                session,
                address,
                payload: datagram,
            });
        }
        if index >= count {
            return None;
        }
        while let Some(oldest) = self.partial.front()
            && now.saturating_duration_since(oldest.since) >= PATIENCE
        {
            self.partial.pop_front();
        }
        let known = self
            .partial
            .iter()
            .position(|partial| (partial.session, partial.packet_id) == (session, packet_id));
        let position = match known {
            // The ID came around again with another count: the old packet is dead.
            Some(position) if self.partial[position].parts.len() != usize::from(count) => {
                self.partial.remove(position);
                self.start(now, session, packet_id, count)
            }
            Some(position) => position,
            None => self.start(now, session, packet_id, count),
        };
        let partial = &mut self.partial[position];
        let slot = &mut partial.parts[usize::from(index)];
        if slot.is_some() {
            return None;
        }
        // Without the header it came with.
        *slot = Some(Bytes::copy_from_slice(&datagram));
        partial.size += datagram.len();
        partial.missing -= 1;
        if partial.size > MAX_PAYLOAD {
            self.partial.remove(position);
            return None;
        }
        if partial.missing > 0 {
            return None;
        }
        let parts = self.partial.remove(position)?.parts;
        let mut payload = BytesMut::with_capacity(parts.iter().flatten().map(Bytes::len).sum());
        for part in parts.iter().flatten() {
            payload.extend_from_slice(part);
        }
        Some(Received {
            session,
            address,
            payload: payload.freeze(),
        })
    }

    fn start(&mut self, now: Instant, session: u32, packet_id: u16, count: u8) -> usize {
        if self.partial.len() == MAX_PARTIAL {
            self.partial.pop_front();
        }
        self.partial.push_back(Partial {
            session,
            packet_id,
            since: now,
            missing: usize::from(count),
            size: 0,
            parts: vec![None; usize::from(count)],
        });
        self.partial.len() - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Of the same size, so only the time tells them apart.
    #[test]
    fn an_old_fragment_does_not_get_into_a_new_packet() {
        let start = Instant::now();
        let packet = |byte: u8| split(1, 7, "a:1", &[byte; 100], 72).unwrap();
        let (old, new) = (packet(1), packet(2));
        assert_eq!(new.len(), 2);
        for (after, is_whole) in [(PATIENCE, true), (PATIENCE / 2, false)] {
            let mut reassembler = Reassembler::default();
            assert!(reassembler.push(start, old[0].clone()).is_none());
            let now = start + after;
            assert!(reassembler.push(now, new[0].clone()).is_none());
            let got = reassembler.push(now, new[1].clone()).unwrap();
            assert_eq!(got.payload == [2; 100][..], is_whole);
        }
    }

    #[test]
    fn small_packets_take_one_datagram() {
        let now = Instant::now();
        let datagrams = split(7, 9, "1.2.3.4:53", b"query", 1200).unwrap();
        assert_eq!(datagrams.len(), 1);
        assert_eq!(
            datagrams[0],
            &b"\x00\x00\x00\x07\x00\x09\x00\x01\x0a1.2.3.4:53query"[..]
        );
        let received = Reassembler::default()
            .push(now, datagrams[0].clone())
            .unwrap();
        assert_eq!(received.session, 7);
        assert_eq!(received.address, "1.2.3.4:53");
        assert_eq!(received.payload, &b"query"[..]);
    }

    #[test]
    fn large_packets_come_back_in_any_order() {
        let now = Instant::now();
        let payload: Vec<u8> = (0..5000).map(|index| index as u8).collect();
        let datagrams = split(1, 2, "a:1", &payload, 1000).unwrap();
        assert!(datagrams.len() > 5 && datagrams.iter().all(|datagram| datagram.len() <= 1000));
        let mut reassembler = Reassembler::default();
        let mut whole = None;
        for datagram in datagrams.iter().rev() {
            assert!(whole.is_none());
            whole = reassembler.push(now, datagram.clone());
            if whole.is_none() {
                assert!(reassembler.push(now, datagram.clone()).is_none());
            }
        }
        assert_eq!(whole.unwrap().payload, payload);
        assert!(reassembler.partial.is_empty());
    }

    #[test]
    fn limits_hold() {
        let now = Instant::now();
        assert!(split(1, 1, "a:1", &[0; 100], 12).is_none());
        assert!(split(1, 1, "a:1", b"x", 12).is_none());
        assert!(split(1, 1, "a:1", b"", 12).is_some());
        assert!(split(1, 1, "a:1", &[0; 256], 13).is_none());
        assert_eq!(split(1, 1, "a:1", &[0; 255], 13).unwrap().len(), 255);
        let mut reassembler = Reassembler::default();
        for id in 0..1000 {
            let first = split(1, id, "a:1", &[0; 100], 60).unwrap().remove(0);
            assert!(reassembler.push(now, first).is_none());
        }
        assert_eq!(reassembler.partial.len(), MAX_PARTIAL);
    }

    #[test]
    fn fragments_stay_within_the_size_of_a_packet() {
        let now = Instant::now();
        let mut reassembler = Reassembler::default();
        let first = split(1, 1, "a:1", &[0; 100], 60).unwrap().remove(0);
        assert!(reassembler.push(now, first.clone()).is_none());
        assert!(first.is_unique());
        // More than any UDP packet carries.
        let datagrams = split(1, 2, "a:1", &[0; 70_000], 1000).unwrap();
        assert!(
            datagrams
                .into_iter()
                .all(|part| reassembler.push(now, part).is_none())
        );
        // What is left of it waits like any other packet.
        assert!(reassembler.partial.iter().all(|one| one.size < 5000));
    }

    #[test]
    fn garbage_is_dropped() {
        let now = Instant::now();
        let whole = split(1, 1, "a:1", b"x", 100).unwrap().remove(0);
        for end in 0..12 {
            assert!(
                Reassembler::default()
                    .push(now, whole.slice(..end))
                    .is_none()
            );
        }
        // Zero fragments, an index past the count.
        for (index, count) in [(0, 0), (3, 3)] {
            let mut bad = whole.to_vec();
            (bad[6], bad[7]) = (index, count);
            assert!(Reassembler::default().push(now, bad.into()).is_none());
        }
    }
}
