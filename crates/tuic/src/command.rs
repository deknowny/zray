//! Commands: `version type fields`, numbers big-endian. The server answers none of them; it
//! sends only `Packet` itself.

use std::net::IpAddr;
use std::time::Instant;

use bytes::{Buf, Bytes};
use zray_machine::{Fragment, Fragments, Host, Packet, Target};

const VERSION: u8 = 5;

const AUTHENTICATE: u8 = 0;
const CONNECT: u8 = 1;
const PACKET: u8 = 2;
const DISSOCIATE: u8 = 3;
const HEARTBEAT: u8 = 4;

const NAME: u8 = 0;
const IPV4: u8 = 1;
const IPV6: u8 = 2;
/// Every piece of a packet but the first.
const NO_ADDRESS: u8 = 0xff;

/// Version, type, session, packet, count, index, size.
const PACKET_HEAD: usize = 10;

/// The longest `Packet` command: the head, a name of 255 bytes, 65535 bytes of data.
pub const LONGEST_PACKET: usize = PACKET_HEAD + 1 + 1 + 255 + 2 + 65_535;

pub fn authenticate(uuid: &[u8; 16], token: &[u8; 32]) -> Vec<u8> {
    [&[VERSION, AUTHENTICATE], &uuid[..], token].concat()
}

/// `None`: the target's name is empty or longer than 255 bytes.
pub fn connect(target: &Target) -> Option<Vec<u8>> {
    let mut out = vec![VERSION, CONNECT];
    put_address(&mut out, target)?;
    Some(out)
}

pub fn dissociate(session: u16) -> Vec<u8> {
    let [high, low] = session.to_be_bytes();
    vec![VERSION, DISSOCIATE, high, low]
}

pub const fn heartbeat() -> [u8; 2] {
    [VERSION, HEARTBEAT]
}

fn put_address(out: &mut Vec<u8>, target: &Target) -> Option<()> {
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            out.push(IPV4);
            out.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            out.push(IPV6);
            out.extend_from_slice(&ip.octets());
        }
        Host::Domain(name) => {
            let length = u8::try_from(name.len()).ok().filter(|length| *length > 0)?;
            out.extend_from_slice(&[NAME, length]);
            out.extend_from_slice(name.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Some(())
}

/// Takes an address from the front of `input`; the inner `None` is the address that says there
/// is none.
fn take_address(input: &mut Bytes) -> Option<Option<Target>> {
    let host = match input.try_get_u8().ok()? {
        NO_ADDRESS => return Some(None),
        IPV4 => Host::Ip(IpAddr::from(input.try_get_u32().ok()?.to_be_bytes())),
        IPV6 => Host::Ip(IpAddr::from(input.try_get_u128().ok()?.to_be_bytes())),
        NAME => {
            let length = usize::from(input.try_get_u8().ok()?);
            if length == 0 || input.len() < length {
                return None;
            }
            Host::parse(std::str::from_utf8(&input.split_to(length)).ok()?)
        }
        _ => return None,
    };
    Some(Some(Target::new(host, input.try_get_u16().ok()?)))
}

/// The `Packet` commands for one packet, none longer than `limit`. `None`: nobody could send it,
/// even in 255 pieces. Neighbours must have different `number`s.
pub fn packets(session: u16, number: u16, packet: &Packet, limit: usize) -> Option<Vec<Bytes>> {
    let mut address = Vec::new();
    put_address(&mut address, &packet.peer)?;
    let data = &packet.payload[..];
    // Only the first piece has the address.
    let first = data
        .len()
        .min(limit.checked_sub(PACKET_HEAD + address.len())?);
    let (first, rest) = data.split_at(first);
    let mut pieces = vec![first];
    if !rest.is_empty() {
        let room = limit
            .checked_sub(PACKET_HEAD + 1)
            .filter(|room| *room > 0)?;
        pieces.extend(rest.chunks(room));
    }
    let count = u8::try_from(pieces.len()).ok()?;
    (0..count)
        .zip(pieces)
        .map(|(index, piece)| {
            let address = if index == 0 {
                &address[..]
            } else {
                &[NO_ADDRESS]
            };
            let mut out = Vec::with_capacity(PACKET_HEAD + address.len() + piece.len());
            out.extend_from_slice(&[VERSION, PACKET]);
            out.extend_from_slice(&session.to_be_bytes());
            out.extend_from_slice(&number.to_be_bytes());
            out.extend_from_slice(&[count, index]);
            out.extend_from_slice(&u16::try_from(piece.len()).ok()?.to_be_bytes());
            out.extend_from_slice(address);
            out.extend_from_slice(piece);
            Some(out.into())
        })
        .collect()
}

/// Puts the server's packets together.
#[derive(Debug, Default)]
pub struct Reassembler {
    fragments: Fragments<(Option<Target>, Bytes)>,
}

impl Reassembler {
    /// Takes a datagram, or a whole stream: the session and the packet it completes. Anything
    /// malformed is dropped, like what gets broken on the way.
    pub fn push(&mut self, now: Instant, mut input: Bytes) -> Option<(u16, Packet)> {
        if input.len() < PACKET_HEAD || input[..2] != [VERSION, PACKET] {
            return None;
        }
        input.advance(2);
        let (session, number) = (input.get_u16(), input.get_u16());
        let (count, index) = (input.get_u8(), input.get_u8());
        let size = usize::from(input.get_u16());
        let address = take_address(&mut input)?;
        if input.len() < size {
            return None;
        }
        input.truncate(size);
        if count > 1 {
            // Without whatever else it came with.
            input = Bytes::copy_from_slice(&input);
        }
        let packet = (u32::from(session), number);
        let fragment = Fragment {
            packet,
            index,
            count,
            size,
            content: (address, input),
        };
        let mut pieces = self.fragments.push(now, fragment)?;
        let peer = pieces.first_mut()?.0.take()?;
        let payload = if pieces.len() == 1 {
            pieces.pop()?.1
        } else {
            let data: Vec<_> = pieces.iter().map(|(_, data)| &data[..]).collect();
            data.concat().into()
        };
        Some((session, Packet { payload, peer }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(host: &str) -> Target {
        Target::new(Host::parse(host), 443)
    }

    fn packet(host: &str, size: usize) -> Packet {
        Packet {
            payload: (0..size).map(|place| place as u8).collect(),
            peer: target(host),
        }
    }

    #[test]
    fn commands_have_their_bytes() {
        let whole = authenticate(&[1; 16], &[2; 32]);
        assert_eq!(whole, [&[5, 0][..], &[1; 16], &[2; 32]].concat());
        let name = b"\x05\x01\x00\x0cchat.example\x01\xbb";
        assert_eq!(connect(&target("chat.example")).unwrap(), name);
        let ip = b"\x05\x01\x01\xc0\x00\x02\x01\x01\xbb";
        assert_eq!(connect(&target("192.0.2.1")).unwrap(), ip);
        let ip = connect(&target("2001:db8::1")).unwrap();
        assert_eq!((ip.len(), &ip[..5]), (21, &[5, 1, 2, 0x20, 0x01][..]));
        for length in [0, 256] {
            let bad = Target::new(Host::Domain("x".repeat(length)), 1);
            assert_eq!(connect(&bad), None);
        }
        assert_eq!(dissociate(0x0102), [5, 3, 1, 2]);
        assert_eq!(heartbeat(), [5, 4]);
        let one = packets(7, 9, &packet("192.0.2.1", 2), 1200).unwrap();
        let bytes = b"\x05\x02\x00\x07\x00\x09\x01\x00\x00\x02\x01\xc0\x00\x02\x01\x01\xbb\x00\x01";
        assert_eq!(one, [&bytes[..]]);
    }

    #[test]
    fn packets_come_back_whole_in_any_order() {
        let now = Instant::now();
        for (host, size) in [
            ("192.0.2.1", 0),
            ("2001:db8::1", 1),
            ("chat.example", 1_000),
            ("chat.example", 65_535),
        ] {
            let packet = packet(host, size);
            let pieces = packets(3, 4, &packet, 1_000).unwrap();
            assert!(pieces.iter().all(|piece| piece.len() <= 1_000));
            let mut reassembler = Reassembler::default();
            let (last, others) = pieces.split_first().unwrap();
            for piece in others.iter().rev() {
                assert!(reassembler.push(now, piece.clone()).is_none());
            }
            let (session, got) = reassembler.push(now, last.clone()).unwrap();
            assert_eq!(session, 3);
            assert_eq!((got.peer, got.payload), (packet.peer, packet.payload));
        }
        let whole = packets(1, 1, &packet("chat.example", 65_535), LONGEST_PACKET);
        assert_eq!(whole.unwrap().len(), 1);
    }

    #[test]
    fn a_waiting_piece_has_the_size_it_says() {
        let mut whole = packets(1, 1, &packet("chat.example", 100), 60).unwrap()[0].to_vec();
        whole.resize(LONGEST_PACKET, 0);
        let whole = Bytes::from(whole);
        let mut reassembler = Reassembler::default();
        let now = Instant::now();
        assert!(reassembler.push(now, whole.clone()).is_none());
        assert_eq!(reassembler.fragments.held().0, 1);
        assert!(whole.is_unique());
    }

    #[test]
    fn a_limit_too_small_is_no_packet() {
        // The head and the address take 17.
        assert!(packets(1, 1, &packet("192.0.2.1", 0), 16).is_none());
        assert_eq!(packets(1, 1, &packet("192.0.2.1", 0), 17).unwrap().len(), 1);
        assert_eq!(packets(1, 1, &packet("192.0.2.1", 7), 17).unwrap().len(), 3);
        assert!(packets(1, 1, &packet("192.0.2.1", 7_000), 17).is_none());
    }

    /// Damaged commands: a packet or nothing, never a panic.
    #[test]
    fn nonsense_is_dropped() {
        use zray_machine::{Random, SeededRandom};
        let now = Instant::now();
        let pieces = packets(1, 1, &packet("chat.example", 100), 60).unwrap();
        for cut in 0..pieces[0].len() {
            assert!(
                Reassembler::default()
                    .push(now, pieces[0].slice(..cut))
                    .is_none()
            );
        }
        // Nobody says who sent it.
        let mut nameless = vec![5, 2, 0, 1, 0, 1, 1, 0, 0, 1, 0xff];
        nameless.push(b'x');
        assert!(Reassembler::default().push(now, nameless.into()).is_none());
        let mut reassembler = Reassembler::default();
        for seed in 0..20_000 {
            let mut random = SeededRandom(seed);
            for piece in &pieces {
                let mut bytes = piece.to_vec();
                let mut dice = [0; 2];
                random.fill(&mut dice);
                let at = usize::from(dice[0]) % bytes.len();
                bytes[at] = dice[1];
                let _ = reassembler.push(now, bytes.into());
            }
        }
    }
}
