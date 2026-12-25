//! Messages: fields one after another, numbers big-endian, texts behind their length in two
//! bytes.

use std::time::Instant;

use bytes::{Buf, Bytes};
use zray_machine::{Fragment, Fragments, Host, Packet, Target};

const VERSION: u8 = 3;

const TCP: u8 = 0;
const UDP: u8 = 1;

/// Session, host length, port, packet, index, count, data length.
const PACKET_HEAD: usize = 4 + 2 + 2 + 2 + 1 + 1 + 2;

/// Bytes per second. The client's: what it can do. The server's: what it agrees to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rates {
    pub send: u64,
    pub receive: u64,
}

/// `None`: the text is longer than its length can say.
fn put_text(out: &mut Vec<u8>, text: &[u8]) -> Option<()> {
    out.extend_from_slice(&u16::try_from(text.len()).ok()?.to_be_bytes());
    out.extend_from_slice(text);
    Some(())
}

/// The first message, on a stream that stays open. `None`: `auth` is too long.
#[must_use]
pub fn hello(rates: Rates, auth: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![VERSION];
    out.extend_from_slice(&rates.send.to_be_bytes());
    out.extend_from_slice(&rates.receive.to_be_bytes());
    put_text(&mut out, auth)?;
    Some(out)
}

/// The first message of a stream that asks for a connection. `None`: the name is empty or too
/// long.
#[must_use]
pub fn connect(target: &Target) -> Option<Vec<u8>> {
    let mut out = vec![TCP];
    let host = host(target);
    if host.is_empty() {
        return None;
    }
    put_text(&mut out, host.as_bytes())?;
    out.extend_from_slice(&target.port.to_be_bytes());
    Some(out)
}

/// The first message of a stream that is a UDP session for as long as it is open. A target may
/// be named here, but it decides nothing.
#[must_use]
pub fn associate() -> Vec<u8> {
    vec![UDP, 0, 0, 0, 0]
}

fn host(target: &Target) -> String {
    match &target.host {
        Host::Ip(ip) => ip.to_string(),
        Host::Domain(name) => name.clone(),
    }
}

/// Takes one answer from the front of `input`: whether it is a yes, `N` bytes of the kind's own,
/// and the server's words. `None`: it is not complete.
fn take_answer<const N: usize>(input: &mut &[u8]) -> Option<(bool, [u8; N], String)> {
    let mut rest = *input;
    let is_yes = rest.try_get_u8().ok()? != 0;
    let (own, after) = rest.split_first_chunk::<N>()?;
    rest = after;
    let length = usize::from(rest.try_get_u16().ok()?);
    let (words, after) = rest.split_at_checked(length)?;
    *input = after;
    Some((is_yes, *own, String::from_utf8_lossy(words).into_owned()))
}

/// The answer to [`hello`]: the rates, or why not. `None`: not complete.
pub fn take_hello_answer(input: &mut &[u8]) -> Option<Result<Rates, String>> {
    let (is_yes, rates, words) = take_answer::<16>(input)?;
    let mut rates = &rates[..];
    let rates = Rates {
        send: rates.get_u64(),
        receive: rates.get_u64(),
    };
    Some(if is_yes { Ok(rates) } else { Err(words) })
}

/// The answer to [`connect`] and [`associate`]: the number of the UDP session, or why not.
/// `None`: not complete.
pub fn take_answer_to_request(input: &mut &[u8]) -> Option<Result<u32, String>> {
    let (is_yes, session, words) = take_answer::<4>(input)?;
    Some(if is_yes {
        Ok(u32::from_be_bytes(session))
    } else {
        Err(words)
    })
}

/// The datagrams for one packet, none longer than `limit`. `None`: nobody could send it, even in
/// 255 pieces. Neighbours must have different `number`s.
#[must_use]
pub fn packets(session: u32, number: u16, packet: &Packet, limit: usize) -> Option<Vec<Bytes>> {
    let host = host(&packet.peer);
    let data = &packet.payload[..];
    let room = limit.checked_sub(PACKET_HEAD + host.len())?;
    let pieces: Vec<&[u8]> = if data.len() <= room {
        vec![data]
    } else if room == 0 {
        return None;
    } else {
        data.chunks(room).collect()
    };
    let count = u8::try_from(pieces.len()).ok()?;
    // A number says which pieces belong together; a whole packet needs none.
    let number = if count == 1 { 0 } else { number };
    (0..count)
        .zip(pieces)
        .map(|(index, piece)| {
            let mut out = Vec::with_capacity(PACKET_HEAD + host.len() + piece.len());
            out.extend_from_slice(&session.to_be_bytes());
            put_text(&mut out, host.as_bytes())?;
            out.extend_from_slice(&packet.peer.port.to_be_bytes());
            out.extend_from_slice(&number.to_be_bytes());
            out.extend_from_slice(&[index, count]);
            put_text(&mut out, piece)?;
            Some(out.into())
        })
        .collect()
}

/// Longest host a packet comes from: more than any domain name.
const LONGEST_HOST: usize = 255;

/// Puts the server's packets together.
#[derive(Debug, Default)]
pub struct Reassembler {
    fragments: Fragments<(Target, Bytes)>,
}

impl Reassembler {
    /// Takes a datagram: the session and the packet it completes. Anything malformed is dropped,
    /// like what gets broken on the way.
    pub fn push(&mut self, now: Instant, mut input: Bytes) -> Option<(u32, Packet)> {
        let session = input.try_get_u32().ok()?;
        let length = usize::from(input.try_get_u16().ok()?);
        if length == 0 || length > LONGEST_HOST || input.len() < length {
            return None;
        }
        let host = Host::parse(std::str::from_utf8(&input.split_to(length)).ok()?);
        let peer = Target::new(host, input.try_get_u16().ok()?);
        let number = input.try_get_u16().ok()?;
        let (index, count) = (input.try_get_u8().ok()?, input.try_get_u8().ok()?);
        let size = usize::from(input.try_get_u16().ok()?);
        if input.len() < size {
            return None;
        }
        input.truncate(size);
        if count == 1 && index == 0 {
            // Whole ones may all have the same number.
            return Some((
                session,
                Packet {
                    payload: input,
                    peer,
                },
            ));
        }
        // Without whatever else it came with.
        let input = Bytes::copy_from_slice(&input);
        let fragment = Fragment {
            packet: (session, number),
            index,
            count,
            size,
            content: (peer, input),
        };
        let pieces = self.fragments.push(now, fragment)?;
        let peer = pieces.first()?.0.clone();
        let data: Vec<_> = pieces.iter().map(|(_, data)| &data[..]).collect();
        let payload = data.concat().into();
        Some((session, Packet { payload, peer }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(host: &str, size: usize) -> Packet {
        Packet {
            payload: (0..size).map(|place| place as u8).collect(),
            peer: Target::new(Host::parse(host), 443),
        }
    }

    #[test]
    fn a_waiting_piece_has_the_size_it_says() {
        let now = Instant::now();
        let mut whole = packets(1, 1, &packet("a.test", 100), 60).unwrap()[0].to_vec();
        whole.resize(1200, 0);
        let whole = Bytes::from(whole);
        let mut reassembler = Reassembler::default();
        assert!(reassembler.push(now, whole.clone()).is_none());
        assert_eq!(reassembler.fragments.held().0, 1);
        assert!(whole.is_unique());

        for (length, is_taken) in [(255, true), (256, false)] {
            let whole = packets(1, 1, &packet(&"a".repeat(length), 1), 1200).unwrap();
            let got = reassembler.push(now, whole[0].clone());
            assert_eq!(got.is_some(), is_taken, "{length}");
        }
    }

    #[test]
    fn messages_have_their_bytes() {
        let rates = Rates {
            send: 1,
            receive: 0x0203,
        };
        let expected = b"\x03\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\x02\x03\x00\x04word";
        assert_eq!(hello(rates, b"word").unwrap(), expected);
        assert_eq!(hello(rates, &[0; 65_536]), None);
        let target = |host: &str| Target::new(Host::parse(host), 443);
        assert_eq!(
            connect(&target("a.test")).unwrap(),
            b"\0\0\x06a.test\x01\xbb"
        );
        assert_eq!(
            connect(&target("2001:db8::1")).unwrap()[3..14],
            *b"2001:db8::1"
        );
        assert_eq!(connect(&Target::new(Host::Domain(String::new()), 1)), None);
        let one = packets(7, 9, &packet("192.0.2.1", 2), 1200).unwrap();
        let bytes = b"\0\0\0\x07\0\x09192.0.2.1\x01\xbb\0\0\0\x01\0\x02\0\x01";
        assert_eq!(one, [&bytes[..]]);
    }

    #[test]
    fn answers_are_read_when_they_are_complete() {
        let yes = b"\x01\0\0\0\0\0\0\0\x05\0\0\0\0\0\0\0\x06\0\x02okrest";
        for cut in 0..21 {
            assert_eq!(take_hello_answer(&mut &yes[..cut]), None);
        }
        let mut input = &yes[..];
        let rates = Rates {
            send: 5,
            receive: 6,
        };
        assert_eq!(take_hello_answer(&mut input), Some(Ok(rates)));
        assert_eq!(input, b"rest");
        let no = b"\0\0\0\0\0\0\x04full";
        assert_eq!(take_answer_to_request(&mut &no[..10]), None);
        let answer = take_answer_to_request(&mut &no[..]);
        assert_eq!(answer, Some(Err("full".to_owned())));
        let yes = b"\x01\0\0\x01\0\0\0";
        assert_eq!(take_answer_to_request(&mut &yes[..]), Some(Ok(256)));
    }

    #[test]
    fn packets_come_back_whole_in_any_order() {
        let now = Instant::now();
        for (host, size) in [
            ("192.0.2.1", 0),
            ("2001:db8::1", 1),
            ("chat.example", 1_000),
            ("chat.example", 65_507),
        ] {
            let packet = packet(host, size);
            let pieces = packets(3, 4, &packet, 1_000).unwrap();
            assert!(pieces.iter().all(|piece| piece.len() <= 1_000));
            let mut reassembler = Reassembler::default();
            let (last, others) = pieces.split_first().unwrap();
            for piece in others.iter().rev() {
                assert!(reassembler.push(now, piece.clone()).is_none());
            }
            assert_eq!(reassembler.push(now, last.clone()), Some((3, packet)));
        }
        // The head and the address take 23.
        assert!(packets(1, 1, &packet("192.0.2.1", 0), 22).is_none());
        assert!(packets(1, 1, &packet("192.0.2.1", 1), 23).is_none());
        assert_eq!(
            packets(1, 1, &packet("192.0.2.1", 255), 24).unwrap().len(),
            255
        );
        assert!(packets(1, 1, &packet("192.0.2.1", 256), 24).is_none());
    }

    /// Damaged datagrams: a packet or nothing, never a panic.
    #[test]
    fn nonsense_is_dropped() {
        use zray_machine::{Random, SeededRandom};
        let now = Instant::now();
        let pieces = packets(1, 1, &packet("chat.example", 100), 70).unwrap();
        for cut in 0..pieces[0].len() {
            let input = pieces[0].slice(..cut);
            assert!(Reassembler::default().push(now, input).is_none());
        }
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
