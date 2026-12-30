//! The request in front of a client's bytes. All numbers are big-endian:
//!
//! ```text
//! request:  version 0 | user (16) | n | extras (n) | command | [port (2) | address]
//! address:  1 | IPv4 (4)     2 | n | name (n)     3 | IPv6 (16)
//! extras:   empty, or a protobuf message whose field 1 is the flow's name
//! command:  1 TCP     2 UDP to one target     3 Mux, without a port and an address
//! ```
//!
//! It is read in two steps, because everything after the user is worth reading only for a known
//! one: [`read_user`], then [`read_order`]. Both take nothing until their part is complete.

use std::net::IpAddr;

use zray_machine::{Host, Pipe, Target};

use crate::users::UserId;

const VERSION: u8 = 0;
const VISION: &[u8] = b"xtls-rprx-vision";

/// The version and the user.
const OPENING: usize = 1 + 16;

/// What an accepted client wants.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Order {
    /// The bytes that follow go to the target.
    Tcp(Target),
    /// Datagrams for one target follow, each behind its length (2).
    Udp(Target),
    /// Mux frames follow.
    Mux,
}

/// Why a request is not served. The client sees none of this, only the end of the connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Refusal {
    #[error("the connection ended inside the request")]
    Cut,
    #[error("unknown protocol version")]
    Version,
    #[error("malformed extras")]
    Extras,
    #[error("the flow xtls-rprx-vision is not supported")]
    Vision,
    #[error("unknown flow")]
    Flow,
    #[error("unknown command")]
    Command,
    #[error("malformed target address")]
    Address,
}

/// Takes the version and the user. `Ok(None)`: more bytes are needed.
pub fn read_user(from: &mut Pipe) -> Result<Option<UserId>, Refusal> {
    if from.peek(1).is_some_and(|version| version != [VERSION]) {
        return Err(Refusal::Version);
    }
    let Some(opening) = from.peek(OPENING) else {
        return more(from);
    };
    let mut id = [0; 16];
    id.copy_from_slice(&opening[1..]);
    from.skip(OPENING);
    Ok(Some(UserId::from_bytes(id)))
}

/// Takes the rest of the request. `Ok(None)`: more bytes are needed.
pub fn read_order(from: &mut Pipe) -> Result<Option<Order>, Refusal> {
    // The extras, the command.
    let Some(&[extras]) = from.peek(1) else {
        return more(from);
    };
    let extras = usize::from(extras);
    let mut length = 1 + extras + 1;
    let Some(bytes) = from.peek(length) else {
        return more(from);
    };
    check_flow(&bytes[1..=extras])?;
    let command = bytes[1 + extras];
    let order = match command {
        1 | 2 => {
            let start = length;
            // The port, the kind of the address and what tells its length.
            let Some(bytes) = from.peek(start + 3) else {
                return more(from);
            };
            let address = match bytes[start + 2] {
                1 => 4,
                2 => {
                    let Some(bytes) = from.peek(start + 4) else {
                        return more(from);
                    };
                    1 + usize::from(bytes[start + 3])
                }
                3 => 16,
                _ => return Err(Refusal::Address),
            };
            length = start + 3 + address;
            let Some(bytes) = from.peek(length) else {
                return more(from);
            };
            let (target, _) = read_target(&bytes[start..]).ok_or(Refusal::Address)?;
            let target = target.ok_or(Refusal::Address)?;
            if command == 1 {
                Order::Tcp(target)
            } else {
                Order::Udp(target)
            }
        }
        3 => Order::Mux,
        _ => return Err(Refusal::Command),
    };
    from.skip(length);
    Ok(Some(order))
}

fn more<T>(from: &Pipe) -> Result<Option<T>, Refusal> {
    if from.is_ended() {
        Err(Refusal::Cut)
    } else {
        Ok(None)
    }
}

/// A port, a kind and an address, and what stands behind them. `None`: cut or malformed. The target
/// is `None` if its name cannot be one.
pub(crate) fn read_target(bytes: &[u8]) -> Option<(Option<Target>, &[u8])> {
    let (port, rest) = bytes.split_first_chunk::<2>()?;
    let (kind, rest) = rest.split_first()?;
    let (host, rest) = match kind {
        1 => {
            let (address, rest) = rest.split_first_chunk::<4>()?;
            (Host::Ip(IpAddr::from(*address)), rest)
        }
        2 => {
            let (&length, rest) = rest.split_first()?;
            let (name, rest) = rest.split_at_checked(length.into())?;
            let Some(name) = std::str::from_utf8(name).ok().filter(|n| is_name(n)) else {
                return Some((None, rest));
            };
            // An address written as text is an address: the rules for addresses must see it.
            (Host::parse(name), rest)
        }
        3 => {
            let (address, rest) = rest.split_first_chunk::<16>()?;
            (Host::Ip(IpAddr::from(*address)), rest)
        }
        _ => return None,
    };
    let target = Target::new(host, u16::from_be_bytes(*port));
    Some((Some(target), rest))
}

/// Whether a resolver may be asked for it.
fn is_name(text: &str) -> bool {
    let is_odd = |letter: char| letter.is_control() || letter.is_whitespace();
    !text.is_empty() && !text.contains(is_odd)
}

/// Finds field 1 in the protobuf message and accepts only its absence. Unknown fields are skipped,
/// as protobuf wants.
fn check_flow(mut extras: &[u8]) -> Result<(), Refusal> {
    let mut flow: &[u8] = &[];
    while !extras.is_empty() {
        let key = varint(&mut extras)?;
        let length = match key & 7 {
            0 => {
                varint(&mut extras)?;
                continue;
            }
            1 => 8,
            2 => varint(&mut extras)?,
            5 => 4,
            _ => return Err(Refusal::Extras),
        };
        let length = usize::try_from(length).map_err(|_| Refusal::Extras)?;
        let (value, rest) = extras.split_at_checked(length).ok_or(Refusal::Extras)?;
        extras = rest;
        match (key >> 3, key & 7) {
            (0, _) => return Err(Refusal::Extras),
            // The last one counts.
            (1, 2) => flow = value,
            _ => {}
        }
    }
    match flow {
        b"" => Ok(()),
        VISION => Err(Refusal::Vision),
        _ => Err(Refusal::Flow),
    }
}

fn varint(from: &mut &[u8]) -> Result<u64, Refusal> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = from.split_first().ok_or(Refusal::Extras)?;
        *from = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Refusal::Extras)
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: [u8; 16] = [7; 16];

    fn request(extras: &[u8], rest: &[u8]) -> Vec<u8> {
        let mut out = vec![0];
        out.extend_from_slice(&USER);
        out.push(extras.len() as u8);
        out.extend_from_slice(extras);
        out.extend_from_slice(rest);
        out
    }

    fn pipe(bytes: &[u8]) -> Pipe {
        let mut pipe = Pipe::default();
        pipe.push_slice(bytes);
        pipe
    }

    fn read(from: &mut Pipe) -> Result<Option<Order>, Refusal> {
        assert_eq!(read_user(from)?, Some(UserId::from_bytes(USER)));
        read_order(from)
    }

    fn orders() -> Vec<(Vec<u8>, Order)> {
        let to = |host: &str| Target::new(Host::parse(host), 443);
        let mut v6 = vec![1, 1, 187, 3];
        v6.extend_from_slice(
            &"2001:db8::7"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        let mut name = vec![1, 1, 187, 2, 11];
        name.extend_from_slice(b"example.com");
        let mut text = vec![1, 1, 187, 2, 9];
        text.extend_from_slice(b"127.0.0.1");
        vec![
            (
                vec![1, 1, 187, 1, 192, 0, 2, 7],
                Order::Tcp(to("192.0.2.7")),
            ),
            (
                vec![2, 1, 187, 1, 192, 0, 2, 7],
                Order::Udp(to("192.0.2.7")),
            ),
            (v6, Order::Tcp(to("2001:db8::7"))),
            (name, Order::Tcp(to("example.com"))),
            (
                text,
                Order::Tcp(Target::new(Host::Ip([127, 0, 0, 1].into()), 443)),
            ),
            (vec![3], Order::Mux),
        ]
    }

    #[test]
    fn a_request_is_read_and_the_bytes_behind_it_stay() {
        for (rest, order) in orders() {
            // Field 2, which nobody here knows, and an empty flow.
            for extras in [&[][..], &[0x12, 1, 9, 0x0a, 0], &[0x10, 0x80, 1]] {
                let mut bytes = request(extras, &rest);
                bytes.extend_from_slice(b"hello");
                let mut from = pipe(&bytes);
                assert_eq!(read(&mut from), Ok(Some(order.clone())));
                assert_eq!(from.take(5).as_deref(), Some(&b"hello"[..]));
                assert!(from.is_empty());
            }
        }
    }

    #[test]
    fn a_request_may_come_byte_by_byte_and_an_end_inside_it_is_noticed() {
        for (rest, order) in orders() {
            let bytes = request(&[0x0a, 0], &rest);
            let mut from = Pipe::default();
            let (mut user, mut got) = (None, None);
            for (index, byte) in bytes.iter().enumerate() {
                let mut cut = pipe(&bytes[..index]);
                cut.finish();
                let refusal = read_user(&mut cut).and_then(|user| {
                    assert!(user.is_some());
                    read_order(&mut cut)
                });
                assert_eq!(refusal, Err(Refusal::Cut), "{index}");

                assert_eq!(got, None, "{index}");
                from.push_slice(&[*byte]);
                if user.is_none() {
                    user = read_user(&mut from).unwrap();
                    assert_eq!(user.is_some(), index == 16);
                } else {
                    got = read_order(&mut from).unwrap();
                }
            }
            assert_eq!(got, Some(order));
        }
    }

    #[test]
    fn what_is_not_a_request_is_refused_by_its_reason() {
        assert_eq!(read_user(&mut pipe(&[1])), Err(Refusal::Version));
        let vision = [&[0x0a, 16][..], VISION].concat();
        let long = [0xff; 11];
        let cases: [(&[u8], &[u8], Refusal); 17] = [
            (&vision, &[3], Refusal::Vision),
            (&[0x0a, 1, b'x'], &[3], Refusal::Flow),
            (&[0x0a, 5, b'x'], &[3], Refusal::Extras),
            (&[0x0a], &[3], Refusal::Extras),
            (&[0x02, 0], &[3], Refusal::Extras),
            (&[0x0b], &[3], Refusal::Extras),
            (&long, &[3], Refusal::Extras),
            (&[], &[0], Refusal::Command),
            (&[], &[4], Refusal::Command),
            (&[], &[1, 0, 80, 0], Refusal::Address),
            (&[], &[1, 0, 80, 4], Refusal::Address),
            (&[], &[1, 0, 80, 2, 0], Refusal::Address),
            (&[], &[1, 0, 80, 2, 1, 0xff], Refusal::Address),
            (&[], b"\x01\0\x50\x02\x03a b", Refusal::Address),
            (&[], b"\x01\0\x50\x02\x03a\0b", Refusal::Address),
            (&[], b"\x01\0\x50\x02\x03ab\n", Refusal::Address),
            (&[], b"\x01\0\x50\x02\x03\x7fab", Refusal::Address),
        ];
        for (extras, rest, refusal) in cases {
            let mut from = pipe(&request(extras, rest));
            assert_eq!(read(&mut from), Err(refusal), "{extras:?} {rest:?}");
        }
    }
}
