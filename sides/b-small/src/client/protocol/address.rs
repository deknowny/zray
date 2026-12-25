//! The target as SOCKS5 writes it (RFC 1928, section 5): `type address port`. Shadowsocks and
//! Trojan use it.

use std::net::IpAddr;

use zray_machine::{DialError, Host, Reason, Stage, Target};

const IPV4: u8 = 1;
const NAME: u8 = 3;
const IPV6: u8 = 4;

/// Appends `target`, or nothing if its name does not fit.
pub fn put(out: &mut Vec<u8>, target: &Target) -> Result<(), DialError> {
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
            let length = u8::try_from(name.len()).unwrap_or(0);
            if length == 0 {
                return Err(DialError::new(
                    Stage::Target,
                    Reason::Unsupported,
                    "the target's name is empty or too long",
                ));
            }
            out.extend_from_slice(&[NAME, length]);
            out.extend_from_slice(name.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(())
}

/// Reads a target from the front of `input`: it and its length. `None`: malformed or cut.
pub fn read(input: &[u8]) -> Option<(Target, usize)> {
    let (&kind, rest) = input.split_first()?;
    let (host, port, length) = match kind {
        IPV4 => {
            let (ip, rest) = rest.split_first_chunk::<4>()?;
            (Host::Ip((*ip).into()), rest, 1 + 4)
        }
        IPV6 => {
            let (ip, rest) = rest.split_first_chunk::<16>()?;
            (Host::Ip((*ip).into()), rest, 1 + 16)
        }
        NAME => {
            let (&length, rest) = rest.split_first()?;
            let (name, rest) = rest.split_at_checked(length.into())?;
            // Some servers write an address as text.
            let name = std::str::from_utf8(name).ok().filter(|n| !n.is_empty())?;
            (Host::parse(name), rest, 2 + usize::from(length))
        }
        _ => return None,
    };
    let port = u16::from_be_bytes(*port.first_chunk()?);
    Some((Target::new(host, port), length + 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_survive_the_round_trip_and_cuts_are_noticed() {
        for text in ["192.0.2.7", "2001:db8::7", "example.com"] {
            let target = Target::new(Host::parse(text), 8443);
            let mut bytes = Vec::new();
            put(&mut bytes, &target).unwrap();
            for cut in 0..bytes.len() {
                assert_eq!(read(&bytes[..cut]), None);
            }
            let length = bytes.len();
            bytes.push(9);
            assert_eq!(read(&bytes), Some((target, length)));
        }
        // Another target may do: it is not the server's fault.
        for length in [0, 256] {
            let mut bytes = vec![7];
            let target = Target::new(Host::Domain("x".repeat(length)), 1);
            let error = put(&mut bytes, &target).unwrap_err();
            assert_eq!(
                (error.stage, error.reason),
                (Stage::Target, Reason::Unsupported)
            );
            assert_eq!(bytes, [7]);
        }
    }
}
