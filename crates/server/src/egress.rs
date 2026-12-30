//! Where clients may go through the server.
//!
//! A name says nothing about where it leads, so the rules look at addresses, after the name was
//! resolved. Connect to exactly the address that passed: a name asked again may lead elsewhere.
//! Every datagram has a target of its own and is checked like a connection.
//!
//! Known: IPv4 addresses inside IPv6 ones are found where the prefix is a common one. A network that
//! translates with a prefix of its own (NAT64) leads to private IPv4 addresses unnoticed: list the
//! prefix in [`Rules::closed`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use zray_machine::{Host, Target};

const DNS: u16 = 53;

/// Addresses with the same first bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Network {
    address: IpAddr,
    bits: u8,
}

impl Network {
    /// `None`: there are not so many bits, or it is IPv4 written as IPv6. Targets are compared as
    /// IPv4 then, and the network would silently close nothing.
    #[must_use]
    pub const fn new(address: IpAddr, bits: u8) -> Option<Self> {
        let all = if address.is_ipv4() { 32 } else { 128 };
        if bits > all || (address.is_ipv6() && address.to_canonical().is_ipv4()) {
            None
        } else {
            Some(Self { address, bits })
        }
    }

    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        // Bits that differ, moved so that those behind the network's fall off.
        let differ = match (self.address, address) {
            (IpAddr::V4(one), IpAddr::V4(other)) => {
                u128::from(u32::from(one) ^ u32::from(other)) << 96
            }
            (IpAddr::V6(one), IpAddr::V6(other)) => u128::from(one) ^ u128::from(other),
            _ => return false,
        };
        differ.leading_zeros() >= u32::from(self.bits)
    }
}

/// The rules of one inbound.
#[derive(Clone, Debug, Default)]
pub struct Rules {
    /// Everything for port 53 goes here, whatever host was asked. The address may be closed to
    /// clients otherwise.
    pub resolver: Option<SocketAddr>,
    pub only_ipv4: bool,
    /// Closed besides what is not public. Public addresses of the server itself are open unless they
    /// are listed here: users may need its other services. Such a connection stays inside the
    /// machine, and firewalls usually let that pass: a service closed only by the firewall is open
    /// to every user until its address is listed.
    pub closed: Vec<Network>,
    /// Lets clients into the server's own network: for tests on one machine.
    pub open_private: bool,
}

/// What to do for a target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Way {
    /// Connect to this address.
    Address(SocketAddr),
    /// Resolve the name, then ask [`Rules::choose`].
    Name(String, u16),
}

/// Why a target is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Closed {
    #[error("the address is not public")]
    Private,
    #[error("the address is closed by the settings")]
    Listed,
    #[error("only IPv4 is allowed")]
    Ipv6,
    #[error("the name has no addresses")]
    Nowhere,
}

impl Rules {
    /// The first step for every target.
    pub fn way(&self, target: &Target) -> Result<Way, Closed> {
        if target.port == DNS
            && let Some(resolver) = self.resolver
        {
            return Ok(Way::Address(resolver));
        }
        match &target.host {
            Host::Ip(address) => self
                .check(*address)
                .map(|address| Way::Address(SocketAddr::new(address, target.port))),
            Host::Domain(name) => Ok(Way::Name(name.clone(), target.port)),
        }
    }

    /// The addresses of a resolved name that may be tried, in the same order. A name that leads
    /// to open and closed addresses is good for the open ones only.
    pub fn choose(
        &self,
        resolved: impl IntoIterator<Item = IpAddr>,
        port: u16,
    ) -> Result<Vec<SocketAddr>, Closed> {
        let (mut open, mut refusal) = (Vec::new(), Closed::Nowhere);
        for address in resolved {
            match self.check(address) {
                Ok(address) => open.push(SocketAddr::new(address, port)),
                Err(closed) => refusal = closed,
            }
        }
        if open.is_empty() {
            Err(refusal)
        } else {
            Ok(open)
        }
    }

    /// The address to connect to: IPv4 written as IPv6 is IPv4.
    fn check(&self, address: IpAddr) -> Result<IpAddr, Closed> {
        let address = address.to_canonical();
        let is_public = match address {
            IpAddr::V4(address) => is_public_v4(address),
            IpAddr::V6(address) => is_public_v6(address),
        };
        if !is_public && !self.open_private {
            Err(Closed::Private)
        } else if self.closed.iter().any(|closed| closed.contains(address)) {
            Err(Closed::Listed)
        } else if self.only_ipv4 && address.is_ipv6() {
            Err(Closed::Ipv6)
        } else {
            Ok(address)
        }
    }
}

/// Closed is what the IANA registry of special-purpose addresses (RFC 6890) does not call globally
/// reachable, and multicast.
const fn is_public_v4(address: Ipv4Addr) -> bool {
    !matches!(
        address.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}

/// Global addresses are all in 2000::/3 (RFC 4291). Of them closed are, by the same registry:
/// - 6to4 (2002::/16) and Teredo (2001::/32), which hide an IPv4 address inside;
/// - the rest of 2001::/23, for protocols. A few pieces of it are called global: ORCHIDv2 and drone
///   IDs, which are names and not places, and addresses of network services. No site lives there;
/// - examples: 2001:db8::/32 and 3fff::/20.
const fn is_public_v6(address: Ipv6Addr) -> bool {
    matches!(address.segments(), [0x2000..=0x3fff, ..])
        && !matches!(
            address.segments(),
            [0x2002, ..] | [0x2001, 0..=0x01ff | 0x0db8, ..] | [0x3fff, 0..=0x0fff, ..]
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: Rules = Rules {
        resolver: None,
        only_ipv4: false,
        closed: Vec::new(),
        open_private: false,
    };

    fn way(rules: &Rules, host: &str, port: u16) -> Result<Way, Closed> {
        rules.way(&Target::new(Host::parse(host), port))
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn only_public_addresses_are_open() {
        for host in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",      // RFC 6598
            "100.127.255.255", // RFC 6598
            "127.0.0.1",
            "127.255.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1", // RFC 6890
            "192.0.2.1",
            "192.168.1.1",
            "192.88.99.1", // RFC 7526
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            // IPv4 inside IPv6: mapped, compatible, translated, 6to4, Teredo.
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "2001:0:7f00:1::",
            "fc00::1",
            "fdff::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:1ff::1",
            "3fff:fff::1",
        ] {
            assert_eq!(way(&RULES, host, 443), Err(Closed::Private), "{host}");
            let resolved = RULES.choose([address(host)], 443);
            assert_eq!(resolved, Err(Closed::Private), "{host}");
        }
        for host in [
            "1.1.1.1",
            "8.8.8.8",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2001:200::1",
            "3ffe::1",
        ] {
            let open = SocketAddr::new(address(host), 443);
            assert_eq!(way(&RULES, host, 443), Ok(Way::Address(open)));
        }
        let mapped = way(&RULES, "::ffff:1.1.1.1", 443);
        let open = SocketAddr::new(address("1.1.1.1"), 443);
        assert_eq!(mapped, Ok(Way::Address(open)));
    }

    #[test]
    fn a_name_is_judged_by_where_it_leads() {
        // A resolver turns the last three into 127.0.0.1.
        for name in ["example.com", "127.1", "2130706433", "localhost."] {
            assert_eq!(way(&RULES, name, 80), Ok(Way::Name(name.to_owned(), 80)));
        }
        assert_eq!(RULES.choose([], 80), Err(Closed::Nowhere));
        let mixed = ["127.0.0.1", "1.1.1.1", "::1", "8.8.8.8"].map(address);
        let open = ["1.1.1.1", "8.8.8.8"].map(|text| SocketAddr::new(address(text), 80));
        assert_eq!(RULES.choose(mixed, 80), Ok(open.to_vec()));
    }

    #[test]
    fn ipv6_may_be_closed() {
        let rules = Rules {
            only_ipv4: true,
            ..RULES
        };
        let [v4, v6] = ["1.1.1.1", "2606:4700:4700::1111"].map(address);
        assert_eq!(way(&rules, &v6.to_string(), 80), Err(Closed::Ipv6));
        assert_eq!(rules.choose([v6], 80), Err(Closed::Ipv6));
        let open = SocketAddr::new(v4, 80);
        assert_eq!(rules.choose([v6, v4], 80), Ok(vec![open]));
    }

    #[test]
    fn listed_networks_are_closed_however_they_are_written() {
        let network = |text, bits| Network::new(address(text), bits).unwrap();
        let resolver = "8.8.8.8:53".parse().unwrap();
        let rules = Rules {
            resolver: Some(resolver),
            closed: vec![network("8.8.8.8", 32), network("2606:4700::", 32)],
            ..RULES
        };
        for host in ["8.8.8.8", "::ffff:8.8.8.8", "2606:4700:4700::1111"] {
            assert_eq!(way(&rules, host, 443), Err(Closed::Listed), "{host}");
            assert_eq!(rules.choose([address(host)], 443), Err(Closed::Listed));
        }
        assert!(way(&rules, "8.8.4.4", 443).is_ok());
        // Only the rule for port 53 leads there.
        assert_eq!(way(&rules, "8.8.8.8", 53), Ok(Way::Address(resolver)));
    }

    #[test]
    fn a_network_is_its_first_bits() {
        let network = |text, bits| Network::new(address(text), bits).unwrap();
        let v4 = network("10.5.5.5", 9);
        assert!(v4.contains(address("10.127.0.1")) && !v4.contains(address("10.128.0.1")));
        let v6 = network("2001:db8::", 33);
        assert!(v6.contains(address("2001:db8:7fff::1")));
        assert!(!v6.contains(address("2001:db8:8000::1")));
        assert!(network("0.0.0.0", 0).contains(address("192.0.2.1")));
        assert!(!network("0.0.0.0", 0).contains(address("::1")));
        assert!(!network("192.0.2.1", 32).contains(address("192.0.2.0")));
        assert!(Network::new(address("0.0.0.0"), 33).is_none());
        assert!(Network::new(address("::ffff:192.0.2.1"), 128).is_none());
    }

    #[test]
    fn port_53_leads_to_the_resolver_and_nothing_else_does() {
        let resolver = "127.0.0.1:5300".parse().unwrap();
        let rules = Rules {
            resolver: Some(resolver),
            ..RULES
        };
        for host in ["1.1.1.1", "10.0.0.1", "::1", "example.com"] {
            assert_eq!(way(&rules, host, 53), Ok(Way::Address(resolver)), "{host}");
        }
        assert_eq!(way(&rules, "127.0.0.1", 5300), Err(Closed::Private));
        assert_eq!(way(&RULES, "10.0.0.1", 53), Err(Closed::Private));
    }

    #[test]
    fn tests_may_open_the_machine_itself() {
        let rules = Rules {
            open_private: true,
            ..RULES
        };
        let open = "127.0.0.1:80".parse().unwrap();
        assert_eq!(way(&rules, "127.0.0.1", 80), Ok(Way::Address(open)));
    }
}
