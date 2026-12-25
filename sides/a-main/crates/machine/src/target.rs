//! Where a proxied connection goes.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// A host: an address, or a name the proxy server resolves.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum Host {
    /// IPv4 or IPv6 address.
    Ip(IpAddr),
    /// Domain name as supplied by config or protocol metadata.
    Domain(String),
}

impl Host {
    /// An address if `text` is one (IPv6 with or without brackets), a name otherwise.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let bare = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(text);
        bare.parse()
            .map_or_else(|_| Self::Domain(text.to_owned()), Self::Ip)
    }
}

impl fmt::Display for Host {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(IpAddr::V6(ip)) => write!(formatter, "[{ip}]"),
            Self::Ip(ip) => write!(formatter, "{ip}"),
            Self::Domain(domain) => formatter.write_str(domain),
        }
    }
}

/// A host and a port.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

impl Target {
    #[must_use]
    pub const fn new(host: Host, port: u16) -> Self {
        Self { host, port }
    }
}

impl From<SocketAddr> for Target {
    fn from(address: SocketAddr) -> Self {
        Self::new(Host::Ip(address.ip()), address.port())
    }
}

impl fmt::Display for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.host, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_print_as_they_are_written_in_urls() {
        for (text, shown) in [
            ("192.0.2.1", "192.0.2.1:443"),
            ("2001:db8::1", "[2001:db8::1]:443"),
            ("[2001:db8::1]", "[2001:db8::1]:443"),
            ("example.com", "example.com:443"),
        ] {
            assert_eq!(Target::new(Host::parse(text), 443).to_string(), shown);
        }
    }
}
