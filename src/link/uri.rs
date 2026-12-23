//! The URI shape of share links: `user@host:port/path?query#name`.
//!
//! Not a general URL parser: links in the wild have unescaped `#`, spaces, emoji and `/` where
//! RFC 3986 allows none, and lists of ports where it allows one.

use zray_outbound::Host;

use super::LinkError;

/// The parts of a link after `scheme://`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Uri {
    /// Percent-decoded user info.
    pub user: String,
    pub host: Host,
    /// As written: a number, or Hysteria2's list.
    pub port: Option<String>,
    /// Still encoded.
    pub query: String,
    /// Percent-decoded fragment.
    pub name: String,
}

impl Uri {
    pub fn parse(text: &str) -> Result<Self, LinkError> {
        let (text, name) = split_name(text);
        let (authority, query) = text.split_once('?').unwrap_or((text, ""));
        // The last `@`: passwords contain unescaped ones, hosts do not.
        let (user, address) = authority.rsplit_once('@').unwrap_or(("", authority));
        let address = address.split('/').next().unwrap_or_default();
        let (host, port) = split_port(address)?;
        Ok(Self {
            user: percent_decode(user)?,
            host: parse_host(host)?,
            port: port.map(str::to_owned),
            query: query.to_owned(),
            name,
        })
    }

    pub fn required_port(&self) -> Result<u16, LinkError> {
        let port = self.port.as_deref().ok_or(LinkError::Missing("port"))?;
        parse_port(port)
    }
}

/// Splits `#name` off and decodes it (leniently: a name is only shown).
pub(super) fn split_name(text: &str) -> (&str, String) {
    let (text, name) = text.split_once('#').unwrap_or((text, ""));
    let name = percent_decode(name).unwrap_or_else(|_| name.to_owned());
    (text, name.trim().to_owned())
}

pub(super) fn parse_port(text: &str) -> Result<u16, LinkError> {
    text.trim()
        .parse()
        .ok()
        .filter(|&port| port > 0)
        .ok_or_else(|| LinkError::bad("port", text))
}

fn split_port(address: &str) -> Result<(&str, Option<&str>), LinkError> {
    if let Some(rest) = address.strip_prefix('[') {
        let (host, rest) = rest
            .split_once(']')
            .ok_or(LinkError::Malformed("host: unclosed bracket"))?;
        return match rest.strip_prefix(':') {
            Some(port) => Ok((host, Some(port))),
            None if rest.is_empty() => Ok((host, None)),
            None => Err(LinkError::Malformed("host")),
        };
    }
    Ok(match address.rsplit_once(':') {
        // A bare IPv6 address without a port.
        Some((host, _)) if host.contains(':') => (address, None),
        Some((host, port)) => (host, Some(port)),
        None => (address, None),
    })
}

/// A server's host: an address or an ASCII name.
pub(super) fn parse_host(text: &str) -> Result<Host, LinkError> {
    let text = text.trim();
    let host = Host::parse(text);
    if let Host::Domain(name) = &host {
        let is_name = !name.is_empty()
            && name.len() <= 253
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._".contains(&byte));
        if !is_name {
            return Err(LinkError::Malformed("host"));
        }
    }
    Ok(host)
}

/// Percent-decoding; the result must be UTF-8.
pub(super) fn percent_decode(text: &str) -> Result<String, LinkError> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let escaped = (bytes[at] == b'%')
            .then(|| bytes.get(at + 1..at + 3))
            .flatten()
            .and_then(|digits| {
                let high = char::from(digits[0]).to_digit(16)?;
                let low = char::from(digits[1]).to_digit(16)?;
                Some((high * 16 + low) as u8)
            });
        if let Some(byte) = escaped {
            out.push(byte);
            at += 3;
        } else {
            // A lone `%` stands for itself.
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).map_err(|_| LinkError::Malformed("percent encoding"))
}
