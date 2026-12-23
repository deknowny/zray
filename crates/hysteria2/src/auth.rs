//! The authentication request, which looks like any HTTP/3 POST, and its answer.

use crate::http3::{self, Response};
use crate::qpack::NeverIndex;

/// The status of a successful authentication.
const STATUS_OK: u16 = 233;

/// Shortest and longest padding of the request. Ours to choose: the server ignores it. With it
/// the request is as long as a browser's usually are, a few hundred bytes, and still fits into
/// one datagram with a long password.
pub const PADDING: std::ops::RangeInclusive<u32> = 200..=900;

/// The request, ready for a new bidirectional stream (finish it afterwards).
///
/// `receive_rate`: how fast the server may send, in bytes per second; `None`: unknown, it finds
/// out itself. `padding`: random bytes, [`PADDING`] of them; they become letters and digits.
#[must_use]
pub fn request(auth: &str, receive_rate: Option<u64>, padding: &[u8]) -> Vec<u8> {
    let rate = receive_rate.unwrap_or(0).to_string();
    let padding = printable(padding);
    let plain = NeverIndex(false);
    http3::request(&[
        (":method", b"POST", plain),
        (":scheme", b"https", plain),
        (":authority", b"hysteria", plain),
        (":path", b"/auth", plain),
        ("hysteria-auth", auth.as_bytes(), NeverIndex(true)),
        ("hysteria-cc-rx", rate.as_bytes(), plain),
        ("hysteria-padding", &padding, plain),
    ])
}

/// Turns random bytes into letters and digits.
pub(crate) fn printable(random: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    random
        .iter()
        .map(|byte| ALPHABET[usize::from(*byte) % ALPHABET.len()])
        .collect()
}

/// How fast the client may send.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerRate {
    /// The server has no limit: our own rate counts.
    Unlimited,
    /// Bytes per second.
    Limit(u64),
    /// The server wants ordinary congestion control.
    Auto,
}

/// A successful authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Accepted {
    /// The server relays UDP.
    pub udp: bool,
    pub rate: ServerRate,
}

impl Accepted {
    /// The fixed rate to send at, in bytes per second; `None`: ordinary congestion control.
    /// `ours`: the bandwidth the user gave, if any.
    #[must_use]
    pub fn send_rate(&self, ours: Option<u64>) -> Option<u64> {
        match (self.rate, ours.filter(|rate| *rate > 0)) {
            (ServerRate::Auto, _) | (_, None) => None,
            (ServerRate::Unlimited, ours) => ours,
            (ServerRate::Limit(limit), Some(ours)) => Some(ours.min(limit)),
        }
    }
}

/// Reads the answer; `Err` carries the status of a server that did not let us in.
pub fn accepted(response: &Response) -> Result<Accepted, u16> {
    if response.status != STATUS_OK {
        return Err(response.status);
    }
    let rate = match response.field("hysteria-cc-rx").map(str::parse) {
        Some(Ok(0)) => ServerRate::Unlimited,
        Some(Ok(limit)) => ServerRate::Limit(limit),
        // "auto", or nothing we understand: the careful choice.
        Some(Err(_)) | None => ServerRate::Auto,
    };
    Ok(Accepted {
        udp: response
            .field("hysteria-udp")
            .is_some_and(|value| value.eq_ignore_ascii_case("true")),
        rate,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, fields: &[(&str, &str)]) -> Response {
        Response {
            status,
            fields: fields
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.as_bytes().to_vec()))
                .collect(),
        }
    }

    #[test]
    fn answers() {
        let ok = |udp, rate| Ok(Accepted { udp, rate });
        for (fields, expected) in [
            (
                &[("hysteria-udp", "true"), ("hysteria-cc-rx", "0")][..],
                ok(true, ServerRate::Unlimited),
            ),
            (
                &[("hysteria-udp", "false"), ("hysteria-cc-rx", "1250000")],
                ok(false, ServerRate::Limit(1_250_000)),
            ),
            (&[("hysteria-cc-rx", "auto")], ok(false, ServerRate::Auto)),
            (&[], ok(false, ServerRate::Auto)),
        ] {
            assert_eq!(accepted(&response(233, fields)), expected);
        }
        assert_eq!(accepted(&response(404, &[])), Err(404));
        assert_eq!(accepted(&response(200, &[])), Err(200));
    }

    #[test]
    fn the_smaller_rate_wins() {
        let rate = |rate, ours| Accepted { udp: true, rate }.send_rate(ours);
        assert_eq!(rate(ServerRate::Unlimited, Some(5)), Some(5));
        assert_eq!(rate(ServerRate::Unlimited, None), None);
        assert_eq!(rate(ServerRate::Limit(3), Some(5)), Some(3));
        assert_eq!(rate(ServerRate::Limit(9), Some(5)), Some(5));
        assert_eq!(rate(ServerRate::Limit(9), None), None);
        assert_eq!(rate(ServerRate::Auto, Some(5)), None);
    }

    #[test]
    fn the_request_is_a_headers_frame_with_everything_in_it() {
        let frame = request("user:password", Some(1000), &[0, 61, 62]);
        let mut rest = &frame[..];
        assert_eq!(crate::varint::take(&mut rest), Some(1));
        assert_eq!(crate::varint::take(&mut rest), Some(rest.len() as u64));
        let fields = crate::qpack::decode(rest).unwrap();
        let find = |name| {
            fields
                .iter()
                .find(|field| field.0 == name)
                .unwrap()
                .1
                .clone()
        };
        assert_eq!(find(":method"), b"POST");
        assert_eq!(find(":authority"), b"hysteria");
        assert_eq!(find("hysteria-auth"), b"user:password");
        assert_eq!(find("hysteria-cc-rx"), b"1000");
        assert_eq!(find("hysteria-padding"), b"A9A");
    }
}
