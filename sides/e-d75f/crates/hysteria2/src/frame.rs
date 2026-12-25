//! The head of a proxied TCP connection: TCPRequest and TCPResponse. Plain bytes follow.

use crate::auth::printable;
use crate::varint;

const TCP_REQUEST: u64 = 0x401;

/// Shortest and longest padding of a request. Ours to choose: the server ignores it. The spread
/// is wider than the difference between two names, and the first datagram keeps most of its
/// room for the application's data.
pub const PADDING: std::ops::RangeInclusive<u32> = 32..=255;

/// Longest message or padding we accept from a server.
const MAX_FIELD: u64 = 16 * 1024;

/// The first bytes of a stream to `address` (`host:port`). `padding`: random bytes.
#[must_use]
pub fn tcp_request(address: &str, padding: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(address.len() + padding.len() + 8);
    varint::put(&mut out, TCP_REQUEST);
    varint::put(&mut out, address.len() as u64);
    out.extend_from_slice(address.as_bytes());
    varint::put(&mut out, padding.len() as u64);
    out.extend(printable(padding));
    out
}

/// What the server says about a connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TcpResponse {
    /// The server reached the target; its bytes follow.
    pub connected: bool,
    pub message: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FrameError {
    #[error("unknown status {0:#x}")]
    Status(u8),
    #[error("a field of {0} bytes")]
    TooLarge(u64),
}

/// Reads the response from the front of `input` and moves past it. `None`: more bytes are
/// needed and nothing was taken.
pub fn take_tcp_response(input: &mut &[u8]) -> Result<Option<TcpResponse>, FrameError> {
    let mut rest = *input;
    let Some((&status, after)) = rest.split_first() else {
        return Ok(None);
    };
    if status > 1 {
        return Err(FrameError::Status(status));
    }
    rest = after;
    let Some(message) = take_field(&mut rest)? else {
        return Ok(None);
    };
    if take_field(&mut rest)?.is_none() {
        return Ok(None);
    }
    *input = rest;
    Ok(Some(TcpResponse {
        connected: status == 0,
        message: String::from_utf8_lossy(message).into_owned(),
    }))
}

fn take_field<'a>(input: &mut &'a [u8]) -> Result<Option<&'a [u8]>, FrameError> {
    let Some(length) = varint::take(input) else {
        return Ok(None);
    };
    if length > MAX_FIELD {
        return Err(FrameError::TooLarge(length));
    }
    let Some((field, rest)) = input.split_at_checked(length as usize) else {
        return Ok(None);
    };
    *input = rest;
    Ok(Some(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_layout() {
        assert_eq!(tcp_request("a.b:80", &[0, 1]), b"\x44\x01\x06a.b:80\x02AB");
    }

    #[test]
    fn a_response_waits_for_its_last_byte() {
        let bytes = b"\x01\x04nope\x03xyzrest";
        for end in 0..10 {
            let mut input = &bytes[..end];
            assert_eq!(take_tcp_response(&mut input), Ok(None));
            assert_eq!(input.len(), end);
        }
        let mut input = &bytes[..];
        let response = take_tcp_response(&mut input).unwrap().unwrap();
        assert_eq!((response.connected, &response.message[..]), (false, "nope"));
        assert_eq!(input, b"rest");
        assert_eq!(take_tcp_response(&mut &[2][..]), Err(FrameError::Status(2)));
        assert_eq!(
            take_tcp_response(&mut &[0, 0xbf, 0xff, 0xff, 0xff][..]),
            Err(FrameError::TooLarge(0x3fff_ffff))
        );
    }
}
