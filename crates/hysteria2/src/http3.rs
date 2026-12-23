//! As much of HTTP/3 (RFC 9114) as one request needs.

use crate::qpack::{self, Field, NeverIndex, QpackError};
use crate::varint;

const FRAME_HEADERS: u64 = 0x01;
const FRAME_SETTINGS: u64 = 0x04;
const STREAM_CONTROL: u64 = 0x00;

/// Longest header section we accept.
const MAX_HEADERS: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Http3Error {
    #[error("{0}")]
    Qpack(#[from] QpackError),
    #[error("a header section of {0} bytes")]
    TooLarge(u64),
    #[error("frame {0:#x} does not belong on a request stream")]
    UnexpectedFrame(u64),
    #[error("response without a valid :status")]
    Status,
    #[error("the stream ended before the response")]
    Ended,
}

/// The first bytes of our control stream: its type and SETTINGS. All defaults: no dynamic
/// table, no server push (a client may not even mention it).
#[must_use]
pub fn control_stream() -> Vec<u8> {
    let mut out = Vec::new();
    varint::put(&mut out, STREAM_CONTROL);
    varint::put(&mut out, FRAME_SETTINGS);
    varint::put(&mut out, 0);
    out
}

/// A request as one HEADERS frame; finishing the stream ends it.
#[must_use]
pub fn request(fields: &[(&str, &[u8], NeverIndex)]) -> Vec<u8> {
    let section = qpack::encode(fields);
    let mut out = Vec::with_capacity(section.len() + 9);
    varint::put(&mut out, FRAME_HEADERS);
    varint::put(&mut out, section.len() as u64);
    out.extend_from_slice(&section);
    out
}

/// Status and fields of a response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    pub status: u16,
    pub fields: Vec<Field>,
}

impl Response {
    /// The first field called `name` (lower case), if it is text.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(known, _)| known == name)
            .and_then(|(_, value)| std::str::from_utf8(value).ok())
    }
}

/// Finds the final response's headers on a request stream.
#[derive(Debug, Default)]
pub struct ResponseReader {
    buffer: Vec<u8>,
    /// Bytes of an ignored frame still to come.
    skip: u64,
}

impl ResponseReader {
    /// Takes the stream's next bytes. The body is of no interest: after the response is
    /// returned, drop the reader.
    pub fn push(&mut self, mut data: &[u8]) -> Result<Option<Response>, Http3Error> {
        loop {
            let skipped = data
                .len()
                .min(usize::try_from(self.skip).unwrap_or(usize::MAX));
            data = &data[skipped..];
            self.skip -= skipped as u64;
            // An ignored frame's body is never buffered: `skip` is set only with the buffer
            // empty, and what follows the frame is taken from `data`.
            self.buffer.extend_from_slice(data);
            data = &[];

            let mut rest = &self.buffer[..];
            let (Some(kind), Some(length)) = (varint::take(&mut rest), varint::take(&mut rest))
            else {
                return Ok(None);
            };
            let head = self.buffer.len() - rest.len();
            if kind != FRAME_HEADERS {
                // Settings, GOAWAY, push frames and HTTP/2's leftovers are errors here;
                // DATA before HEADERS too. Everything unknown must be ignored.
                if matches!(kind, 0x00 | 0x02..=0x09 | 0x0d) {
                    return Err(Http3Error::UnexpectedFrame(kind));
                }
                let here = rest
                    .len()
                    .min(usize::try_from(length).unwrap_or(usize::MAX));
                self.buffer.drain(..head + here);
                self.skip = length - here as u64;
                if self.buffer.is_empty() {
                    return Ok(None);
                }
                continue;
            }
            if length > MAX_HEADERS {
                return Err(Http3Error::TooLarge(length));
            }
            let Some(section) = rest.get(..length as usize) else {
                return Ok(None);
            };
            let mut fields = qpack::decode(section)?;
            self.buffer.drain(..head + length as usize);
            let status = match fields.iter().position(|(name, _)| name == ":status") {
                Some(index) => status(&fields.remove(index).1)?,
                None => return Err(Http3Error::Status),
            };
            // 1xx: the real response is still to come.
            if status >= 200 {
                return Ok(Some(Response { status, fields }));
            }
        }
    }
}

fn status(text: &[u8]) -> Result<u16, Http3Error> {
    match text {
        [a @ b'1'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9'] => Ok([a, b, c]
            .into_iter()
            .fold(0, |status, digit| status * 10 + u16::from(digit - b'0'))),
        _ => Err(Http3Error::Status),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: NeverIndex = NeverIndex(false);

    fn stream() -> Vec<u8> {
        let mut stream = request(&[(":status", b"103", PLAIN), ("link", b"x", PLAIN)]);
        // A reserved frame type with a body (RFC 9114, 7.2.8), then the response and its body.
        varint::put(&mut stream, 0x21 + 0x1f * 5);
        varint::put(&mut stream, 300);
        stream.extend_from_slice(&[0xaa; 300]);
        stream.extend(request(&[(":status", b"233", PLAIN), ("a", b"b", PLAIN)]));
        stream.extend_from_slice(&[0x00, 0x02, b'h', b'i']);
        stream
    }

    #[test]
    fn the_final_response_is_found_at_any_split() {
        let stream = stream();
        for size in [1, 2, 3, 7, 100, stream.len()] {
            let mut reader = ResponseReader::default();
            let response = stream
                .chunks(size)
                .find_map(|part| reader.push(part).unwrap())
                .unwrap();
            assert_eq!(response.status, 233);
            assert_eq!(response.field("a"), Some("b"));
        }
    }

    #[test]
    fn broken_streams_are_errors() {
        let push = |data: &[u8]| ResponseReader::default().push(data);
        assert_eq!(push(&[0x04, 0x00]), Err(Http3Error::UnexpectedFrame(4)));
        assert_eq!(
            push(&[0x01, 0x80, 0x10, 0, 0]),
            Err(Http3Error::TooLarge(0x10_0000))
        );
        assert_eq!(
            push(&request(&[("a", b"b", PLAIN)])),
            Err(Http3Error::Status)
        );
        assert_eq!(
            push(&request(&[(":status", b"2x3", PLAIN)])),
            Err(Http3Error::Status)
        );
    }
}
