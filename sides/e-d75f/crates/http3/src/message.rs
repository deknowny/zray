//! Requests and responses on their stream (RFC 9114, 4 and 7).

use bytes::Bytes;

use crate::frames::Frames;
use crate::qpack::{self, Decoder, Encoder, NeverIndex, QpackError};
use zray_machine::varint;

pub(crate) const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
pub(crate) const FRAME_SETTINGS: u64 = 0x04;
pub(crate) const STREAM_CONTROL: u64 = 0x00;

/// Longest header section we accept, as Chrome's SETTINGS say.
const MAX_HEADERS: u64 = 256 * 1024;
/// Interim responses (1xx) before the real one: servers send one or two, and one that never
/// comes to the point must not keep us for ever.
const MAX_INTERIM: u32 = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Http3Error {
    #[error("{0}")]
    Qpack(#[from] QpackError),
    #[error("a header section of {0} bytes")]
    TooLarge(u64),
    #[error("frame {0:#x} does not belong here")]
    UnexpectedFrame(u64),
    #[error("response without a valid :status")]
    Status,
    #[error("more than {MAX_INTERIM} interim responses")]
    Interim,
    #[error("the stream ended before the response did")]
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

/// The table Chrome lets the server fill, and how many sections may wait for it.
const TABLE: u64 = 64 * 1024;
pub(crate) const MAX_BLOCKED: u64 = 100;
/// PRIORITY_UPDATE for a request (RFC 9218, 7.2).
const FRAME_PRIORITY_UPDATE: u64 = 0xf0700;

/// Settings, frames and streams of these types mean nothing (RFC 9114, 7.2.4.1 and 7.2.8).
const fn reserved(number: [u8; 4]) -> u64 {
    0x1f * u32::from_be_bytes(number) as u64 + 0x21
}

/// The first bytes of Chrome's control stream: its settings with a reserved one, and a reserved
/// frame of up to three bytes. As recorded from Chrome 144 and 159.
pub(crate) fn chrome_control_stream(random: [u8; 16]) -> Vec<u8> {
    let [a, b, c, d, e, f, g, h, i, j, k, l, length, noise @ ..] = random;
    let mut settings = Vec::new();
    for (name, value) in [
        (0x01, TABLE),
        (0x06, MAX_HEADERS),
        (0x07, MAX_BLOCKED),
        // Datagrams (RFC 9297).
        (0x33, 1),
        (
            reserved([a, b, c, d]),
            u64::from(u32::from_be_bytes([e, f, g, h])),
        ),
    ] {
        varint::put(&mut settings, name);
        varint::put(&mut settings, value);
    }
    let mut out = Vec::new();
    varint::put(&mut out, STREAM_CONTROL);
    frame(&mut out, FRAME_SETTINGS, &settings);
    let noise = &noise[..usize::from(length % 4)];
    frame(&mut out, reserved([i, j, k, l]), noise);
    out
}

/// What Chrome says on the control stream before a request: the same as its `priority` field.
pub(crate) fn priority_update(stream: u64, priority: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    varint::put(&mut payload, stream);
    payload.extend_from_slice(priority.as_bytes());
    let mut out = Vec::new();
    frame(&mut out, FRAME_PRIORITY_UPDATE, &payload);
    out
}

fn frame(out: &mut Vec<u8>, kind: u64, payload: &[u8]) {
    varint::put(out, kind);
    varint::put(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

/// The server's tables for the way back, with the limits of [`chrome_control_stream`].
pub(crate) const fn chrome_decoder() -> Decoder {
    Decoder::new(TABLE as usize, MAX_HEADERS as usize)
}

/// A request as one HEADERS frame; finishing the stream ends it.
#[must_use]
pub fn request(fields: &[(&str, &[u8], NeverIndex)]) -> Vec<u8> {
    request_with(&mut Encoder::default(), 0, fields)
}

/// [`request`] on the stream with this ID, with the connection's table.
pub(crate) fn request_with(
    encoder: &mut Encoder,
    stream: u64,
    fields: &[(&str, &[u8], NeverIndex)],
) -> Vec<u8> {
    let section = encoder.section(stream, fields);
    let mut out = Vec::with_capacity(section.len() + 9);
    frame(&mut out, FRAME_HEADERS, &section);
    out
}

/// A header field: name in lower case, and value.
pub type Field = (String, String);

/// Status and fields of a response. Bytes of a value that are no text are replaced.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    pub status: u16,
    pub fields: Vec<Field>,
}

impl Response {
    /// The first field called `name` (lower case).
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, value)| &**value)
    }
}

/// A part of a response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Part {
    /// Status and headers, once and first.
    Head(Response),
    Body(Bytes),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Inside {
    #[default]
    Nothing,
    Headers,
    Data,
    Ignored,
}

/// Reads a request stream. Give it bytes with [`ResponseReader::push`], then ask for parts until
/// there are none.
#[derive(Debug, Default)]
pub struct ResponseReader {
    frames: Frames,
    inside: Inside,
    /// A header section that is not complete, or waits for the table.
    section: Vec<u8>,
    is_waiting: bool,
    interim: u32,
    has_head: bool,
    has_trailers: bool,
}

impl ResponseReader {
    /// Takes the stream's next bytes. All parts of the ones before must have been taken.
    pub fn push(&mut self, data: Bytes) {
        self.frames.push(data);
    }

    /// The next part; `None`: more bytes are needed. An error is final.
    pub fn next_part(&mut self) -> Result<Option<Part>, Http3Error> {
        self.next_part_with(&mut Decoder::new(0, MAX_HEADERS as usize), 0)
    }

    /// A header section needs table entries that have not come. Until then there is no use for
    /// more bytes.
    pub(crate) const fn is_waiting(&self) -> bool {
        self.is_waiting
    }

    /// [`ResponseReader::next_part`] on the stream with this ID, with the connection's table.
    pub(crate) fn next_part_with(
        &mut self,
        decoder: &mut Decoder,
        stream: u64,
    ) -> Result<Option<Part>, Http3Error> {
        loop {
            match self.inside {
                Inside::Nothing => {
                    let Some((kind, length)) = self.frames.header() else {
                        return Ok(None);
                    };
                    self.inside = self.enter(kind, length)?;
                }
                Inside::Headers => {
                    while let Some(piece) = self.frames.payload() {
                        self.section.extend_from_slice(&piece);
                    }
                    if !self.frames.is_taken() {
                        return Ok(None);
                    }
                    let fields = decoder.section(stream, &self.section)?;
                    self.is_waiting = fields.is_none();
                    let Some(fields) = fields else {
                        return Ok(None);
                    };
                    self.section = Vec::new();
                    self.inside = Inside::Nothing;
                    if let Some(head) = self.headers(fields)? {
                        return Ok(Some(Part::Head(head)));
                    }
                }
                Inside::Data | Inside::Ignored => {
                    let piece = self.frames.payload();
                    let is_data = self.inside == Inside::Data;
                    if self.frames.is_taken() {
                        self.inside = Inside::Nothing;
                    }
                    match piece {
                        Some(data) if is_data => return Ok(Some(Part::Body(data))),
                        None if self.inside != Inside::Nothing => return Ok(None),
                        _ => {}
                    }
                }
            }
        }
    }

    /// The stream has ended: is the response whole?
    pub fn finish(&self) -> Result<(), Http3Error> {
        if self.has_head && self.inside == Inside::Nothing && self.frames.is_between() {
            Ok(())
        } else {
            Err(Http3Error::Ended)
        }
    }

    fn enter(&self, kind: u64, length: u64) -> Result<Inside, Http3Error> {
        match kind {
            // Nothing but frames of unknown types may follow the trailers.
            FRAME_HEADERS if !self.has_trailers => {
                if length > MAX_HEADERS {
                    return Err(Http3Error::TooLarge(length));
                }
                Ok(Inside::Headers)
            }
            FRAME_DATA if self.has_head && !self.has_trailers => Ok(Inside::Data),
            _ if is_known(kind) => Err(Http3Error::UnexpectedFrame(kind)),
            _ => Ok(Inside::Ignored),
        }
    }

    /// The section is complete: the response's head, an interim response or the trailers.
    fn headers(&mut self, mut fields: Vec<qpack::Field>) -> Result<Option<Response>, Http3Error> {
        if self.has_head {
            self.has_trailers = true;
            return Ok(None);
        }
        let status = match fields.iter().position(|(name, _)| name == ":status") {
            Some(index) => status(&fields.remove(index).1)?,
            None => return Err(Http3Error::Status),
        };
        // 1xx: the real response is still to come.
        if status < 200 {
            self.interim += 1;
            if self.interim > MAX_INTERIM {
                return Err(Http3Error::Interim);
            }
            return Ok(None);
        }
        self.has_head = true;
        let fields = fields
            .into_iter()
            .map(|(name, value)| (name, String::from_utf8_lossy(&value).into_owned()))
            .collect();
        Ok(Some(Response { status, fields }))
    }
}

/// Frame types with a meaning of their own, and HTTP/2's that have none here: whatever is not
/// expected where it came is an error, everything else must be ignored (RFC 9114, 7.2.8 and 9).
pub(crate) const fn is_known(kind: u64) -> bool {
    matches!(kind, 0x00..=0x09 | 0x0d)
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

    fn read(stream: &[u8], size: usize) -> Result<(Vec<Response>, Vec<u8>), Http3Error> {
        let mut reader = ResponseReader::default();
        let (mut heads, mut body) = (Vec::new(), Vec::new());
        for chunk in stream.chunks(size) {
            reader.push(Bytes::copy_from_slice(chunk));
            while let Some(part) = reader.next_part()? {
                match part {
                    Part::Head(head) => heads.push(head),
                    Part::Body(data) => body.extend_from_slice(&data),
                }
            }
        }
        reader.finish()?;
        Ok((heads, body))
    }

    #[test]
    fn a_response_is_read_at_any_split() {
        let mut stream = stream();
        // More of the body, an empty piece, trailers, an unknown frame.
        stream.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, b'!']);
        stream.extend(request(&[("checksum", b"1", PLAIN)]));
        stream.extend_from_slice(&[0x21, 0x01, 0x00]);
        for size in [1, 2, 3, 7, 100, stream.len()] {
            let (heads, body) = read(&stream, size).unwrap();
            assert_eq!(heads.len(), 1);
            assert_eq!(heads[0].status, 233);
            assert_eq!(heads[0].field("a"), Some("b"));
            assert_eq!(body, b"hi!");
        }
    }

    #[test]
    fn broken_streams_are_errors() {
        let error = |data: &[u8]| read(data, data.len()).unwrap_err();
        assert_eq!(error(&[0x04, 0x00]), Http3Error::UnexpectedFrame(4));
        // A body without a head.
        assert_eq!(error(&[0x00, 0x01, 0x00]), Http3Error::UnexpectedFrame(0));
        assert_eq!(
            error(&[0x01, 0x80, 0x10, 0, 0]),
            Http3Error::TooLarge(0x10_0000)
        );
        assert_eq!(error(&request(&[("a", b"b", PLAIN)])), Http3Error::Status);
        assert_eq!(
            error(&request(&[(":status", b"2x3", PLAIN)])),
            Http3Error::Status
        );
        let mut after_trailers = stream();
        after_trailers.extend(request(&[("checksum", b"1", PLAIN)]));
        after_trailers.extend_from_slice(&[0x00, 0x01, 0x00]);
        assert_eq!(error(&after_trailers), Http3Error::UnexpectedFrame(0));
    }

    #[test]
    fn a_server_that_never_comes_to_the_point_is_given_up() {
        let interim = request(&[(":status", b"103", PLAIN)]);
        let mut stream = interim.repeat(MAX_INTERIM as usize);
        stream.extend(request(&[(":status", b"200", PLAIN)]));
        assert_eq!(read(&stream, 100).unwrap().0[0].status, 200);
        let endless = interim.repeat(MAX_INTERIM as usize + 1);
        assert_eq!(read(&endless, 100), Err(Http3Error::Interim));
    }

    #[test]
    fn a_stream_that_ends_too_early_is_an_error() {
        let whole = stream();
        let body = whole.len() - 4;
        for end in 1..whole.len() {
            let result = read(&whole[..end], end);
            // Between two frames after the head nothing is missing, as far as anybody can tell.
            assert_eq!(result.is_ok(), end == body, "{end}: {result:?}");
        }
    }
}
