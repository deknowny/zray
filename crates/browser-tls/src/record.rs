//! TLS records: framing, content types, the handshake message reassembler.

use crate::Error;
use crate::error::Alert;

pub const CHANGE_CIPHER_SPEC: u8 = 20;
pub const ALERT: u8 = 21;
pub const HANDSHAKE: u8 = 22;
pub const APPLICATION_DATA: u8 = 23;

/// Largest plaintext in a record (RFC 8446 §5.1).
pub const MAX_PLAINTEXT: usize = 16384;
/// Largest ciphertext body: plaintext, content type, padding and tag within 2^14 + 256.
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;

/// The compatibility-mode ChangeCipherSpec record (RFC 8446 §D.4) browsers send.
pub const CCS_RECORD: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

/// A record header.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub content_type: u8,
    pub length: usize,
    pub raw: [u8; 5],
}

impl Header {
    pub fn parse(raw: [u8; 5]) -> Result<Self, Error> {
        let content_type = raw[0];
        if !matches!(
            content_type,
            CHANGE_CIPHER_SPEC | ALERT | HANDSHAKE | APPLICATION_DATA
        ) {
            return Err(Error::protocol(
                Alert::UnexpectedMessage,
                "unknown record type",
            ));
        }
        if raw[1] != 0x03 {
            return Err(Error::protocol(
                Alert::ProtocolVersion,
                "bad record version",
            ));
        }
        let length = usize::from(u16::from_be_bytes([raw[3], raw[4]]));
        if length > MAX_CIPHERTEXT {
            return Err(Error::protocol(Alert::RecordOverflow, "record too long"));
        }
        Ok(Self {
            content_type,
            length,
            raw,
        })
    }
}

/// A plaintext record (`0x0303` version).
#[must_use]
pub fn plain_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(content_type);
    out.extend_from_slice(&[0x03, 0x03]);
    crate::codec::push_block16(&mut out, payload);
    out
}

/// Splits TLSInnerPlaintext into (content, content type): the type is the last non-zero byte.
pub fn split_inner(mut inner: Vec<u8>) -> Result<(Vec<u8>, u8), Error> {
    while let Some(&last) = inner.last() {
        if last != 0 {
            inner.pop();
            if inner.len() > MAX_PLAINTEXT {
                return Err(Error::protocol(Alert::RecordOverflow, "plaintext too long"));
            }
            return Ok((inner, last));
        }
        inner.pop();
    }
    Err(Error::protocol(
        Alert::UnexpectedMessage,
        "record without content type",
    ))
}

/// Whether an alert is the end of the stream; a fatal one is an error. TLS 1.2 also has warnings,
/// which mean nothing here.
pub(crate) fn alert_ends(content: &[u8], tls13: bool) -> Result<bool, Error> {
    let &[level, description] = content else {
        return Err(Error::decode("alert"));
    };
    if description == Alert::CloseNotify as u8 {
        Ok(true)
    } else if level == 1 && !tls13 {
        Ok(false)
    } else {
        Err(Error::PeerAlert(description))
    }
}

/// Reassembles handshake messages across records.
#[derive(Debug, Default)]
pub struct HandshakeBuffer {
    buffer: Vec<u8>,
    /// So much of it has been given out.
    taken: usize,
}

impl HandshakeBuffer {
    pub fn push(&mut self, data: &[u8]) {
        // Here and not for every message: a record may bring thousands of small ones.
        self.buffer.drain(..std::mem::take(&mut self.taken));
        self.buffer.extend_from_slice(data);
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.taken == self.buffer.len()
    }

    /// The next whole message (type, length, body), if there is one.
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let rest = &self.buffer[self.taken..];
        if rest.len() < 4 {
            return Ok(None);
        }
        let length =
            (usize::from(rest[1]) << 16) | (usize::from(rest[2]) << 8) | usize::from(rest[3]);
        if length > 1 << 18 {
            return Err(Error::protocol(
                Alert::DecodeError,
                "handshake message too long",
            ));
        }
        let Some(message) = rest.get(..4 + length) else {
            return Ok(None);
        };
        let message = message.to_vec();
        self.taken += message.len();
        if self.is_empty() {
            // A connection lives long after its last message.
            *self = Self::default();
        }
        Ok(Some(message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_come_whole_however_the_records_cut_them() {
        let messages = [&[0, 0, 0, 0][..], &[1, 0, 0, 2, 7, 8], &[2, 0, 0, 1, 9]];
        let all = messages.concat();
        for size in 1..=all.len() {
            let mut buffer = HandshakeBuffer::default();
            let mut seen = Vec::new();
            for piece in all.chunks(size) {
                buffer.push(piece);
                assert!(!buffer.is_empty());
                while let Some(message) = buffer.next_message().unwrap() {
                    seen.push(message);
                }
            }
            assert_eq!(seen, messages, "{size}");
            assert!(buffer.is_empty());
        }
    }
}
