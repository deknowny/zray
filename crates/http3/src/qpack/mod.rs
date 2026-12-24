//! QPACK (RFC 9204). [`encode`] and [`decode`] are for connections without a dynamic table,
//! [`Encoder`] and [`Decoder`] for those with one.
//!
//! Integers follow the pseudocode of RFC 7541, section 5.1, see `NOTICE`.

mod decoder;
mod encoder;
mod huffman;
mod tables;

pub use decoder::Decoder;
pub use encoder::Encoder;
use tables::STATIC_TABLE;

/// A field line: name in lower case, and value.
pub type Field = (String, Vec<u8>);

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum QpackError {
    #[error("field section ends too early")]
    Truncated,
    #[error("integer is too large")]
    Overflow,
    #[error("no such entry in the dynamic table")]
    DynamicIndex,
    #[error("more in the dynamic table than allowed")]
    Capacity,
    #[error("field section is too large")]
    TooLarge,
    #[error("the peer confirms what was never sent")]
    Confirmation,
    #[error("no static table entry {0}")]
    StaticIndex(u64),
    #[error("invalid Huffman code")]
    Huffman,
    #[error("field name is not text")]
    Name,
}

/// What an entry costs beside its name and value (3.2.1), and a field in a section (RFC 9114,
/// 4.2.2).
const OVERHEAD: usize = 32;
/// Longest field section [`decode`] takes, counted that way.
const MAX_SECTION: usize = 256 * 1024;

/// Encodes a field section. `never_index` marks secrets (RFC 9204, 7.1.3).
#[must_use]
pub fn encode(fields: &[(&str, &[u8], NeverIndex)]) -> Vec<u8> {
    Encoder::default().section(0, fields)
}

/// Whether intermediaries must keep a field out of their tables.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NeverIndex(pub bool);

/// Decodes a field section.
pub fn decode(input: &[u8]) -> Result<Vec<Field>, QpackError> {
    Decoder::new(0, MAX_SECTION)
        .section(0, input)?
        // Not without a table: such a section is refused at once.
        .ok_or(QpackError::DynamicIndex)
}

fn static_entry(index: u64) -> Result<(&'static str, &'static str), QpackError> {
    usize::try_from(index)
        .ok()
        .and_then(|index| STATIC_TABLE.get(index))
        .copied()
        .ok_or(QpackError::StaticIndex(index))
}

/// An integer in the low `prefix` bits of the first byte and, if it does not fit, in the
/// following ones (RFC 7541, 5.1).
fn put_integer(out: &mut Vec<u8>, flags: u8, prefix: u32, value: u64) {
    let full = (1u64 << prefix) - 1;
    if value < full {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | full as u8);
    let mut rest = value - full;
    while rest >= 0x80 {
        out.push(rest as u8 | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

fn take_integer(input: &mut &[u8], prefix: u32) -> Result<u64, QpackError> {
    let full = (1u64 << prefix) - 1;
    let mut value = u64::from(take_byte(input)?) & full;
    if value < full {
        return Ok(value);
    }
    // Nine groups of seven bits hold every length and index there can be.
    for shift in (0..63).step_by(7) {
        let byte = take_byte(input)?;
        value = value
            .checked_add(u64::from(byte & 0x7f) << shift)
            .ok_or(QpackError::Overflow)?;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(QpackError::Overflow)
}

/// A string: the Huffman bit just above the length's `prefix` bits, the length, the bytes.
fn put_string(out: &mut Vec<u8>, flags: u8, prefix: u32, text: &[u8]) {
    let packed = huffman::encoded_len(text);
    if packed < text.len() {
        put_integer(out, flags | 1 << prefix, prefix, packed as u64);
        huffman::encode(text, out);
    } else {
        put_integer(out, flags, prefix, text.len() as u64);
        out.extend_from_slice(text);
    }
}

fn take_string(input: &mut &[u8], prefix: u32) -> Result<Vec<u8>, QpackError> {
    let (text, is_packed) = take_packed(input, prefix)?;
    if is_packed {
        huffman::decode(text)
    } else {
        Ok(text.to_vec())
    }
}

/// The bytes of a string as they came, and whether they are in the Huffman code.
fn take_packed<'a>(input: &mut &'a [u8], prefix: u32) -> Result<(&'a [u8], bool), QpackError> {
    let is_packed = input.first().ok_or(QpackError::Truncated)? & 1 << prefix != 0;
    let length = take_integer(input, prefix)?;
    let length = usize::try_from(length).map_err(|_| QpackError::Overflow)?;
    let (text, rest) = input
        .split_at_checked(length)
        .ok_or(QpackError::Truncated)?;
    *input = rest;
    Ok((text, is_packed))
}

fn take_byte(input: &mut &[u8]) -> Result<u8, QpackError> {
    let (first, rest) = input.split_first().ok_or(QpackError::Truncated)?;
    *input = rest;
    Ok(*first)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: NeverIndex = NeverIndex(false);

    #[test]
    fn rfc_9204_appendix_b_1() {
        let section = b"\x00\x00\x51\x0b/index.html";
        assert_eq!(
            decode(section),
            Ok(vec![(":path".to_owned(), b"/index.html".to_vec())])
        );
    }

    #[test]
    fn rfc_7541_integers() {
        let mut out = Vec::new();
        put_integer(&mut out, 0, 5, 10);
        put_integer(&mut out, 0, 5, 1337);
        put_integer(&mut out, 0, 8, 42);
        assert_eq!(out, [0x0a, 0x1f, 0x9a, 0x0a, 0x2a]);
        let mut input = &out[..];
        assert_eq!(take_integer(&mut input, 5), Ok(10));
        assert_eq!(take_integer(&mut input, 5), Ok(1337));
        assert_eq!(take_integer(&mut input, 8), Ok(42));
        assert_eq!(
            take_integer(&mut &[0xff; 32][..], 8),
            Err(QpackError::Overflow)
        );
    }

    #[test]
    fn every_kind_of_line_round_trips() {
        let long = vec![b'x'; 3000];
        let fields: [(&str, &[u8], NeverIndex); 6] = [
            (":method", b"POST", PLAIN),
            (":path", b"/somewhere", PLAIN),
            ("x-own-name", b"value", PLAIN),
            ("x-own-name", b"\x00\xff", PLAIN),
            ("authorization", b"secret", NeverIndex(true)),
            ("x-long", &long, PLAIN),
        ];
        let encoded = encode(&fields);
        // Static entry 20 as one byte.
        assert_eq!(encoded[2], 0b1100_0000 | 20);
        let decoded = decode(&encoded).unwrap();
        for ((name, value, _), field) in fields.iter().zip(&decoded) {
            assert_eq!((*name, *value), (field.0.as_str(), &field.1[..]));
        }
        assert_eq!(decoded.len(), fields.len());
        for end in 0..encoded.len() {
            // No panic on any cut; what decodes is a prefix of the fields.
            if let Ok(part) = decode(&encoded[..end]) {
                assert_eq!(part, decoded[..part.len()]);
            }
        }
    }

    #[test]
    fn the_dynamic_table_is_refused() {
        for section in [&[1, 0][..], &[0, 0, 0x80], &[0, 0, 0x40, 0], &[0, 0, 0x10]] {
            assert_eq!(decode(section), Err(QpackError::DynamicIndex));
        }
        assert_eq!(
            decode(&[0, 0, 0xff, 36]),
            Err(QpackError::StaticIndex(63 + 36))
        );
    }
}
