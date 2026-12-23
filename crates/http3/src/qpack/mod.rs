//! QPACK (RFC 9204) without the dynamic table: our SETTINGS leave its capacity at zero, so the
//! server must not use it either, and nothing depends on the encoder and decoder streams.
//!
//! Integers follow the pseudocode of RFC 7541, section 5.1, see `NOTICE`.

mod huffman;
mod tables;

use tables::STATIC_TABLE;

/// A field line: name in lower case, and value.
pub type Field = (String, Vec<u8>);

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum QpackError {
    #[error("field section ends too early")]
    Truncated,
    #[error("integer is too large")]
    Overflow,
    #[error("field section refers to the dynamic table, which we do not offer")]
    DynamicTable,
    #[error("no static table entry {0}")]
    StaticIndex(u64),
    #[error("invalid Huffman code")]
    Huffman,
    #[error("field name is not text")]
    Name,
}

/// Encodes a field section. `never_index` marks secrets (RFC 9204, 7.1.3).
#[must_use]
pub fn encode(fields: &[(&str, &[u8], NeverIndex)]) -> Vec<u8> {
    // Required Insert Count 0, Base 0.
    let mut out = vec![0, 0];
    for (name, value, never) in fields {
        let mut by_name = None;
        let mut whole = None;
        for (index, (known, known_value)) in STATIC_TABLE.iter().enumerate() {
            if known == name {
                by_name = by_name.or(Some(index as u64));
                if known_value.as_bytes() == *value {
                    whole = Some(index as u64);
                    break;
                }
            }
        }
        let secret = u8::from(never.0);
        match (whole, by_name) {
            (Some(index), _) if !never.0 => put_integer(&mut out, 0b1100_0000, 6, index),
            (_, Some(index)) => {
                put_integer(&mut out, 0b0101_0000 | secret << 5, 4, index);
                put_string(&mut out, 0, 7, value);
            }
            _ => {
                put_string(&mut out, 0b0010_0000 | secret << 4, 3, name.as_bytes());
                put_string(&mut out, 0, 7, value);
            }
        }
    }
    out
}

/// Whether intermediaries must keep a field out of their tables.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NeverIndex(pub bool);

/// Decodes a field section.
pub fn decode(mut input: &[u8]) -> Result<Vec<Field>, QpackError> {
    let input = &mut input;
    if take_integer(input, 8)? != 0 {
        return Err(QpackError::DynamicTable);
    }
    take_integer(input, 7)?;
    let mut fields = Vec::new();
    while let Some(&first) = input.first() {
        let field = if first & 0b1000_0000 != 0 {
            let index = take_integer(input, 6)?;
            let (name, value) = static_entry(first & 0b0100_0000 != 0, index)?;
            (name.to_owned(), value.as_bytes().to_vec())
        } else if first & 0b0100_0000 != 0 {
            let index = take_integer(input, 4)?;
            let (name, _) = static_entry(first & 0b0001_0000 != 0, index)?;
            (name.to_owned(), take_string(input, 7)?)
        } else if first & 0b0010_0000 != 0 {
            let name = String::from_utf8(take_string(input, 3)?).map_err(|_| QpackError::Name)?;
            (name, take_string(input, 7)?)
        } else {
            // Both remaining forms count from the base of the dynamic table.
            return Err(QpackError::DynamicTable);
        };
        fields.push(field);
    }
    Ok(fields)
}

fn static_entry(is_static: bool, index: u64) -> Result<(&'static str, &'static str), QpackError> {
    if !is_static {
        return Err(QpackError::DynamicTable);
    }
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
    let packed = input.first().ok_or(QpackError::Truncated)? & 1 << prefix != 0;
    let length = take_integer(input, prefix)?;
    let length = usize::try_from(length).map_err(|_| QpackError::Overflow)?;
    let (text, rest) = input
        .split_at_checked(length)
        .ok_or(QpackError::Truncated)?;
    *input = rest;
    if packed {
        huffman::decode(text)
    } else {
        Ok(text.to_vec())
    }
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
            assert_eq!(decode(section), Err(QpackError::DynamicTable));
        }
        assert_eq!(
            decode(&[0, 0, 0xff, 36]),
            Err(QpackError::StaticIndex(63 + 36))
        );
    }
}
