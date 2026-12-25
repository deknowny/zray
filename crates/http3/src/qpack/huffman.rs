//! The Huffman code of RFC 7541, appendix B.
//!
//! The code is canonical: within a length codes grow with the symbol, and the first code of a
//! length follows from the shorter ones. So a table of lengths is all there is to store.

use super::QpackError;
use super::tables::HUFFMAN_LENGTHS;

const LONGEST: usize = 30;
const EOS: u16 = 256;

struct Code {
    /// By symbol.
    codes: [u32; 257],
    /// By length: the first code, the number of codes, where they start in `symbols`.
    first: [u32; LONGEST + 1],
    count: [u32; LONGEST + 1],
    start: [u32; LONGEST + 1],
    /// Symbols ordered by code.
    symbols: [u16; 257],
}

static CODE: Code = build();

const fn build() -> Code {
    let mut code = Code {
        codes: [0; 257],
        first: [0; LONGEST + 1],
        count: [0; LONGEST + 1],
        start: [0; LONGEST + 1],
        symbols: [0; 257],
    };
    let mut next = 0;
    let mut placed = 0;
    let mut length = 1;
    while length <= LONGEST {
        next <<= 1;
        code.first[length] = next;
        code.start[length] = placed;
        let mut symbol = 0;
        while symbol < 257 {
            if HUFFMAN_LENGTHS[symbol] as usize == length {
                code.codes[symbol] = next;
                code.symbols[placed as usize] = symbol as u16;
                next += 1;
                placed += 1;
            }
            symbol += 1;
        }
        code.count[length] = placed - code.start[length];
        length += 1;
    }
    code
}

pub fn encoded_len(text: &[u8]) -> usize {
    let bits: usize = text
        .iter()
        .map(|byte| usize::from(HUFFMAN_LENGTHS[usize::from(*byte)]))
        .sum();
    bits.div_ceil(8)
}

pub fn encode(text: &[u8], out: &mut Vec<u8>) {
    let mut bits = 0u64;
    let mut waiting = 0;
    for byte in text {
        let symbol = usize::from(*byte);
        let length = u32::from(HUFFMAN_LENGTHS[symbol]);
        bits = bits << length | u64::from(CODE.codes[symbol]);
        waiting += length;
        while waiting >= 8 {
            waiting -= 8;
            out.push((bits >> waiting) as u8);
        }
    }
    if waiting > 0 {
        // Padded with the beginning of EOS: ones.
        let padding = 8 - waiting;
        out.push((bits << padding) as u8 | ((1 << padding) - 1));
    }
}

#[cfg(test)]
thread_local! {
    /// How many bytes [`decode`] was given on this thread.
    pub static DECODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub fn decode(input: &[u8]) -> Result<Vec<u8>, QpackError> {
    #[cfg(test)]
    DECODED.set(DECODED.get() + input.len());
    let mut out = Vec::with_capacity(input.len() * 8 / 5);
    let mut value = 0u32;
    let mut length = 0;
    for byte in input {
        for shift in (0..8).rev() {
            value = value << 1 | u32::from(byte >> shift & 1);
            length += 1;
            // Canonical codes of one length are consecutive, and any larger value is the
            // beginning of a longer code.
            let offset = value - CODE.first[length];
            if offset < CODE.count[length] {
                let symbol = CODE.symbols[(CODE.start[length] + offset) as usize];
                if symbol == EOS {
                    return Err(QpackError::Huffman);
                }
                out.push(symbol as u8);
                (value, length) = (0, 0);
            }
        }
    }
    // What is left must be padding: fewer than eight ones.
    if length >= 8 || value != (1 << length) - 1 {
        return Err(QpackError::Huffman);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7541, C.4.1 and C.6.1.
    #[test]
    fn rfc_7541_strings() {
        for (text, code) in [
            (
                &b"www.example.com"[..],
                &[
                    0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
                ][..],
            ),
            (b"302", &[0x64, 0x02]),
            (b"private", &[0xae, 0xc3, 0x77, 0x1a, 0x4b]),
        ] {
            let mut out = Vec::new();
            encode(text, &mut out);
            assert_eq!(out, code);
            assert_eq!(encoded_len(text), code.len());
            assert_eq!(decode(code).as_deref(), Ok(text));
        }
    }

    #[test]
    fn every_byte_round_trips_and_bad_padding_does_not() {
        let text: Vec<u8> = (0..=255).collect();
        let mut out = Vec::new();
        encode(&text, &mut out);
        assert_eq!(decode(&out), Ok(text));
        // EOS itself, a whole byte of padding, zeros as padding.
        assert_eq!(decode(&[0xff; 4]), Err(QpackError::Huffman));
        assert_eq!(decode(&[0x64, 0x02, 0xff]), Err(QpackError::Huffman));
        assert_eq!(decode(&[0x18]), Err(QpackError::Huffman));
    }
}
