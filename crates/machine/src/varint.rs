//! QUIC's variable-length integers (RFC 9000, section 16). Reading follows the pseudocode of
//! appendix A.1, see `NOTICE`.

/// The largest value: 2^62 - 1.
pub const MAX: u64 = (1 << 62) - 1;

/// Appends `value` in its shortest form. Larger values than [`MAX`] cannot be written; they are
/// cut to it (no caller has any: lengths and small constants).
pub fn put(out: &mut Vec<u8>, value: u64) {
    let value = value.min(MAX);
    match value {
        0..=0x3f => out.push(value as u8),
        0x40..=0x3fff => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => {
            out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes());
        }
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Reads a value from the front of `input` and moves past it; `None`: more bytes are needed.
pub fn take(input: &mut &[u8]) -> Option<u64> {
    let first = *input.first()?;
    let length = 1usize << (first >> 6);
    let (encoded, rest) = input.split_at_checked(length)?;
    let value = encoded[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |value, byte| {
            value << 8 | u64::from(*byte)
        });
    *input = rest;
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_9000_appendix_a_1() {
        for (encoded, value) in [
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c][..],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
        ] {
            assert_eq!(take(&mut &encoded[..]), Some(value));
            let mut out = Vec::new();
            put(&mut out, value);
            assert_eq!(out, encoded);
            assert_eq!(take(&mut &encoded[..encoded.len() - 1]), None);
        }
        assert_eq!(take(&mut &[0x40, 0x25][..]), Some(37));
    }
}
