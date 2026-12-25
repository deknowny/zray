//! Just enough DER (X.690) to look things up in a certificate.

/// Tags met on the way.
pub(crate) mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const OBJECT_ID: u8 = 0x06;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const SEQUENCE: u8 = 0x30;
    /// `[3] EXPLICIT`, the extensions of a TBSCertificate.
    pub const EXTENSIONS: u8 = 0xa3;
}

/// Splits the first element off `input`: its tag and its contents.
pub(crate) fn element<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (&[tag, short], mut rest) = input.split_first_chunk::<2>()?;
    let length = match short {
        0..=0x7f => usize::from(short),
        // Longer lengths take one to three bytes; no certificate needs more.
        0x81..=0x83 => {
            let (digits, after) = rest.split_at_checked(usize::from(short & 0x0f))?;
            rest = after;
            digits
                .iter()
                .fold(0, |length, &digit| length << 8 | usize::from(digit))
        }
        _ => return None,
    };
    let (contents, after) = rest.split_at_checked(length)?;
    *input = after;
    Some((tag, contents))
}

/// The contents of the next element with this tag; others before it are skipped.
pub(crate) fn find<'a>(input: &mut &'a [u8], wanted: u8) -> Option<&'a [u8]> {
    loop {
        let (tag, contents) = element(input)?;
        if tag == wanted {
            return Some(contents);
        }
    }
}
