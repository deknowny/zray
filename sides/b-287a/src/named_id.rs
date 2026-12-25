//! A user ID derived from a short text, the same one Xray derives.
//!
//! This is the name-based version 5 UUID of RFC 9562, section 5.5, in the all-zero (nil)
//! namespace.

use thiserror::Error;
use uuid::{Builder, Uuid};

/// The longest accepted text, in bytes.
pub const LONGEST: usize = 30;

/// The text does not fit into [`LONGEST`] bytes.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("the text takes {length} bytes, the limit is {LONGEST}")]
pub struct TextTooLong {
    /// How many bytes the text takes in UTF-8.
    pub length: usize,
}

/// Derives the ID. An empty text is a text like any other; a caller that wants a random ID for
/// it has to check first.
pub fn id_from_text(text: &str) -> Result<Uuid, TextTooLong> {
    if text.len() > LONGEST {
        return Err(TextTooLong { length: text.len() });
    }
    let mut input = Uuid::nil().as_bytes().to_vec();
    input.extend_from_slice(text.as_bytes());
    let digest = rock::sha1::digest(&input);
    let mut head = [0; 16];
    head.copy_from_slice(&digest[..16]);
    Ok(Builder::from_sha1_bytes(head).into_uuid())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Expected values were printed by `xray uuid -i`, version 26.11.9.
    #[test]
    fn agrees_with_xray() {
        for (text, id) in [
            ("a", "35b65f33-a679-5e76-af3c-273ea349ede4"),
            ("привет", "8671f6fb-b461-52e1-ba7a-ea6a822d844a"),
            (
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "53267599-dc74-5b79-bef1-55ca25ed44c9",
            ),
            ("яяяяяяяяяяяяяяя", "01882c0c-023f-560a-9c0a-012d515f95d2"),
        ] {
            assert_eq!(id_from_text(text).unwrap().to_string(), id, "{text}");
        }
    }

    #[test]
    fn the_limit_counts_bytes_not_letters() {
        assert_eq!(
            id_from_text(&"x".repeat(31)),
            Err(TextTooLong { length: 31 })
        );
        assert_eq!(
            id_from_text(&"я".repeat(16)),
            Err(TextTooLong { length: 32 })
        );
    }
}
