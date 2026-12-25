//! Reading field sections with a dynamic table (RFC 9204, 3.2 and 4): what the server put into
//! it and what its sections take from there. The Required Insert Count follows the pseudocode of
//! section 4.5.1.1, see `NOTICE`.

use std::collections::VecDeque;

use super::{Field, OVERHEAD, QpackError, static_entry, take_integer, take_packed, take_string};

/// Reads the server's encoder stream and field sections, and writes our decoder stream.
#[derive(Debug)]
pub struct Decoder {
    entries: VecDeque<Field>,
    size: usize,
    /// What the server chose, not above `max_capacity`.
    capacity: usize,
    /// What our SETTINGS allow.
    max_capacity: usize,
    /// The largest field section, counted as in RFC 9114, 4.2.2.
    max_section: usize,
    /// Entries inserted so far, the dropped ones too.
    inserted: u64,
    /// How many of them the server knows we have.
    acknowledged: u64,
    /// An instruction of the encoder stream that is not complete.
    unread: Vec<u8>,
    /// Goes out on our decoder stream.
    answers: Vec<u8>,
}

impl Decoder {
    /// Both limits as our SETTINGS have them.
    #[must_use]
    pub const fn new(max_capacity: usize, max_section: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            capacity: 0,
            max_capacity,
            max_section,
            inserted: 0,
            acknowledged: 0,
            unread: Vec::new(),
            answers: Vec::new(),
        }
    }

    /// Bytes of the server's encoder stream. An error is the whole connection's.
    pub fn push(&mut self, data: &[u8]) -> Result<(), QpackError> {
        self.unread.extend_from_slice(data);
        let mut unread = std::mem::take(&mut self.unread);
        let mut rest = &unread[..];
        while !rest.is_empty() {
            if !is_whole(rest)? {
                // Two strings and their lengths; more would not fit into the table.
                if rest.len() > self.max_capacity + 32 {
                    return Err(QpackError::Truncated);
                }
                break;
            }
            self.instruction(&mut rest)?;
        }
        let done = unread.len() - rest.len();
        unread.drain(..done);
        self.unread = unread;
        if self.inserted > self.acknowledged {
            // Insert Count Increment.
            let more = self.inserted - self.acknowledged;
            super::put_integer(&mut self.answers, 0, 6, more);
            self.acknowledged = self.inserted;
        }
        Ok(())
    }

    fn instruction(&mut self, input: &mut &[u8]) -> Result<(), QpackError> {
        let first = *input.first().ok_or(QpackError::Truncated)?;
        if first & 0b1000_0000 != 0 {
            let index = take_integer(input, 6)?;
            let name = if first & 0b0100_0000 != 0 {
                static_entry(index)?.0.to_owned()
            } else {
                self.recent(index)?.0.clone()
            };
            let value = take_string(input, 7)?;
            self.insert((name, value))
        } else if first & 0b0100_0000 != 0 {
            let name = take_string(input, 5)?;
            let value = take_string(input, 7)?;
            let name = String::from_utf8(name).map_err(|_| QpackError::Name)?;
            self.insert((name, value))
        } else if first & 0b0010_0000 != 0 {
            let capacity = take_integer(input, 5)?;
            self.capacity = usize::try_from(capacity)
                .ok()
                .filter(|capacity| *capacity <= self.max_capacity)
                .ok_or(QpackError::Capacity)?;
            self.shrink_to(self.capacity);
            Ok(())
        } else {
            let index = take_integer(input, 5)?;
            let copy = self.recent(index)?.clone();
            self.insert(copy)
        }
    }

    /// Counted back from the newest entry.
    fn recent(&self, index: u64) -> Result<&Field, QpackError> {
        let place = self
            .inserted
            .checked_sub(1)
            .and_then(|last| last.checked_sub(index));
        self.entry(place.ok_or(QpackError::DynamicIndex)?)
    }

    /// Counted from the first entry there ever was.
    fn entry(&self, place: u64) -> Result<&Field, QpackError> {
        let dropped = self.inserted - self.entries.len() as u64;
        place
            .checked_sub(dropped)
            .and_then(|index| self.entries.get(usize::try_from(index).ok()?))
            .ok_or(QpackError::DynamicIndex)
    }

    fn insert(&mut self, field: Field) -> Result<(), QpackError> {
        let size = cost(&field);
        let room = self
            .capacity
            .checked_sub(size)
            .ok_or(QpackError::Capacity)?;
        self.shrink_to(room);
        self.size += size;
        self.entries.push_back(field);
        self.inserted += 1;
        Ok(())
    }

    fn shrink_to(&mut self, size: usize) {
        while self.size > size
            && let Some(oldest) = self.entries.pop_front()
        {
            self.size -= cost(&oldest);
        }
    }

    /// Decodes a field section of the request with the stream ID `stream`. `None`: it needs
    /// entries that have not come yet; try again after [`Decoder::push`].
    pub fn section(
        &mut self,
        stream: u64,
        mut input: &[u8],
    ) -> Result<Option<Vec<Field>>, QpackError> {
        let input = &mut input;
        let encoded = take_integer(input, 8)?;
        let required = self.required(encoded)?;
        let is_before = input.first().is_some_and(|first| first & 0x80 != 0);
        let delta = take_integer(input, 7)?;
        let base = if is_before {
            required
                .checked_sub(delta)
                .and_then(|base| base.checked_sub(1))
        } else {
            required.checked_add(delta)
        };
        let base = base.ok_or(QpackError::DynamicIndex)?;
        if required > self.inserted {
            return Ok(None);
        }
        let entry = |place: Option<u64>| {
            let place = place.filter(|place| *place < required);
            self.entry(place.ok_or(QpackError::DynamicIndex)?)
        };
        let before = |index: u64| base.checked_sub(1).and_then(|last| last.checked_sub(index));
        let mut size = 0;
        let mut fields = Vec::new();
        while let Some(&first) = input.first() {
            let field = if first & 0b1000_0000 != 0 {
                let index = take_integer(input, 6)?;
                if first & 0b0100_0000 != 0 {
                    let (name, value) = static_entry(index)?;
                    (name.to_owned(), value.as_bytes().to_vec())
                } else {
                    let field = entry(before(index))?;
                    // Before the copy: a byte can stand for a whole table.
                    if size + cost(field) > self.max_section {
                        return Err(QpackError::TooLarge);
                    }
                    field.clone()
                }
            } else if first & 0b0100_0000 != 0 {
                let index = take_integer(input, 4)?;
                let name = if first & 0b0001_0000 != 0 {
                    static_entry(index)?.0.to_owned()
                } else {
                    entry(before(index))?.0.clone()
                };
                (name, take_string(input, 7)?)
            } else if first & 0b0010_0000 != 0 {
                let name = take_string(input, 3)?;
                let name = String::from_utf8(name).map_err(|_| QpackError::Name)?;
                (name, take_string(input, 7)?)
            } else if first & 0b0001_0000 != 0 {
                let index = take_integer(input, 4)?;
                let field = entry(base.checked_add(index))?;
                if size + cost(field) > self.max_section {
                    return Err(QpackError::TooLarge);
                }
                field.clone()
            } else {
                let index = take_integer(input, 3)?;
                let name = entry(base.checked_add(index))?.0.clone();
                (name, take_string(input, 7)?)
            };
            size += cost(&field);
            if size > self.max_section {
                return Err(QpackError::TooLarge);
            }
            fields.push(field);
        }
        if required > 0 {
            // Section Acknowledgment.
            super::put_integer(&mut self.answers, 0b1000_0000, 7, stream);
            self.acknowledged = self.acknowledged.max(required);
        }
        Ok(Some(fields))
    }

    /// How many entries a section needs (RFC 9204, 4.5.1.1): sent modulo twice the most there can
    /// be at a time.
    fn required(&self, encoded: u64) -> Result<u64, QpackError> {
        if encoded == 0 {
            return Ok(0);
        }
        let most = (self.max_capacity / OVERHEAD) as u64;
        let range = 2 * most;
        if encoded > range {
            return Err(QpackError::DynamicIndex);
        }
        let highest = self.inserted + most;
        let required = highest / range * range + encoded - 1;
        let required = if required > highest {
            required
                .checked_sub(range)
                .ok_or(QpackError::DynamicIndex)?
        } else {
            required
        };
        if required == 0 {
            return Err(QpackError::DynamicIndex);
        }
        Ok(required)
    }

    /// The request with this stream ID ended before its sections were read.
    pub fn cancel(&mut self, stream: u64) {
        // Without a table the server has nothing to free.
        if self.max_capacity > 0 {
            super::put_integer(&mut self.answers, 0b0100_0000, 6, stream);
        }
    }

    /// What our decoder stream has to say.
    pub fn take_answers(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.answers)
    }
}

/// Whether the instruction at the front of `input` is all there. Only the lengths are read: it may
/// come in many pieces, and nothing is to be decoded more than once.
fn is_whole(mut input: &[u8]) -> Result<bool, QpackError> {
    let input = &mut input;
    match skip_instruction(input) {
        Ok(()) => Ok(true),
        Err(QpackError::Truncated) => Ok(false),
        Err(error) => Err(error),
    }
}

fn skip_instruction(input: &mut &[u8]) -> Result<(), QpackError> {
    let first = *input.first().ok_or(QpackError::Truncated)?;
    if first & 0b1000_0000 != 0 {
        take_integer(input, 6)?;
        take_packed(input, 7)?;
    } else if first & 0b0100_0000 != 0 {
        take_packed(input, 5)?;
        take_packed(input, 7)?;
    } else {
        // A capacity or a copy.
        take_integer(input, 5)?;
    }
    Ok(())
}

fn cost((name, value): &Field) -> usize {
    name.len() + value.len() + OVERHEAD
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, value: &str) -> Field {
        (name.to_owned(), value.as_bytes().to_vec())
    }

    /// RFC 9204, B.2 to B.5: one connection.
    #[test]
    fn the_example_of_the_rfc() {
        let mut decoder = Decoder::new(220, 1_000);
        let section = b"\x03\x81\x10\x11";
        assert_eq!(decoder.section(4, section), Ok(None));

        let inserts = b"\x3f\xbd\x01\xc0\x0fwww.example.com\xc1\x0c/sample/path";
        // However the bytes come.
        for byte in inserts {
            decoder.push(&[*byte]).unwrap();
        }
        assert_eq!(decoder.size, 106);
        assert_eq!(decoder.take_answers(), b"\x01\x01");
        let fields = vec![
            field(":authority", "www.example.com"),
            field(":path", "/sample/path"),
        ];
        assert_eq!(decoder.section(4, section), Ok(Some(fields)));
        assert_eq!(decoder.take_answers(), b"\x84");

        decoder.push(b"\x4acustom-key\x0ccustom-value").unwrap();
        assert_eq!(decoder.size, 160);
        assert_eq!(decoder.take_answers(), b"\x01");

        decoder.push(b"\x02").unwrap();
        assert_eq!(decoder.size, 217);
        decoder.take_answers();
        let fields = vec![
            field(":authority", "www.example.com"),
            field(":path", "/"),
            field("custom-key", "custom-value"),
        ];
        assert_eq!(
            decoder.section(8, b"\x05\x00\x80\xc1\x81"),
            Ok(Some(fields))
        );
        decoder.take_answers();
        decoder.cancel(8);
        assert_eq!(decoder.take_answers(), b"\x48");

        decoder.push(b"\x81\x0dcustom-value2").unwrap();
        assert_eq!(decoder.size, 215);
        assert_eq!(decoder.entries.len(), 4);
        assert_eq!(decoder.recent(0), Ok(&field("custom-key", "custom-value2")));
        // The first one had to go.
        assert_eq!(decoder.entry(0), Err(QpackError::DynamicIndex));
    }

    #[test]
    fn an_insert_in_many_pieces_is_decoded_once() {
        use super::super::{huffman, put_integer, put_string};
        let mut decoder = Decoder::new(65_536, 1_000);
        let (name, value) = ("n".repeat(30_000), vec![b'v'; 30_000]);
        let mut inserts = Vec::new();
        put_integer(&mut inserts, 0b0010_0000, 5, 65_536);
        put_string(&mut inserts, 0b0100_0000, 5, name.as_bytes());
        put_string(&mut inserts, 0, 7, &value);
        let before = huffman::DECODED.get();
        for byte in &inserts {
            decoder.push(&[*byte]).unwrap();
        }
        let packed = huffman::encoded_len(name.as_bytes()) + huffman::encoded_len(&value);
        assert_eq!(huffman::DECODED.get() - before, packed);
        assert_eq!(decoder.recent(0), Ok(&(name, value)));
        assert!(decoder.unread.is_empty());
    }

    #[test]
    fn a_table_larger_than_allowed_ends_the_connection() {
        let mut decoder = Decoder::new(100, 1_000);
        // Capacity 101.
        assert_eq!(decoder.push(b"\x3f\x46"), Err(QpackError::Capacity));
        let mut decoder = Decoder::new(100, 1_000);
        // An entry before any capacity was set.
        assert_eq!(decoder.push(b"\x41a\x01b"), Err(QpackError::Capacity));
        // A string that never ends is not kept for ever.
        let mut decoder = Decoder::new(100, 1_000);
        decoder.push(b"\x3f\x45").unwrap();
        let mut endless = b"\x5f\xff\xff\x01".to_vec();
        endless.resize(100, b'a');
        decoder.push(&endless).unwrap();
        assert_eq!(decoder.push(&[b'a'; 100]), Err(QpackError::Truncated));
    }

    #[test]
    fn a_few_bytes_do_not_become_megabytes() {
        let mut decoder = Decoder::new(4_096, 10_000);
        let mut insert = b"\x3f\xe1\x1f\x41a\x7f\x81\x17".to_vec();
        insert.extend([b'v'; 3_072]);
        decoder.push(&insert).unwrap();
        assert_eq!(decoder.entries.len(), 1);
        let mut section = b"\x02\x00".to_vec();
        section.extend([0x80; 3]);
        assert!(decoder.section(0, &section).unwrap().is_some());
        section.push(0x80);
        assert_eq!(decoder.section(0, &section), Err(QpackError::TooLarge));
    }

    #[test]
    fn a_reference_beyond_what_was_promised_is_refused() {
        let mut decoder = Decoder::new(4_096, 10_000);
        decoder.push(b"\x3f\xe1\x1f\x41a\x01b\x41c\x01d").unwrap();
        // It needs one entry and takes the second.
        assert_eq!(
            decoder.section(0, b"\x02\x00\x10"),
            Err(QpackError::DynamicIndex)
        );
        assert_eq!(
            decoder.section(0, b"\x02\x00\x80"),
            Ok(Some(vec![field("a", "b")]))
        );
    }
}
