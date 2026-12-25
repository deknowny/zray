//! Field sections with a dynamic table (RFC 9204, 2.1), chosen the way Chrome chooses.
//!
//! The rules come from recordings of Chrome 144 and 159 (`tests/chrome.rs` repeats one byte for
//! byte): every field goes into the table in its turn, a name is looked up in the static table
//! first, and a field from the oldest quarter of the table is copied to its new end before it
//! is lost. What finds no room is written out.

use std::collections::{BTreeMap, VecDeque};

use super::{
    NeverIndex, OVERHEAD, QpackError, STATIC_TABLE, put_integer, put_string, take_integer,
};

/// Chrome uses no more, whatever the server allows.
const MAX_CAPACITY: u64 = 64 * 1024;

#[derive(Debug)]
struct Entry {
    name: Box<str>,
    value: Box<[u8]>,
}

impl Entry {
    fn cost(&self) -> u64 {
        cost(&self.name, &self.value)
    }
}

const fn cost(name: &str, value: &[u8]) -> u64 {
    (name.len() + value.len() + OVERHEAD) as u64
}

/// A section the server has not confirmed.
#[derive(Debug)]
struct Unconfirmed {
    /// It needs this many entries.
    required: u64,
    /// The oldest entry it refers to.
    oldest: u64,
}

/// Writes field sections and our encoder stream, and reads the server's decoder stream.
#[derive(Debug, Default)]
pub struct Encoder {
    entries: VecDeque<Entry>,
    size: u64,
    capacity: u64,
    /// The server's limit in entries: Required Insert Count is sent modulo twice this.
    most: u64,
    /// Requests that may wait for entries at the server.
    max_blocked: u64,
    inserted: u64,
    /// Entries the server certainly has.
    known: u64,
    unconfirmed: BTreeMap<u64, Unconfirmed>,
    /// Goes out on our encoder stream.
    instructions: Vec<u8>,
    /// Bytes of the decoder stream that make no whole instruction yet.
    unread: Vec<u8>,
}

/// What a field section may refer to.
struct Section {
    lines: Vec<u8>,
    /// Entries before this one are about to go.
    fresh: u64,
    /// The oldest entry that has to stay.
    keep: u64,
    /// The request may wait at the server for entries under way.
    may_wait: bool,
    /// The lines in their order. Indexes are written when the newest entry is known.
    used: Vec<Line>,
}

enum Line {
    Entry(u64),
    Bytes(std::ops::Range<usize>),
}

impl Encoder {
    /// The server's settings: how large the table may be, and how many requests may wait.
    pub fn allow(&mut self, capacity: u64, max_blocked: u64) {
        self.most = capacity / OVERHEAD as u64;
        self.capacity = capacity.min(MAX_CAPACITY);
        self.max_blocked = max_blocked;
        // Set Dynamic Table Capacity. Chrome says zero, too.
        put_integer(&mut self.instructions, 0b0010_0000, 5, self.capacity);
    }

    /// Encodes the fields of the request with the stream ID `stream`. What has gathered for the
    /// encoder stream must go out no later than the section.
    pub fn section(&mut self, stream: u64, fields: &[(&str, &[u8], NeverIndex)]) -> Vec<u8> {
        let blocked = self
            .unconfirmed
            .values()
            .filter(|one| one.required > self.known)
            .count() as u64;
        let mut section = Section {
            lines: Vec::new(),
            fresh: self.fresh(),
            // An entry may go when the server has it and has read what refers to it.
            keep: self
                .unconfirmed
                .values()
                .map(|one| one.oldest)
                .fold(self.known, u64::min),
            may_wait: blocked < self.max_blocked,
            used: Vec::new(),
        };
        for (name, value, never) in fields {
            self.field(&mut section, name, value, *never);
        }
        let entries = section.used.iter().filter_map(|line| match line {
            Line::Entry(index) => Some(*index),
            Line::Bytes(_) => None,
        });
        let oldest = entries.clone().min();
        let required = entries.max().map_or(0, |newest| newest + 1);
        let mut out = Vec::with_capacity(section.lines.len() + 32);
        if let Some(oldest) = oldest {
            put_integer(&mut out, 0, 8, required % (2 * self.most) + 1);
            self.unconfirmed
                .insert(stream, Unconfirmed { required, oldest });
        } else {
            out.push(0);
        }
        // Base is Required Insert Count: every reference is to an entry before it.
        out.push(0);
        for line in section.used {
            match line {
                Line::Entry(index) => {
                    put_integer(&mut out, 0b1000_0000, 6, required - 1 - index);
                }
                Line::Bytes(range) => out.extend_from_slice(&section.lines[range]),
            }
        }
        out
    }

    fn field(&mut self, section: &mut Section, name: &str, value: &[u8], never: NeverIndex) {
        let static_name = STATIC_TABLE.iter().position(|(known, _)| *known == name);
        if !never.0 {
            let whole = STATIC_TABLE
                .iter()
                .position(|(known, text)| *known == name && text.as_bytes() == value);
            if let Some(index) = whole {
                return section.write(|out| put_integer(out, 0b1100_0000, 6, index as u64));
            }
            if let Some(index) = self.index(section, name, value, static_name) {
                section.keep = section.keep.min(index);
                section.used.push(Line::Entry(index));
                return;
            }
        }
        section.write(|out| literal(out, static_name, name, value, never));
    }

    /// The entry to refer to for a field, a new one if need be.
    fn index(
        &mut self,
        section: &mut Section,
        name: &str,
        value: &[u8],
        static_name: Option<usize>,
    ) -> Option<u64> {
        let dropped = self.inserted - self.entries.len() as u64;
        let mut same_name = None;
        let mut same = None;
        let newest_first = (dropped..self.inserted)
            .rev()
            .zip(self.entries.iter().rev());
        for (index, entry) in newest_first {
            if &*entry.name == name {
                same_name = same_name.or(Some(index));
                if &*entry.value == value {
                    same = Some(index);
                    break;
                }
            }
        }
        if !section.may_wait {
            return same.filter(|index| *index < self.known && *index >= section.fresh);
        }
        if let Some(index) = same.filter(|index| *index >= section.fresh) {
            return Some(index);
        }
        let entry = Entry {
            name: name.into(),
            value: value.into(),
        };
        // Whatever the instruction itself refers to must still be there as well.
        let source = same.or(same_name.filter(|_| static_name.is_none()));
        let relative = source.map(|index| self.inserted - 1 - index);
        let keep = section.keep.min(source.unwrap_or(u64::MAX));
        self.make_room(entry.cost(), keep)?;
        // Chrome keeps it until the section is done, though nothing needs it any more: seen with
        // every answer long received.
        section.keep = keep;
        let out = &mut self.instructions;
        match (same, static_name, relative) {
            // Duplicate.
            (Some(_), _, Some(relative)) => put_integer(out, 0, 5, relative),
            (_, Some(index), _) => {
                put_integer(out, 0b1100_0000, 6, index as u64);
                put_string(out, 0, 7, value);
            }
            (_, _, Some(relative)) => {
                put_integer(out, 0b1000_0000, 6, relative);
                put_string(out, 0, 7, value);
            }
            _ => {
                put_string(out, 0b0100_0000, 5, name.as_bytes());
                put_string(out, 0, 7, value);
            }
        }
        self.size += entry.cost();
        self.entries.push_back(entry);
        self.inserted += 1;
        Some(self.inserted - 1)
    }

    /// Drops the oldest entries until one of `cost` bytes fits. `None`, and nothing is dropped:
    /// an entry from `keep` on would have to go.
    fn make_room(&mut self, cost: u64, keep: u64) -> Option<()> {
        let dropped = self.inserted - self.entries.len() as u64;
        let mut size = self.size + cost;
        let mut count = 0;
        for (index, entry) in (dropped..).zip(&self.entries) {
            if size <= self.capacity || index >= keep {
                break;
            }
            size -= entry.cost();
            count += 1;
        }
        if size > self.capacity {
            return None;
        }
        self.entries.drain(..count);
        self.size = size - cost;
        Some(())
    }

    /// The first entry that is not about to go: free room and everything older make up at least
    /// a quarter of the table.
    fn fresh(&self) -> u64 {
        let dropped = self.inserted - self.entries.len() as u64;
        let mut room = self.capacity - self.size;
        let mut index = dropped;
        for entry in &self.entries {
            if room >= self.capacity / 4 {
                break;
            }
            room += entry.cost();
            index += 1;
        }
        index
    }

    /// Bytes of the server's decoder stream. An error is the whole connection's.
    pub fn push(&mut self, data: &[u8]) -> Result<(), QpackError> {
        self.unread.extend_from_slice(data);
        let unread = std::mem::take(&mut self.unread);
        let mut rest = &unread[..];
        while let Some(first) = rest.first() {
            let mut input = rest;
            let bits = match first {
                0b1000_0000.. => 7,
                _ => 6,
            };
            let number = match take_integer(&mut input, bits) {
                Ok(number) => number,
                // An integer of ten bytes is an error already.
                Err(QpackError::Truncated) => break,
                Err(error) => return Err(error),
            };
            match first >> 6 {
                0b10.. => {
                    let one = self.unconfirmed.remove(&number);
                    let one = one.ok_or(QpackError::Confirmation)?;
                    self.known = self.known.max(one.required);
                }
                // Stream Cancellation.
                0b01 => {
                    self.unconfirmed.remove(&number);
                }
                _ => {
                    let known = self.known.checked_add(number).filter(|_| number > 0);
                    self.known = known
                        .filter(|known| *known <= self.inserted)
                        .ok_or(QpackError::Confirmation)?;
                }
            }
            rest = input;
        }
        self.unread = rest.to_vec();
        Ok(())
    }

    /// What our encoder stream has to say.
    pub fn take_instructions(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.instructions)
    }
}

impl Section {
    fn write(&mut self, line: impl FnOnce(&mut Vec<u8>)) {
        let start = self.lines.len();
        line(&mut self.lines);
        self.used.push(Line::Bytes(start..self.lines.len()));
    }
}

/// A field line that refers to no dynamic entry.
fn literal(
    out: &mut Vec<u8>,
    static_name: Option<usize>,
    name: &str,
    value: &[u8],
    never: NeverIndex,
) {
    let secret = u8::from(never.0);
    if let Some(index) = static_name {
        put_integer(out, 0b0101_0000 | secret << 5, 4, index as u64);
    } else {
        put_string(out, 0b0010_0000 | secret << 4, 3, name.as_bytes());
    }
    put_string(out, 0, 7, value);
}

#[cfg(test)]
mod tests {
    use super::super::Decoder;
    use super::*;

    const PLAIN: NeverIndex = NeverIndex(false);

    /// What the server makes of a request; `None`: it waits.
    fn read(
        encoder: &mut Encoder,
        decoder: &mut Decoder,
        stream: u64,
        path: &str,
    ) -> Option<Vec<super::super::Field>> {
        let fields = [
            (":path", path.as_bytes(), PLAIN),
            ("x-same", b"always".as_slice(), PLAIN),
            ("cookie", b"secret".as_slice(), NeverIndex(true)),
        ];
        let section = encoder.section(stream, &fields);
        decoder.push(&encoder.take_instructions()).unwrap();
        let read = decoder.section(stream, &section).unwrap()?;
        let expected = fields.map(|(name, value, _)| (name.to_owned(), value.to_vec()));
        assert_eq!(read, expected);
        Some(read)
    }

    #[test]
    fn whatever_the_table_and_the_answers_the_server_reads_the_same() {
        for capacity in [0, 40, 100, 300, 4_096, 1 << 20] {
            for pause in [1, 2, 5, 1_000] {
                let mut encoder = Encoder::default();
                encoder.allow(capacity, 100);
                let mut decoder = Decoder::new(capacity as usize, 1 << 20);
                for n in 0..300 {
                    let path = format!("/{}", "p".repeat(n % 90) + &(n % 7).to_string());
                    read(&mut encoder, &mut decoder, 4 * n as u64, &path).unwrap();
                    assert!(encoder.size <= encoder.capacity);
                    if n % pause == 0 {
                        encoder.push(&decoder.take_answers()).unwrap();
                    }
                }
            }
        }
    }

    #[test]
    fn a_server_that_lets_nobody_wait_gets_only_what_it_has() {
        let mut encoder = Encoder::default();
        encoder.allow(4_096, 1);
        let same = [("x-same", b"always".as_slice(), PLAIN)];
        assert_eq!(encoder.section(0, &same)[0], 2);
        // One waits already.
        assert_eq!(encoder.section(4, &same)[0], 0);
        encoder.push(&[0x01]).unwrap();
        assert_eq!(encoder.section(8, &same), [2, 0, 0x80]);
    }

    #[test]
    fn confirmations_of_nothing_end_the_connection() {
        for bytes in [&[0x84_u8][..], &[0x00], &[0x01], &[0x3f, 0x80, 0x80]] {
            let mut encoder = Encoder::default();
            encoder.allow(4_096, 100);
            let result = encoder.push(bytes);
            // The last one is not complete.
            assert_eq!(result.is_ok(), bytes.len() == 3, "{bytes:?}");
        }
        // A request given up may never have had a reference.
        assert_eq!(Encoder::default().push(&[0x44]), Ok(()));
    }
}
