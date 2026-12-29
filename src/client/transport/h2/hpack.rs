//! HPACK (RFC 7541): header blocks with a table both sides remember.
//!
//! Integers follow the pseudocode of section 5.1, see `NOTICE`.

use std::collections::VecDeque;

use super::tables::{HUFFMAN, STATIC};

/// The table size both sides start with; our encoder never uses more.
const DEFAULT_TABLE: usize = 4096;

/// What an entry costs besides its text (section 4.1).
const ENTRY_OVERHEAD: usize = 32;

/// Decoded names and values of one block together: a small block can refer to a large entry
/// many times.
const MAX_DECODED: usize = 256 * 1024;

/// A header field.
pub(crate) type Field = (String, String);

/// The peer's block cannot be decoded; the connection is lost with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Malformed;

#[derive(Debug)]
struct Table {
    entries: VecDeque<Field>,
    size: usize,
    limit: usize,
}

impl Table {
    const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            limit: DEFAULT_TABLE,
        }
    }

    fn cost(name: &str, value: &str) -> usize {
        name.len() + value.len() + ENTRY_OVERHEAD
    }

    fn shrink_to(&mut self, limit: usize) {
        while self.size > limit {
            let Some((name, value)) = self.entries.pop_back() else {
                break;
            };
            self.size -= Self::cost(&name, &value);
        }
    }

    fn set_limit(&mut self, limit: usize) {
        self.limit = limit;
        self.shrink_to(limit);
    }

    /// An entry larger than the table empties it and is not stored.
    fn insert(&mut self, name: String, value: String) {
        let cost = Self::cost(&name, &value);
        self.shrink_to(self.limit.saturating_sub(cost));
        if cost <= self.limit {
            self.size += cost;
            self.entries.push_front((name, value));
        }
    }

    fn get(&self, index: usize) -> Option<(&str, &str)> {
        if let Some(entry) = STATIC.get(index.checked_sub(1)?) {
            return Some(*entry);
        }
        let (name, value) = self.entries.get(index - 1 - STATIC.len())?;
        Some((name, value))
    }

    /// The index of the whole field, or of its name.
    fn find(&self, name: &str, value: &str) -> (Option<usize>, Option<usize>) {
        let own = self.entries.iter().map(|(n, v)| (n.as_str(), v.as_str()));
        let mut by_name = None;
        for (place, (n, v)) in STATIC.iter().copied().chain(own).enumerate() {
            if n == name {
                if v == value {
                    return (Some(place + 1), None);
                }
                by_name.get_or_insert(place + 1);
            }
        }
        (None, by_name)
    }
}

/// Makes header blocks.
#[derive(Debug)]
pub(super) struct Encoder {
    table: Table,
    /// The smallest limit since the last block, when the limit changed.
    lowered: Option<usize>,
}

impl Encoder {
    pub(super) const fn new() -> Self {
        Self {
            table: Table::new(),
            lowered: None,
        }
    }

    /// The peer's `SETTINGS_HEADER_TABLE_SIZE`.
    pub(super) fn set_limit(&mut self, limit: usize) {
        let limit = limit.min(DEFAULT_TABLE);
        if limit != self.table.limit {
            self.lowered = Some(self.lowered.map_or(limit, |low| low.min(limit)));
            self.table.set_limit(limit);
        }
    }

    pub(super) fn encode(&mut self, fields: &[Field]) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        if let Some(low) = self.lowered.take() {
            if low < self.table.limit {
                integer(&mut out, 0x20, 5, low);
            }
            integer(&mut out, 0x20, 5, self.table.limit);
        }
        for (name, value) in fields {
            let (whole, by_name) = self.table.find(name, value);
            if let Some(index) = whole {
                integer(&mut out, 0x80, 7, index);
                continue;
            }
            // What differs in every request would only push the useful entries out.
            let is_remembered = !matches!(name.as_str(), ":path" | "referer" | "content-length");
            let (kind, bits) = if is_remembered { (0x40, 6) } else { (0, 4) };
            integer(&mut out, kind, bits, by_name.unwrap_or(0));
            if by_name.is_none() {
                string(&mut out, name);
            }
            string(&mut out, value);
            if is_remembered {
                self.table.insert(name.clone(), value.clone());
            }
        }
        out
    }
}

/// An integer with an N-bit prefix (section 5.1) under the bits of `kind`.
fn integer(out: &mut Vec<u8>, kind: u8, bits: u32, value: usize) {
    let most = (1_usize << bits) - 1;
    if value < most {
        out.push(kind | value as u8);
        return;
    }
    out.push(kind | most as u8);
    let mut rest = value - most;
    while rest >= 0x80 {
        out.push(rest as u8 | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

/// How many bytes `text` takes in the Huffman code.
pub(crate) fn packed_size(text: &str) -> usize {
    let bits = |b| usize::from(HUFFMAN[usize::from(b)].1);
    text.bytes().map(bits).sum::<usize>().div_ceil(8)
}

/// A string literal, by Huffman where that is shorter.
fn string(out: &mut Vec<u8>, text: &str) {
    let packed = packed_size(text);
    if packed >= text.len() {
        integer(out, 0, 7, text.len());
        out.extend_from_slice(text.as_bytes());
        return;
    }
    integer(out, 0x80, 7, packed);
    let (mut waiting, mut count) = (0_u64, 0_u32);
    for byte in text.bytes() {
        let (code, length) = HUFFMAN[usize::from(byte)];
        waiting = waiting << length | u64::from(code);
        count += u32::from(length);
        while count >= 8 {
            count -= 8;
            out.push((waiting >> count) as u8);
        }
    }
    if count > 0 {
        // The rest of the last byte is the beginning of EOS: ones.
        out.push((waiting << (8 - count)) as u8 | (0xff >> count));
    }
}

/// Reads header blocks.
#[derive(Debug)]
pub(super) struct Decoder {
    table: Table,
    huffman: HuffmanTree,
    /// The limit we announced: updates may not exceed it.
    announced: usize,
}

impl Decoder {
    /// `announced`: our `SETTINGS_HEADER_TABLE_SIZE`.
    pub(super) fn new(announced: usize) -> Self {
        Self {
            table: Table::new(),
            huffman: HuffmanTree::new(),
            announced,
        }
    }

    pub(super) fn decode(&mut self, block: &[u8]) -> Result<Vec<Field>, Malformed> {
        let mut rest = block;
        let mut fields = Vec::new();
        let mut size = 0;
        while let Some(&first) = rest.first() {
            let (name, value) = match first {
                0x80.. => {
                    let index = read_integer(&mut rest, 7)?;
                    let (name, value) = self.table.get(index).ok_or(Malformed)?;
                    (name.to_owned(), value.to_owned())
                }
                0x20..0x40 => {
                    let limit = read_integer(&mut rest, 5)?;
                    // Only at the beginning of a block (section 4.2).
                    if limit > self.announced || !fields.is_empty() {
                        return Err(Malformed);
                    }
                    self.table.set_limit(limit);
                    continue;
                }
                _ => {
                    let is_remembered = first >= 0x40;
                    let index = read_integer(&mut rest, if is_remembered { 6 } else { 4 })?;
                    let name = match index {
                        0 => self.read_string(&mut rest)?,
                        _ => self.table.get(index).ok_or(Malformed)?.0.to_owned(),
                    };
                    let value = self.read_string(&mut rest)?;
                    if is_remembered {
                        self.table.insert(name.clone(), value.clone());
                    }
                    (name, value)
                }
            };
            size += Table::cost(&name, &value);
            if size > MAX_DECODED {
                return Err(Malformed);
            }
            fields.push((name, value));
        }
        Ok(fields)
    }

    fn read_string(&self, rest: &mut &[u8]) -> Result<String, Malformed> {
        let is_packed = rest.first().ok_or(Malformed)? & 0x80 != 0;
        let length = read_integer(rest, 7)?;
        let (text, after) = rest.split_at_checked(length).ok_or(Malformed)?;
        *rest = after;
        let bytes = if is_packed {
            self.huffman.decode(text)?
        } else {
            text.to_vec()
        };
        // Values may hold any bytes; nothing we look at does. The length stays: both sides count it.
        let plain = |byte: &u8| char::from(if byte.is_ascii() { *byte } else { b'?' });
        Ok(String::from_utf8(bytes)
            .unwrap_or_else(|error| error.as_bytes().iter().map(plain).collect()))
    }
}

fn read_integer(rest: &mut &[u8], bits: u32) -> Result<usize, Malformed> {
    let most = (1_usize << bits) - 1;
    let (&first, mut after) = rest.split_first().ok_or(Malformed)?;
    let mut value = usize::from(first) & most;
    if value == most {
        for shift in [0, 7, 14, 21] {
            let (&byte, left) = after.split_first().ok_or(Malformed)?;
            after = left;
            value += usize::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                *rest = after;
                return Ok(value);
            }
        }
        return Err(Malformed);
    }
    *rest = after;
    Ok(value)
}

/// The Huffman code as a binary tree: a child is a node's number, or a byte once the code ends.
#[derive(Debug)]
struct HuffmanTree {
    nodes: Vec<[Child; 2]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Child {
    /// Belongs to EOS, which must not appear.
    None,
    Node(u16),
    Byte(u8),
}

impl HuffmanTree {
    fn new() -> Self {
        let mut nodes = vec![[Child::None; 2]];
        for (byte, &(code, length)) in HUFFMAN.iter().enumerate() {
            let mut at = 0;
            for place in (0..length).rev() {
                let bit = (code >> place & 1) as usize;
                if place == 0 {
                    nodes[at][bit] = Child::Byte(byte as u8);
                } else if let Child::Node(next) = nodes[at][bit] {
                    at = usize::from(next);
                } else {
                    let next = nodes.len();
                    nodes.push([Child::None; 2]);
                    nodes[at][bit] = Child::Node(next as u16);
                    at = next;
                }
            }
        }
        Self { nodes }
    }

    fn decode(&self, packed: &[u8]) -> Result<Vec<u8>, Malformed> {
        let mut out = Vec::with_capacity(packed.len() * 8 / 5);
        let mut at = 0;
        // Bits since the last whole code, and whether all of them were ones.
        let (mut pending, mut only_ones) = (0, true);
        for byte in packed {
            for place in (0..8).rev() {
                let bit = usize::from(byte >> place & 1);
                pending += 1;
                only_ones &= bit == 1;
                match self.nodes[at][bit] {
                    Child::None => return Err(Malformed),
                    Child::Node(next) => at = usize::from(next),
                    Child::Byte(byte) => {
                        out.push(byte);
                        (at, pending, only_ones) = (0, 0, true);
                    }
                }
            }
        }
        // Padding is shorter than a byte and made of ones (section 5.2).
        if pending > 7 || !only_ones {
            return Err(Malformed);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::{Random, SeededRandom};

    use super::*;

    fn field(name: &str, value: &str) -> Field {
        (name.to_owned(), value.to_owned())
    }

    /// RFC 7541, C.4: three requests on one connection, with Huffman.
    #[test]
    fn requests_of_the_rfc() {
        let common = [
            field(":method", "GET"),
            field(":scheme", "http"),
            field(":path", "/"),
            field(":authority", "www.example.com"),
        ];
        let mut second = common.to_vec();
        second.push(field("cache-control", "no-cache"));
        let blocks = [
            ("828684418cf1e3c2e5f23a6ba0ab90f4ff", common.to_vec()),
            ("828684be5886a8eb10649cbf", second),
        ];
        let mut decoder = Decoder::new(DEFAULT_TABLE);
        let mut encoder = Encoder::new();
        for (block, fields) in blocks {
            let block = hex::decode(block).unwrap();
            assert_eq!(decoder.decode(&block), Ok(fields.clone()));
            assert_eq!(encoder.encode(&fields), block);
        }
    }

    /// RFC 7541, C.6.1 and C.6.2: a table of 256 bytes that evicts.
    #[test]
    fn responses_of_the_rfc_evict() {
        let mut decoder = Decoder::new(DEFAULT_TABLE);
        decoder.table.set_limit(256);
        let first = "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff\
                     6e919d29ad171863c78f0b97c8e9ae82ae43d3";
        let fields = decoder.decode(&hex::decode(first).unwrap()).unwrap();
        assert_eq!(fields[0], field(":status", "302"));
        assert_eq!(fields[3], field("location", "https://www.example.com"));
        assert_eq!(decoder.table.size, 222);
        let fields = decoder.decode(&hex::decode("4883640effc1c0bf").unwrap());
        assert_eq!(fields.unwrap()[0], field(":status", "307"));
        assert_eq!(decoder.table.size, 222);
    }

    #[test]
    fn what_we_encode_we_decode_whatever_the_table() {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(65_536);
        let every: String = (0..=0x7f_u8).map(char::from).collect();
        for (round, limit) in [4096, 0, 100, 65_536, 64].into_iter().enumerate() {
            encoder.set_limit(limit);
            encoder.set_limit(limit / 2);
            encoder.set_limit(limit);
            let fields = [
                field(":path", &format!("/{round}")),
                field("x-every", &every),
                field("x-long", &"X".repeat(5000)),
                field("accept", "*/*"),
                field("accept", "*/*"),
            ];
            assert_eq!(decoder.decode(&encoder.encode(&fields)).unwrap(), fields);
        }
    }

    #[test]
    fn a_value_of_any_bytes_takes_its_own_room() {
        let mut decoder = Decoder::new(DEFAULT_TABLE);
        let fields = decoder.decode(&hex::decode("40017803ff41e9").unwrap());
        assert_eq!(fields, Ok(vec![field("x", "?A?")]));
        assert_eq!(decoder.table.size, 1 + 3 + ENTRY_OVERHEAD);
    }

    #[test]
    fn nonsense_is_an_error_and_not_a_panic() {
        let bad = [
            "80",                   // index 0
            "ff",                   // an integer without its end
            "ffffffffffffffffff01", // and one without measure
            "c6",                   // index 70 of an empty table
            "3fe1ff03",             // a table larger than announced
            "0001",                 // a string cut off
            "008161",               // Huffman padding with a zero in it
            "0084ffffffff00",       // EOS inside a string
        ];
        for block in bad {
            let block = hex::decode(block).unwrap();
            assert_eq!(
                Decoder::new(4096).decode(&block),
                Err(Malformed),
                "{block:x?}"
            );
        }
        let mut random = SeededRandom(3);
        let mut decoder = Decoder::new(4096);
        for size in 0..20_000 {
            let mut block = vec![0; size % 90];
            random.fill(&mut block);
            let _ = decoder.decode(&block);
            assert!(decoder.table.size <= decoder.table.limit);
        }
    }
}
