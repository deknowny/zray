//! TEMPORARY: `rock` has it in its next version; this file goes away with that update.
//!
//! BLAKE3 (the BLAKE3 paper, "BLAKE3: one function, fast everywhere"): hash,
//! keyed hash and key derivation, with output of any length.
//!
//! The input is cut into chunks of 1024 bytes, the chunks' chaining values are
//! the leaves of a binary tree, and the root is compressed again for every 64
//! bytes of output.
//!
//! Portable Rust, one chunk at a time: meant for deriving keys from short
//! inputs, not for hashing files. Only add/rotate/xor on 32-bit words, so
//! timing depends on the public input and output lengths alone. Key words,
//! chaining values and buffered input are best-effort zeroized on drop.

use zeroize::Zeroize;

/// Default output length in bytes.
const OUTPUT_LEN: usize = 32;
/// Key length of the keyed mode in bytes.
const KEY_LEN: usize = 32;
/// Input block length in bytes.
const BLOCK_LEN: usize = 64;
/// Length of a leaf of the tree in bytes.
const CHUNK_LEN: usize = 1024;

/// 2^64 bytes of input are 2^54 chunks: the tree is never deeper.
const MAX_DEPTH: usize = 54;

const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// How the message words move between two rounds (table 2 of the paper).
const PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

// Domain separation flags (table 3 of the paper).
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const PARENT: u32 = 4;
const ROOT: u32 = 8;
const DERIVE_KEY_CONTEXT: u32 = 32;
const DERIVE_KEY_MATERIAL: u32 = 64;

/// The input of one compression. The last one of a tree is kept until it is
/// known whether it is the root.
struct Node {
    chaining: [u32; 8],
    block: [u32; 16],
    counter: u64,
    len: u32,
    flags: u32,
}

impl Node {
    /// Two children become one node.
    fn parent(left: &[u32; 8], right: &[u32; 8], key: &[u32; 8], flags: u32) -> Self {
        let mut block = [0; 16];
        block[..8].copy_from_slice(left);
        block[8..].copy_from_slice(right);
        Self {
            chaining: *key,
            block,
            counter: 0,
            len: BLOCK_LEN as u32,
            flags: flags | PARENT,
        }
    }

    /// The compression function: seven rounds over a 4x4 state.
    fn compress(&self, counter: u64, flags: u32) -> [u32; 16] {
        let mut state = [0; 16];
        state[..8].copy_from_slice(&self.chaining);
        state[8..12].copy_from_slice(&IV[..4]);
        state[12] = counter as u32;
        state[13] = (counter >> 32) as u32;
        state[14] = self.len;
        state[15] = flags;
        let mut words = self.block;
        for round in 0..7 {
            if round > 0 {
                words = PERMUTATION.map(|from| words[from]);
            }
            for column in 0..4 {
                let at = [column, 4 + column, 8 + column, 12 + column];
                mix(&mut state, at, words[2 * column], words[2 * column + 1]);
            }
            for diagonal in 0..4 {
                let at = [
                    diagonal,
                    4 + (diagonal + 1) % 4,
                    8 + (diagonal + 2) % 4,
                    12 + (diagonal + 3) % 4,
                ];
                let word = 8 + 2 * diagonal;
                mix(&mut state, at, words[word], words[word + 1]);
            }
        }
        for index in 0..8 {
            state[index] ^= state[index + 8];
            state[index + 8] ^= self.chaining[index];
        }
        words.zeroize();
        state
    }

    fn chaining_value(&self) -> [u32; 8] {
        let mut state = self.compress(self.counter, self.flags);
        let mut out = [0; 8];
        out.copy_from_slice(&state[..8]);
        state.zeroize();
        out
    }

    /// The output of any length: the root again with a running block number.
    fn root_output(&self, out: &mut [u8]) {
        for (number, chunk) in out.chunks_mut(BLOCK_LEN).enumerate() {
            let mut state = self.compress(number as u64, self.flags | ROOT);
            for (bytes, word) in chunk.chunks_mut(4).zip(state) {
                bytes.copy_from_slice(&word.to_le_bytes()[..bytes.len()]);
            }
            state.zeroize();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.chaining.zeroize();
        self.block.zeroize();
    }
}

/// The quarter round, with the rotations 16, 12, 8 and 7.
#[inline(always)]
fn mix(state: &mut [u32; 16], [a, b, c, d]: [usize; 4], first: u32, second: u32) {
    for (word, by_d, by_b) in [(first, 16, 12), (second, 8, 7)] {
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(word);
        state[d] = (state[d] ^ state[a]).rotate_right(by_d);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(by_b);
    }
}

fn words<const N: usize>(bytes: &[u8]) -> [u32; N] {
    let mut out = [0; N];
    for (word, bytes) in out.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    out
}

/// Streaming BLAKE3 in one of its three modes.
///
/// No `Debug`: the state may come from a secret.
#[derive(Clone)]
pub struct Blake3 {
    /// The mode's starting value: the IV, the key, or the context's hash.
    key: [u32; 8],
    flags: u32,
    /// Chaining value inside the current chunk.
    chaining: [u32; 8],
    block: [u8; BLOCK_LEN],
    block_len: usize,
    /// Whole blocks of the current chunk already compressed.
    blocks: usize,
    /// Whole chunks before the current one.
    chunks: u64,
    /// Finished subtrees, the largest first: one for every set bit of `chunks`.
    subtrees: [[u32; 8]; MAX_DEPTH],
    depth: usize,
}

impl Blake3 {
    const fn with(key: [u32; 8], flags: u32) -> Self {
        Self {
            key,
            flags,
            chaining: key,
            block: [0; BLOCK_LEN],
            block_len: 0,
            blocks: 0,
            chunks: 0,
            subtrees: [[0; 8]; MAX_DEPTH],
            depth: 0,
        }
    }

    /// The plain hash.
    const fn new() -> Self {
        Self::with(IV, 0)
    }

    /// Key derivation: feed the key material with [`Self::update`].
    ///
    /// `context` must be a constant of the application, never input.
    pub fn new_derive_key(context: impl AsRef<[u8]>) -> Self {
        let mut hasher = Self::with(IV, DERIVE_KEY_CONTEXT);
        hasher.update(context.as_ref());
        let mut key = [0; KEY_LEN];
        hasher.finish_into(&mut key);
        let out = Self::with(words(&key), DERIVE_KEY_MATERIAL);
        key.zeroize();
        out
    }

    /// Appends `data`; the pieces do not matter, only their concatenation.
    pub fn update(&mut self, mut data: &[u8]) {
        // A full block waits for more input: the last one gets other flags.
        while !data.is_empty() {
            if self.block_len == BLOCK_LEN {
                if self.blocks + 1 == CHUNK_LEN / BLOCK_LEN {
                    self.end_chunk();
                } else {
                    self.chaining = self.node(0).chaining_value();
                    self.blocks += 1;
                    self.block_len = 0;
                }
            }
            let (now, later) = data.split_at((BLOCK_LEN - self.block_len).min(data.len()));
            self.block[self.block_len..self.block_len + now.len()].copy_from_slice(now);
            self.block_len += now.len();
            data = later;
        }
    }

    /// Fills `out` with the first `out.len()` bytes of the output. A longer
    /// output starts with a shorter one.
    pub fn finish_into(self, out: &mut [u8]) {
        let mut node = self.node(CHUNK_END);
        for left in self.subtrees[..self.depth].iter().rev() {
            node = Node::parent(left, &node.chaining_value(), &self.key, self.flags);
        }
        node.root_output(out);
    }

    /// The default 32 bytes of output.
    pub fn finish(self) -> [u8; OUTPUT_LEN] {
        let mut out = [0; OUTPUT_LEN];
        self.finish_into(&mut out);
        out
    }

    /// The buffered block as a node of the current chunk.
    fn node(&self, flags: u32) -> Node {
        let mut block = self.block;
        block[self.block_len..].fill(0);
        let start = if self.blocks == 0 { CHUNK_START } else { 0 };
        let node = Node {
            chaining: self.chaining,
            block: words(&block),
            counter: self.chunks,
            len: self.block_len as u32,
            flags: self.flags | start | flags,
        };
        block.zeroize();
        node
    }

    /// Closes a full chunk and joins it with every finished subtree of its size.
    fn end_chunk(&mut self) {
        let mut value = self.node(CHUNK_END).chaining_value();
        self.chunks += 1;
        for _ in 0..self.chunks.trailing_zeros() {
            self.depth -= 1;
            let left = &self.subtrees[self.depth];
            value = Node::parent(left, &value, &self.key, self.flags).chaining_value();
        }
        self.subtrees[self.depth] = value;
        self.depth += 1;
        self.chaining = self.key;
        self.blocks = 0;
        self.block_len = 0;
    }
}

impl Drop for Blake3 {
    fn drop(&mut self) {
        self.key.zeroize();
        self.chaining.zeroize();
        self.block.zeroize();
        for subtree in &mut self.subtrees[..self.depth] {
            subtree.zeroize();
        }
    }
}

/// The 32-byte hash of `data`.
pub fn hash(data: &[u8]) -> [u8; OUTPUT_LEN] {
    let mut hasher = Blake3::new();
    hasher.update(data);
    hasher.finish()
}

/// Fills `out` with a key derived from `material` for `context`.
pub fn derive_key(context: impl AsRef<[u8]>, material: &[u8], out: &mut [u8]) {
    let mut hasher = Blake3::new_derive_key(context);
    hasher.update(material);
    hasher.finish_into(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The designers' vectors: 0, 1, 1025 and 31744 bytes, hash and key derivation.
    #[test]
    fn official_vectors() {
        for (length, hashed, derived) in [
            (
                0,
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
                "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d",
            ),
            (
                1,
                "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
                "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c",
            ),
            (
                1025,
                "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
                "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb",
            ),
            (
                31744,
                "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47",
                "39772aef80e0ebe60596361e45b061e8f417429d529171b6764468c22928e28e",
            ),
        ] {
            let input: Vec<u8> = (0..length).map(|place| (place % 251) as u8).collect();
            assert_eq!(hex::encode(hash(&input)), hashed, "{length}");
            let mut key = [0; 32];
            derive_key(
                "BLAKE3 2019-12-27 16:29:52 test vectors context",
                &input,
                &mut key,
            );
            assert_eq!(hex::encode(key), derived, "{length}");
        }
    }
}
