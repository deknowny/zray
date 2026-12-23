//! BLAKE2b, unkeyed, after the C code of RFC 7693, see `NOTICE`. `rock` has no BLAKE2; when it does,
//! this file goes.

const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

const BLOCK: usize = 128;

/// A hash in progress with an `N`-byte digest (1 to 64).
#[derive(Clone)]
pub struct Blake2b<const N: usize> {
    state: [u64; 8],
    block: [u8; BLOCK],
    filled: usize,
    hashed: u128,
}

impl<const N: usize> Blake2b<N> {
    pub fn new() -> Self {
        const { assert!(N >= 1 && N <= 64) };
        let mut state = IV;
        state[0] ^= 0x0101_0000 ^ N as u64;
        Self {
            state,
            block: [0; BLOCK],
            filled: 0,
            hashed: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            // The last block is compressed differently, so a full one waits for what follows.
            if self.filled == BLOCK {
                self.hashed += BLOCK as u128;
                self.compress(false);
                self.filled = 0;
            }
            let count = data.len().min(BLOCK - self.filled);
            let (now, later) = data.split_at(count);
            self.block[self.filled..self.filled + count].copy_from_slice(now);
            self.filled += count;
            data = later;
        }
    }

    pub fn finish(mut self) -> [u8; N] {
        self.hashed += self.filled as u128;
        self.block[self.filled..].fill(0);
        self.compress(true);
        let mut out = [0; N];
        for (chunk, word) in out.chunks_mut(8).zip(self.state) {
            chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
        }
        out
    }

    fn compress(&mut self, last: bool) {
        let mut words = [0u64; 16];
        for (word, bytes) in words.iter_mut().zip(self.block.as_chunks().0) {
            *word = u64::from_le_bytes(*bytes);
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.state);
        v[8..].copy_from_slice(&IV);
        v[12] ^= self.hashed as u64;
        v[13] ^= (self.hashed >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for round in 0..12 {
            let order = &SIGMA[round % 10];
            for (index, [a, b, c, d]) in [
                [0, 4, 8, 12],
                [1, 5, 9, 13],
                [2, 6, 10, 14],
                [3, 7, 11, 15],
                [0, 5, 10, 15],
                [1, 6, 11, 12],
                [2, 7, 8, 13],
                [3, 4, 9, 14],
            ]
            .into_iter()
            .enumerate()
            {
                let (x, y) = (words[order[2 * index]], words[order[2 * index + 1]]);
                v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
                v[d] = (v[d] ^ v[a]).rotate_right(32);
                v[c] = v[c].wrapping_add(v[d]);
                v[b] = (v[b] ^ v[c]).rotate_right(24);
                v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
                v[d] = (v[d] ^ v[a]).rotate_right(16);
                v[c] = v[c].wrapping_add(v[d]);
                v[b] = (v[b] ^ v[c]).rotate_right(63);
            }
        }
        for (index, word) in self.state.iter_mut().enumerate() {
            *word ^= v[index] ^ v[index + 8];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7693, appendix E: a hash over hashes of many lengths.
    #[test]
    fn rfc_7693_self_test() {
        fn sequence(length: usize, seed: u32) -> Vec<u8> {
            let mut a = 0xdead_4badu32.wrapping_mul(seed);
            let mut b = 1u32;
            (0..length)
                .map(|_| {
                    let next = a.wrapping_add(b);
                    (a, b) = (b, next);
                    (next >> 24) as u8
                })
                .collect()
        }
        fn both<const N: usize>(grand: &mut Blake2b<32>) {
            for length in [0, 3, 128, 129, 255, 1024] {
                let input = sequence(length, length as u32);
                let mut plain = Blake2b::<N>::new();
                for part in input.chunks(37) {
                    plain.update(part);
                }
                grand.update(&plain.finish());
                // Keyed: the key fills the first block and changes the parameter word.
                let mut keyed = Blake2b::<N>::new();
                keyed.state[0] ^= (N as u64) << 8;
                let mut block = sequence(N, N as u32);
                block.resize(BLOCK, 0);
                keyed.update(&block);
                keyed.update(&input);
                grand.update(&keyed.finish());
            }
        }
        let mut grand = Blake2b::<32>::new();
        both::<20>(&mut grand);
        both::<32>(&mut grand);
        both::<48>(&mut grand);
        both::<64>(&mut grand);
        assert_eq!(
            grand.finish(),
            [
                0xc2, 0x3a, 0x78, 0x00, 0xd9, 0x81, 0x23, 0xbd, 0x10, 0xf5, 0x06, 0xc6, 0x1e, 0x29,
                0xda, 0x56, 0x03, 0xd7, 0x63, 0xb8, 0xbb, 0xad, 0x2e, 0x73, 0x7f, 0x5e, 0x76, 0x5a,
                0x7b, 0xcc, 0xd4, 0x75
            ]
        );
    }

    #[test]
    fn rfc_7693_abc() {
        let mut hash = Blake2b::<64>::new();
        hash.update(b"abc");
        assert_eq!(
            hash.finish()[..8],
            [0xba, 0x80, 0xa5, 0x3f, 0x98, 0x1c, 0x4d, 0x0d]
        );
    }
}
