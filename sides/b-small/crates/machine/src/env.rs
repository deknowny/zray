//! What a machine may know about the world at one moment.

use std::time::{Duration, Instant};

/// The time and the randomness of one `advance` call.
pub struct Env<'a> {
    pub now: Instant,
    /// Wall-clock time since the Unix epoch, for protocols that put it on the wire. It can jump:
    /// deadlines use `now`.
    pub unix_time: Duration,
    pub random: &'a mut dyn Random,
}

/// A source of random bytes. The driver passes the operating system's; it must be
/// cryptographically secure there, keys are made from it.
pub trait Random: Send {
    fn fill(&mut self, out: &mut [u8]);
}

impl Env<'_> {
    /// `N` random bytes.
    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        self.random.fill(&mut out);
        out
    }

    /// A value in `low..=high`, close to uniform (the bias is below 2^-32 for 32-bit spans).
    pub fn range(&mut self, low: u32, high: u32) -> u32 {
        let span = u64::from(high.saturating_sub(low)) + 1;
        let value = u64::from_le_bytes(self.bytes());
        low + (value % span) as u32
    }
}

/// A repeatable source for tests (SplitMix64). Not for keys.
#[derive(Clone, Debug)]
pub struct SeededRandom(pub u64);

impl Random for SeededRandom {
    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut value = self.0;
            value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            value ^= value >> 31;
            chunk.copy_from_slice(&value.to_le_bytes()[..chunk.len()]);
        }
    }
}
