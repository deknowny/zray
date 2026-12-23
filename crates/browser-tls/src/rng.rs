//! Randomness. Everything a handshake draws comes from a [`Source`] the caller passes in; [`Os`]
//! is the platform's CSPRNG syscall (getrandom, no user-space generator).

use crate::Error;

/// Where random bytes come from. Keys are made from it: outside tests it must be
/// cryptographically secure.
pub trait Source {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error>;
}

/// The operating system's randomness.
#[derive(Clone, Copy, Debug, Default)]
pub struct Os;

impl Source for Os {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        fill(out)
    }
}

/// The randomness of one `advance` call of a sans-IO machine.
pub struct FromEnv<'a>(pub &'a mut dyn zray_machine::Random);

impl Source for FromEnv<'_> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        self.0.fill(out);
        Ok(())
    }
}

/// Fills `out` from the OS.
pub fn fill(out: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(out).map_err(|_| Error::Random)
}

/// `N` random bytes from the OS.
pub fn array<const N: usize>() -> Result<[u8; N], Error> {
    draw(&mut Os)
}

/// `N` random bytes from `source`.
pub fn draw<const N: usize>(source: &mut dyn Source) -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    source.fill(&mut out)?;
    Ok(out)
}

/// A uniform value in `low..=high` (rejection sampling; `low <= high`).
pub fn range(source: &mut dyn Source, low: u64, high: u64) -> Result<u64, Error> {
    debug_assert!(low <= high);
    let span = high - low;
    if span == u64::MAX {
        return Ok(u64::from_le_bytes(draw(source)?));
    }
    let span = span + 1;
    let zone = u64::MAX - (u64::MAX % span);
    loop {
        let value = u64::from_le_bytes(draw(source)?);
        if value < zone {
            return Ok(low + value % span);
        }
    }
}

/// Shuffles `items` uniformly (Fisher–Yates).
pub fn shuffle<T>(source: &mut dyn Source, items: &mut [T]) -> Result<(), Error> {
    for index in (1..items.len()).rev() {
        let other = range(source, 0, index as u64)? as usize;
        items.swap(index, other);
    }
    Ok(())
}
