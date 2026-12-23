//! The size limits of compressed certificates.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use zray_browser_tls::handshake::decompress_certificate;

struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: everything is passed on to the system's allocator as it came.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = NOW.fetch_add(layout.size(), Relaxed) + layout.size();
        PEAK.fetch_max(now, Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, place: *mut u8, layout: Layout) {
        NOW.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(place, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const BROTLI: u16 = 2;
const ZSTD: u16 = 3;

/// 64 MiB of zeros from `brotli -q 5 --large_window=26`: a window RFC 7932 does not have.
const LARGE_WINDOW: &str = "111affffff01900088c70221f7fe9fffffff004800c46101a07bffcfffff\
    7f002400e2b000d0bdffe7ffff3f001200715800e8deff0f";

/// Zeros in blocks of one repeated byte, under a window of `1 << log` bytes.
fn zstd(log: u8, blocks: usize) -> Vec<u8> {
    let mut out = vec![0x28, 0xb5, 0x2f, 0xfd, 0, (log - 10) << 3];
    for block in 1..=blocks {
        let header = u32::from(block == blocks) | 1 << 1 | (128 * 1024) << 3;
        out.extend_from_slice(&header.to_le_bytes()[..3]);
        out.push(0);
    }
    out
}

/// The result, and the most memory it took on the way.
fn unpack(algorithm: u16, length: u32, packed: &[u8]) -> (bool, usize) {
    let mut body = algorithm.to_be_bytes().to_vec();
    body.extend_from_slice(&length.to_be_bytes()[1..]);
    body.extend_from_slice(&(packed.len() as u32).to_be_bytes()[1..]);
    body.extend_from_slice(packed);
    let before = NOW.load(Relaxed);
    PEAK.store(before, Relaxed);
    let is_unpacked = decompress_certificate(&body, &[BROTLI, ZSTD]).is_ok();
    (is_unpacked, PEAK.load(Relaxed) - before)
}

/// One test: another one beside it would be counted too.
#[test]
fn a_compressed_certificate_stays_within_its_limits() {
    const MIB: usize = 1024 * 1024;
    let (is_unpacked, peak) = unpack(ZSTD, 1 << 20, &zstd(23, 8));
    assert!(is_unpacked, "an ordinary window");
    assert!(peak < 12 * MIB, "{peak}");

    let mut seen = Vec::new();
    for log in [24, 26, 27, 31, 41] {
        seen.push((log, unpack(ZSTD, 1 << 20, &zstd(log, 512))));
    }
    seen.push((
        0,
        unpack(BROTLI, 1 << 20, &hex::decode(LARGE_WINDOW).unwrap()),
    ));
    for (_, (is_unpacked, peak)) in &seen {
        assert!(!is_unpacked && *peak < 2 * MIB, "{seen:?}");
    }
}
