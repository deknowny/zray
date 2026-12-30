//! What packets of QUIC carry, and what becomes of their streams. See `zray_quic::fuzzing`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| zray_quic::fuzzing::arrivals(data));
