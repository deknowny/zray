//! A server's handshake messages against TLS inside QUIC. See `zray_quic::fuzzing`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = zray_quic::fuzzing::handshake(data);
});
