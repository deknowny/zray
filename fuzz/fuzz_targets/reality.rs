//! Handshake messages from an unknown peer.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zray::transport::reality::{ClientHello, parse_client_hello_record};

fuzz_target!(|data: &[u8]| {
    let _ = ClientHello::parse(data);
    let _ = parse_client_hello_record(data);
});
