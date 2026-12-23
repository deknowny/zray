//! Bytes from a peer: VLESS headers, UDP records, mux and XUDP frames, SOCKS datagrams.
#![no_main]

use std::pin::pin;
use std::task::{Context, Poll, Waker};

use libfuzzer_sys::fuzz_target;
use zray::proxy::{socks, vless};

/// Runs a future whose input is already in memory: it never has to wait.
fn finish<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&kind, data)) = data.split_first() else {
        return;
    };
    let mut reader = data;
    match kind % 6 {
        0 => drop(vless::decode_request_header(data)),
        1 => drop(vless::decode_response_header(data, 0)),
        2 => drop(vless::decode_udp_packet(data)),
        3 => while finish(vless::mux::read_frame(&mut reader)).is_ok() {},
        4 => while finish(vless::xudp::read_frame(&mut reader)).is_ok() {},
        _ => drop(socks::decode_udp_datagram(data)),
    }
});
