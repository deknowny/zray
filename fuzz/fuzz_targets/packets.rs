//! Packets in pieces: whatever comes, what waits stays within its limits, and what comes out is
//! what went in.
//!
//! The input is a list of pieces for the collector of `zray-machine`, five bytes each; all of it
//! together is also a datagram of a TUIC server and of a Hysteria 1 server.
#![no_main]

use std::time::{Duration, Instant};

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use zray_hysteria1::message;
use zray_machine::{Fragment, Fragments, MAX_FRAGMENT_BYTES, MAX_FRAGMENTED_PACKETS};
use zray_tuic::command::Reassembler;

fuzz_target!(|data: &[u8]| {
    let mut now = Instant::now();
    let mut fragments = Fragments::default();
    for step in data.chunks_exact(5) {
        now += Duration::from_millis(u64::from(step[0]) * 10);
        let (packet, index, count) = ((step[1] >> 6, step[1] & 63), step[2] % 8, step[3] % 8);
        let packet = (u32::from(packet.0), u16::from(packet.1));
        let whole = fragments.push(
            now,
            Fragment {
                packet,
                index,
                count,
                size: usize::from(step[4]) * 256,
                content: (packet, index),
            },
        );
        if let Some(whole) = whole {
            let expected: Vec<_> = (0..count).map(|index| (packet, index)).collect();
            assert_eq!(whole, expected);
        }
        let (packets, bytes) = fragments.held();
        assert!(packets <= MAX_FRAGMENTED_PACKETS && bytes <= MAX_FRAGMENT_BYTES);
    }

    let mut reassembler = Reassembler::default();
    if let Some((_, packet)) = reassembler.push(now, Bytes::copy_from_slice(data)) {
        assert!(packet.payload.len() < data.len());
    }
    let mut reassembler = message::Reassembler::default();
    if let Some((_, packet)) = reassembler.push(now, Bytes::copy_from_slice(data)) {
        assert!(packet.payload.len() < data.len());
    }
    let mut rest = data;
    while message::take_answer_to_request(&mut rest).is_some() {}
    let _ = message::take_hello_answer(&mut &data[..]);
});
