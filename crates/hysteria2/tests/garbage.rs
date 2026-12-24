//! Whatever a server sends, the parsers answer without a panic and keep their bounds.
//! Repeatable: the seed is in the message of a failure.

use std::time::Instant;

use bytes::{Bytes, BytesMut};
use zray_hysteria2::http3::ResponseReader;
use zray_hysteria2::qpack::{self, NeverIndex};
use zray_hysteria2::salamander::Salamander;
use zray_hysteria2::udp::{self, Reassembler};
use zray_hysteria2::{frame, http3, varint};
use zray_machine::{Random, SeededRandom};

const ROUNDS: u64 = 50_000;

fn number(random: &mut SeededRandom, below: usize) -> usize {
    let mut bytes = [0; 8];
    random.fill(&mut bytes);
    (u64::from_le_bytes(bytes) % below as u64) as usize
}

/// Something near a valid message: bytes changed, dropped, doubled, or cut off.
fn spoil(random: &mut SeededRandom, valid: &[u8]) -> Vec<u8> {
    let mut out = valid.to_vec();
    for _ in 0..=number(random, 4) {
        if out.is_empty() {
            break;
        }
        let at = number(random, out.len());
        match number(random, 5) {
            0 => out[at] = number(random, 256) as u8,
            1 => out[at] ^= 1 << number(random, 8),
            2 => {
                out.remove(at);
            }
            3 => out.insert(at, [0, 0x3f, 0x7f, 0x80, 0xff][number(random, 5)]),
            _ => out.truncate(at),
        }
    }
    out
}

/// Runs `check` on spoiled copies of the valid messages and on plain noise.
fn with_garbage(valid: &[Vec<u8>], mut check: impl FnMut(&mut SeededRandom, &[u8])) {
    for seed in 0..ROUNDS {
        let mut random = SeededRandom(seed);
        let input = if seed % 4 == 0 {
            let mut noise = vec![0; number(&mut random, 200)];
            random.fill(&mut noise);
            noise
        } else {
            let chosen = number(&mut random, valid.len());
            spoil(&mut random, &valid[chosen])
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            check(&mut random, &input);
        }));
        assert!(result.is_ok(), "seed {seed}: {input:02x?}");
    }
}

fn response() -> Vec<u8> {
    let plain = NeverIndex(false);
    let mut stream = http3::request(&[(":status", b"103", plain)]);
    varint::put(&mut stream, 0x21);
    varint::put(&mut stream, 5);
    stream.extend_from_slice(b"12345");
    stream.extend(http3::request(&[
        (":status", b"233", plain),
        ("hysteria-udp", b"true", plain),
        ("hysteria-cc-rx", b"auto", plain),
        ("hysteria-padding", &[b'x'; 40], plain),
    ]));
    stream
}

#[test]
fn http3_responses() {
    with_garbage(&[response()], |random, input| {
        let _ = qpack::decode(input);
        let mut reader = ResponseReader::default();
        for part in input.chunks(1 + number(random, 20)) {
            reader.push(Bytes::copy_from_slice(part));
            loop {
                match reader.next_part() {
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
        }
    });
}

#[test]
fn tcp_responses() {
    let valid = [
        b"\x00\x02ok\x05aaaaadata".to_vec(),
        b"\x01\x04fail\x00".to_vec(),
    ];
    with_garbage(&valid, |_, input| {
        let mut rest = input;
        match frame::take_tcp_response(&mut rest) {
            Ok(Some(_)) => assert!(input.ends_with(rest) && rest.len() < input.len()),
            Ok(None) | Err(_) => assert_eq!(rest, input),
        }
    });
}

#[test]
fn udp_messages() {
    let mut valid = Vec::new();
    for size in [0, 10, 400] {
        for datagram in udp::split(1, 7, "192.0.2.1:53", &vec![9; size], 100).unwrap() {
            valid.push(datagram.to_vec());
        }
    }
    let now = Instant::now();
    let mut reassembler = Reassembler::default();
    with_garbage(&valid, |_, input| {
        if let Some(received) = reassembler.push(now, Bytes::copy_from_slice(input)) {
            assert!(received.payload.len() <= 255 * 200);
        }
    });
}

#[test]
fn masked_datagrams() {
    let mask = Salamander::new(b"our own test password");
    with_garbage(&[vec![0; 60]], |_, input| {
        let kept = mask.unwrap(&mut BytesMut::from(input));
        assert_eq!(kept, input.len() > 8);
    });
}
