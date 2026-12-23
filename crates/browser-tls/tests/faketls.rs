// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! MTProxy FakeTLS on the browser hello: the signature lives only in the random, the hello
//! is otherwise the profile's; the proxy's reply verifies; records frame and unframe; the
//! first flight is cut like the browser's.

use zray_browser_tls::faketls::{
    RANDOM_LEN, RANDOM_POS, RecordWriter, client_hello, server_hello_len, sign, unwrap_records,
    verify_server_hello,
};
use zray_browser_tls::profile::Profile;

const SECRET: [u8; 16] = [7; 16];

#[test]
fn signing_changes_only_the_random() {
    for profile in [Profile::Chrome, Profile::Safari] {
        let signed = client_hello(profile, "web.example", &SECRET, 1_700_000_000, true).unwrap();
        let mut unsigned = signed.record.clone();
        unsigned[RANDOM_POS..RANDOM_POS + RANDOM_LEN].fill(0xff);
        let mut resigned = unsigned.clone();
        let random = sign(&mut resigned, &SECRET, 1_700_000_000).unwrap();
        assert_eq!(random, signed.client_random);
        assert_eq!(resigned, signed.record);
        // Outside the random the bytes are the unsigned hello's.
        assert_eq!(resigned[..RANDOM_POS], unsigned[..RANDOM_POS]);
        assert_eq!(
            resigned[RANDOM_POS + RANDOM_LEN..],
            unsigned[RANDOM_POS + RANDOM_LEN..]
        );
        // Session ID: 32 browser-random bytes.
        assert_eq!(signed.record[43], 32);
    }
}

/// The proxy's check (what mtproxy and telemt do): HMAC of the record with the random
/// zeroed, time in the last four bytes.
#[test]
fn proxy_side_check_accepts_the_hello() {
    let unix_time = 1_765_000_000u32;
    let signed = client_hello(Profile::Chrome, "web.example", &SECRET, unix_time, true).unwrap();
    let mut zeroed = signed.record.clone();
    zeroed[RANDOM_POS..RANDOM_POS + RANDOM_LEN].fill(0);
    let digest = zray_browser_tls::crypto::HashAlg::Sha256.hmac(&SECRET, &[&zeroed]);
    assert_eq!(&digest[..28], &signed.client_random[..28]);
    let time = u32::from_le_bytes(digest[28..].try_into().unwrap())
        ^ u32::from_le_bytes(signed.client_random[28..].try_into().unwrap());
    assert_eq!(time, unix_time);
}

/// A reply built as the proxy builds it verifies; any change breaks it.
#[test]
fn server_hello_round_trip() {
    let signed = client_hello(Profile::Safari, "web.example", &SECRET, 1, false).unwrap();
    let mut reply = vec![
        0x16, 0x03, 0x03, 0x00, 0x3a, 0x02, 0x00, 0x00, 0x36, 0x03, 0x03,
    ];
    reply.extend_from_slice(&[0u8; 32]);
    // Session ID length 0, suite, compression, extensions length 0 and padding: 20 bytes.
    reply.extend_from_slice(&[0u8; 20]);
    reply.extend_from_slice(&[
        0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4,
    ]);
    let digest =
        zray_browser_tls::crypto::HashAlg::Sha256.hmac(&SECRET, &[&signed.client_random, &reply]);
    reply[RANDOM_POS..RANDOM_POS + RANDOM_LEN].copy_from_slice(&digest);
    assert_eq!(server_hello_len(&reply).unwrap(), Some(reply.len()));
    assert_eq!(server_hello_len(&reply[..reply.len() - 1]).unwrap(), None);
    assert!(verify_server_hello(&signed.client_random, &reply, &SECRET));
    let mut bad = reply.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(!verify_server_hello(&signed.client_random, &bad, &SECRET));
}

#[test]
fn records_follow_the_first_flight_then_one_per_write() {
    let mut writer = RecordWriter::new(Profile::Chrome);
    let mut wire = Vec::new();
    // obfuscated2 header + first MTProto packet, written together.
    writer.wrap(&[1u8; 64 + 120], &mut wire);
    writer.wrap(&[2u8; 300], &mut wire);
    writer.wrap(&vec![3u8; 20_000], &mut wire);
    assert_eq!(&wire[..6], &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    let mut lengths = Vec::new();
    let mut at = 6;
    while at < wire.len() {
        assert_eq!(&wire[at..at + 3], &[0x17, 0x03, 0x03]);
        let len = usize::from(u16::from_be_bytes([wire[at + 3], wire[at + 4]]));
        lengths.push(len);
        at += 5 + len;
    }
    // Chrome's Finished (53) and preface (87) sizes, then the rest of the first write; later
    // writes one record each, split at 16 KiB.
    assert_eq!(lengths, [53, 87, 44, 300, 16384, 3616]);
    let mut raw = wire[6..].to_vec();
    raw.extend_from_slice(&[0x17, 0x03]);
    let mut out = Vec::new();
    unwrap_records(&mut raw, &mut out).unwrap();
    assert_eq!(out.len(), 184 + 300 + 20_000);
    assert_eq!(raw, vec![0x17, 0x03]);
}

#[test]
fn short_first_write_is_not_cut_into_tiny_records() {
    let mut writer = RecordWriter::new(Profile::Chrome);
    let mut wire = Vec::new();
    writer.wrap(&[1u8; 64], &mut wire);
    // 64 <= 53 + 16: one record, not 53 + 11.
    assert_eq!(usize::from(u16::from_be_bytes([wire[9], wire[10]])), 64);
}
