// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! Byte-for-byte comparison of our ClientHello with fixtures: captures of Chrome and Safari
//! (tests/fixtures/{chrome153,safari27}) and synthetic hellos written by
//! tests/fixtures/generate.py (android-webview, telegram-android). Same record, handshake and extension lengths, same
//! cipher suites, same extension set (Chrome) or order (Safari), same extension bytes; only
//! what differs between two connections of the browser itself may differ (random, session ID,
//! key shares, GREASE values, Chrome's permutation, ECH GREASE payload).

use std::collections::BTreeMap;

use zray_browser_tls::hello::{HelloOptions, build};
use zray_browser_tls::profile::Profile;

fn fixture(path: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{path}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

fn normalize(value: u16) -> u16 {
    if is_grease(value) { 0x0a0a } else { value }
}

/// GREASE pairs inside extension data written as 0a0a.
fn normalize_data(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    let mut at = 0;
    while at + 1 < out.len() {
        if is_grease(u16::from_be_bytes([out[at], out[at + 1]])) {
            out[at] = 0x0a;
            out[at + 1] = 0x0a;
            at += 2;
        } else {
            at += 1;
        }
    }
    out
}

#[derive(Debug)]
struct Parsed {
    record_len: usize,
    handshake_len: usize,
    session_id_len: usize,
    suites: Vec<u16>,
    compression: Vec<u8>,
    extensions: Vec<(u16, Vec<u8>)>,
}

fn parse(record: &[u8]) -> Parsed {
    assert_eq!(&record[..3], &[0x16, 0x03, 0x01], "record header");
    let record_len = usize::from(u16::from_be_bytes([record[3], record[4]]));
    assert_eq!(record_len, record.len() - 5);
    let hs = &record[5..];
    assert_eq!(hs[0], 1);
    let handshake_len = (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
    let body = &hs[4..];
    assert_eq!(&body[..2], &[0x03, 0x03]);
    let mut at = 34;
    let session_id_len = usize::from(body[at]);
    at += 1 + session_id_len;
    let suites_len = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    at += 2;
    let suites = (0..suites_len / 2)
        .map(|index| u16::from_be_bytes([body[at + 2 * index], body[at + 2 * index + 1]]))
        .collect();
    at += suites_len;
    let compression_len = usize::from(body[at]);
    let compression = body[at + 1..at + 1 + compression_len].to_vec();
    at += 1 + compression_len;
    let extensions_len = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    at += 2;
    assert_eq!(at + extensions_len, body.len());
    let mut extensions = Vec::new();
    while at < body.len() {
        let kind = u16::from_be_bytes([body[at], body[at + 1]]);
        let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
        extensions.push((kind, body[at + 4..at + 4 + len].to_vec()));
        at += 4 + len;
    }
    Parsed {
        record_len,
        handshake_len,
        session_id_len,
        suites,
        compression,
        extensions,
    }
}

fn sni(parsed: &Parsed) -> String {
    let data = &parsed
        .extensions
        .iter()
        .find(|(kind, _)| *kind == 0)
        .unwrap()
        .1;
    String::from_utf8(data[5..].to_vec()).unwrap()
}

fn shares(data: &[u8]) -> Vec<(u16, usize)> {
    let mut at = 2;
    let mut out = Vec::new();
    while at < data.len() {
        let group = u16::from_be_bytes([data[at], data[at + 1]]);
        let len = usize::from(u16::from_be_bytes([data[at + 2], data[at + 3]]));
        out.push((normalize(group), len));
        at += 4 + len;
    }
    out
}

/// What must be equal between two hellos of the same browser to the same name.
fn invariant(
    parsed: &Parsed,
    ordered: bool,
) -> (Vec<u16>, Vec<u8>, BTreeMap<u16, String>, Vec<u16>) {
    let suites = parsed
        .suites
        .iter()
        .map(|suite| normalize(*suite))
        .collect();
    let mut data = BTreeMap::new();
    let mut order = Vec::new();
    for (index, (kind, value)) in parsed.extensions.iter().enumerate() {
        let kind = normalize(*kind);
        let text = match kind {
            0x0033 => format!("{:?}", shares(value)),
            // ECH GREASE: type, KDF, AEAD fixed; config id random; 32-byte enc; payload
            // 144/176/208/240.
            0xfe0d => {
                assert_eq!(&value[..5], &[0, 0, 1, 0, 1]);
                assert_eq!(&value[6..8], &[0, 32]);
                let payload = usize::from(u16::from_be_bytes([value[40], value[41]]));
                assert!(
                    matches!(payload, 144 | 176 | 208 | 240),
                    "ECH payload {payload}"
                );
                assert_eq!(value.len(), 42 + payload);
                "ech-grease".to_owned()
            }
            0x0a0a => {
                // First GREASE empty, last one zero byte.
                let expected: &[u8] = if index == 0 { &[] } else { &[0] };
                assert_eq!(value.as_slice(), expected);
                format!("grease-{index}-{}", hex::encode(value))
            }
            _ => hex::encode(normalize_data(value)),
        };
        if kind != 0x0a0a {
            data.insert(kind, text);
        }
        order.push(kind);
    }
    if !ordered {
        // Chrome: GREASE first and last, the rest permuted.
        assert_eq!(order.first(), Some(&0x0a0a));
        assert_eq!(order.last(), Some(&0x0a0a));
        order.sort_unstable();
    }
    (suites, parsed.compression.clone(), data, order)
}

fn ech_len(parsed: &Parsed) -> usize {
    parsed
        .extensions
        .iter()
        .find(|(kind, _)| *kind == 0xfe0d)
        .map_or(0, |(_, value)| value.len())
}

fn check_profile(profile: Profile, fixtures: &[&str], ordered: bool) {
    for name in fixtures {
        let capture = parse(&fixture(name));
        let server_name = sni(&capture);
        for _ in 0..20 {
            let (_, _, encoded) = build(profile, HelloOptions::new(Some(&server_name))).unwrap();
            let ours = parse(&encoded.record());
            assert_eq!(ours.session_id_len, 32);
            assert_eq!(
                invariant(&ours, ordered),
                invariant(&capture, ordered),
                "{name}: suites, compression, extension bytes and order"
            );
            // Lengths match exactly once the ECH GREASE payload length is accounted for
            // (the browser draws it per connection, as we do).
            let ech_difference = ech_len(&ours) as isize - ech_len(&capture) as isize;
            assert_eq!(
                ours.record_len as isize - ech_difference,
                capture.record_len as isize,
                "{name}"
            );
            assert_eq!(
                ours.handshake_len as isize - ech_difference,
                capture.handshake_len as isize,
                "{name}"
            );
        }
    }
}

#[test]
fn chrome_hello_matches_chrome_153_captures() {
    check_profile(
        Profile::Chrome,
        &[
            "chrome153/hello-1.bin",
            "chrome153/hello-2.bin",
            "chrome153/hello-3.bin",
            "chrome153/hello-15.bin",
            "chrome153/hello-16.bin",
        ],
        false,
    );
}

/// Android WebView against synthetic hellos: the same suites, extension set and bytes, permuted
/// per connection, ECH GREASE of the same sizes.
#[test]
fn android_webview_hello_matches_the_fixtures() {
    check_profile(
        Profile::AndroidWebView,
        &[
            "android-webview/hello-1.bin",
            "android-webview/hello-2.bin",
            "android-webview/hello-3.bin",
            "android-webview/hello-4.bin",
            "android-webview/hello-5.bin",
        ],
        false,
    );
    assert!(Profile::AndroidWebView.has_post_quantum());
    assert_eq!(
        Profile::platform() == Profile::AndroidWebView,
        !cfg!(target_vendor = "apple")
    );
}

/// Telegram for Android, FakeTLS: byte for byte, fixed order, 512 bytes.
#[test]
fn telegram_android_hello_matches_the_fixture() {
    check_profile(
        Profile::TelegramAndroid,
        &["telegram-android/hello-1.bin"],
        true,
    );
    same_bytes_as_capture(Profile::TelegramAndroid, "telegram-android/hello-1.bin");
    let (_, _, encoded) = build(
        Profile::TelegramAndroid,
        HelloOptions::new(Some("edge.example.com")),
    )
    .unwrap();
    assert_eq!(
        encoded.record().len(),
        517,
        "512-byte handshake, one segment"
    );
}

/// JA4 of a parsed hello (FoxIO JA4: TLS 1.3, SNI, counts without GREASE, ALPN first/last
/// char; sorted suites; sorted extensions without SNI/ALPN plus signature algorithms).
fn ja4(parsed: &Parsed) -> String {
    let suites: Vec<u16> = parsed
        .suites
        .iter()
        .copied()
        .filter(|s| !is_grease(*s))
        .collect();
    let extensions: Vec<u16> = parsed
        .extensions
        .iter()
        .map(|(kind, _)| *kind)
        .filter(|kind| !is_grease(*kind))
        .collect();
    let has_sni = extensions.contains(&0);
    let alpn = parsed
        .extensions
        .iter()
        .find(|(kind, _)| *kind == 0x0010)
        .map(|(_, data)| String::from_utf8_lossy(&data[3..3 + usize::from(data[2])]).into_owned())
        .unwrap_or_else(|| "00".into());
    let a = format!(
        "t13{}{:02}{:02}{}{}",
        if has_sni { 'd' } else { 'i' },
        suites.len(),
        extensions.len(),
        alpn.chars().next().unwrap(),
        alpn.chars().last().unwrap()
    );
    let mut sorted_suites = suites.clone();
    sorted_suites.sort_unstable();
    let suites_text: Vec<String> = sorted_suites.iter().map(|s| format!("{s:04x}")).collect();
    let b = &hex::encode(rock::sha2::sha256(suites_text.join(",").as_bytes()))[..12];
    let mut sorted_extensions: Vec<u16> = extensions
        .iter()
        .copied()
        .filter(|kind| *kind != 0 && *kind != 0x0010)
        .collect();
    sorted_extensions.sort_unstable();
    let extensions_text: Vec<String> = sorted_extensions
        .iter()
        .map(|e| format!("{e:04x}"))
        .collect();
    let sigalgs = parsed
        .extensions
        .iter()
        .find(|(kind, _)| *kind == 0x000d)
        .map(|(_, data)| {
            data[2..]
                .chunks(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .filter(|s| !is_grease(*s))
                .map(|s| format!("{s:04x}"))
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();
    let c_input = format!("{}_{}", extensions_text.join(","), sigalgs);
    let c = &hex::encode(rock::sha2::sha256(c_input.as_bytes()))[..12];
    format!("{a}_{b}_{c}")
}

/// 1000 hellos: the JA4 of every one is the WebView's (and our JA4 code gives the fixtures'
/// JA4), while the extension order (what JA3 hashes) and the GREASE values change per hello as
/// in Chrome; GREASE stays first and last; the session ID is 32 fresh bytes.
#[test]
fn a_thousand_android_hellos_have_webviews_ja4_and_chromes_variation() {
    for name in ["android-webview/hello-1.bin", "android-webview/hello-4.bin"] {
        assert_eq!(
            ja4(&parse(&fixture(name))),
            "t13d1516h2_8daaf6152771_806a8c22fdea"
        );
    }
    assert_eq!(
        ja4(&parse(&fixture("telegram-android/hello-1.bin"))),
        "t13d1516h2_8daaf6152771_e5627efa2ab1"
    );
    let mut orders = std::collections::HashSet::new();
    let mut greases = std::collections::HashSet::new();
    let mut session_ids = std::collections::HashSet::new();
    let mut lengths = std::collections::BTreeMap::new();
    for _ in 0..1000 {
        let (_, _, encoded) = build(
            Profile::AndroidWebView,
            HelloOptions::new(Some("relay.example.com")),
        )
        .unwrap();
        let record = encoded.record();
        let parsed = parse(&record);
        assert_eq!(ja4(&parsed), "t13d1516h2_8daaf6152771_806a8c22fdea");
        let kinds: Vec<u16> = parsed
            .extensions
            .iter()
            .map(|(kind, _)| normalize(*kind))
            .collect();
        assert_eq!(kinds.first(), Some(&0x0a0a));
        assert_eq!(kinds.last(), Some(&0x0a0a));
        orders.insert(kinds);
        greases.insert(parsed.suites[0]);
        session_ids.insert(record[44..76].to_vec());
        *lengths.entry(record.len() - 5).or_insert(0) += 1;
    }
    // 16 permuted extensions: practically every order is new (JA3 changes per hello).
    assert!(orders.len() > 990, "orders {}", orders.len());
    // All 16 GREASE values appear as the cipher GREASE.
    assert_eq!(greases.len(), 16);
    assert_eq!(session_ids.len(), 1000);
    // The four handshake lengths (ECH GREASE payload 144..240), each about a quarter.
    assert_eq!(
        lengths.keys().copied().collect::<Vec<_>>(),
        [1730, 1762, 1794, 1826]
    );
    assert!(
        lengths.values().all(|count| (180..=320).contains(count)),
        "{lengths:?}"
    );
}

/// A resuming WebView hello: the fixture's extensions plus ECH GREASE, pre_shared_key last.
#[test]
fn resuming_android_hello_keeps_ech_and_ends_with_the_psk() {
    use zray_browser_tls::hello::{HelloState, PskOffer};
    for name in [
        "android-webview/resumed-1.bin",
        "android-webview/resumed-2.bin",
    ] {
        let capture = parse(&fixture(name));
        let (psk_kind, psk_data) = capture.extensions.last().unwrap().clone();
        assert_eq!(psk_kind, 0x0029);
        let identity_len = usize::from(u16::from_be_bytes([psk_data[2], psk_data[3]]));
        let state = HelloState::new(
            Profile::AndroidWebView,
            HelloOptions::new(Some(&sni(&capture))),
        )
        .unwrap();
        let shares = state.generate_shares().unwrap();
        let refs: Vec<_> = shares.iter().collect();
        let offer = PskOffer {
            identity: vec![7; identity_len],
            obfuscated_ticket_age: 1,
            binder_len: 32,
        };
        let encoded = state.encode(&refs, true, None, Some(&offer)).unwrap();
        let ours = parse(&encoded.record());
        assert_eq!(ours.extensions.last().unwrap().0, 0x0029);
        let set = |parsed: &Parsed| {
            let mut kinds: Vec<u16> = parsed
                .extensions
                .iter()
                .map(|(kind, _)| normalize(*kind))
                .collect();
            kinds.sort_unstable();
            kinds
        };
        let mut expected = set(&capture);
        expected.push(0xfe0d);
        expected.sort_unstable();
        assert_eq!(set(&ours), expected, "{name}");
        let (_, ech) = ours
            .extensions
            .iter()
            .find(|(kind, _)| *kind == 0xfe0d)
            .unwrap();
        assert_eq!(
            ours.record_len,
            capture.record_len + 4 + ech.len(),
            "{name}"
        );
    }
}

#[test]
fn safari_hello_matches_safari_27_captures() {
    check_profile(
        Profile::Safari,
        &["safari27/hello-1.bin", "safari27/hello-2.bin"],
        true,
    );
}

/// Byte equality where the browser is deterministic: with the per-connection fields of a
/// capture copied in (random, session ID, GREASE, order, ECH GREASE, key shares), our Safari
/// hello is the capture itself.
#[test]
fn safari_hello_is_the_capture_with_its_random_fields() {
    same_bytes_as_capture(Profile::Safari, "safari27/hello-1.bin");
}

fn same_bytes_as_capture(profile: Profile, name: &str) {
    let capture = fixture(name);
    let parsed = parse(&capture);
    let (_, _, encoded) = build(profile, HelloOptions::new(Some(&sni(&parsed)))).unwrap();
    let mut ours = encoded.record();
    assert_eq!(ours.len(), capture.len());
    // Copy random (11..43), session ID (44..76), then every GREASE value and key share bytes.
    ours[11..76].copy_from_slice(&capture[11..76]);
    let ours_parsed = parse(&ours);
    let mut rebuilt = ours[..ours.len()
        - parsed
            .extensions
            .iter()
            .map(|(_, value)| 4 + value.len())
            .sum::<usize>()]
        .to_vec();
    for ((kind, value), (their_kind, their_value)) in
        ours_parsed.extensions.iter().zip(&parsed.extensions)
    {
        assert_eq!(normalize(*kind), normalize(*their_kind));
        let value = if *kind == 0x0033
            || is_grease(*kind)
            || normalize_data(value) == normalize_data(their_value)
        {
            their_value
        } else {
            value
        };
        rebuilt.extend_from_slice(&their_kind.to_be_bytes());
        rebuilt.extend_from_slice(&(value.len() as u16).to_be_bytes());
        rebuilt.extend_from_slice(value);
    }
    // Cipher GREASE.
    let suites_at = 5 + 4 + 2 + 32 + 1 + 32 + 2;
    rebuilt[suites_at..suites_at + 2].copy_from_slice(&capture[suites_at..suites_at + 2]);
    assert_eq!(hex::encode(&rebuilt), hex::encode(&capture));
}

#[test]
fn hellos_differ_per_connection_and_shares_are_real_keys() {
    let (_, shares_one, one) =
        build(Profile::Chrome, HelloOptions::new(Some("a.example"))).unwrap();
    let (_, _, two) = build(Profile::Chrome, HelloOptions::new(Some("a.example"))).unwrap();
    assert_ne!(one.message[6..38], two.message[6..38], "random");
    assert_ne!(one.message[39..71], two.message[39..71], "session id");
    // X25519MLKEM768: a valid ML-KEM-768 encapsulation key, then an X25519 key distinct from
    // the standalone share.
    let hybrid = shares_one
        .iter()
        .find(|share| share.group == 0x11ec)
        .unwrap();
    let x25519 = shares_one
        .iter()
        .find(|share| share.group == 0x001d)
        .unwrap();
    assert_eq!(hybrid.public.len(), 1216);
    assert!(rock::mlkem::EncapsulationKey::from_bytes(&hybrid.public[..1184]).is_ok());
    assert_ne!(&hybrid.public[1184..], &x25519.public[..]);
}

#[test]
fn ip_address_has_no_sni_and_custom_alpn_drops_alps() {
    let mut options = HelloOptions::new(None);
    options.alpn = Some(vec!["http/1.1".to_owned()]);
    let (_, _, encoded) = build(Profile::Chrome, options).unwrap();
    let parsed = parse(&encoded.record());
    assert!(
        parsed
            .extensions
            .iter()
            .all(|(kind, _)| *kind != 0x0000 && *kind != 0x44cd)
    );
    let alpn = &parsed
        .extensions
        .iter()
        .find(|(kind, _)| *kind == 0x0010)
        .unwrap()
        .1;
    assert_eq!(hex::encode(alpn), "000908687474702f312e31");
}

#[test]
fn compact_safari_hello_is_one_padded_segment() {
    let mut options = HelloOptions::new(Some("a.example"));
    options.post_quantum = false;
    let (_, _, encoded) = build(Profile::Safari, options).unwrap();
    // Without the 1216-byte share the hello is padded to 512 bytes of handshake (517 record).
    assert_eq!(encoded.record().len(), 517);
}
