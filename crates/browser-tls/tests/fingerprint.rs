//! Byte-for-byte comparison of our ClientHello with fixtures: captures of Chrome, Edge, Firefox and
//! Safari (tests/fixtures/{chrome159,chrome159-windows,edge159,firefox162,safari27,safari273,
//! chromium-webview160}) and
//! synthetic hellos written by tests/fixtures/generate.py (android-webview, telegram-android). Same
//! record, handshake and extension lengths, same cipher suites, same extension set (Chrome, Edge)
//! or order (Firefox, Safari), same extension bytes; only what differs between two connections of
//! the browser itself may differ (random, session ID, key shares, GREASE values, Chrome's
//! permutation, ECH GREASE).

use std::collections::BTreeMap;

use zray_browser_tls::hello::{HelloOptions, HelloState, PskOffer, build};
use zray_browser_tls::keyshare::Share;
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
    assert_eq!(record[0], 0x16, "record header");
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
            // ECH GREASE: type and KDF fixed; the AEAD (Firefox draws one of two) and the config
            // ID are compared in the byte-for-byte test; 32-byte enc; payload
            // 144/176/208/240.
            0xfe0d => {
                assert_eq!(&value[..4], &[0, 0, 1, 0]);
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
fn chrome_hello_matches_chrome_159_captures() {
    check_profile(
        Profile::Chrome,
        &[
            "chrome159/hello-1.bin",
            "chrome159/hello-2.bin",
            "chrome159/hello-3.bin",
            "chrome159/hello-4.bin",
            "chrome159/hello-5.bin",
            "chrome159/hello-6.bin",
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

/// Chromium's own build of WebView 160 sends the profile's hello but for ECH GREASE, which Google's
/// builds 149 and 153 were seen to send.
#[test]
fn android_webview_hello_matches_chromiums_webview_160_without_ech() {
    for number in 1..=4 {
        let name = format!("chromium-webview160/hello-{number}.bin");
        let capture = parse(&fixture(&name));
        assert_eq!(ech_len(&capture), 0, "{name}");
        let server_name = sni(&capture);
        let options = HelloOptions::new(Some(&server_name));
        let (_, _, encoded) = build(Profile::AndroidWebView, options).unwrap();
        let mut ours = parse(&encoded.record());
        // The extension and its header.
        let ech = 4 + ech_len(&ours);
        ours.extensions.retain(|(kind, _)| *kind != 0xfe0d);
        assert_eq!(
            invariant(&ours, false),
            invariant(&capture, false),
            "{name}"
        );
        assert_eq!(ours.record_len - ech, capture.record_len, "{name}");
    }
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

/// Edge on Windows, and Chrome on Windows with the template captured on macOS.
#[test]
fn chromium_on_windows_matches_the_captures() {
    check_profile(
        Profile::Edge,
        &[
            "edge159/hello-1.bin",
            "edge159/hello-2.bin",
            "edge159/hello-3.bin",
        ],
        false,
    );
    check_profile(
        Profile::Chrome,
        &[
            "chrome159-windows/hello-1.bin",
            "chrome159-windows/hello-2.bin",
        ],
        false,
    );
}

#[test]
fn firefox_hello_matches_the_firefox_captures() {
    check_profile(
        Profile::Firefox,
        &[
            "firefox162/hello-1.bin",
            "firefox162/hello-2.bin",
            "firefox162/hello-3.bin",
            "firefox162/hello-4.bin",
        ],
        true,
    );
}

#[test]
fn a_random_browser_is_any_captured_one() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..200 {
        seen.insert(Profile::random(&mut zray_browser_tls::rng::Os).unwrap());
    }
    assert_eq!(seen, Profile::CAPTURED.into());
    for profile in Profile::CAPTURED {
        assert!(profile.template().captured_from.is_some());
    }
}

/// Firefox puts one X25519 key into both shares; Chrome, Edge and Safari never do.
#[test]
fn only_firefox_repeats_its_x25519_key_in_the_hybrid_share() {
    let repeats = |parsed: &Parsed| {
        let data = extension(parsed, 0x0033).unwrap();
        let (mut at, mut hybrid, mut single) = (2, None, None);
        while at < data.len() {
            let group = u16::from_be_bytes([data[at], data[at + 1]]);
            let len = usize::from(u16::from_be_bytes([data[at + 2], data[at + 3]]));
            let share = &data[at + 4..at + 4 + len];
            match group {
                0x11ec => hybrid = Some(&share[len - 32..]),
                0x001d => single = Some(share),
                _ => {}
            }
            at += 4 + len;
        }
        hybrid.unwrap() == single.unwrap()
    };
    for (profile, name) in [
        (Profile::Firefox, "firefox162/hello-1.bin"),
        (Profile::Chrome, "chrome159/hello-1.bin"),
        (Profile::Edge, "edge159/hello-1.bin"),
        (Profile::Safari, "safari273/hello-1.bin"),
    ] {
        let expected = profile == Profile::Firefox;
        assert_eq!(repeats(&parse(&fixture(name))), expected, "{name}");
        let (_, _, ours) = build(profile, HelloOptions::new(Some("a.example"))).unwrap();
        assert_eq!(repeats(&parse(&ours.record())), expected, "{profile:?}");
    }
}

#[test]
fn safari_hello_matches_the_safari_captures() {
    check_profile(
        Profile::Safari,
        &[
            "safari27/hello-1.bin",
            "safari27/hello-2.bin",
            "safari273/hello-1.bin",
            "safari273/hello-2.bin",
        ],
        true,
    );
}

/// Byte equality: our hello with the capture's per-connection draws (random, session ID, GREASE
/// values, extension order, key share bytes, ECH GREASE config ID, key and payload, ticket and
/// binder) copied into it is the capture itself, every other byte ours.
#[test]
fn hellos_are_the_captures_byte_for_byte() {
    for (profile, name) in [
        (Profile::Chrome, "chrome159/hello-1.bin"),
        (Profile::Chrome, "chrome159/hello-2.bin"),
        (Profile::Chrome, "chrome159/hello-3.bin"),
        (Profile::Chrome, "chrome159/hello-4.bin"),
        (Profile::Chrome, "chrome159/hello-5.bin"),
        (Profile::Chrome, "chrome159/hello-6.bin"),
        (Profile::Chrome, "chrome159/resumed-1.bin"),
        (Profile::Chrome, "chrome159/resumed-2.bin"),
        (Profile::Chrome, "chrome159/retry-1.bin"),
        (Profile::Chrome, "chrome159/retry-2.bin"),
        (Profile::Chrome, "chrome159/retry-resumed-1.bin"),
        (Profile::Chrome, "chrome159/retry-resumed-2.bin"),
        (Profile::Chrome, "chrome159/retry-cookie-1.bin"),
        (Profile::Chrome, "chrome159/retry-cookie-2.bin"),
        (Profile::Chrome, "chrome159-windows/hello-1.bin"),
        (Profile::Chrome, "chrome159-windows/hello-2.bin"),
        (Profile::Chrome, "chrome159-windows/resumed-1.bin"),
        (Profile::Edge, "edge159/hello-1.bin"),
        (Profile::Edge, "edge159/hello-2.bin"),
        (Profile::Edge, "edge159/hello-3.bin"),
        (Profile::Edge, "edge159/resumed-1.bin"),
        (Profile::Edge, "edge159/resumed-2.bin"),
        (Profile::Edge, "edge159/retry-1.bin"),
        (Profile::Edge, "edge159/retry-resumed-1.bin"),
        (Profile::Edge, "edge159/retry-cookie-1.bin"),
        (Profile::Firefox, "firefox162/hello-1.bin"),
        (Profile::Firefox, "firefox162/hello-2.bin"),
        (Profile::Firefox, "firefox162/hello-3.bin"),
        (Profile::Firefox, "firefox162/hello-4.bin"),
        // Long names: a longer ECH GREASE payload.
        (Profile::Firefox, "firefox162/hello-5.bin"),
        (Profile::Firefox, "firefox162/hello-6.bin"),
        (Profile::Firefox, "firefox162/hello-7.bin"),
        (Profile::Firefox, "firefox162/hello-8.bin"),
        (Profile::Firefox, "firefox162/resumed-1.bin"),
        (Profile::Firefox, "firefox162/resumed-2.bin"),
        (Profile::Firefox, "firefox162/resumed-3.bin"),
        // A ticket of 32 bytes instead of 192.
        (Profile::Firefox, "firefox162/resumed-4.bin"),
        (Profile::Firefox, "firefox162/retry-1.bin"),
        (Profile::Firefox, "firefox162/retry-resumed-1.bin"),
        (Profile::Firefox, "firefox162/retry-cookie-1.bin"),
        (Profile::Safari, "safari273/hello-1.bin"),
        (Profile::Safari, "safari273/hello-2.bin"),
        (Profile::Safari, "safari273/retry-1.bin"),
        (Profile::Safari, "safari273/retry-cookie-1.bin"),
    ] {
        same_bytes_as_capture(profile, name);
    }
}

/// The records of a fixture: the first hello and, for `retry-*`, the second one.
fn records(data: &[u8]) -> Vec<&[u8]> {
    let mut rest = data;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let len = 5 + usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        let (record, tail) = rest.split_at(len);
        out.push(record);
        rest = tail;
    }
    out
}

fn extension(parsed: &Parsed, wanted: u16) -> Option<&[u8]> {
    parsed
        .extensions
        .iter()
        .find(|(kind, _)| *kind == wanted)
        .map(|(_, data)| data.as_slice())
}

fn same_bytes_as_capture(profile: Profile, name: &str) {
    let data = fixture(name);
    let captures = records(&data);
    let first = parse(captures[0]);
    let host = sni(&first);
    let offer = |parsed: &Parsed| {
        extension(parsed, 0x0029).map(|psk| {
            let identity_len = usize::from(u16::from_be_bytes([psk[2], psk[3]]));
            PskOffer {
                identity: vec![7; identity_len],
                obfuscated_ticket_age: 1,
                binder_len: usize::from(psk[2 + 2 + identity_len + 4 + 2]),
            }
        })
    };
    // The browser draws one of four ECH GREASE lengths (Firefox: one of two AEADs): draw until ours
    // are the capture's.
    let ech = |parsed: &Parsed| extension(parsed, 0xfe0d).map(|data| (data.len(), data[4]));
    let mut draws = 0;
    let (state, ours) = loop {
        let state = HelloState::new(profile, HelloOptions::new(Some(&host))).unwrap();
        let shares = state.generate_shares().unwrap();
        let refs: Vec<_> = shares.iter().collect();
        let grease = state.key_share_groups().contains(&0x0a0a);
        let ours = state
            .encode(&refs, grease, None, offer(&first).as_ref())
            .unwrap();
        if ech(&parse(&ours.record())) == ech(&first) {
            break (state, ours);
        }
        draws += 1;
        assert!(draws < 200, "{name}: the ECH GREASE never matches");
    };
    assert_same_bytes(&ours.record(), captures[0], profile, name);

    let Some(second) = captures.get(1) else {
        return;
    };
    let parsed = parse(second);
    let group = self::shares(extension(&parsed, 0x0033).unwrap())[0].0;
    let share = Share::generate(group).unwrap();
    let cookie = extension(&parsed, 0x002c).map(|data| data[2..].to_vec());
    let ours = state
        .encode(&[&share], false, cookie.as_deref(), offer(&parsed).as_ref())
        .unwrap();
    assert_same_bytes(&ours.retry_record(), second, profile, name);
}

fn assert_same_bytes(ours: &[u8], capture: &[u8], profile: Profile, name: &str) {
    assert_eq!(ours.len(), capture.len(), "{name}: length");
    let (mine, theirs) = (parse(ours), parse(capture));
    let order = |parsed: &Parsed| -> Vec<u16> {
        parsed
            .extensions
            .iter()
            .map(|(kind, _)| normalize(*kind))
            .collect()
    };
    let (mut my_order, mut their_order) = (order(&mine), order(&theirs));
    if profile.template().permute_extensions {
        // Permuted, but the GREASE pair and pre_shared_key keep their places.
        let fixed = |order: &[u16]| -> Vec<(usize, u16)> {
            order
                .iter()
                .copied()
                .enumerate()
                .filter(|(_, kind)| matches!(kind, 0x0a0a | 0x0029))
                .collect()
        };
        assert_eq!(fixed(&my_order), fixed(&their_order), "{name}");
        my_order.sort_unstable();
        their_order.sort_unstable();
    }
    assert_eq!(my_order, their_order, "{name}: extensions");

    // Everything before the extensions: ours with the random, session ID and cipher GREASE.
    let mut rebuilt = ours[..ours.len()
        - mine
            .extensions
            .iter()
            .map(|(_, value)| 4 + value.len())
            .sum::<usize>()]
        .to_vec();
    rebuilt[11..43].copy_from_slice(&capture[11..43]);
    rebuilt[44..76].copy_from_slice(&capture[44..76]);
    copy_grease(&mut rebuilt[78..80], &capture[78..80]);

    let mut mine_left = mine.extensions.clone();
    for (their_kind, their_value) in &theirs.extensions {
        let at = mine_left
            .iter()
            .position(|(kind, _)| normalize(*kind) == normalize(*their_kind))
            .unwrap();
        let (kind, mut value) = mine_left.remove(at);
        assert_eq!(value.len(), their_value.len(), "{name}: {their_kind:04x}");
        match kind {
            0x0033 => {
                assert_eq!(shares(&value), shares(their_value), "{name}: key shares");
                let mut at = 2;
                while at < value.len() {
                    let len = usize::from(u16::from_be_bytes([value[at + 2], value[at + 3]]));
                    copy_grease(&mut value[at..at + 2], &their_value[at..at + 2]);
                    if len > 1 {
                        value[at + 4..at + 4 + len]
                            .copy_from_slice(&their_value[at + 4..at + 4 + len]);
                    }
                    at += 4 + len;
                }
            }
            0xfe0d => {
                value[5] = their_value[5];
                value[8..40].copy_from_slice(&their_value[8..40]);
                value[42..].copy_from_slice(&their_value[42..]);
            }
            0x0029 => {
                let identity_len = usize::from(u16::from_be_bytes([value[2], value[3]]));
                let age_end = 4 + identity_len + 4;
                value[4..age_end].copy_from_slice(&their_value[4..age_end]);
                value[age_end + 3..].copy_from_slice(&their_value[age_end + 3..]);
            }
            // GREASE comes first in these lists.
            0x000a | 0x000d => copy_grease(&mut value[2..4], &their_value[2..4]),
            0x002b => copy_grease(&mut value[1..3], &their_value[1..3]),
            _ => {}
        }
        let mut kind = kind.to_be_bytes();
        copy_grease(&mut kind, &their_kind.to_be_bytes());
        rebuilt.extend_from_slice(&kind);
        rebuilt.extend_from_slice(&(value.len() as u16).to_be_bytes());
        rebuilt.extend_from_slice(&value);
    }
    assert_eq!(hex::encode(&rebuilt), hex::encode(capture), "{name}");
}

/// Takes the capture's GREASE value where both have one; anything else stays ours.
fn copy_grease(ours: &mut [u8], theirs: &[u8]) {
    let both = [&*ours, theirs]
        .iter()
        .all(|pair| is_grease(u16::from_be_bytes([pair[0], pair[1]])));
    if both {
        ours.copy_from_slice(theirs);
    }
}

/// The cookie is one of the extensions Chrome permutes, not tied to key_share.
#[test]
fn chrome_permutes_the_cookie() {
    let mut places = std::collections::HashSet::new();
    for _ in 0..200 {
        let state = HelloState::new(Profile::Chrome, HelloOptions::new(Some("a.example"))).unwrap();
        let share = Share::generate(0x0017).unwrap();
        let encoded = state
            .encode(&[&share], false, Some(&[1; 40]), None)
            .unwrap();
        let parsed = parse(&encoded.record());
        places.insert(
            parsed
                .extensions
                .iter()
                .position(|(kind, _)| *kind == 0x002c)
                .unwrap(),
        );
    }
    assert!(places.len() > 12, "{places:?}");
    assert!(!places.contains(&0));
}

/// The short variant of every browser profile: the same hello without the X25519MLKEM768 group
/// and share, one segment on the wire, never padded (Chrome 159 sends hellos of 383-404 bytes and
/// Safari 27.3 one of 367 without padding).
#[test]
fn short_variants_differ_from_the_full_hello_only_by_ml_kem() {
    for profile in [
        Profile::Chrome,
        Profile::Edge,
        Profile::Firefox,
        Profile::AndroidWebView,
        Profile::Safari,
    ] {
        let hello = |post_quantum| {
            let mut options = HelloOptions::new(Some("static.example.com"));
            options.post_quantum = post_quantum;
            parse(&build(profile, options).unwrap().2.record())
        };
        let (full, short) = (hello(true), hello(false));
        let ordered = !profile.template().permute_extensions;
        let (mut full_view, short_view) = (invariant(&full, ordered), invariant(&short, ordered));
        let groups = full_view.2.get_mut(&0x000a).unwrap();
        *groups = groups.replacen("11ec", "", 1).replacen(
            &format!("{:04x}", full_len(&full, 0x000a) - 2),
            &format!("{:04x}", full_len(&full, 0x000a) - 4),
            1,
        );
        let mut left = shares(extension(&full, 0x0033).unwrap());
        left.retain(|(group, _)| *group != 0x11ec);
        full_view.2.insert(0x0033, format!("{left:?}"));
        assert!(profile.is_real_browser(true) && !profile.is_real_browser(false));
        assert_eq!(full_view, short_view, "{profile:?}");
        let ech = ech_len(&full) as isize - ech_len(&short) as isize;
        assert_eq!(
            full.record_len as isize - ech - short.record_len as isize,
            2 + 4 + 1216,
            "{profile:?}"
        );
        assert!(short.record_len + 5 < 1200, "{profile:?}: one segment");
    }
}

/// The longest short hello of every profile: a name of 60 characters and the longest ECH GREASE.
#[test]
fn the_longest_short_hello_is_one_segment() {
    const SEGMENT: usize = 1200;
    let name = format!("{}.example.com", "a".repeat(48));
    assert_eq!(name.len(), 60);
    let longest = [
        Profile::Chrome,
        Profile::Edge,
        Profile::Firefox,
        Profile::AndroidWebView,
        Profile::TelegramAndroid,
        Profile::Safari,
    ]
    .map(|profile| {
        // Chromium draws one of four ECH lengths: 100 hellos have the longest one among them.
        let record = (0..100).map(|_| {
            let mut options = HelloOptions::new(Some(&name));
            options.post_quantum = false;
            build(profile, options).unwrap().2.record().len()
        });
        (profile, record.max().unwrap())
    });
    println!("bytes with the record's header: {longest:?}");
    assert!(
        longest.iter().all(|(_, length)| *length <= SEGMENT),
        "{longest:?}"
    );
}

fn full_len(parsed: &Parsed, kind: u16) -> usize {
    extension(parsed, kind).unwrap().len()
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
fn the_chrome_version_is_that_of_the_capture() {
    use zray_browser_tls::profile::{CHROME, CHROME_VERSION};
    assert_eq!(CHROME.name, format!("chrome{CHROME_VERSION}"));
    let captured = CHROME.captured_from.unwrap();
    assert!(captured.starts_with(&format!("Chrome {CHROME_VERSION}.")));
}
