//! Chrome's own requests, as recorded, come out of our encoder byte for byte.

use zray_http3::qpack::{Decoder, Encoder, NeverIndex};

fn bytes(hex: &str) -> Vec<u8> {
    let digits = hex.as_bytes().chunks(2);
    let text = digits.map(|pair| std::str::from_utf8(pair).unwrap());
    text.map(|pair| u8::from_str_radix(pair, 16).unwrap())
        .collect()
}

#[test]
fn the_table_is_filled_as_chrome_fills_it() {
    let mut encoder = Encoder::default();
    let mut decoder = Decoder::new(4_096, 1 << 20);
    let mut instructions = Vec::new();
    let mut requests = 0;
    for line in include_str!("chrome.txt").lines() {
        let words: Vec<_> = line.split(' ').collect();
        match words[..] {
            ["connection", waiting] => {
                encoder = Encoder::default();
                encoder.allow(4_096, waiting.parse().unwrap());
                decoder = Decoder::new(4_096, 1 << 20);
            }
            ["e", hex] => instructions.extend(bytes(hex)),
            ["a", hex] => encoder.push(&bytes(hex)).unwrap(),
            ["r", stream, hex] => {
                let stream = stream.parse().unwrap();
                decoder.push(&instructions).unwrap();
                let fields = decoder.section(stream, &bytes(hex)).unwrap().unwrap();
                let lines: Vec<_> = fields
                    .iter()
                    .map(|(name, value)| (&**name, &**value, NeverIndex(false)))
                    .collect();
                let section = encoder.section(stream, &lines);
                assert_eq!(encoder.take_instructions(), instructions, "before {line}");
                assert_eq!(section, bytes(hex), "{line}");
                instructions.clear();
                requests += 1;
            }
            _ => assert!(line.starts_with('#'), "{line}"),
        }
    }
    assert_eq!(requests, 66);
}
