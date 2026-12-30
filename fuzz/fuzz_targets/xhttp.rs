//! What strangers ask an XHTTP server for, and pieces of an upload in any order.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zray_machine::Pipe;
use zray_server::http1::Reader;
use zray_server::xhttp::{Ask, Mode, Offer, Pieces, read};

const PIECES: usize = 8;

/// What the client says: every byte tells its place.
fn upload(piece: usize) -> Vec<u8> {
    let start: usize = (0..piece).map(length).sum();
    (start..start + length(piece)).map(|at| at as u8).collect()
}

const fn length(piece: usize) -> usize {
    // One of them is empty.
    piece * 7 % 24
}

/// Every byte of `data` lets one of the pieces do something.
fn check_pieces(data: &[u8]) {
    let may_hold = usize::from(data.first().copied().unwrap_or(0)) * 40;
    let (mut pieces, mut to) = (Pieces::new(may_hold), Pipe::new(10));
    let all: Vec<Vec<u8>> = (0..PIECES).map(upload).collect();
    let whole = all.concat();
    let (mut read, mut is_offered) = ([0; PIECES], [false; PIECES]);
    let mut is_finished = [false; PIECES];
    let mut came = Vec::new();
    // In the end everybody gets a turn often enough.
    let rest = (0..3000).map(|at| (at % (PIECES * 32)) as u8);
    for byte in data.iter().copied().chain(rest) {
        let number = usize::from(byte) % PIECES;
        match byte as usize / PIECES % 4 {
            0 => {
                let offer = pieces.offer(number as u64).unwrap();
                let expected = if is_offered[number] {
                    Offer::Again
                } else {
                    Offer::Take
                };
                assert_eq!(offer, expected);
                is_offered[number] = true;
            }
            1 => {
                let left = &all[number][read[number]..];
                let count = pieces.room(number as u64, &to).min(left.len()).min(5);
                if count > 0 {
                    pieces.push(number as u64, left[..count].into(), &mut to);
                    read[number] += count;
                }
            }
            2 if is_offered[number] && read[number] == all[number].len() => {
                let _ = pieces.finish(number as u64, &mut to);
                is_finished[number] = true;
            }
            2 => {}
            _ => {
                if let Some(data) = to.pop() {
                    came.extend_from_slice(&data);
                }
                let _ = pieces.advance(&mut to);
            }
        }
        assert!(pieces.held() <= may_hold);
        let first = is_offered.iter().take_while(|is_offered| **is_offered);
        let is_row = first.count() == is_offered.iter().filter(|is_offered| **is_offered).count();
        assert_eq!(pieces.has_gap(), !is_row || is_offered != is_finished);
        // Nothing is skipped, doubled or in another place.
        assert_eq!(came, whole[..came.len()]);
    }
    assert!(is_finished.iter().all(|is_finished| *is_finished));
    assert!(pieces.is_complete() && pieces.held() == 0);
    assert_eq!(came.len() + to.len(), whole.len());
}

fuzz_target!(|data: &[u8]| {
    check_pieces(data);

    // The data as a path, where a head may have it.
    let path: String = data.iter().map(|byte| char::from(33 + byte % 94)).collect();
    let padding = "X".repeat(100);
    for method in ["GET", "POST"] {
        let head = format!(
            "{method} /x/{path} HTTP/1.1\r\nHost: a\r\nReferer: ?x_padding={padding}\r\n\r\n"
        );
        let mut from = Pipe::default();
        from.push_slice(head.as_bytes());
        let Ok(Some(head)) = Reader::default().head(&mut from) else {
            continue;
        };
        match read(&head, "/x/", Mode::Auto) {
            Ok(Ask::Down { session } | Ask::Up { session } | Ask::Piece { session, .. }) => {
                assert!(!session.is_empty() && !session.contains(['/', '?', '%']));
                assert!(path.starts_with(session));
            }
            Ok(Ask::Both) => assert!(path.is_empty() || path.starts_with('?')),
            Err(_) => {}
        }
    }
});
