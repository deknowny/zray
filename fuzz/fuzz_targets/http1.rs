//! What comes over a connection from a proxy: requests of strangers, one after another.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zray_machine::Pipe;
use zray_server::http1::{Fault, Follows, Method, Reader, write_chunk, write_end, write_head};

#[derive(Debug, Default, Eq, PartialEq)]
struct Seen {
    /// The method, the target and the body.
    requests: Vec<(Option<Method>, String, Vec<u8>)>,
    fault: Option<Fault>,
}

fn go_on(reader: &mut Reader, from: &mut Pipe, seen: &mut Seen) -> Result<(), Fault> {
    loop {
        while let Some(piece) = reader.body(from, 100)? {
            assert!(!piece.is_empty() && piece.len() <= 100);
            if let Some((_, _, body)) = seen.requests.last_mut() {
                body.extend_from_slice(&piece);
            }
        }
        if !reader.is_between() {
            return Ok(());
        }
        let Some(head) = reader.head(from)? else {
            return Ok(());
        };
        assert!(head.target().starts_with('/'));
        assert_eq!(head.values("host").count(), 1);
        let request = (Some(head.method), head.target().to_owned(), Vec::new());
        seen.requests.push(request);
    }
}

/// Reads all of it, cut into pieces of that size.
fn read(data: &[u8], size: usize) -> Seen {
    let (mut from, mut reader, mut seen) = (Pipe::default(), Reader::default(), Seen::default());
    for piece in data.chunks(size) {
        from.push_slice(piece);
        if let Err(fault) = go_on(&mut reader, &mut from, &mut seen) {
            seen.fault = Some(fault);
            return seen;
        }
    }
    from.finish();
    seen.fault = go_on(&mut reader, &mut from, &mut seen).err();
    assert!(seen.fault.is_some() || from.is_empty() && reader.is_between());
    seen
}

fuzz_target!(|data: &[u8]| {
    let size = usize::from(data.first().copied().unwrap_or(0)) + 1;
    let whole = read(data, data.len().max(1));
    // However it is cut, it means the same.
    assert_eq!(read(data, size), whole);
    assert_eq!(read(data, 1), whole);

    // Nobody finds a right head by chance, so here is one, with the data as its body in both ways.
    let head = "POST /x/a HTTP/1.1\r\nHost: example.com\r\n";
    let next = "GET /next HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let length = format!("{head}Content-Length: {}\r\n\r\n", data.len());
    let mut chunked = Pipe::new(usize::MAX);
    for piece in data.chunks(size) {
        write_chunk(&mut chunked, piece.into());
    }
    write_end(&mut chunked);
    let count = chunked.len();
    let chunked = chunked.take(count).unwrap();
    let encoded = format!("{head}Transfer-Encoding: chunked\r\n\r\n");
    for request in [
        [length.as_bytes(), data, next.as_bytes()].concat(),
        [encoded.as_bytes(), &chunked, next.as_bytes()].concat(),
    ] {
        let seen = read(&request, size);
        assert_eq!(seen.fault, None);
        assert_eq!(seen.requests.len(), 2);
        assert_eq!(seen.requests[0].2, data);
        assert_eq!(seen.requests[1].1, "/next");
    }
    // The same data as chunks that somebody else has written.
    let request = [encoded.as_bytes(), data].concat();
    assert_eq!(read(&request, size), read(&request, request.len()));

    let mut answer = Pipe::default();
    write_head(&mut answer, "200 OK", &[], Follows::Nothing);
    assert!(!answer.is_empty());
});
