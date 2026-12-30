//! The server's side of HTTP/1.1, as much as a proxy in front needs: requests one after another on a
//! connection that stays, and answers of which the end is told from a break.
//!
//! One connection carries requests of many people. Whoever could make this side see the end of a
//! request somewhere else than the proxy does would put words into the mouth of the next one. So
//! nothing here is forgiving: a line ends with CR LF, a length is said once and in one way, and a
//! request that is not exactly right ends the connection.
//!
//! What a path means, who is let in and what is answered is not here.

use std::ops::Range;

use bytes::{BufMut, BytesMut};
use zray_machine::Pipe;

/// The longest head of a request. Proxies in front take more, but the largest part of what they
/// send here is padding of 1000 bytes.
const LONGEST_HEAD: usize = 16 * 1024;

/// The line with the size of a chunk: up to 15 digits, which is more than anybody has to send.
const LONGEST_SIZE: usize = 15 + 2;

/// What ends a chunked body, behind its last chunk.
const END: &[u8] = b"0\r\n\r\n";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Get,
    Post,
    Other,
}

/// Why a connection cannot go on.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Fault {
    #[error("the connection ended inside a request")]
    Cut,
    #[error("the head of a request is too long")]
    TooLong,
    #[error("a line does not end with CR LF or has other control characters")]
    Line,
    #[error("malformed request line")]
    RequestLine,
    #[error("another version of HTTP")]
    Version,
    #[error("malformed field")]
    Field,
    #[error("no host, or more than one")]
    Host,
    #[error("the length of the body is not clear")]
    Length,
    #[error("the client waits for a permission to go on")]
    Expectation,
    #[error("malformed chunk")]
    Chunk,
    #[error("read on after a fault, or a head inside a body")]
    Misused,
}

/// The head of a request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Head {
    pub method: Method,
    /// The client will send no other request here.
    pub is_last: bool,
    /// The lines with their ends.
    bytes: BytesMut,
    target: Range<usize>,
    /// Where the fields start.
    fields: usize,
}

impl Head {
    /// The path, with a query if there is one: ASCII that can be seen, a slash first.
    #[must_use]
    pub fn target(&self) -> &str {
        std::str::from_utf8(&self.bytes[self.target.clone()]).unwrap_or_default()
    }

    /// Values of all fields of that name, in their order. They may be anything but control characters.
    pub fn values(&self, name: &str) -> impl Iterator<Item = &[u8]> {
        fields(&self.bytes[self.fields..])
            .flatten()
            .filter(move |(field, _)| field.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, value)| value)
    }
}

/// What is left of a body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Body {
    Over,
    Length(u64),
    /// Before the size of a chunk.
    Size,
    Chunk(u64),
    /// Before the end of the line behind a chunk's data.
    Behind,
    /// Behind the last chunk. Trailers are not taken.
    Last,
    /// There was a fault, and nobody knows where the next request starts.
    Lost,
}

/// Reads the requests of one connection. After a [`Fault`] it reads nothing more.
#[derive(Debug)]
pub struct Reader {
    /// Bytes at the front that are known to hold no end of a head.
    searched: usize,
    body: Body,
}

impl Default for Reader {
    fn default() -> Self {
        Self {
            searched: 0,
            body: Body::Over,
        }
    }
}

impl Reader {
    /// The body of the last request was read to its end, and the next request may come.
    #[must_use]
    pub const fn is_between(&self) -> bool {
        matches!(self.body, Body::Over)
    }

    /// After [`Self::body`] gave nothing: only the beginning of a line between two chunks is there. It
    /// stays where it is, and the rest is needed also when there is no room for data.
    #[must_use]
    pub const fn is_in_line(&self) -> bool {
        matches!(self.body, Body::Size | Body::Behind | Body::Last)
    }

    /// Takes the head of the next request. `Ok(None)`: more bytes are needed, or none will come and
    /// the connection ended where it may. Before [`Self::is_between`] it is a fault: the body of one
    /// person would be read as the request of another.
    pub fn head(&mut self, from: &mut Pipe) -> Result<Option<Head>, Fault> {
        let read = if self.is_between() {
            self.next_head(from)
        } else {
            Err(Fault::Misused)
        };
        self.checked(read)
    }

    const fn checked<T>(&mut self, read: Result<T, Fault>) -> Result<T, Fault> {
        if read.is_err() {
            self.body = Body::Lost;
        }
        read
    }

    fn next_head(&mut self, from: &mut Pipe) -> Result<Option<Head>, Fault> {
        let there = from.len().min(LONGEST_HEAD);
        let Some(length) = self.find_end(from.peek(there).unwrap_or_default())? else {
            return if from.len() >= LONGEST_HEAD {
                Err(Fault::TooLong)
            } else if from.is_ended() && !from.is_empty() {
                Err(Fault::Cut)
            } else {
                Ok(None)
            };
        };
        self.searched = 0;
        let Some(bytes) = from.take(length) else {
            return Ok(None);
        };
        let (head, body) = read_head(bytes)?;
        self.body = body;
        Ok(Some(head))
    }

    /// Where the head ends, with the empty line.
    fn find_end(&mut self, bytes: &[u8]) -> Result<Option<usize>, Fault> {
        for (at, &byte) in bytes.iter().enumerate().skip(self.searched) {
            let before = &bytes[..at];
            let is_return = before.ends_with(b"\r");
            match byte {
                b'\n' if !is_return => return Err(Fault::Line),
                b'\n' if before.ends_with(b"\r\n\r") => return Ok(Some(at + 1)),
                b'\n' => {}
                _ if is_return => return Err(Fault::Line),
                b'\r' | b'\t' => {}
                byte if byte.is_ascii_control() => return Err(Fault::Line),
                _ => {}
            }
        }
        self.searched = bytes.len();
        Ok(None)
    }

    /// Takes the next piece of the body, not longer than `limit`. `Ok(None)`: more bytes are needed,
    /// or the body is over, see [`Self::is_between`].
    pub fn body(&mut self, from: &mut Pipe, limit: usize) -> Result<Option<BytesMut>, Fault> {
        let read = self.next_piece(from, limit);
        self.checked(read)
    }

    fn next_piece(&mut self, from: &mut Pipe, limit: usize) -> Result<Option<BytesMut>, Fault> {
        loop {
            match &mut self.body {
                Body::Over => return Ok(None),
                Body::Lost => return Err(Fault::Misused),
                Body::Length(left) | Body::Chunk(left) => {
                    let most = usize::try_from(*left).unwrap_or(usize::MAX).min(limit);
                    let Some(piece) = from.pop_up_to(most) else {
                        return if limit == 0 { Ok(None) } else { more(from) };
                    };
                    *left -= piece.len() as u64;
                    if *left == 0 {
                        self.body = match self.body {
                            Body::Chunk(_) => Body::Behind,
                            _ => Body::Over,
                        };
                    }
                    return Ok(Some(piece));
                }
                Body::Size => {
                    let there = from.len().min(LONGEST_SIZE);
                    let line = from.peek(there).unwrap_or_default();
                    let digits = line.iter().take_while(|byte| byte.is_ascii_hexdigit());
                    let digits = digits.count();
                    match &line[digits..] {
                        [] | [b'\r'] if there < LONGEST_SIZE => return more(from),
                        [b'\r', b'\n', ..] if digits > 0 => {}
                        _ => return Err(Fault::Chunk),
                    }
                    let size = std::str::from_utf8(&line[..digits]).ok();
                    let size = size.and_then(|digits| u64::from_str_radix(digits, 16).ok());
                    self.body = match size.ok_or(Fault::Chunk)? {
                        0 => Body::Last,
                        size => Body::Chunk(size),
                    };
                    from.skip(digits + 2);
                }
                Body::Behind | Body::Last => {
                    let there = from.len().min(2);
                    match from.peek(there).unwrap_or_default() {
                        b"\r\n" => {}
                        b"" | b"\r" => return more(from),
                        _ => return Err(Fault::Chunk),
                    }
                    from.skip(2);
                    self.body = match self.body {
                        Body::Behind => Body::Size,
                        _ => Body::Over,
                    };
                }
            }
        }
    }
}

const fn more<T>(from: &Pipe) -> Result<Option<T>, Fault> {
    if from.is_ended() {
        Err(Fault::Cut)
    } else {
        Ok(None)
    }
}

/// `bytes`: whole lines, the last one is empty, and no other line ends are inside.
fn read_head(bytes: BytesMut) -> Result<(Head, Body), Fault> {
    let first = line_length(&bytes);
    let mut parts = bytes[..first].split(|&byte| byte == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Fault::RequestLine);
    };
    if version != b"HTTP/1.1" {
        let is_other = version.starts_with(b"HTTP/");
        return Err(if is_other {
            Fault::Version
        } else {
            Fault::RequestLine
        });
    }
    if !is_token(method)
        || target.first() != Some(&b'/')
        || !target.iter().all(u8::is_ascii_graphic)
    {
        return Err(Fault::RequestLine);
    }
    let start = method.len() + 1;
    let target = start..start + target.len();
    let method = match method {
        b"GET" => Method::Get,
        b"POST" => Method::Post,
        _ => Method::Other,
    };

    let (mut hosts, mut length, mut is_chunked, mut is_last) = (0, None, false, false);
    for field in fields(&bytes[first + 2..]) {
        let (name, value) = field?;
        if name.eq_ignore_ascii_case(b"host") {
            hosts += 1;
        } else if name.eq_ignore_ascii_case(b"content-length") {
            // Saying it twice is refused even if both agree.
            if length.replace(read_length(value)?).is_some() {
                return Err(Fault::Length);
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if is_chunked || !value.eq_ignore_ascii_case(b"chunked") {
                return Err(Fault::Length);
            }
            is_chunked = true;
        } else if name.eq_ignore_ascii_case(b"connection") {
            let mut options = value.split(|&byte| byte == b',');
            is_last |= options.any(|option| option.trim_ascii().eq_ignore_ascii_case(b"close"));
        } else if name.eq_ignore_ascii_case(b"expect") {
            return Err(Fault::Expectation);
        }
    }
    if hosts != 1 {
        return Err(Fault::Host);
    }
    let body = match (length, is_chunked) {
        (Some(_), true) => return Err(Fault::Length),
        (None, true) => Body::Size,
        (None | Some(0), false) => Body::Over,
        (Some(length), false) => Body::Length(length),
    };
    let head = Head {
        method,
        is_last,
        bytes,
        target,
        fields: first + 2,
    };
    Ok((head, body))
}

/// Up to the end of the line.
fn line_length(bytes: &[u8]) -> usize {
    let end = bytes.iter().position(|&byte| byte == b'\r');
    end.unwrap_or(bytes.len())
}

/// Names and values. `bytes`: lines behind the request's, with the empty one.
fn fields(mut bytes: &[u8]) -> impl Iterator<Item = Result<(&[u8], &[u8]), Fault>> {
    std::iter::from_fn(move || {
        let line = &bytes[..line_length(bytes)];
        if line.is_empty() {
            return None;
        }
        bytes = bytes.get(line.len() + 2..).unwrap_or_default();
        // A line that goes on with the one before starts with a space, and that is no name.
        let colon = line.iter().position(|&byte| byte == b':');
        let field = colon.map(|at| (&line[..at], line[at + 1..].trim_ascii()));
        Some(field.filter(|(name, _)| is_token(name)).ok_or(Fault::Field))
    })
}

fn read_length(value: &[u8]) -> Result<u64, Fault> {
    // Not all that `parse` takes is a length: it takes a plus.
    let digits = Some(value).filter(|value| value.iter().all(u8::is_ascii_digit));
    let digits = digits.and_then(|value| std::str::from_utf8(value).ok());
    digits
        .and_then(|value| value.parse().ok())
        .ok_or(Fault::Length)
}

fn is_token(name: &[u8]) -> bool {
    let is_fine = |byte: &u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte);
    !name.is_empty() && name.iter().all(is_fine)
}

/// What follows the head of an answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Follows {
    Nothing,
    /// Pieces by [`write_chunk`] and then [`write_end`]. Without the latter the client sees a break.
    Chunks,
}

/// Writes the head of an answer. Names and values are the caller's own, not a client's.
pub fn write_head(to: &mut Pipe, status: &str, fields: &[(&str, &str)], follows: Follows) {
    let own = match follows {
        Follows::Nothing => ("Content-Length", "0"),
        Follows::Chunks => ("Transfer-Encoding", "chunked"),
    };
    let mut head = BytesMut::with_capacity(256);
    head.put_slice(b"HTTP/1.1 ");
    head.put_slice(status.as_bytes());
    for (name, value) in fields.iter().chain([&own]) {
        debug_assert!(
            is_token(name.as_bytes()) && !value.bytes().any(|byte| byte.is_ascii_control()),
            "a field that would break the head"
        );
        for part in ["\r\n", name, ": ", value] {
            head.put_slice(part.as_bytes());
        }
    }
    head.put_slice(b"\r\n\r\n");
    to.push_joined(head);
}

/// Writes a piece of a chunked body. An empty one would be the end, so it is left out.
pub fn write_chunk(to: &mut Pipe, data: BytesMut) {
    if data.is_empty() {
        return;
    }
    to.push_joined(BytesMut::from(format!("{:x}\r\n", data.len()).as_bytes()));
    to.push_joined(data);
    to.push_joined(BytesMut::from(&b"\r\n"[..]));
}

/// The same with all that is in `from`, as one chunk.
pub fn write_chunk_of(to: &mut Pipe, from: &mut Pipe) {
    if from.is_empty() {
        return;
    }
    to.push_joined(BytesMut::from(format!("{:x}\r\n", from.len()).as_bytes()));
    while let Some(piece) = from.pop() {
        to.push_joined(piece);
    }
    to.push_joined(BytesMut::from(&b"\r\n"[..]));
}

/// Ends a chunked body as it should.
pub fn write_end(to: &mut Pipe) {
    to.push_joined(BytesMut::from(END));
}

#[cfg(test)]
mod tests {
    use super::*;

    const GET: &str = "GET /x/a?b=c HTTP/1.1\r\nHost: example.com\r\n\r\n";

    #[derive(Debug, Eq, PartialEq)]
    struct Seen {
        requests: Vec<(Method, String, Vec<u8>)>,
        fault: Option<Fault>,
        left: usize,
    }

    /// Reads everything that comes in pieces of that size and then ends.
    fn read(bytes: &[u8], size: usize) -> Seen {
        let (mut from, mut reader) = (Pipe::default(), Reader::default());
        let mut seen = Seen {
            requests: Vec::new(),
            fault: None,
            left: 0,
        };
        let mut pieces = bytes.chunks(size);
        loop {
            let piece = pieces.next();
            match piece {
                Some(piece) => from.push_slice(piece),
                None => from.finish(),
            }
            if let Err(fault) = go_on(&mut reader, &mut from, &mut seen) {
                seen.fault = Some(fault);
                return seen;
            }
            if piece.is_none() {
                seen.left = from.len();
                return seen;
            }
        }
    }

    fn go_on(reader: &mut Reader, from: &mut Pipe, seen: &mut Seen) -> Result<(), Fault> {
        loop {
            while let Some(piece) = reader.body(from, 3)? {
                assert!(!piece.is_empty() && piece.len() <= 3);
                seen.requests
                    .last_mut()
                    .unwrap()
                    .2
                    .extend_from_slice(&piece);
            }
            if !reader.is_between() {
                return Ok(());
            }
            let Some(head) = reader.head(from)? else {
                return Ok(());
            };
            let request = (head.method, head.target().to_owned(), Vec::new());
            seen.requests.push(request);
        }
    }

    fn fault(bytes: &str) -> Option<Fault> {
        let whole = read(bytes.as_bytes(), bytes.len());
        assert_eq!(read(bytes.as_bytes(), 1), whole, "{bytes:?}");
        whole.fault
    }

    fn post(fields: &str, body: &str) -> String {
        format!("POST /x HTTP/1.1\r\nHost: a\r\n{fields}\r\n{body}")
    }

    #[test]
    fn requests_follow_each_other_however_they_are_cut() {
        let chunks = "3\r\nabc\r\n00A\r\n0123456789\r\n0\r\n\r\n";
        let all = [
            GET.to_owned(),
            post("content-length:  5 \r\n", "hello"),
            post("Transfer-Encoding: Chunked\r\n", chunks),
            post("Content-Length: 0\r\n", ""),
            "DELETE / HTTP/1.1\r\nHOST:\r\n\r\n".to_owned(),
        ]
        .concat();
        let request =
            |method, target: &str, body: &[u8]| (method, target.to_owned(), body.to_vec());
        let expected = Seen {
            requests: vec![
                request(Method::Get, "/x/a?b=c", b""),
                request(Method::Post, "/x", b"hello"),
                request(Method::Post, "/x", b"abc0123456789"),
                request(Method::Post, "/x", b""),
                request(Method::Other, "/", b""),
            ],
            fault: None,
            left: 0,
        };
        for size in [1, 2, 3, 7, 50, all.len()] {
            assert_eq!(read(all.as_bytes(), size), expected);
        }
    }

    #[test]
    fn a_length_that_can_be_read_in_two_ways_is_refused() {
        for fields in [
            "Content-Length: 5\r\nContent-Length: 5\r\n",
            "Content-Length: 5, 5\r\n",
            "Content-Length: +5\r\n",
            "Content-Length: 0x5\r\n",
            "Content-Length: \r\n",
            "Content-Length: 99999999999999999999\r\n",
            "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: chunked\r\nContent-Length: 0\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: gzip, chunked\r\n",
            "Transfer-Encoding: identity\r\n",
            "Transfer-Encoding: \u{b}chunked\r\n",
        ] {
            let expected = if fields.contains('\u{b}') {
                Fault::Line
            } else {
                Fault::Length
            };
            assert_eq!(fault(&post(fields, "hello")), Some(expected), "{fields:?}");
        }
        assert_eq!(
            fault(&post("Content-Length : 5\r\n", "hello")),
            Some(Fault::Field)
        );
    }

    #[test]
    fn a_malformed_head_is_refused() {
        let line = |line: &str| format!("{line}\r\nHost: a\r\n\r\n");
        for (bytes, expected) in [
            (line("GET /"), Fault::RequestLine),
            (line("GET  / HTTP/1.1"), Fault::RequestLine),
            (line("GET / HTTP/1.1 "), Fault::RequestLine),
            (line("G(T / HTTP/1.1"), Fault::RequestLine),
            (line(" / HTTP/1.1"), Fault::RequestLine),
            (line("GET http://a/ HTTP/1.1"), Fault::RequestLine),
            (line("GET /\u{e9} HTTP/1.1"), Fault::RequestLine),
            (line("GET / http/1.1"), Fault::RequestLine),
            (line("GET / HTTP/1.0"), Fault::Version),
            (
                "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_owned(),
                Fault::Version,
            ),
            ("GET / HTTP/1.1\r\n\r\n".to_owned(), Fault::Host),
            (post("Host: b\r\n", ""), Fault::Host),
            (post("no colon\r\n", ""), Fault::Field),
            (post(": no name\r\n", ""), Fault::Field),
            (post("A: b\r\n goes on\r\n", ""), Fault::Field),
            (post("Expect: 100-continue\r\n", ""), Fault::Expectation),
            ("GET / HTTP/1.1\nHost: a\n\n".to_owned(), Fault::Line),
            (post("A: b\rc\r\n", ""), Fault::Line),
            (post("A: b\0\r\n", ""), Fault::Line),
            ("\r\n\r\n".to_owned(), Fault::RequestLine),
        ] {
            assert_eq!(fault(&bytes), Some(expected), "{bytes:?}");
        }
        assert_eq!(fault("\u{16}\u{3}\u{1}"), Some(Fault::Line));
    }

    #[test]
    fn malformed_chunks_are_refused() {
        for body in [
            "\r\n",
            "x\r\n",
            "-1\r\na\r\n",
            " 1\r\na\r\n",
            "1 \r\na\r\n",
            "1;a=b\r\na\r\n",
            "1\na\r\n",
            "1\rxa\r\n",
            "1\r\nab\r\n",
            "1\r\na\n",
            "0000000000000001\r\na\r\n",
            "0\r\nTrailer: a\r\n\r\n",
        ] {
            let bytes = post("Transfer-Encoding: chunked\r\n", body);
            assert_eq!(fault(&bytes), Some(Fault::Chunk), "{body:?}");
        }
    }

    #[test]
    fn a_break_is_not_an_end() {
        for bytes in [
            GET.to_owned(),
            post("Content-Length: 5\r\n", "hello"),
            post("Transfer-Encoding: chunked\r\n", "3\r\nabc\r\n0\r\n\r\n"),
        ] {
            assert_eq!(fault(&bytes), None);
            for end in 1..bytes.len() {
                assert_eq!(fault(&bytes[..end]), Some(Fault::Cut), "{end} of {bytes:?}");
            }
        }
    }

    #[test]
    fn a_head_has_a_limit() {
        let head = |length: usize| {
            let rest = GET.len() + "A: \r\n".len();
            let field = format!("\r\nA: {}\r\n\r\n", "a".repeat(length - rest));
            GET.replace("\r\n\r\n", &field)
        };
        assert_eq!(head(100).len(), 100);
        let longest = head(LONGEST_HEAD);
        assert_eq!(read(longest.as_bytes(), 1000).fault, None);
        let longer = head(LONGEST_HEAD + 1);
        assert_eq!(read(longer.as_bytes(), 1000).fault, Some(Fault::TooLong));
        // It is not waited for.
        let (mut from, mut reader) = (Pipe::default(), Reader::default());
        from.push_slice(&longer.as_bytes()[..LONGEST_HEAD]);
        assert_eq!(reader.head(&mut from), Err(Fault::TooLong));
    }

    #[test]
    fn nothing_is_read_where_no_request_starts() {
        let mut from = Pipe::default();
        let is_lost = |reader: &mut Reader, from: &mut Pipe| {
            from.push_slice(GET.as_bytes());
            let there = from.len();
            assert_eq!(reader.head(from), Err(Fault::Misused));
            assert_eq!(reader.body(from, 9), Err(Fault::Misused));
            !reader.is_between() && from.len() == there
        };
        // Inside a body.
        from.push_slice(post("Content-Length: 500\r\n", "").as_bytes());
        let mut reader = Reader::default();
        reader.head(&mut from).unwrap().unwrap();
        assert!(is_lost(&mut reader, &mut from));

        // After a fault of a head, and of a body.
        let (mut from, mut reader) = (Pipe::default(), Reader::default());
        from.push_slice(b"GET /\r\n\r\n");
        assert_eq!(reader.head(&mut from), Err(Fault::RequestLine));
        assert!(is_lost(&mut reader, &mut from));

        let (mut from, mut reader) = (Pipe::default(), Reader::default());
        from.push_slice(post("Transfer-Encoding: chunked\r\n", "x").as_bytes());
        reader.head(&mut from).unwrap().unwrap();
        assert_eq!(reader.body(&mut from, 9), Err(Fault::Chunk));
        assert!(is_lost(&mut reader, &mut from));
    }

    #[test]
    fn fields_are_found_by_name() {
        let bytes = "GET /a HTTP/1.1\r\nHost: a\r\nX-A: 1\r\nx-a:2\t\r\nConnection: Keep-Alive, Close\r\n\r\n";
        let mut from = Pipe::default();
        from.push_slice(bytes.as_bytes());
        let head = Reader::default().head(&mut from).unwrap().unwrap();
        assert_eq!(head.values("X-a").collect::<Vec<_>>(), [b"1", b"2"]);
        assert_eq!(head.values("X-b").count(), 0);
        assert!(head.is_last);
        from.push_slice(GET.as_bytes());
        assert!(!Reader::default().head(&mut from).unwrap().unwrap().is_last);
    }

    #[test]
    fn a_body_is_taken_only_as_far_as_there_is_room() {
        let mut from = Pipe::default();
        from.push_slice(post("Content-Length: 5\r\n", "helloGET").as_bytes());
        from.finish();
        let mut reader = Reader::default();
        reader.head(&mut from).unwrap().unwrap();
        assert_eq!(reader.body(&mut from, 0), Ok(None));
        assert_eq!(reader.body(&mut from, 4).unwrap().unwrap(), "hell"[..]);
        assert!(!reader.is_between());
        assert_eq!(reader.body(&mut from, 4).unwrap().unwrap(), "o"[..]);
        assert!(reader.is_between());
        // What follows belongs to the next one.
        assert_eq!(from.len(), 3);
    }

    #[test]
    fn answers_are_written() {
        let mut to = Pipe::default();
        write_head(&mut to, "200 OK", &[("A", "b")], Follows::Chunks);
        write_chunk(&mut to, BytesMut::new());
        write_chunk(&mut to, BytesMut::from(&[b'x'; 26][..]));
        write_end(&mut to);
        write_head(&mut to, "404 Not Found", &[], Follows::Nothing);
        let expected = format!(
            "HTTP/1.1 200 OK\r\nA: b\r\nTransfer-Encoding: chunked\r\n\r\n1a\r\n{}\r\n0\r\n\r\n\
             HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
            "x".repeat(26)
        );
        let length = to.len();
        assert_eq!(to.take(length).unwrap(), expected.as_bytes());
    }
}
