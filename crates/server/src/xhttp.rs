//! XHTTP: a stream in both directions made of requests that every proxy lets through. This is what
//! a request asks for, and the order of the pieces of an upload.
//!
//! ```text
//! GET  /path/SESSION          the way down, one endless answer
//! POST /path/SESSION/NUMBER   a piece of the way up, whole; numbers start with 0
//! POST /path/SESSION          the way up, one endless body
//! POST /path/                 both, in one request and its answer
//! ```
//!
//! Every request has padding of a random length in the query of its `Referer`, and every answer has
//! some of its own.
//!
//! Pieces come over many connections, so any of them may be first, and a proxy may send one twice.
//! The target gets each byte once and in order, or the tunnel breaks: see [`Pieces`].

use std::collections::BTreeMap;
use std::ops::RangeInclusive;

use bytes::BytesMut;
use zray_machine::Pipe;

use crate::http1::{Follows, Head, Method, write_head};

/// Lengths of padding, in requests and in answers.
const PADDING: RangeInclusive<usize> = 100..=1000;

/// Nobody's random name is longer.
const LONGEST_SESSION: usize = 128;

/// Pieces of one tunnel that came too early, held or not. By the description 30 are enough for
/// anybody; those here beyond that cost a connection each and hold no data.
const MOST_EARLY: usize = 128;

/// What a piece that waits costs besides its bytes: the smallest buffer that little ones are joined in.
const PIECE: usize = 2 * 1024;

/// Bytes that wait and are fewer than this get a buffer of their own size.
const OWN_BELOW: usize = 8 * 1024;

/// What requests an inbound serves.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Mode {
    #[default]
    Auto,
    PacketUp,
    /// And `stream-one`.
    StreamUp,
    StreamOne,
}

/// What a request asks for. Requests with the same session belong to one tunnel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ask<'a> {
    Down { session: &'a str },
    Piece { session: &'a str, number: u64 },
    Up { session: &'a str },
    Both,
}

/// Why a request is not served. The client sees the same in all cases.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Refusal {
    #[error("another path")]
    Path,
    #[error("another method")]
    Method,
    #[error("the padding has a wrong length")]
    Padding,
    #[error("malformed session")]
    Session,
    #[error("malformed number of a piece")]
    Number,
    #[error("the inbound does not serve this mode")]
    Mode,
}

impl Refusal {
    /// For counters.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Path => "http_path",
            Self::Method => "http_method",
            Self::Padding => "http_padding",
            Self::Session => "http_session",
            Self::Number => "http_number",
            Self::Mode => "http_mode",
        }
    }
}

/// `path`: of the inbound, with a slash at both ends.
pub fn read<'a>(head: &'a Head, path: &str, mode: Mode) -> Result<Ask<'a>, Refusal> {
    let target = head.target();
    let (asked, _query) = target.split_once('?').unwrap_or((target, ""));
    let rest = asked.strip_prefix(path).ok_or(Refusal::Path)?;
    if !PADDING.contains(&padding(head)) {
        return Err(Refusal::Padding);
    }
    let ask = match (head.method, rest.split_once('/')) {
        (Method::Other, _) => return Err(Refusal::Method),
        (Method::Post, None) if rest.is_empty() => Ask::Both,
        (Method::Get, None) => Ask::Down {
            session: read_session(rest)?,
        },
        (Method::Post, None) => Ask::Up {
            session: read_session(rest)?,
        },
        (Method::Post, Some((session, number))) => Ask::Piece {
            session: read_session(session)?,
            number: read_number(number)?,
        },
        (Method::Get, Some(_)) => return Err(Refusal::Path),
    };
    let is_served = match (mode, ask) {
        (Mode::Auto, _)
        | (Mode::PacketUp, Ask::Down { .. } | Ask::Piece { .. })
        | (Mode::StreamUp, Ask::Down { .. } | Ask::Up { .. } | Ask::Both)
        | (Mode::StreamOne, Ask::Both) => true,
        (Mode::PacketUp | Mode::StreamUp | Mode::StreamOne, _) => false,
    };
    if is_served {
        Ok(ask)
    } else {
        Err(Refusal::Mode)
    }
}

/// The length of the padding, zero if there is none.
fn padding(head: &Head) -> usize {
    let mut referers = head.values("referer");
    let (Some(referer), None) = (referers.next(), referers.next()) else {
        return 0;
    };
    let query = referer.iter().position(|&byte| byte == b'?');
    let query = query.map_or(&[][..], |at| &referer[at + 1..]);
    query
        .split(|&byte| byte == b'&')
        .find_map(|part| part.strip_prefix(b"x_padding="))
        .map_or(0, <[u8]>::len)
}

fn read_session(text: &str) -> Result<&str, Refusal> {
    // What a client may put into a path as it is.
    let is_fine = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte);
    if text.is_empty() || text.len() > LONGEST_SESSION || !text.bytes().all(is_fine) {
        return Err(Refusal::Session);
    }
    Ok(text)
}

fn read_number(text: &str) -> Result<u64, Refusal> {
    // `parse` takes a plus as well.
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Refusal::Number);
    }
    text.parse().map_err(|_| Refusal::Number)
}

/// The answer to a request that is served. `padding`: a random number, whatever its size.
/// `is_last`: the connection closes behind it.
pub fn accept(to: &mut Pipe, padding: usize, follows: Follows, is_last: bool) {
    const X: &str = match std::str::from_utf8(&[b'X'; *PADDING.end()]) {
        Ok(text) => text,
        Err(_) => unreachable!(),
    };
    let padding = PADDING.start() + padding % (PADDING.end() - PADDING.start() + 1);
    let common = [
        ("X-Padding", &X[..padding]),
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Allow-Methods", "GET, POST"),
    ];
    // These ask proxies not to wait for more before they pass on what there is.
    let endless = [
        ("X-Accel-Buffering", "no"),
        ("Cache-Control", "no-store"),
        ("Content-Type", "text/event-stream"),
    ];
    let mut fields = common.to_vec();
    if follows == Follows::Chunks {
        fields.extend(endless);
    }
    if is_last {
        fields.push(LAST);
    }
    write_head(to, "200 OK", &fields, follows);
}

/// The answer to all others, the same whatever was wrong. The connection closes behind it, and a proxy
/// that does not know that may send another request there.
pub fn refuse(to: &mut Pipe) {
    write_head(to, "404 Not Found", &[LAST], Follows::Nothing);
}

const LAST: (&str, &str) = ("Connection", "close");

/// What to do with a piece that comes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Offer {
    /// To read it as far as there is [`Pieces::room`].
    Take,
    /// It came before. To read it and throw it away, and to say that all is well.
    Again,
}

/// Why a tunnel cannot go on.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Broken {
    #[error("too many pieces came before their turn")]
    TooManyEarly,
    #[error("a piece was cut, and part of it may be with the target already")]
    CutPiece,
}

#[derive(Debug, Default)]
struct Piece {
    held: Pipe,
    is_whole: bool,
}

/// Puts the pieces of an upload in order. The one whose turn it is goes straight on. Others are held
/// as far as their tunnel may hold anything, and beyond that they are not refused but wait unread:
/// on a bad network the first piece is often not the first to come.
#[derive(Debug)]
pub struct Pieces {
    /// Whose turn it is.
    next: u64,
    /// Those that came and did not go on whole, the next one included.
    known: BTreeMap<u64, Piece>,
    /// Bytes, and [`PIECE`] for each that has some.
    held: usize,
    may_hold: usize,
}

impl Pieces {
    /// `may_hold`: memory for bytes before their turn.
    #[must_use]
    pub const fn new(may_hold: usize) -> Self {
        Self {
            next: 0,
            known: BTreeMap::new(),
            held: 0,
            may_hold,
        }
    }

    /// A stranger may hold less than a user.
    pub const fn set_may_hold(&mut self, may_hold: usize) {
        self.may_hold = may_hold;
    }

    /// The tunnel is over, and nothing here goes on.
    pub fn clear(&mut self) {
        self.known.clear();
        self.held = 0;
    }

    /// Memory for bytes before their turn.
    #[must_use]
    pub const fn held(&self) -> usize {
        self.held
    }

    /// Nothing came that waits for something before it, and no piece is half here.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.known.is_empty()
    }

    /// Whether one of them is not here to its last byte, so somebody still brings it.
    #[must_use]
    pub fn is_coming(&self) -> bool {
        self.known.values().any(|piece| !piece.is_whole)
    }

    /// Something is missing between those that came, or in one of them. Without that all goes on as soon
    /// as there is room, and nothing has to come for it.
    #[must_use]
    pub fn has_gap(&self) -> bool {
        let mut known = self.known.iter().zip(self.next..);
        known.any(|((&number, piece), turn)| number != turn || !piece.is_whole)
    }

    /// Whether something before that piece has yet to come.
    #[must_use]
    pub const fn is_early(&self, number: u64) -> bool {
        number > self.next
    }

    pub fn offer(&mut self, number: u64) -> Result<Offer, Broken> {
        if number < self.next || self.known.contains_key(&number) {
            return Ok(Offer::Again);
        }
        // The one that all others wait for always gets in.
        if number != self.next && self.known.len() >= MOST_EARLY {
            return Err(Broken::TooManyEarly);
        }
        self.known.insert(number, Piece::default());
        Ok(Offer::Take)
    }

    /// How much of that piece may be read now. Zero: ask again after [`Self::advance`].
    #[must_use]
    pub fn room(&self, number: u64, to: &Pipe) -> usize {
        let Some(piece) = self.known.get(&number) else {
            return 0;
        };
        if number != self.next {
            let own = if piece.held.is_empty() { PIECE } else { 0 };
            self.may_hold.saturating_sub(self.held + own)
        } else if piece.held.is_empty() {
            to.room()
        } else {
            // What it said before its turn goes first.
            0
        }
    }

    /// Bytes of a piece, no more than there is room.
    pub fn push(&mut self, number: u64, data: BytesMut, to: &mut Pipe) {
        debug_assert!(
            data.len() <= self.room(number, to),
            "more than there is room"
        );
        let Some(piece) = self.known.get_mut(&number) else {
            return;
        };
        if number == self.next && piece.held.is_empty() {
            to.push_joined(data);
        } else if !data.is_empty() {
            if piece.held.is_empty() {
                self.held += PIECE;
            }
            self.held += data.len();
            piece.held.push_joined(if data.len() < OWN_BELOW {
                BytesMut::from(&data[..])
            } else {
                data
            });
        }
    }

    /// The piece is here to its last byte. It may be answered: nothing of it can be lost any more
    /// without the tunnel. Returns the same as [`Self::advance`]: this is what most often gives the
    /// turn to the next one.
    #[must_use = "somebody may wait for this and stand still"]
    pub fn finish(&mut self, number: u64, to: &mut Pipe) -> bool {
        let Some(piece) = self.known.get_mut(&number) else {
            return false;
        };
        piece.is_whole = true;
        self.advance(to)
    }

    /// The connection of a piece ended before the piece did. The proxy may send it again, but
    /// whether that is the same piece cannot be known.
    pub fn cut(&self, number: u64) -> Result<(), Broken> {
        if self.known.get(&number).is_some_and(|piece| !piece.is_whole) {
            return Err(Broken::CutPiece);
        }
        Ok(())
    }

    /// Lets go what has its turn. Returns whether pieces that waited may be read again.
    #[must_use = "somebody may wait for this and stand still"]
    pub fn advance(&mut self, to: &mut Pipe) -> bool {
        let (next, held) = (self.next, self.held);
        while let Some(piece) = self.known.get_mut(&self.next) {
            while to.room() > 0
                && let Some(data) = piece.held.pop()
            {
                self.held -= data.len();
                if piece.held.is_empty() {
                    self.held -= PIECE;
                }
                to.push_joined(data);
            }
            if !piece.is_whole || !piece.held.is_empty() {
                break;
            }
            self.known.remove(&self.next);
            self.next += 1;
        }
        (next, held) != (self.next, self.held)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http1::Reader;

    fn head(request: &str, padding: usize) -> Head {
        let padding = "X".repeat(padding);
        head_with(
            request,
            &format!("Referer: https://a/b?x_padding={padding}\r\n"),
        )
    }

    fn head_with(request: &str, fields: &str) -> Head {
        let mut from = Pipe::default();
        from.push_slice(format!("{request} HTTP/1.1\r\nHost: a\r\n{fields}\r\n").as_bytes());
        Reader::default().head(&mut from).unwrap().unwrap()
    }

    fn ask(request: &str, mode: Mode, expected: Result<Ask<'_>, Refusal>) {
        let head = head(request, 100);
        assert_eq!(read(&head, "/x/", mode), expected, "{request}, {mode:?}");
    }

    #[test]
    fn a_path_tells_what_is_asked() {
        let session = "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f358";
        let down = Ask::Down { session };
        let up = Ask::Up { session };
        let piece = Ask::Piece { session, number: 7 };
        for (request, meant, modes) in [
            (
                format!("GET /x/{session}"),
                down,
                [Mode::PacketUp, Mode::StreamUp],
            ),
            (
                format!("GET /x/{session}?a=/b"),
                down,
                [Mode::PacketUp, Mode::StreamUp],
            ),
            (format!("POST /x/{session}/7"), piece, [Mode::PacketUp; 2]),
            (format!("POST /x/{session}"), up, [Mode::StreamUp; 2]),
            (
                "POST /x/".to_owned(),
                Ask::Both,
                [Mode::StreamUp, Mode::StreamOne],
            ),
        ] {
            ask(&request, Mode::Auto, Ok(meant));
            for mode in [Mode::PacketUp, Mode::StreamUp, Mode::StreamOne] {
                let is_served = modes.contains(&mode);
                ask(
                    &request,
                    mode,
                    if is_served {
                        Ok(meant)
                    } else {
                        Err(Refusal::Mode)
                    },
                );
            }
        }
    }

    #[test]
    fn whatever_else_is_asked_is_refused() {
        let long = format!("GET /x/{}", "a".repeat(LONGEST_SESSION + 1));
        for (request, expected) in [
            ("GET /", Refusal::Path),
            ("GET /x", Refusal::Path),
            ("GET /X/a", Refusal::Path),
            ("GET /y/x/a", Refusal::Path),
            ("GET /x/a/0", Refusal::Path),
            ("GET /x/", Refusal::Session),
            ("POST /x//0", Refusal::Session),
            ("POST /x/a%20b", Refusal::Session),
            (long.as_str(), Refusal::Session),
            ("POST /x/a/", Refusal::Number),
            ("POST /x/a/+1", Refusal::Number),
            ("POST /x/a/-1", Refusal::Number),
            ("POST /x/a/0/0", Refusal::Number),
            ("POST /x/a/18446744073709551616", Refusal::Number),
            ("PUT /x/a/0", Refusal::Method),
        ] {
            ask(request, Mode::Auto, Err(expected));
        }
    }

    #[test]
    fn padding_has_its_length() {
        let allowed = |head: &Head| read(head, "/x/", Mode::Auto) != Err(Refusal::Padding);
        for (length, expected) in [
            (0, false),
            (99, false),
            (100, true),
            (1000, true),
            (1001, false),
        ] {
            assert_eq!(allowed(&head("GET /x/a", length)), expected, "{length}");
        }
        let x = "X".repeat(100);
        for (fields, expected) in [
            (String::new(), false),
            (format!("Referer: {x}\r\n"), false),
            (format!("Referer: https://a/?b=c&x_padding={x}&d\r\n"), true),
            (format!("Referer: https://a/?ax_padding={x}\r\n"), false),
            (
                format!("Referer: ?x_padding={x}\r\nReferer: ?x_padding={x}\r\n"),
                false,
            ),
        ] {
            assert_eq!(
                allowed(&head_with("GET /x/a", &fields)),
                expected,
                "{fields:?}"
            );
        }
    }

    #[test]
    fn answers_have_padding_too() {
        for (random, expected) in [
            (0, 100),
            (900, 1000),
            (901, 100),
            (usize::MAX, 100 + usize::MAX % 901),
        ] {
            let mut to = Pipe::default();
            accept(&mut to, random, Follows::Chunks, false);
            let length = to.len();
            let text = String::from_utf8(to.take(length).unwrap().to_vec()).unwrap();
            assert!(text.contains(&format!("X-Padding: {}\r\n", "X".repeat(expected))));
            assert!(text.contains("\r\nContent-Type: text/event-stream\r\n"));
        }
    }

    /// An upload whose target has taken `came`.
    struct Upload {
        pieces: Pieces,
        to: Pipe,
        came: Vec<u8>,
    }

    impl Upload {
        fn new(may_hold: usize) -> Self {
            Self {
                pieces: Pieces::new(may_hold),
                to: Pipe::new(8),
                came: Vec::new(),
            }
        }

        fn take(&mut self) {
            while let Some(data) = self.to.pop() {
                self.came.extend_from_slice(&data);
                let _ = self.pieces.advance(&mut self.to);
            }
        }

        /// Reads what there is room for; returns the rest.
        fn read<'a>(&mut self, number: u64, data: &'a [u8]) -> &'a [u8] {
            let room = self.pieces.room(number, &self.to).min(data.len());
            if room > 0 {
                self.pieces.push(number, data[..room].into(), &mut self.to);
            }
            &data[room..]
        }

        fn whole(&mut self, number: u64, data: &[u8]) {
            assert_eq!(self.pieces.offer(number), Ok(Offer::Take));
            assert!(self.read(number, data).is_empty());
            let _ = self.pieces.finish(number, &mut self.to);
        }
    }

    #[test]
    fn pieces_are_put_in_order_and_come_once() {
        let mut upload = Upload::new(3 * PIECE);
        upload.whole(2, b"two,");
        upload.whole(1, b"one,");
        // The first of two stays, whether it waits or is gone.
        assert_eq!(upload.pieces.offer(2), Ok(Offer::Again));
        assert!(!upload.pieces.is_complete());
        upload.take();
        assert_eq!(
            (upload.came.len(), upload.pieces.held()),
            (0, 2 * PIECE + 8)
        );
        upload.whole(0, b"zero,");
        upload.take();
        assert_eq!(upload.pieces.offer(0), Ok(Offer::Again));
        assert_eq!(upload.pieces.offer(2), Ok(Offer::Again));
        upload.whole(3, b"");
        upload.whole(4, b"four");
        upload.take();
        assert_eq!(upload.came, b"zero,one,two,four");
        assert!(upload.pieces.is_complete() && upload.pieces.held() == 0);
    }

    #[test]
    fn what_may_not_be_held_waits_unread_and_the_first_still_gets_in() {
        let mut upload = Upload::new(2 * PIECE + 6);
        for number in [2, 1] {
            assert_eq!(upload.pieces.offer(number), Ok(Offer::Take));
        }
        assert_eq!(upload.read(2, b"2222"), b"");
        let rest = upload.read(1, b"1111");
        assert_eq!((rest, upload.pieces.held()), (&b"11"[..], 2 * PIECE + 6));
        upload.whole(0, b"0000");
        upload.take();
        // Half of the second piece went on, and now it is read without being held.
        assert_eq!(upload.came, b"000011");
        assert_eq!(upload.pieces.held(), PIECE + 4);
        assert_eq!(upload.read(1, rest), b"");
        let _ = upload.pieces.finish(1, &mut upload.to);
        let _ = upload.pieces.finish(2, &mut upload.to);
        upload.take();
        assert_eq!(upload.came, b"000011112222");
    }

    #[test]
    fn whoever_waits_unread_hears_of_its_turn() {
        let mut upload = Upload::new(0);
        for number in [1, 0] {
            assert_eq!(upload.pieces.offer(number), Ok(Offer::Take));
        }
        assert_eq!(upload.read(1, b"1").len(), 1);
        assert_eq!(upload.read(0, b"0").len(), 0);
        assert!(!upload.pieces.advance(&mut upload.to));
        assert!(upload.pieces.finish(0, &mut upload.to));
        assert_eq!(upload.read(1, b"1").len(), 0);
        assert!(upload.pieces.finish(1, &mut upload.to));
        assert!(!upload.pieces.finish(1, &mut upload.to));
    }

    #[test]
    fn a_target_that_takes_nothing_stops_the_client() {
        let mut upload = Upload::new(4);
        assert_eq!(upload.pieces.offer(0), Ok(Offer::Take));
        let data = [7; 100];
        assert_eq!(upload.read(0, &data).len(), 92);
        assert_eq!(upload.read(0, &data).len(), 100);
        upload.take();
        assert_eq!(upload.read(0, &data).len(), 92);
    }

    #[test]
    fn too_many_early_pieces_break_a_tunnel_and_the_first_never_does() {
        let mut upload = Upload::new(0);
        for number in 1..=MOST_EARLY as u64 {
            assert_eq!(upload.pieces.offer(number), Ok(Offer::Take));
        }
        assert_eq!(upload.pieces.offer(u64::MAX), Err(Broken::TooManyEarly));
        upload.whole(0, b"0");
        // That makes the next one the first, and there is no place for another early one.
        assert_eq!(upload.pieces.offer(u64::MAX), Err(Broken::TooManyEarly));
        let _ = upload.pieces.finish(1, &mut upload.to);
        assert_eq!(upload.pieces.offer(u64::MAX), Ok(Offer::Take));
    }

    #[test]
    fn only_a_piece_that_is_not_whole_can_be_cut() {
        let mut upload = Upload::new(2 * PIECE);
        upload.whole(1, b"one");
        assert_eq!(upload.pieces.cut(1), Ok(()));
        assert_eq!(upload.pieces.offer(0), Ok(Offer::Take));
        upload.read(0, b"ze");
        assert_eq!(upload.pieces.cut(0), Err(Broken::CutPiece));
        // Of one that came again nothing is needed.
        assert_eq!(upload.pieces.offer(1), Ok(Offer::Again));
    }

    #[test]
    fn a_gap_is_a_piece_that_did_not_come_or_is_not_whole() {
        let mut upload = Upload::new(4 * PIECE);
        assert!(!upload.pieces.has_gap());
        upload.whole(1, b"one");
        upload.whole(2, b"two");
        assert!(upload.pieces.has_gap());
        assert_eq!(upload.pieces.offer(0), Ok(Offer::Take));
        // As much as there is room for.
        assert!(upload.read(0, b"01234567").is_empty());
        assert!(upload.pieces.has_gap());
        let _ = upload.pieces.finish(0, &mut upload.to);
        // They wait for room, and for nothing else.
        assert!(!upload.pieces.has_gap() && !upload.pieces.is_complete());
        upload.whole(4, b"four");
        assert!(upload.pieces.has_gap());
    }

    #[test]
    fn memory_is_counted_with_the_buffer_that_is_kept() {
        const WHOLE: usize = 16 << 10;
        let mut upload = Upload::new(1 << 20);
        assert_eq!(upload.pieces.offer(1), Ok(Offer::Take));
        for _ in 0..2 {
            let mut buffer = BytesMut::zeroed(WHOLE);
            let data = buffer.split_to(1);
            upload.pieces.push(1, data, &mut upload.to);
            buffer.clear();
            let kept = if buffer.try_reclaim(WHOLE) { 0 } else { WHOLE };
            assert!(upload.pieces.held() >= kept.max(2 << 10));
        }
        upload.whole(0, b"");
        let _ = upload.pieces.finish(1, &mut upload.to);
        upload.take();
        assert_eq!((upload.came.len(), upload.pieces.held()), (2, 0));
    }
}
