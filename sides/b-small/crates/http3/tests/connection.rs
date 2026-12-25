//! Requests against a server that lives in the test: it reads and writes the bytes of RFC 9114
//! itself, takes as much as the test lets it, and answers in pieces.

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
use zray_http3::connection::{Connection, Field, RequestId};
use zray_http3::message;
use zray_http3::qpack::{self, NeverIndex};
use zray_machine::quic::{QuicStreams, Read, Stopped};
use zray_machine::varint;
use zray_machine::{DialError, Pipe, Reason, Stage};

/// The client's unidirectional streams, as Chrome numbers them, and the first of the server's.
const OURS: u64 = 2;
const DECODER: u64 = 6;
const ENCODER: u64 = 10;
const CONTROL: u64 = 3;

#[derive(Default)]
struct Stream {
    /// What the client wrote.
    sent: Vec<u8>,
    is_finished: bool,
    was_reset: Option<u32>,
    was_stopped: Option<u32>,
    /// The server reads no more.
    refuses: bool,
    incoming: VecDeque<Bytes>,
    end: Option<Read>,
}

struct Server {
    streams: BTreeMap<u64, Stream>,
    /// How many requests it allows.
    allowed: u64,
    opened: u64,
    opened_uni: u64,
    announced: VecDeque<u64>,
    /// How many bytes it takes until told otherwise.
    window: usize,
}

impl Server {
    /// Says its settings at once.
    fn new() -> Self {
        let mut server = Self {
            streams: BTreeMap::new(),
            allowed: 100,
            opened: 0,
            opened_uni: 0,
            announced: VecDeque::from([CONTROL]),
            window: usize::MAX,
        };
        server.give(CONTROL, &message::control_stream());
        server
    }

    fn stream(&mut self, id: u64) -> &mut Stream {
        self.streams.entry(id).or_default()
    }

    fn give(&mut self, id: u64, data: &[u8]) {
        let data = Bytes::copy_from_slice(data);
        self.stream(id).incoming.push_back(data);
    }

    fn answer(&mut self, id: u64, status: &[u8], body: &[u8]) {
        let mut stream = message::request(&[(":status", status, NeverIndex(false))]);
        stream.extend(frame(0, body));
        self.give(id, &stream);
    }

    /// The frames of a request: fields and body.
    fn request(&mut self, id: u64) -> (Vec<qpack::Field>, Vec<u8>) {
        let mut rest = &self.stream(id).sent[..];
        let (mut fields, mut body) = (Vec::new(), Vec::new());
        while !rest.is_empty() {
            let kind = varint::take(&mut rest).unwrap();
            let length = varint::take(&mut rest).unwrap() as usize;
            let (payload, after) = rest.split_at(length.min(rest.len()));
            match kind {
                0 => body.extend_from_slice(payload),
                1 => fields = qpack::decode(payload).unwrap(),
                other => panic!("frame {other}"),
            }
            rest = after;
        }
        (fields, body)
    }
}

impl QuicStreams for Server {
    type Stream = u64;

    fn open_bi(&mut self) -> Option<u64> {
        (self.opened < self.allowed).then(|| {
            self.opened += 1;
            (self.opened - 1) * 4
        })
    }

    fn open_uni(&mut self) -> Option<u64> {
        self.opened_uni += 1;
        Some(self.opened_uni * 4 - 2)
    }

    fn accept_uni(&mut self) -> Option<u64> {
        self.announced.pop_front()
    }

    fn read(&mut self, stream: u64, max: usize) -> Read {
        assert!(max > 0, "a read of nothing never ends");
        let stream = self.stream(stream);
        if let Some(chunk) = stream.incoming.front_mut() {
            let data = chunk.split_to(max.min(chunk.len()));
            if chunk.is_empty() {
                stream.incoming.pop_front();
            }
            return Read::Data(data);
        }
        stream.end.clone().unwrap_or(Read::Blocked)
    }

    fn write(&mut self, stream: u64, data: &[u8]) -> Result<usize, Stopped> {
        if self.stream(stream).refuses {
            return Err(Stopped);
        }
        let count = data.len().min(self.window);
        self.window -= count;
        self.stream(stream).sent.extend_from_slice(&data[..count]);
        Ok(count)
    }

    fn finish(&mut self, stream: u64) {
        self.stream(stream).is_finished = true;
    }

    fn reset(&mut self, stream: u64, code: u32) {
        self.stream(stream).was_reset = Some(code);
    }

    fn stop(&mut self, stream: u64, code: u32) {
        self.stream(stream).was_stopped = Some(code);
    }
}

fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    varint::put(&mut out, kind);
    varint::put(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

fn fields(path: &str) -> Vec<Field> {
    [(":method", "POST"), (":path", path)]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .into()
}

fn started(server: &mut Server) -> Connection<u64> {
    let mut connection = Connection::new();
    connection.advance(server).unwrap();
    connection
}

fn body(connection: &mut Connection<u64>, id: RequestId) -> Vec<u8> {
    let exchange = connection.exchange(id).unwrap();
    let mut out = Vec::new();
    while let Some(chunk) = exchange.body.pop() {
        out.extend_from_slice(&chunk);
    }
    out
}

fn reason(connection: &mut Connection<u64>, id: RequestId) -> Option<Reason> {
    let broken = &connection.exchange(id).unwrap().broken;
    broken.as_ref().map(|error| error.reason)
}

#[test]
fn requests_share_a_connection() {
    let mut server = Server::new();
    let mut connection = started(&mut server);
    assert_eq!(server.stream(OURS).sent, message::control_stream());
    let first = connection.request(&fields("/1"), true, &mut server);
    let second = connection.request(&fields("/2"), false, &mut server);
    assert!(connection.is_sent(first) && server.stream(0).is_finished);
    assert!(connection.has_room(second) && !connection.is_sent(second));

    let mut up = Pipe::default();
    up.push_slice(b"hello");
    assert!(connection.send_from(second, &mut up, &mut server));
    assert!(!server.stream(4).is_finished);
    up.finish();
    assert!(connection.send_from(second, &mut up, &mut server));
    assert!(connection.is_sent(second) && server.stream(4).is_finished);
    let (head, sent) = server.request(4);
    assert_eq!(head[1], (":path".to_owned(), b"/2".to_vec()));
    assert_eq!(sent, b"hello");

    server.answer(4, b"200", b"two");
    server.answer(0, b"404", b"one");
    server.stream(0).end = Some(Read::End);
    connection.advance(&mut server).unwrap();
    assert_eq!(body(&mut connection, first), b"one");
    assert_eq!(body(&mut connection, second), b"two");
    let exchange = connection.exchange(first).unwrap();
    assert_eq!(exchange.answer.as_ref().unwrap().status, 404);
    assert!(exchange.body.is_finished() && exchange.broken.is_none());
    assert!(!connection.exchange(second).unwrap().body.is_ended());

    // The first is over on both sides, the second is given up.
    connection.forget(first, &mut server);
    connection.forget(second, &mut server);
    assert!(connection.is_unused());
    assert_eq!(server.stream(0).was_stopped, None);
    assert_eq!(server.stream(4).was_reset, None);
    assert_eq!(server.stream(4).was_stopped, Some(0x10c));
}

#[test]
fn a_full_window_makes_the_body_wait() {
    let mut server = Server::new();
    let mut connection = started(&mut server);
    let id = connection.request(&fields("/"), false, &mut server);
    let data: Vec<u8> = (0..50_000u32).map(|n| n as u8).collect();
    let mut up = Pipe::default();
    up.push_slice(&data);
    up.finish();
    server.window = 0;
    connection.send_from(id, &mut up, &mut server);
    // One frame waits here, the rest with the application.
    assert!(!connection.has_room(id));
    assert_eq!(up.len(), data.len() - 16 * 1024);
    assert!(!connection.send_from(id, &mut up, &mut server));
    while !connection.is_sent(id) {
        server.window = 1_000;
        connection.advance(&mut server).unwrap();
        connection.send_from(id, &mut up, &mut server);
    }
    assert_eq!(server.request(0).1, data);
    assert!(server.stream(0).is_finished);
}

/// The end never stands right behind the data, unless the server knows the length.
#[test]
fn an_empty_frame_parts_a_body_from_its_end() {
    for (has_length, tail) in [(false, &b"\x00\x02hi\x00\x00"[..]), (true, b"\x00\x02hi")] {
        let mut server = Server::new();
        let mut connection = started(&mut server);
        let mut fields = fields("/");
        if has_length {
            fields.push(("content-length".to_owned(), "2".to_owned()));
        }
        let id = connection.request(&fields, false, &mut server);
        let mut up = Pipe::default();
        up.push_slice(b"hi");
        up.finish();
        connection.send_from(id, &mut up, &mut server);
        assert_eq!(server.request(0).1, b"hi");
        assert!(server.stream(0).is_finished);
        assert!(server.stream(0).sent.ends_with(tail), "{has_length}");
    }
}

#[test]
fn a_reader_that_does_not_read_stops_the_server() {
    let mut server = Server::new();
    let mut connection = started(&mut server);
    let id = connection.request(&fields("/"), true, &mut server);
    server.answer(0, b"200", &[7; 1_000_000]);
    server.stream(0).end = Some(Read::End);
    connection.advance(&mut server).unwrap();
    // It stands still until somebody takes from the body; then it says so itself.
    assert!(!connection.has_room_again());
    let mut received = body(&mut connection, id).len();
    assert!(connection.has_room_again());
    connection.advance(&mut server).unwrap();
    while !connection.exchange(id).unwrap().body.is_finished() {
        let waiting = connection.exchange(id).unwrap().body.len();
        assert!(waiting <= 128 * 1024, "{waiting}");
        received += body(&mut connection, id).len();
        connection.advance(&mut server).unwrap();
    }
    assert_eq!(received, 1_000_000);
}

#[test]
fn requests_wait_for_streams_in_their_order() {
    let mut server = Server::new();
    server.allowed = 1;
    let mut connection = started(&mut server);
    let ids = ["/1", "/2", "/3"].map(|path| connection.request(&fields(path), true, &mut server));
    assert!(!connection.has_place() && !connection.is_sent(ids[1]));
    // One that never had a stream leaves no trace.
    connection.forget(ids[1], &mut server);
    server.allowed = 2;
    connection.advance(&mut server).unwrap();
    assert!(connection.has_place());
    assert_eq!(server.request(4).0[1].1, b"/3");
}

#[test]
fn a_server_that_stops_reading_may_still_answer() {
    let mut server = Server::new();
    let mut connection = started(&mut server);
    let id = connection.request(&fields("/"), false, &mut server);
    server.stream(0).refuses = true;
    server.answer(0, b"200", b"enough");
    let mut up = Pipe::default();
    for _ in 0..2 {
        up.push_slice(b"more");
        connection.send_from(id, &mut up, &mut server);
    }
    assert!(up.is_empty() && connection.is_sent(id));
    connection.advance(&mut server).unwrap();
    assert_eq!(body(&mut connection, id), b"enough");
    assert!(connection.is_cut(id));
}

#[test]
fn only_what_did_not_go_out_is_cut() {
    for (window, is_cut) in [(usize::MAX, false), (10, true)] {
        let mut server = Server::new();
        let mut connection = started(&mut server);
        let id = connection.request(&fields("/"), false, &mut server);
        server.window = window;
        let mut up = Pipe::default();
        up.push_slice(&[7; 100]);
        connection.send_from(id, &mut up, &mut server);
        assert!(up.is_empty());
        assert_eq!(connection.has_unsent(id), is_cut);
        server.stream(0).refuses = true;
        server.answer(0, b"200", b"enough");
        connection.advance(&mut server).unwrap();
        assert_eq!(connection.is_cut(id), is_cut);
        assert_eq!(body(&mut connection, id), b"enough");
    }
}

/// The connection ends with the answer here, read or not: what of the body had not left is lost.
#[test]
fn the_end_of_the_connection_cuts_a_body() {
    for size in [6, 1_000_000] {
        for (window, is_cut) in [(usize::MAX, false), (10, true)] {
            let mut server = Server::new();
            let mut connection = started(&mut server);
            let id = connection.request(&fields("/"), false, &mut server);
            server.window = window;
            let mut up = Pipe::default();
            up.push_slice(&[7; 100]);
            connection.send_from(id, &mut up, &mut server);
            server.window = 0;
            server.answer(0, b"200", &vec![7; size]);
            server.stream(0).end = Some(Read::End);
            connection.advance(&mut server).unwrap();
            connection.fail(DialError::new(Stage::Transport, Reason::Closed, "gone"));
            assert!(connection.is_sent(id));
            assert_eq!(connection.is_cut(id), is_cut, "{size}");
            assert_eq!(reason(&mut connection, id), None);
        }
    }
}

/// The same without a whole answer: that of another request may be the one somebody reads. Headers that
/// had not left are no body.
#[test]
fn a_body_without_an_answer_is_cut_too() {
    for (before, after, size, is_cut) in [
        (usize::MAX, usize::MAX, 100, false),
        (usize::MAX, 10, 100, true),
        (0, 0, 0, false),
    ] {
        let mut server = Server::new();
        let mut connection = started(&mut server);
        server.window = before;
        let id = connection.request(&fields("/"), false, &mut server);
        server.window = after;
        let mut up = Pipe::default();
        up.push_slice(&vec![7; size]);
        connection.send_from(id, &mut up, &mut server);
        assert!(up.is_empty());
        assert_eq!(connection.has_unsent(id), after < 100);
        connection.fail(DialError::new(Stage::Transport, Reason::Closed, "gone"));
        assert!(connection.is_sent(id) && !connection.has_unsent(id));
        assert_eq!(connection.is_cut(id), is_cut, "{after}, {size} bytes");
        assert_eq!(reason(&mut connection, id), Some(Reason::Closed));
    }
}

#[test]
fn goaway_ends_only_what_the_server_did_not_take() {
    let mut server = Server::new();
    let mut connection = started(&mut server);
    let kept = connection.request(&fields("/1"), true, &mut server);
    let lost = connection.request(&fields("/2"), true, &mut server);
    let open = connection.request(&fields("/body"), false, &mut server);
    server.give(CONTROL, &frame(7, &[4]));
    connection.advance(&mut server).unwrap();
    assert!(connection.is_leaving() && !connection.has_place());
    // Their streams are over for QUIC too, and only theirs.
    let ends = [0, 4, 8].map(|id| (server.stream(id).was_reset, server.stream(id).was_stopped));
    let cancelled = Some(0x10c);
    assert_eq!(
        ends,
        [(None, None), (None, cancelled), (cancelled, cancelled)]
    );
    assert_eq!(reason(&mut connection, open), Some(Reason::Closed));
    assert_eq!(reason(&mut connection, kept), None);
    assert_eq!(reason(&mut connection, lost), Some(Reason::Closed));
    let late = connection.request(&fields("/3"), true, &mut server);
    assert_eq!(reason(&mut connection, late), Some(Reason::Closed));
    server.answer(0, b"200", b"last");
    connection.advance(&mut server).unwrap();
    assert_eq!(body(&mut connection, kept), b"last");
}

#[test]
fn a_bad_response_breaks_one_request() {
    let mut server = Server::new();
    let mut connection = started(&mut server);
    let ids = ["/1", "/2", "/3"].map(|path| connection.request(&fields(path), false, &mut server));
    server.give(0, &frame(4, &[]));
    server.answer(4, b"200", b"half");
    server.stream(4).end = Some(Read::Reset);
    server.answer(8, b"200", b"whole");
    connection.advance(&mut server).unwrap();
    assert_eq!(reason(&mut connection, ids[0]), Some(Reason::Protocol));
    assert_eq!(server.stream(0).was_reset, Some(0x10e));
    assert_eq!(server.stream(0).was_stopped, Some(0x10e));
    // What came before the break is not lost, and there is no false end.
    assert_eq!(reason(&mut connection, ids[1]), Some(Reason::Closed));
    assert_eq!(body(&mut connection, ids[1]), b"half");
    assert!(!connection.exchange(ids[1]).unwrap().body.is_ended());
    assert_eq!(body(&mut connection, ids[2]), b"whole");
}

#[test]
fn headers_larger_than_the_server_takes_are_refused_here() {
    let mut server = Server::new();
    server.streams.clear();
    let mut settings = vec![0];
    settings.extend(frame(4, &[6, 0x40, 100]));
    server.give(CONTROL, &settings);
    let mut connection = started(&mut server);
    let id = connection.request(&fields(&"x".repeat(100)), true, &mut server);
    assert_eq!(reason(&mut connection, id), Some(Reason::Protocol));
    let id = connection.request(&fields("/"), true, &mut server);
    assert_eq!(reason(&mut connection, id), None);
}

#[test]
fn a_control_stream_that_breaks_the_rules_ends_the_connection() {
    let settings = frame(4, &[]);
    let cases: [(&str, u32, Vec<u8>); 9] = [
        ("no settings", 0x10a, frame(7, &[0])),
        (
            "twice",
            0x105,
            [settings.clone(), settings.clone()].concat(),
        ),
        ("a body", 0x105, [settings.clone(), frame(0, b"x")].concat()),
        ("HTTP/2's setting", 0x109, frame(4, &[4, 1])),
        ("one setting twice", 0x109, frame(4, &[6, 1, 6, 1])),
        ("half a setting", 0x109, frame(4, &[6])),
        (
            "no request's ID",
            0x108,
            [settings.clone(), frame(7, &[3])].concat(),
        ),
        (
            "later ID",
            0x108,
            [settings.clone(), frame(7, &[0]), frame(7, &[4])].concat(),
        ),
        ("a huge frame", 0x107, vec![4, 0x80, 0xff, 0xff, 0xff]),
    ];
    for (name, code, bytes) in cases {
        for size in [1, bytes.len()] {
            let mut server = Server::new();
            server.streams.clear();
            server.give(CONTROL, &[0]);
            for part in bytes.chunks(size) {
                server.give(CONTROL, part);
            }
            let mut connection = Connection::new();
            let id = connection.request(&fields("/"), true, &mut server);
            assert!(connection.advance(&mut server).is_err(), "{name}");
            assert_eq!(connection.close_code(), code, "{name}");
            assert!(reason(&mut connection, id).is_some(), "{name}");
            assert!(connection.advance(&mut server).is_err(), "{name}");
        }
    }
    let mut server = Server::new();
    server.stream(CONTROL).end = Some(Read::End);
    assert!(Connection::new().advance(&mut server).is_err());
}

#[test]
fn other_streams_and_unknown_frames_are_ignored() {
    let mut server = Server::new();
    server.announced.extend([7, 11, 15]);
    // QPACK's streams have little to say without a table; the third type is reserved.
    server.give(7, &[2, 0x20]);
    server.give(11, &[3, 0x44]);
    server.give(15, &[0x21, 1, 2, 3]);
    server.give(15, &[0xff; 100]);
    server.give(CONTROL, &frame(0x21, &[9; 40_000]));
    let mut connection = started(&mut server);
    server.stream(15).end = Some(Read::End);
    connection.advance(&mut server).unwrap();
    // A push needs our permission.
    server.announced.push_back(19);
    server.give(19, &[1, 0]);
    assert!(connection.advance(&mut server).is_err());
    assert_eq!(connection.close_code(), 0x108);
}

/// Chrome's control stream against nginx, as the QUIC Interop Runner recorded it on 23 December
/// 2026 (its settings and one request), and the random numbers in it.
const RECORDED: &[u8] = b"\x00\x04\x1f\x01\x80\x01\x00\x00\x06\x80\x04\x00\x00\x07\x40\x64\x33\x01\
    \xc0\x00\x00\x15\xb5\x20\xe9\x36\xc0\x00\x00\x00\xf8\xe9\x37\xf1\
    \xc0\x00\x00\x1e\xc0\xe8\x47\xb4\x01\x6e\
    \x80\x0f\x07\x00\x07\x00u=0, i";

fn recorded_random() -> [u8; 16] {
    let mut random = [0; 16];
    let number = |identifier: u64| u32::try_from((identifier - 0x21) / 0x1f).unwrap();
    random[..4].copy_from_slice(&number(0x15_b520_e936).to_be_bytes());
    random[4..8].copy_from_slice(&0xf8e9_37f1_u32.to_be_bytes());
    random[8..12].copy_from_slice(&number(0x1e_c0e8_47b4).to_be_bytes());
    random[12] = 0xf1;
    random[13] = 0x6e;
    random
}

fn with_settings(settings: &[u8]) -> Server {
    let mut server = Server::new();
    server.streams.clear();
    server.give(CONTROL, &[0]);
    server.give(CONTROL, &frame(4, settings));
    server
}

fn page() -> Vec<Field> {
    let mut fields = fields("/page");
    fields.push(("priority".to_owned(), "u=0, i".to_owned()));
    fields
}

#[test]
fn it_begins_as_chrome_does() {
    // A table of no bytes, one of 4096, and none mentioned.
    let cases: [(&[u8], &[u8]); 3] = [
        (&[1, 0], &[2, 0x20]),
        (&[1, 0x50, 0, 7, 0x40, 100], &[2, 0x3f, 0xe1, 0x1f]),
        (&[6, 0x50, 0], &[]),
    ];
    for (settings, instructions) in cases {
        let mut server = with_settings(settings);
        let mut connection = Connection::like_chrome(recorded_random());
        connection.advance(&mut server).unwrap();
        // Nothing about the table before the first request.
        assert!(server.stream(ENCODER).sent.is_empty());
        connection.request(&page(), true, &mut server);
        // The settings leave alone; that is no reason to open another connection.
        assert!(RECORDED.starts_with(&server.stream(OURS).sent));
        assert_eq!(server.stream(OURS).sent.len(), RECORDED.len() - 12);
        assert!(server.stream(0).sent.is_empty());
        assert!(connection.is_holding() && connection.has_place());
        connection.advance(&mut server).unwrap();
        assert!(!connection.is_holding() && server.stream(0).is_finished);
        assert_eq!(server.stream(OURS).sent, RECORDED);
        let sent = &server.stream(ENCODER).sent;
        assert!(sent.starts_with(instructions), "{sent:x?}");
        assert_eq!(sent.len() > instructions.len(), instructions.len() == 4);
        assert!(server.stream(DECODER).sent.is_empty());
    }
}

#[test]
fn both_sides_use_their_tables() {
    let mut server = with_settings(&[1, 0x50, 0, 7, 0x40, 100]);
    server.allowed = 200;
    let mut connection = Connection::like_chrome([0; 16]);
    connection.advance(&mut server).unwrap();
    connection.advance(&mut server).unwrap();
    let mut decoder = qpack::Decoder::new(4_096, 100_000);
    let mut encoder = qpack::Encoder::default();
    encoder.allow(65_536, 100);
    server.announced.extend([7, 11]);
    server.give(7, &[3]);
    server.give(11, &[2]);
    let mut taken = 1;
    for n in 0..200 {
        let id = connection.request(&page(), true, &mut server);
        let instructions = server.stream(ENCODER).sent.split_off(taken);
        decoder.push(&instructions).unwrap();
        taken = server.stream(ENCODER).sent.len();
        let sent = server.stream(n * 4).sent.clone();
        assert!(n == 0 || sent.len() < 12, "{}", sent.len());
        let fields = decoder.section(n * 4, &sent[2..]).unwrap().unwrap();
        assert_eq!(fields[1], (":path".to_owned(), b"/page".to_vec()));
        server.give(7, &decoder.take_answers());

        // The answer comes before what it needs from the table.
        let value = format!("value {n}");
        let plain = NeverIndex(false);
        let answer = [
            (":status", &b"200"[..], plain),
            ("x-new", value.as_bytes(), plain),
        ];
        let section = encoder.section(n * 4, &answer);
        server.give(n * 4, &frame(1, &section));
        server.give(n * 4, &frame(0, b"body"));
        server.stream(n * 4).end = Some(Read::End);
        connection.advance(&mut server).unwrap();
        assert!(connection.exchange(id).unwrap().answer.is_none());
        server.give(11, &encoder.take_instructions());
        connection.advance(&mut server).unwrap();
        let exchange = connection.exchange(id).unwrap();
        let answer = exchange.answer.as_ref().unwrap();
        assert_eq!(answer.field("x-new"), Some(&*value));
        assert_eq!(body(&mut connection, id), b"body");
        let sent = std::mem::take(&mut server.stream(DECODER).sent);
        encoder.push(&sent[usize::from(n == 0)..]).unwrap();
        connection.forget(id, &mut server);
    }
}

#[test]
fn a_table_that_breaks_the_rules_ends_the_connection() {
    // The server's encoder stream, its decoder stream, a response.
    let cases: [(u64, &[u8], u32); 3] = [
        (7, &[2, 0x3f, 0xff, 0xff, 0xff, 0x7f], 0x201),
        (7, &[3, 0x84], 0x202),
        (0, &[1, 3, 0, 0, 0x80], 0x200),
    ];
    for (stream, bytes, code) in cases {
        let mut server = with_settings(&[]);
        let mut connection = Connection::like_chrome([0; 16]);
        let id = connection.request(&page(), true, &mut server);
        connection.advance(&mut server).unwrap();
        server.announced.push_back(7);
        server.give(stream, bytes);
        assert!(connection.advance(&mut server).is_err());
        assert_eq!(connection.close_code(), code);
        assert_eq!(reason(&mut connection, id), Some(Reason::Protocol));
    }
}

#[test]
fn no_more_responses_may_wait_for_the_table_than_we_allow() {
    let mut server = with_settings(&[]);
    server.allowed = 200;
    let mut connection = Connection::like_chrome([0; 16]);
    connection.advance(&mut server).unwrap();
    // It needs the first entry, which never comes.
    let answer = frame(1, &[2, 0, 0x80]);
    let ids: Vec<_> = (0..101)
        .map(|_| connection.request(&page(), true, &mut server))
        .collect();
    for n in 0..100 {
        server.give(n * 4, &answer);
    }
    connection.advance(&mut server).unwrap();
    // One that nobody wants any more does not count.
    connection.forget(ids[0], &mut server);
    server.give(400, &answer);
    connection.advance(&mut server).unwrap();
    let last = connection.request(&page(), true, &mut server);
    server.give(404, &answer);
    assert!(connection.advance(&mut server).is_err());
    assert_eq!(connection.close_code(), 0x200);
    assert_eq!(reason(&mut connection, last), Some(Reason::Protocol));
}
