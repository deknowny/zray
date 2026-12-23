//! Requests against a server that lives in the test: it reads and writes the bytes of RFC 9114
//! itself, takes as much as the test lets it, and answers in pieces.

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
use zray_http3::connection::{Connection, Field, RequestId};
use zray_http3::message;
use zray_http3::qpack::{self, NeverIndex};
use zray_machine::quic::{QuicStreams, Read, Stopped};
use zray_machine::varint;
use zray_machine::{Pipe, Reason};

/// The client's one unidirectional stream, and the first of the server's.
const OURS: u64 = 2;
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
        Some(OURS)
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

#[test]
fn a_reader_that_does_not_read_stops_the_server() {
    let mut server = Server::new();
    let mut connection = started(&mut server);
    let id = connection.request(&fields("/"), true, &mut server);
    server.answer(0, b"200", &[7; 1_000_000]);
    server.stream(0).end = Some(Read::End);
    connection.advance(&mut server).unwrap();
    let mut received = 0;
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
}

#[test]
fn goaway_ends_only_what_the_server_did_not_take() {
    let mut server = Server::new();
    let mut connection = started(&mut server);
    let kept = connection.request(&fields("/1"), true, &mut server);
    let lost = connection.request(&fields("/2"), true, &mut server);
    server.give(CONTROL, &frame(7, &[4]));
    connection.advance(&mut server).unwrap();
    assert!(connection.is_leaving() && !connection.has_place());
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
    // QPACK's encoder and decoder, and a reserved type.
    for (stream, kind) in [(7, 2), (11, 3), (15, 0x21)] {
        server.give(stream, &[kind, 1, 2, 3]);
        server.give(stream, &[0xff; 100]);
    }
    server.give(CONTROL, &frame(0x21, &[9; 40_000]));
    let mut connection = started(&mut server);
    server.stream(7).end = Some(Read::End);
    connection.advance(&mut server).unwrap();
    // A push needs our permission.
    server.announced.push_back(19);
    server.give(19, &[1, 0]);
    assert!(connection.advance(&mut server).is_err());
    assert_eq!(connection.close_code(), 0x108);
}
