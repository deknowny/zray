//! A server's bytes against the HTTP/3 client: its streams in any order and in any pieces. The
//! input is a list of steps, see [`step`].
#![no_main]

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use zray_http3::connection::{Connection, RequestId};
use zray_http3::message;
use zray_http3::qpack::NeverIndex;
use zray_machine::varint;
use zray_machine::Pipe;
use zray_machine::quic::{QuicStreams, Read, Stopped};

/// Streams the server opened start here; the client's requests have 0, 1, 2.
const SERVER: u32 = 1_000;
const OURS: u32 = 2_000;
const REQUESTS: u32 = 3;

#[derive(Default)]
struct Incoming {
    chunks: VecDeque<Bytes>,
    end: Option<Read>,
}

/// A connection where the fuzzer is the server.
#[derive(Default)]
struct Server {
    opened: u32,
    announced: u32,
    accepted: u32,
    incoming: BTreeMap<u32, Incoming>,
    /// Bytes given and not taken.
    waiting: usize,
    full: bool,
    refuses: bool,
}

impl Server {
    fn give(&mut self, stream: u32, data: &[u8]) {
        let incoming = self.incoming.entry(stream).or_default();
        if incoming.end.is_none() && !data.is_empty() {
            incoming.chunks.push_back(Bytes::copy_from_slice(data));
            self.waiting += data.len();
        }
    }
}

impl QuicStreams for Server {
    type Stream = u32;

    fn open_bi(&mut self) -> Option<u32> {
        self.opened += 1;
        Some(self.opened - 1)
    }

    fn open_uni(&mut self) -> Option<u32> {
        Some(OURS)
    }

    fn accept_uni(&mut self) -> Option<u32> {
        (self.accepted < self.announced).then(|| {
            self.accepted += 1;
            SERVER + self.accepted - 1
        })
    }

    fn read(&mut self, stream: u32, max: usize) -> Read {
        assert!(max > 0, "a read of nothing never ends");
        let incoming = self.incoming.entry(stream).or_default();
        if let Some(chunk) = incoming.chunks.front_mut() {
            let data = chunk.split_to(max.min(chunk.len()));
            if chunk.is_empty() {
                incoming.chunks.pop_front();
            }
            self.waiting -= data.len();
            return Read::Data(data);
        }
        incoming.end.clone().unwrap_or(Read::Blocked)
    }

    fn write(&mut self, stream: u32, data: &[u8]) -> Result<usize, Stopped> {
        if stream == OURS {
            return Ok(data.len());
        }
        if self.refuses {
            return Err(Stopped);
        }
        Ok(if self.full {
            data.len() / 2
        } else {
            data.len()
        })
    }

    fn finish(&mut self, _: u32) {}
    fn reset(&mut self, _: u32, _: u32) {}
    fn stop(&mut self, _: u32, _: u32) {}
}

fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    varint::put(&mut out, kind);
    varint::put(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

/// One thing the server does; `on` chooses the stream.
fn step(server: &mut Server, what: u8, on: u8, data: &[u8]) {
    let stream = match u32::from(on) % (REQUESTS + 4) {
        request if request < REQUESTS => request,
        own => SERVER + own - REQUESTS,
    };
    match what % 11 {
        0 => server.give(stream, data),
        1 => server.give(stream, &frame(0, data)),
        2 => server.give(stream, &frame(1, data)),
        3 => {
            let status: &[u8] = if on >= 128 { b"103" } else { b"200" };
            let fields = [
                (":status", status, NeverIndex(false)),
                ("x", data, NeverIndex(false)),
            ];
            server.give(stream, &message::request(&fields));
        }
        4 => server.give(stream, &frame(u64::from(on % 16), data)),
        // The control stream, as it should begin.
        5 => server.give(stream, &message::control_stream()),
        6 => server.announced = (server.announced + 1).min(100),
        7 => server.full = !server.full,
        8 => server.refuses = true,
        // A table both sides may use.
        9 => server.give(stream, &[0, 4, 5, 1, 0x50, 0, 7, 16]),
        _ => {
            let end = if on >= 128 { Read::End } else { Read::Reset };
            server
                .incoming
                .entry(stream)
                .or_default()
                .end
                .get_or_insert(end);
        }
    }
}

fuzz_target!(|input: &[u8]| {
    let mut server = Server::default();
    let is_chrome = input.first().is_some_and(|first| first % 2 == 0);
    let mut connection = if is_chrome {
        Connection::like_chrome([7; 16])
    } else {
        Connection::new()
    };
    let field = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    let fields = [
        field(":method", "POST"),
        field(":path", "/"),
        field("priority", "u=1, i"),
    ];
    let ids: Vec<RequestId> = (0..REQUESTS)
        .map(|number| connection.request(&fields, number == 0, &mut server))
        .collect();
    let (mut given, mut received) = (0, 0);
    let mut rest = input;
    while let [what, on, length, after @ ..] = rest {
        let (data, after) = after.split_at(usize::from(*length).min(after.len()));
        rest = after;
        let before = server.waiting;
        step(&mut server, *what, *on, data);
        given += server.waiting - before;

        let result = connection.advance(&mut server);
        for id in &ids {
            let mut up = Pipe::default();
            up.push_slice(data);
            connection.send_from(*id, &mut up, &mut server);
            let Some(exchange) = connection.exchange(*id) else {
                panic!("a request nobody forgot is gone");
            };
            assert!(exchange.answer.is_some() || exchange.body.is_empty());
            assert!(exchange.broken.is_none() || !exchange.body.is_ended());
            assert!(result.is_ok() || exchange.broken.is_some() || exchange.body.is_ended());
            while let Some(chunk) = exchange.body.pop() {
                received += chunk.len();
            }
        }
        assert!(received <= given, "{received} bytes out of {given}");
        assert!(connection.is_leaving() || result.is_ok());
    }
    for id in ids {
        connection.forget(id, &mut server);
    }
    assert!(connection.is_unused());
});
