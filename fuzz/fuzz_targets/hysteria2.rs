//! A server's bytes against the Hysteria 2 client: its streams and datagrams, in any order and
//! in any pieces. The input is a list of steps, see [`step`].
#![no_main]

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use libfuzzer_sys::fuzz_target;
use zray_hysteria2::client::{Client, Credentials, SessionId};
use zray_hysteria2::qpack::NeverIndex;
use zray_hysteria2::quic::{Quic, QuicStreams, Read, Stopped};
use zray_hysteria2::salamander::Salamander;
use zray_hysteria2::{frame, http3, varint};
use zray_machine::{Env, Host, Packet, SeededRandom, StreamId, StreamState, Streams, Target};

/// The client's first stream asks to be let in, the second one is the application's.
const LOGIN: u32 = 0;
const TCP: u32 = 1;
/// Streams the server opened start here.
const SERVER: u32 = 1_000;
const CONTROL: u32 = 2_000;
/// The bytes of HTTP/3's HEADERS frame.
const HEADERS: u64 = 1;

/// What the server has sent on one stream and the client has not read.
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
    datagrams: VecDeque<Bytes>,
    /// It takes nothing on its streams for now.
    full: bool,
}

impl Server {
    fn give(&mut self, stream: u32, data: &[u8]) -> bool {
        let incoming = self.incoming.entry(stream).or_default();
        let is_open = incoming.end.is_none();
        if is_open && !data.is_empty() {
            incoming.chunks.push_back(Bytes::copy_from_slice(data));
        }
        is_open
    }

    fn end(&mut self, stream: u32, end: Read) {
        let incoming = self.incoming.entry(stream).or_default();
        if end == Read::Reset {
            incoming.chunks.clear();
        }
        incoming.end.get_or_insert(end);
    }
}

impl QuicStreams for Server {
    type Stream = u32;

    fn open_bi(&mut self) -> Option<u32> {
        self.opened += 1;
        Some(self.opened - 1)
    }

    fn open_uni(&mut self) -> Option<u32> {
        Some(CONTROL)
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
            return Read::Data(data);
        }
        incoming.end.clone().unwrap_or(Read::Blocked)
    }

    fn write(&mut self, stream: u32, data: &[u8]) -> Result<usize, Stopped> {
        let is_full = self.full && stream != CONTROL;
        Ok(if is_full { 0 } else { data.len() })
    }

    fn finish(&mut self, _: u32) {}
    fn reset(&mut self, _: u32, _: u32) {}
    fn stop(&mut self, _: u32, _: u32) {}
}

impl Quic for Server {
    fn max_datagram_size(&mut self) -> Option<usize> {
        Some(1_200)
    }

    fn send_datagram(&mut self, datagram: Bytes) {
        assert!(datagram.len() <= 1_200);
    }

    fn read_datagram(&mut self) -> Option<Bytes> {
        self.datagrams.pop_front()
    }
}

struct Play {
    server: Server,
    client: Client<u32>,
    streams: Streams,
    tcp: StreamId,
    udp: SessionId,
    target: Target,
    /// Everything the server sent on the application's stream, and what came out of it.
    sent: Vec<u8>,
    received: Vec<u8>,
    datagram_bytes: usize,
    has_failed: bool,
}

/// One thing that happens: the server sends or ends something, or the application moves.
fn step(play: &mut Play, kind: u8, data: &[u8]) {
    let server = &mut play.server;
    match kind % 12 {
        0 => {
            server.give(LOGIN, data);
        }
        // Whole frames of headers: most of the parser is behind them.
        1 => {
            let mut frame = Vec::new();
            varint::put(&mut frame, HEADERS);
            varint::put(&mut frame, data.len() as u64);
            frame.extend_from_slice(data);
            server.give(LOGIN, &frame);
        }
        2 | 3 => {
            // "Connected", no message, no padding; then the target's bytes.
            let is_good = kind % 12 == 3 && play.sent.is_empty();
            let head: &[u8] = if is_good { &[0, 0, 0] } else { &[] };
            let bytes = [head, data].concat();
            if server.give(TCP, &bytes) {
                play.sent.extend_from_slice(&bytes);
            }
        }
        4 => {
            server.announced += 1;
            server.give(SERVER + server.announced - 1, data);
        }
        5 => {
            play.datagram_bytes += data.len();
            server.datagrams.push_back(Bytes::copy_from_slice(data));
        }
        // To the session that there is, one of a few packets in a few fragments.
        6 => {
            let [head, payload @ ..] = data else {
                return;
            };
            let (packet, index, count) = (head >> 6, head >> 3 & 7, head & 7);
            play.datagram_bytes += payload.len();
            let mut datagram = vec![0, 0, 0, 1, 0, packet, index, count, 9];
            datagram.extend_from_slice(b"1.2.3.4:5");
            datagram.extend_from_slice(payload);
            server.datagrams.push_back(datagram.into());
        }
        7 => server.end(u32::from(data.len() % 2 == 1), Read::End),
        8 => server.end(u32::from(data.len() % 2 == 1), Read::Reset),
        9 => server.full = !server.full,
        10 => {
            if let Some(entry) = play.streams.get_mut(play.tcp) {
                if data.is_empty() {
                    entry.pipes.up.finish();
                } else if !entry.pipes.up.is_ended() {
                    entry.pipes.up.push_slice(data);
                }
            }
        }
        _ => {
            if let Some(packets) = play.client.udp(play.udp)
                && packets.up.room() > 0
            {
                packets.up.push(Packet {
                    payload: Bytes::copy_from_slice(data),
                    peer: play.target.clone(),
                });
            }
        }
    }
}

fn advance(play: &mut Play, env: &mut Env<'_>) {
    let result = play
        .client
        .advance(env, &mut play.server, &mut play.streams);
    assert!(result.is_err() || !play.has_failed, "an error is final");
    play.has_failed = result.is_err();
    if let Some(entry) = play.streams.get_mut(play.tcp) {
        while let Some(chunk) = entry.pipes.down.pop() {
            assert!(entry.state != StreamState::Opening);
            play.received.extend_from_slice(&chunk);
        }
    }
    if let Some(packets) = play.client.udp(play.udp) {
        while let Some(packet) = packets.down.pop() {
            // Every byte of a datagram is used once.
            play.datagram_bytes = play
                .datagram_bytes
                .checked_sub(packet.payload.len())
                .expect("more came out than was sent");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let [first, steps @ ..] = data else {
        return;
    };
    Salamander::new(b"password").unwrap(&mut BytesMut::from(steps));

    let target = Target::new(Host::parse("chat.example"), 443);
    let mut client = Client::new(Credentials {
        auth: "password".to_owned(),
        receive_rate: None,
    });
    let mut streams = Streams::default();
    let mut play = Play {
        server: Server::default(),
        tcp: client.open_tcp(&mut streams, target.clone()),
        udp: client.open_udp(),
        client,
        streams,
        target,
        sent: Vec::new(),
        received: Vec::new(),
        datagram_bytes: 0,
        has_failed: false,
    };
    // Half of the inputs begin after the door.
    if first % 2 == 0 {
        let answer = http3::request(&[
            (":status", b"233", NeverIndex(false)),
            ("hysteria-udp", b"true", NeverIndex(false)),
            ("hysteria-cc-rx", b"auto", NeverIndex(false)),
        ]);
        play.server.give(LOGIN, &answer);
    }
    let mut random = SeededRandom(u64::from(*first));
    let mut env = Env {
        now: Instant::now(),
        unix_time: Duration::ZERO,
        random: &mut random,
    };
    advance(&mut play, &mut env);
    let mut steps = steps;
    while let [kind, length, rest @ ..] = steps {
        // Short ones leave room for many steps.
        let length = usize::from(*length) % 64;
        let (data, rest) = rest.split_at(rest.len().min(length));
        steps = rest;
        step(&mut play, *kind, data);
        advance(&mut play, &mut env);
    }

    // The application has what follows the answer, however it was cut.
    if !play.received.is_empty() {
        let mut body = &play.sent[..];
        let answer = frame::take_tcp_response(&mut body);
        assert!(matches!(answer, Ok(Some(answer)) if answer.connected));
        assert!(body.starts_with(&play.received));
    }
});
