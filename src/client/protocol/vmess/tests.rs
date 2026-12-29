use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use uuid::Uuid;
use zray_machine::{Host, SeededRandom};
use zray_simnet::hostile::{End, play};
use zray_simnet::messenger::{SESSION, Simple, Target as Messenger};
use zray_simnet::{Path, ServerId, Service, World};

use super::*;
use crate::client::driver::{Below, LayerStream};

const BODIES: [Body; 4] = [
    Body::Aes128Gcm,
    Body::Chacha20Poly1305,
    Body::Plain,
    Body::Raw,
];

fn user_key() -> [u8; 16] {
    [0x11; 16]
}

fn target() -> Target {
    Target::new(Host::parse("chat.example"), 443)
}

fn layer(body: Body) -> Box<dyn Layer> {
    let vmess = Vmess {
        user_key: user_key(),
        body,
    };
    vmess.open(COMMAND_TCP, Some(&target())).unwrap()
}

fn with_env<T>(seed: u64, run: impl FnOnce(&mut Env<'_>) -> T) -> T {
    run(&mut Env {
        now: Instant::now(),
        unix_time: Duration::from_secs(1_800_000_000),
        random: &mut SeededRandom(seed),
    })
}

#[test]
fn checksums_have_their_published_values() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(fnv1a(b""), 0x811c_9dc5);
    assert_eq!(fnv1a(b"foobar"), 0xbf9c_f968);
}

#[test]
fn settings_choose_the_body() {
    for (cipher, number, options) in [
        (VmessCipher::Aes128Gcm, 3, 13),
        (VmessCipher::Chacha20Poly1305, 4, 13),
        (VmessCipher::None, 5, 5),
        (VmessCipher::Zero, 5, 0),
    ] {
        let user = Uuid::from_bytes([9; 16]);
        let protocol = protocol(&VmessSettings { user, cipher }).unwrap();
        assert!(!format!("{protocol:?}").contains("user"), "{protocol:?}");
        let body = match cipher {
            VmessCipher::Aes128Gcm => Body::Aes128Gcm,
            VmessCipher::Chacha20Poly1305 => Body::Chacha20Poly1305,
            VmessCipher::None => Body::Plain,
            _ => Body::Raw,
        };
        assert_eq!((body.number(), body.options()), (number, options));
    }
}

/// Reads a request as the description says; the other side's state comes out.
fn accept(request: &mut Pipe, body: Body) -> Option<Open> {
    let front = request.peek(16 + 18 + 8)?.to_vec();
    let (ticket, rest) = front.split_at(16);
    let (length, nonce) = rest.split_at(18);
    let open = |labels, sealed: &[u8]| {
        let (key, iv) = part_key(&user_key(), &user_key(), labels, &[ticket, nonce]);
        let mut part = BytesMut::from(sealed);
        key.open(&iv, ticket, &mut part).expect("our user's key");
        part
    };
    let length = open(REQUEST_LENGTH, length);
    let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
    let whole = request.take(front.len() + length + TAG_LEN)?;
    let header = open(REQUEST_HEADER, &whole[front.len()..]);

    let mut plain: [u8; 16] = ticket.try_into().unwrap();
    Aes128::new(&derive_part(&user_key(), &[TICKET])).decrypt_block(&mut plain);
    assert_eq!(plain[..8], 1_800_000_000_u64.to_be_bytes());
    assert_eq!(plain[12..], crc32(&plain[..12]).to_be_bytes());

    let (fields, check) = header.split_at(header.len() - 4);
    assert_eq!(check, fnv1a(fields).to_be_bytes());
    assert_eq!(fields[0], 1);
    assert_eq!(fields[34], body.options());
    assert_eq!(fields[35] & 15, body.number());
    let mut destination = vec![0, COMMAND_TCP];
    put_target(&mut destination, &target()).unwrap();
    assert_eq!(fields[36..36 + destination.len()], destination[..]);
    assert_eq!(
        fields.len(),
        36 + destination.len() + usize::from(fields[35] >> 4)
    );

    let iv: [u8; 16] = fields[1..17].try_into().unwrap();
    let key: [u8; 16] = fields[17..33].try_into().unwrap();
    let answer_key: [u8; 16] = sha256(&key)[..16].try_into().unwrap();
    let answer_iv: [u8; 16] = sha256(&iv)[..16].try_into().unwrap();
    Some(Open {
        up: Direction::new(body, &answer_key, answer_iv),
        down: Direction::new(body, &key, iv),
        answer_key,
        mark: fields[33],
        next: if body == Body::Raw {
            Next::Raw
        } else {
            Next::Length
        },
        collector: Collector::default(),
        waiting: 0,
    })
}

/// The answer's header, with a command nobody asked for.
fn greeting(open: &Open) -> BytesMut {
    let header = [open.mark, 0, 1, 3, 7, 7, 7];
    let mut out = BytesMut::new();
    for (labels, part) in [
        (ANSWER_LENGTH, &(header.len() as u16).to_be_bytes()[..]),
        (ANSWER_HEADER, &header),
    ] {
        let (key, nonce) = part_key(&open.answer_key, &open.up.iv, labels, &[]);
        let start = out.len();
        out.extend_from_slice(part);
        key.seal(&nonce, &[], &mut out, start);
    }
    out
}

struct Server {
    body: Body,
    open: Option<Open>,
    inner: Duplex,
    target: Messenger,
}

impl Server {
    fn new(body: Body) -> Self {
        Self {
            body,
            open: None,
            inner: Duplex::default(),
            target: Messenger::default(),
        }
    }
}

impl Service for Server {
    fn advance(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        if self.open.is_none() {
            env.unix_time = Duration::from_secs(1_800_000_000);
            let Some(open) = accept(&mut wire.up, self.body) else {
                return Ok(());
            };
            wire.down.push(greeting(&open));
            self.open = Some(open);
        }
        let open = self.open.as_mut().unwrap();
        if !self.inner.up.is_ended() {
            open.receive(self.body, &mut self.inner.up, &mut wire.up)?;
        }
        self.target.advance(env, &mut self.inner)?;
        while wire.down.room() > 0
            && let Some(data) = self.inner.down.pop()
        {
            let mut out = BytesMut::new();
            open.put(self.body, env, data, &mut out);
            wire.down.push(out);
        }
        if self.inner.down.is_finished() {
            wire.down.finish();
        }
        Ok(())
    }
}

/// The client with a clock that says what the server expects.
struct At(Box<dyn Layer>);

impl Layer for At {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        env.unix_time = Duration::from_secs(1_800_000_000);
        self.0.advance(env, app, wire)
    }

    fn wake_at(&self) -> Option<Instant> {
        self.0.wake_at()
    }
}

fn session(seed: u64, body: Body, path: Path) -> World<Simple> {
    let client = Simple::new(ServerId(0), &[], move || Box::new(At(layer(body))));
    let mut world = World::new(seed, client);
    let id = world.add_server(path);
    world.listen(id, move || Box::new(Server::new(body)));
    world.client.ask(Duration::ZERO, &SESSION);
    world
}

#[test]
fn vmess_adds_no_round_trip() {
    for body in BODIES {
        let mut world = session(1, body, Path::default());
        world.run(Duration::from_secs(30));
        assert!(world.client.is_done(), "{body:?}");
        let first = &world.client.timings()[0];
        let took = first.done.unwrap() - first.asked;
        assert_eq!(took, Duration::from_millis(160), "{body:?}");
    }
}

#[test]
fn lossy_networks_change_nothing_but_time() {
    for seed in 0..32 {
        let body = BODIES[seed as usize % 4];
        let run = || {
            let path = Path {
                loss: 30,
                loss_run: 300,
                reorder: 20,
                jitter: Duration::from_millis(30),
                rate: Some(400_000),
                ..Path::default()
            };
            let mut world = session(seed, body, path);
            world.run(Duration::from_secs(300));
            assert!(world.client.is_done(), "seed {seed}");
            world.net().trace().digest()
        };
        assert_eq!(run(), run(), "seed {seed}");
    }
}

/// A client past its request, whose random numbers repeat, and the whole answer to it.
fn answered(body: Body, chunks: &[usize], is_ended: bool) -> (At, BytesMut) {
    let mut client = At(layer(body));
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    app.up.push_slice(b"question");
    let mut answer = BytesMut::new();
    with_env(3, |env| {
        client.advance(env, &mut app, &mut wire).unwrap();
        let mut server = accept(&mut wire.up, body).unwrap();
        answer.extend_from_slice(&greeting(&server));
        for &size in chunks {
            server.put(
                body,
                env,
                BytesMut::from(&vec![b'x'; size][..]),
                &mut answer,
            );
        }
        if is_ended {
            server.up.seal(env, &[], &mut answer);
        }
    });
    (client, answer)
}

#[test]
fn a_damaged_answer_never_hangs_or_panics() {
    for body in BODIES {
        let sizes = [1, 700, 40_000, 3];
        for is_ended in [body != Body::Raw, false] {
            let (mut client, whole) = answered(body, &sizes, is_ended);
            assert_eq!(
                play(0, &mut client, b"", &whole),
                End::Finished(40_704),
                "{body:?}"
            );
        }
        for seed in 1..2_000 {
            let (mut client, whole) = answered(body, &[1, 700, 40], body != Body::Raw);
            play(seed, &mut client, b"", &whole);
        }
    }
}

#[test]
fn every_end_has_its_reason() {
    let reason = |change: fn(&mut BytesMut)| {
        let (mut client, mut answer) = answered(Body::Aes128Gcm, &[50, 60], true);
        change(&mut answer);
        match play(0, &mut client, b"", &answer) {
            End::Failed(error) => error.reason,
            End::Finished(count) => panic!("finished after {count}"),
        }
    };
    assert_eq!(reason(|answer| answer.clear()), Reason::Closed);
    assert_eq!(reason(|answer| answer.truncate(20)), Reason::Closed);
    assert_eq!(reason(|answer| answer.fill(7)), Reason::Protocol);
    // The first chunk's payload, behind both parts of the header and the chunk's length.
    assert_eq!(reason(|answer| answer[18 + 23 + 2] ^= 1), Reason::Protocol);
}

/// Says all it has and then that it gave the rest up.
struct GivenUp(BytesMut);

impl AsyncRead for GivenUp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.0.is_empty() {
            return Poll::Ready(Err(DialError::unread().into_io()));
        }
        let count = buf.remaining().min(self.0.len());
        buf.put_slice(&self.0.split_to(count));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for GivenUp {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Below for GivenUp {}

/// The answer is given up in the middle of a chunk. That is no fault of the server, as an end there
/// would be.
#[tokio::test]
async fn an_answer_that_is_given_up_inside_a_chunk_says_why() {
    for body in BODIES {
        let (client, mut answer) = answered(body, &[700, 700], false);
        answer.truncate(answer.len() - 100);
        let mut stream = LayerStream::new(Box::new(client), GivenUp(answer));
        let mut got = Vec::new();
        let error = stream.read_to_end(&mut got).await.unwrap_err();
        let reason = DialError::from_io(Stage::Proxy, &error).reason;
        assert_eq!(reason, Reason::Unread, "{body:?}");
        // Without chunks the bytes are the answer's own.
        let whole = if body == Body::Raw { 1_300 } else { 700 };
        assert_eq!(got.len(), whole, "{body:?}");
    }
}

/// More chunks than the counter in the nonce has numbers.
#[test]
fn the_chunk_counter_wraps() {
    let mut sealer = Direction::new(Body::Chacha20Poly1305, &[1; 16], [2; 16]);
    let mut opener = Direction::new(Body::Chacha20Poly1305, &[1; 16], [2; 16]);
    sealer.chunks = u16::MAX;
    opener.chunks = u16::MAX;
    with_env(1, |env| {
        for _ in 0..3 {
            let mut out = BytesMut::new();
            sealer.seal(env, b"payload", &mut out);
            let (padding, _) = opener.shape.next();
            let mut chunk = out.split_off(2);
            chunk.truncate(chunk.len() - padding);
            opener.open(&mut chunk).unwrap();
            assert_eq!(&chunk[..], b"payload");
        }
    });
}

/// Over WebSocket and gRPC, whose frames are limited.
#[test]
fn a_sealed_piece_fills_the_frame_below() {
    for body in BODIES {
        let mut client = layer(body);
        assert_eq!(client.max_piece(usize::MAX), usize::MAX);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        app.up.push_slice(b"first");
        with_env(5, |env| {
            client.advance(env, &mut app, &mut wire).unwrap();
            for below in [16_376, 16_367, 1_000].repeat(100) {
                wire.up.skip(wire.up.len());
                app.up.push_slice(&vec![1; client.max_piece(below)]);
                client.advance(env, &mut app, &mut wire).unwrap();
                assert_eq!(wire.up.len(), below, "{body:?}");
            }
        });
    }
}

/// A buffer that grew while a chunk of data was sealed may have been copied, and is far larger than
/// its content.
#[test]
fn a_chunk_is_sealed_where_it_was_put() {
    for body in [Body::Aes128Gcm, Body::Chacha20Poly1305, Body::Plain] {
        let mut client = layer(body);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        app.up.push_slice(b"first");
        with_env(5, |env| {
            client.advance(env, &mut app, &mut wire).unwrap();
            for size in [1, 1_000, MAX_CHUNK, MAX_CHUNK + 1, 3 * MAX_CHUNK] {
                wire.up.skip(wire.up.len());
                app.up.push_slice(&vec![1; size]);
                client.advance(env, &mut app, &mut wire).unwrap();
                let sealed = wire.up.pop().unwrap();
                let around = LENGTH_LEN + TAG_LEN + PADDING_LIMIT;
                let most = size + size.div_ceil(MAX_CHUNK) * around;
                assert!(sealed.capacity() <= most, "{body:?}, {size}");
            }
        });
    }
}

/// While the wire is full, pieces wait; each was measured for its own place in the line.
#[test]
fn pieces_that_wait_fill_their_frames_too() {
    const FRAME: usize = 16_376;
    for body in BODIES {
        let mut client = layer(body);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        app.up.push_slice(b"first");
        with_env(6, |env| {
            client.advance(env, &mut app, &mut wire).unwrap();
            wire.up.skip(wire.up.len());
            let mut sent = 0;
            for _ in 0..50 {
                while app.up.room() > 0 {
                    app.up.push_slice(&vec![1; client.max_piece(FRAME)]);
                    sent += 1;
                    client.advance(env, &mut app, &mut wire).unwrap();
                }
                assert!(app.up.chunks() > 1, "{body:?}: nothing waits");
                for _ in 0..3 {
                    assert_eq!(wire.up.pop().unwrap().len(), FRAME, "{body:?}");
                    sent -= 1;
                }
                client.advance(env, &mut app, &mut wire).unwrap();
            }
            while let Some(frame) = wire.up.pop() {
                assert_eq!(frame.len(), FRAME, "{body:?}");
                sent -= 1;
                client.advance(env, &mut app, &mut wire).unwrap();
            }
            assert_eq!(sent, 0, "{body:?}");
        });
    }
}

/// A look ahead changes nothing for the server: it draws the same numbers in the same order.
#[test]
fn looking_ahead_keeps_the_order() {
    for is_padded in [true, false] {
        let mut usual = Shape::new(&[7; 16], is_padded);
        let mut looking = Shape::new(&[7; 16], is_padded);
        for round in 0..200 {
            looking.look(round % 5);
            let padding = looking.padding_after(0);
            let next = looking.next();
            assert_eq!((next, padding), (usual.next(), next.0), "{round}");
        }
    }
}

/// Of any length, waiting or not, in one frame or without frames.
#[test]
fn a_server_reads_chunks_of_every_length() {
    for body in [Body::Aes128Gcm, Body::Chacha20Poly1305, Body::Plain] {
        let (key, iv) = ([1; 16], [2; 16]);
        with_env(8, |env| {
            let mut out = BytesMut::new();
            let mut open = Open {
                up: Direction::new(body, &key, iv),
                down: Direction::new(body, &key, iv),
                answer_key: key,
                mark: 0,
                next: Next::AnswerLength,
                collector: Collector::default(),
                waiting: 0,
            };
            let mut sent = Vec::new();
            for size in [
                1,
                100,
                MAX_CHUNK,
                MAX_CHUNK + 1,
                16_300,
                16_330,
                16_358,
                16_368,
                16_384,
                70_000,
            ] {
                let data = vec![size as u8; size];
                sent.extend_from_slice(&data);
                open.put(body, env, BytesMut::from(&data[..]), &mut out);
            }
            let mut got = Vec::new();
            while !out.is_empty() {
                let (padding, mask) = open.down.shape.next();
                let length = usize::from(u16::from_be_bytes([out[0], out[1]]) ^ mask);
                assert!(length <= MAX_SEALED, "{body:?}: {length}");
                let mut chunk = out.split_to(LENGTH_LEN + length).split_off(LENGTH_LEN);
                chunk.truncate(length - padding);
                open.down.open(&mut chunk).unwrap();
                got.extend_from_slice(&chunk);
            }
            assert_eq!(got, sent, "{body:?}");
        });
    }
}
