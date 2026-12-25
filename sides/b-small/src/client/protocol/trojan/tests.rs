use std::time::Duration;

use zray_machine::{Host, SeededRandom};
use zray_simnet::hostile::{End, play};
use zray_simnet::messenger::{SESSION, Simple, Target as Messenger};
use zray_simnet::{Path, ServerId, Service, World};

use super::super::late_end::QUIET;
use super::*;

/// SHA-224 of "password", in hex: `printf password | openssl dgst -sha224`.
const USER: &str = "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01";

fn trojan() -> Box<dyn ProxyProtocol> {
    protocol(&TrojanSettings {
        password: "password".to_owned(),
    })
    .unwrap()
}

fn target() -> Target {
    Target::new(Host::parse("chat.example"), 443)
}

fn layer() -> Box<dyn Layer> {
    trojan().tcp(&target()).unwrap()
}

fn request(command: u8) -> Vec<u8> {
    let mut out = format!("{USER}\r\n").into_bytes();
    out.extend_from_slice(&[command, 3, 12]);
    out.extend_from_slice(b"chat.example\x01\xbb\r\n");
    out
}

#[derive(Default)]
struct Server {
    is_known: bool,
    target: Messenger,
}

impl Service for Server {
    fn advance(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        if !self.is_known {
            let expected = request(1);
            let Some(head) = wire.up.take(expected.len()) else {
                return Ok(());
            };
            assert_eq!(head[..], expected[..]);
            self.is_known = true;
        }
        self.target.advance(env, wire)
    }
}

fn session(seed: u64, path: Path) -> World<Simple> {
    let mut world = World::new(seed, Simple::new(ServerId(0), &[], layer));
    let id = world.add_server(path);
    world.listen(id, || Box::new(Server::default()));
    world.client.ask(Duration::ZERO, &SESSION);
    world
}

#[test]
fn trojan_adds_no_round_trip() {
    let mut world = session(1, Path::default());
    world.run(Duration::from_secs(30));
    assert!(world.client.is_done());
    let first = &world.client.timings()[0];
    assert_eq!(
        first.done.unwrap() - first.asked,
        Duration::from_millis(160)
    );
}

#[test]
fn lossy_networks_change_nothing_but_time() {
    for seed in 0..30 {
        let run = || {
            let path = Path {
                loss: 30,
                loss_run: 300,
                reorder: 20,
                jitter: Duration::from_millis(30),
                rate: Some(400_000),
                ..Path::default()
            };
            let mut world = session(seed, path);
            world.run(Duration::from_secs(300));
            assert!(world.client.is_done(), "seed {seed}");
            world.net().trace().digest()
        };
        assert_eq!(run(), run(), "seed {seed}");
    }
}

#[test]
fn a_hangup_without_an_answer_is_an_error() {
    let End::Failed(error) = play(0, &mut *layer(), b"question", b"") else {
        panic!("no error");
    };
    assert_eq!(error.reason, Reason::Closed);
    assert_eq!(play(0, &mut *layer(), b"question", b"x"), End::Finished(1));
}

fn framed(packets: &[(&str, usize)]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(host, size) in packets {
        address::put(&mut out, &Target::new(Host::parse(host), 53)).unwrap();
        out.extend_from_slice(&(size as u16).to_be_bytes());
        out.extend_from_slice(CRLF);
        out.extend_from_slice(&vec![b'x'; size]);
    }
    out
}

#[test]
fn datagrams_come_out_whole_whatever_the_chunks() {
    let bytes = framed(&[("192.0.2.1", 5), ("chat.example", 0), ("2001:db8::1", 900)]);
    let mut pipe = Pipe::default();
    let mut got = Vec::new();
    for byte in bytes {
        pipe.push_slice(&[byte]);
        while let Some(packet) = take_datagram(&mut pipe).unwrap() {
            got.push((packet.peer.host.to_string(), packet.payload.len()));
        }
    }
    let expected = [
        ("192.0.2.1", 5),
        ("chat.example", 0),
        ("[2001:db8::1]", 900),
    ];
    assert_eq!(got, expected.map(|(host, size)| (host.to_owned(), size)));
}

#[test]
fn the_request_and_the_first_datagram_leave_together() {
    let Udp::Stream(mut layer) = trojan().udp(&target(), [0; 8]).unwrap() else {
        panic!("not a stream");
    };
    let (mut app, mut wire) = (PacketDuplex::default(), Duplex::default());
    // A name that does not fit costs only its own datagram.
    for peer in [Target::new(Host::Domain("x".repeat(256)), 53), target()] {
        app.up.push(Packet {
            payload: Bytes::from_static(b"hi"),
            peer,
        });
    }
    let env = &mut Env {
        now: Instant::now(),
        unix_time: Duration::ZERO,
        random: &mut SeededRandom(1),
    };
    layer.advance(env, &mut app, &mut wire).unwrap();
    let mut expected = request(3);
    expected.extend_from_slice(b"\x03\x0cchat.example\x01\xbb\x00\x02\r\nhi");
    assert_eq!(wire.up.pop().as_deref(), Some(&expected[..]));
}

/// Damaged datagrams and web pages: an error or datagrams, never a panic or a stuck pipe.
#[test]
fn nonsense_instead_of_datagrams_is_an_error() {
    use zray_machine::Random;
    let page = b"HTTP/1.1 400 Bad Request\r\n\r\n";
    let mut pipe = Pipe::default();
    pipe.push_slice(page);
    assert_eq!(
        take_datagram(&mut pipe).unwrap_err().reason,
        Reason::Protocol
    );
    let whole = framed(&[("192.0.2.1", 50), ("chat.example", 700), ("2001:db8::1", 9)]);
    for seed in 0..20_000 {
        let mut random = SeededRandom(seed);
        let mut bytes = whole.clone();
        for _ in 0..3 {
            let mut dice = [0; 3];
            random.fill(&mut dice);
            let at = usize::from(u16::from_be_bytes([dice[0], dice[1]])) % bytes.len();
            bytes[at] = dice[2];
        }
        let mut pipe = Pipe::default();
        pipe.push_slice(&bytes);
        while let Ok(Some(_)) = take_datagram(&mut pipe) {}
        assert!(pipe.room() > 0, "seed {seed}");
    }
}

/// Some servers drop the rest of the answer when our side ends.
#[test]
fn the_end_of_the_question_waits_for_the_answer() {
    let start = Instant::now();
    let mut layer = layer();
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    app.up.push_slice(b"question");
    app.up.finish();
    for (after, is_over) in [(Duration::ZERO, false), (QUIET, true)] {
        let mut env = Env {
            now: start + after,
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(5),
        };
        layer.advance(&mut env, &mut app, &mut wire).unwrap();
        assert!(!wire.up.is_empty());
        assert_eq!(wire.up.is_ended(), is_over);
        assert_eq!(layer.wake_at(), (!is_over).then_some(start + QUIET));
    }
}
