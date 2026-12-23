//! Protocol machines without sockets: over networks that repeat from a seed, and against
//! servers that send nonsense.

use std::time::Duration;

use bytes::BytesMut;
use zray::client::protocol::protocol;
use zray::client::{ServerSettings, StreamServer};
use zray::link::{Link, parse_subscription};
use zray_machine::{DialError, Duplex, Env, Host, Layer, Reason, Stage, Target};
use zray_simnet::hostile::{End, play};
use zray_simnet::messenger::{SESSION, Simple, Target as Messenger};
use zray_simnet::{Censor, Freeze, Path, Service, World};

const USER: &str = "5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a";
const USER_BYTES: [u8; 16] = [
    0x5b, 0x0c, 0x4a, 0x8e, 0x93, 0xf1, 0x4d, 0x27, 0x8c, 0x6a, 0x1f, 0x2e, 0x3d, 0x4c, 0x5b, 0x6a,
];
const PLAIN: &str = "encryption=none&type=tcp&security=none";
const VISION: &str = "encryption=none&type=tcp&security=tls&sni=front.test&flow=xtls-rprx-vision";

fn server(query: &str) -> StreamServer {
    let link = Link::parse(&format!("vless://{USER}@192.0.2.1:443?{query}#x")).unwrap();
    match link.settings {
        ServerSettings::Stream(server) => *server,
        other => panic!("not a stream server: {other:?}"),
    }
}

fn layer(query: &str) -> Box<dyn Layer> {
    let target = Target::new(Host::parse("chat.example"), 443);
    protocol(&server(query)).unwrap().tcp(&target).unwrap()
}

/// A VLESS server for one user in front of the messenger's target, written from the
/// description at the top of `client/protocol/vless.rs`.
#[derive(Default)]
struct VlessServer {
    known: bool,
    target: Messenger,
}

impl Service for VlessServer {
    fn advance(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        if !self.known {
            let mut expected = vec![0];
            expected.extend_from_slice(&USER_BYTES);
            // No addons, TCP, port 443, a name.
            expected.extend_from_slice(&[0, 1, 1, 187, 2, 12]);
            expected.extend_from_slice(b"chat.example");
            let Some(head) = wire.up.take(expected.len()) else {
                return Ok(());
            };
            if head[..] != expected[..] {
                return Err(DialError::new(
                    Stage::Proxy,
                    Reason::Auth,
                    "another request",
                ));
            }
            self.known = true;
            wire.down.push(BytesMut::from(&[0, 0][..]));
        }
        self.target.advance(env, wire)
    }
}

fn session(seed: u64, path: Path) -> World<Simple> {
    let mut world = World::new(
        seed,
        Simple::new(zray_simnet::ServerId(0), &[], || layer(PLAIN)),
    );
    let id = world.add_server(path);
    world.listen(id, || Box::new(VlessServer::default()));
    world.client.ask(Duration::ZERO, &SESSION);
    world
}

/// The request header rides with the first question: VLESS costs no round trip.
#[test]
fn vless_adds_no_round_trip() {
    let mut world = session(1, Path::default());
    world.run(Duration::from_secs(30));
    let took: Vec<u128> = world
        .client
        .timings()
        .iter()
        .map(|timing| (timing.done.expect("answered") - timing.asked).as_millis())
        .collect();
    assert_eq!(took, [160, 240, 80, 400, 560]);
}

#[test]
fn vless_over_lossy_networks_is_whole_and_repeats() {
    for seed in 0..40 {
        let run = || {
            let mut world = session(
                seed,
                Path {
                    loss: 30,
                    loss_run: 300,
                    reorder: 20,
                    jitter: Duration::from_millis(30),
                    rate: Some(400_000),
                    ..Path::default()
                },
            );
            world.run(Duration::from_secs(300));
            assert!(world.client.is_done(), "seed {seed}");
            world.net().trace().digest()
        };
        assert_eq!(run(), run(), "seed {seed}");
    }
}

/// VLESS itself cannot tell a frozen connection from a slow one: whoever watches has to.
#[test]
fn a_freeze_shows_as_silence() {
    let mut world = session(
        1,
        Path {
            censor: Censor {
                freeze: Some(Freeze::ServerBytes(16_384)),
                ..Censor::default()
            },
            ..Path::default()
        },
    );
    world.run(Duration::from_secs(60));
    assert_eq!(world.client.timings().len(), 2);
    assert!(world.client.failures.is_empty());
}

#[test]
fn a_damaged_vless_answer_never_hangs_or_panics() {
    let mut answer = vec![0, 3, 9, 9, 9];
    answer.extend_from_slice(&[b'x'; 3_000]);
    assert_eq!(
        play(0, &mut *layer(PLAIN), b"question", &answer),
        End::Finished(3_000)
    );
    for seed in 1..20_000 {
        play(seed, &mut *layer(PLAIN), b"question", &answer);
    }
}

/// Blocks as docs/vision.md describes them, ended by each of the two commands.
#[test]
fn damaged_vision_blocks_never_hang_or_panic() {
    for last in [1, 2] {
        let mut answer = vec![0, 0];
        answer.extend_from_slice(&USER_BYTES);
        for (command, data, padding) in [(0, 700_u16, 300_u16), (0, 0, 900), (last, 40, 0)] {
            answer.push(command);
            answer.extend_from_slice(&data.to_be_bytes());
            answer.extend_from_slice(&padding.to_be_bytes());
            answer.extend(std::iter::repeat_n(b'x', data.into()));
            answer.extend(std::iter::repeat_n(0, padding.into()));
        }
        answer.extend_from_slice(&[b'y'; 2_000]);
        assert_eq!(
            play(0, &mut *layer(VISION), b"question", &answer),
            End::Finished(2_740),
            "command {last}"
        );
        for seed in 1..20_000 {
            play(seed, &mut *layer(VISION), b"question", &answer);
        }
    }
}

/// Subscriptions come from strangers: whatever the text, an answer for every line.
#[test]
fn damaged_subscriptions_are_answered() {
    use zray_machine::{Random, SeededRandom};
    let text = format!(
        "vless://{USER}@192.0.2.1:443?{VISION}#one\n\
         trojan://pw@[2001:db8::1]:443?type=ws&path=%2F%3Fed%3D2560#two\n\
         ss://YWVzLTI1Ni1nY206cA@192.0.2.1:8388#three\n\
         hy2://user@example.com:1-2,3?obfs=salamander&obfs-password=x#four\n\
         tuic://{USER}:user@example.com:1?alpn=h3#five\n\
         vmess://eyJhZGQiOiJoIiwicG9ydCI6MX0=\n"
    );
    assert_eq!(parse_subscription(&text).len(), 6);
    for seed in 0..20_000 {
        let mut random = SeededRandom(seed);
        let mut bytes = text.clone().into_bytes();
        for _ in 0..6 {
            let mut dice = [0; 8];
            random.fill(&mut dice);
            let at = usize::from(u16::from_le_bytes([dice[0], dice[1]])) % bytes.len();
            match dice[2] % 4 {
                0 => bytes[at] = dice[3],
                1 => bytes[at] = b"%:@/?#[]&= \n"[usize::from(dice[3]) % 12],
                2 => drop(bytes.remove(at)),
                _ => bytes.insert(at, dice[3]),
            }
        }
        for (line, link) in parse_subscription(&String::from_utf8_lossy(&bytes)) {
            if let Err(error) = link {
                assert!(!error.to_string().is_empty(), "{line}");
            }
        }
    }
}
