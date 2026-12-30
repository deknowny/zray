use std::cell::Cell;
use std::rc::Rc;

use zray_machine::SeededRandom;
use zray_simnet::hostile::{End, play};
use zray_simnet::messenger::{SESSION, Simple, Step, Target as Messenger};
use zray_simnet::{Path, ServerId, Service, World};

use super::*;

const KEM_KEY: usize = mlkem::ENCAPSULATION_KEY_LEN;

const LOOKS: [&str; 3] = ["native", "xorpub", "random"];

/// Seconds of a ticket.
const LIFE: u16 = 600;

fn with_env<T>(seed: u64, run: impl FnOnce(&mut Env<'_>) -> T) -> T {
    run(&mut Env {
        now: Instant::now(),
        unix_time: Duration::ZERO,
        random: &mut SeededRandom(seed),
    })
}

enum Private {
    X25519(x25519::PrivateKey),
    MlKem(Box<mlkem::DecapsulationKey>),
}

impl Private {
    /// `x` for X25519, `m` for ML-KEM.
    fn new(kind: char, seed: u8) -> Self {
        if kind == 'x' {
            Self::X25519(x25519::PrivateKey::from_bytes([seed; 32]))
        } else {
            Self::MlKem(Box::new(mlkem::generate(&[seed; 64]).0))
        }
    }

    fn public(&self) -> Vec<u8> {
        match self {
            Self::X25519(key) => key.public_key().as_bytes().to_vec(),
            Self::MlKem(key) => key.encapsulation_key().as_bytes().to_vec(),
        }
    }
}

/// The server's settings and memory.
struct Shared {
    keys: Vec<Private>,
    settings: Settings,
    seconds: u16,
    tickets: Mutex<Vec<([u8; TICKET], Vec<u8>)>>,
}

/// A server for a chain such as `xm`, and the client's setting for it.
fn server(look: &str, chain: &str, padding: &str, seconds: u16) -> (Arc<Shared>, Encryption) {
    let (shared, client, _) = server_and_setting(look, chain, padding, seconds);
    (shared, client)
}

/// The same, and the setting as a link has it.
fn server_and_setting(
    look: &str,
    chain: &str,
    padding: &str,
    seconds: u16,
) -> (Arc<Shared>, Encryption, String) {
    let keys: Vec<_> = chain
        .chars()
        .zip(1..)
        .map(|(kind, seed)| Private::new(kind, seed))
        .collect();
    let mut text = format!("{NAME}.{look}.0rtt{padding}");
    for key in &keys {
        text.push('.');
        text.push_str(&URL_SAFE_NO_PAD.encode(key.public()));
    }
    let client = Encryption::parse(&text).unwrap();
    let shared = Shared {
        keys,
        settings: Settings {
            look: client.settings.look,
            resumes: true,
            padding: Vec::new(),
            keys: Vec::new(),
            cipher: client.settings.cipher,
        },
        seconds,
        tickets: Mutex::default(),
    };
    (Arc::new(shared), client, text)
}

/// A server that shakes hands and only takes, behind a transport that is tested.
pub(crate) struct Taker {
    server: Server,
    taken: Rc<Cell<usize>>,
}

impl Taker {
    /// With the client's setting for it, and how much has come behind the handshake.
    pub(crate) fn new(padding: &str) -> (Self, String, Rc<Cell<usize>>) {
        let (shared, _, setting) = server_and_setting("native", "x", padding, 0);
        let (server, taken) = (Server::new(shared, Arc::default()), Rc::default());
        let taker = Self {
            server,
            taken: Rc::clone(&taken),
        };
        (taker, setting, taken)
    }
}

impl Service for Taker {
    fn advance(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        self.server.receive(env, wire)?;
        let up = &mut self.server.inner.up;
        self.taken.set(self.taken.get() + up.len());
        up.skip(up.len());
        Ok(())
    }
}

/// The server's state once the chain is read.
struct Known {
    iv: [u8; IV],
    secret: Secret,
    key: Numbered,
}

impl Shared {
    fn chain_len(&self) -> usize {
        let exchange = |key: &Private| match key {
            Private::X25519(_) => 32,
            Private::MlKem(_) => KEM_CIPHERTEXT,
        };
        IV + self
            .keys
            .iter()
            .map(|key| exchange(key) + HASH)
            .sum::<usize>()
            - HASH
    }

    /// Takes the layers off as the description says, from the outside in.
    fn read_chain(&self, data: &[u8]) -> Known {
        let iv: [u8; IV] = data[..IV].try_into().unwrap();
        let mut rest = &data[IV..];
        let mut tie: Option<Ctr<Aes256>> = None;
        let mut secret = Secret::new(vec![0; 32]);
        for key in &self.keys {
            let public = key.public();
            if let Some(tie) = &mut tie {
                let mut hash = rest[..HASH].to_vec();
                tie.apply_keystream(&mut hash);
                assert_eq!(hash, blake3::hash(&public));
                rest = &rest[HASH..];
            }
            let length = match key {
                Private::X25519(_) => 32,
                Private::MlKem(_) => KEM_CIPHERTEXT,
            };
            let mut exchange = rest[..length].to_vec();
            rest = &rest[length..];
            if let Some(tie) = &mut tie {
                tie.apply_keystream(&mut exchange[..HASH]);
            }
            if self.settings.look != Look::Native {
                mask(&public, &iv).apply_keystream(&mut exchange);
            }
            secret = match key {
                Private::X25519(key) => {
                    assert_eq!(exchange[31] >> 7, 0);
                    agree(key, &x25519::PublicKey::from_slice(&exchange).unwrap()).unwrap()
                }
                Private::MlKem(key) => key
                    .decapsulate(&exchange)
                    .unwrap()
                    .as_bytes()
                    .to_vec()
                    .into(),
            };
            tie = Some(mask(&secret, &iv));
        }
        let key = self.settings.aead(&iv, &secret);
        Known { iv, secret, key }
    }
}

enum Reading {
    Hello,
    PaddingLength(Box<Numbered>),
    Records,
}

struct Server {
    shared: Arc<Shared>,
    reading: Reading,
    collector: Collector,
    sealer: Option<Sealer>,
    opener: Option<Opener>,
    /// The client's padding: its key and length.
    padding: Option<(Numbered, usize)>,
    /// Which handshakes were short.
    resumed: Arc<Mutex<Vec<bool>>>,
    inner: Duplex,
    target: Messenger,
}

impl Server {
    fn new(shared: Arc<Shared>, resumed: Arc<Mutex<Vec<bool>>>) -> Self {
        Self {
            shared,
            reading: Reading::Hello,
            collector: Collector::default(),
            sealer: None,
            opener: None,
            padding: None,
            resumed,
            inner: Duplex::default(),
            target: Messenger::default(),
        }
    }

    /// Reads the handshake and answers it; `false`: more bytes are needed.
    fn hello(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> bool {
        let shared = self.shared.clone();
        let chain = shared.chain_len();
        let Some(front) = wire.up.peek(chain + LENGTH) else {
            return false;
        };
        let front = front.to_vec();
        let mut known = shared.read_chain(&front[..chain]);
        let mut length = BytesMut::from(&front[chain..]);
        known.key.open(&[], &mut length).expect("our key");
        let length: usize = u16::from_be_bytes([length[0], length[1]]).into();
        let Some(whole) = wire.up.take(front.len() + length) else {
            return false;
        };
        let mut data = BytesMut::from(&whole[front.len()..]);
        let sealed = data.clone();
        known.key.open(&[], &mut data).unwrap();
        self.resumed.lock().unwrap().push(length == 32);
        let mut out = BytesMut::new();
        if length == 32 {
            let tickets = shared.tickets.lock().unwrap();
            let Some((_, secrets)) = tickets.iter().find(|(ticket, _)| ticket[..] == data[..])
            else {
                // Noise that is no record's header, and the end.
                wire.down.push_slice(&[0x55; 700]);
                wire.down.finish();
                wire.up.skip(usize::MAX);
                return false;
            };
            let united = unite(secrets, &known.secret);
            let random: [u8; IV] = env.bytes();
            out.extend_from_slice(&random);
            self.sealer = Some(Sealer {
                key: shared.settings.aead(&random, &united),
                headers: shared.settings.headers(&united, &random),
            });
            self.opener = Some(Opener::new(
                shared.settings.aead(&sealed, &united),
                shared.settings.headers(&united, &known.iv),
            ));
            self.reading = Reading::Records;
        } else {
            assert_eq!(length, KEM_KEY + 32 + TAG_LEN);
            let kem = mlkem::EncapsulationKey::from_bytes(&data[..KEM_KEY]).unwrap();
            let (ciphertext, first) = kem.encapsulate(&env.bytes());
            let ours = x25519::PrivateKey::from_bytes(env.bytes());
            let theirs = x25519::PublicKey::from_slice(&data[KEM_KEY..]).unwrap();
            let second = agree(&ours, &theirs).unwrap();
            let united = unite(&[&first.as_bytes()[..], &second].concat(), &known.secret);
            let keys = [&ciphertext[..], ours.public_key().as_bytes()].concat();
            out.extend_from_slice(&keys);
            known.key.key.seal(&ANSWER_NONCE, &[], &mut out, 0);
            let mut ticket: [u8; TICKET] = env.bytes();
            ticket[..2].copy_from_slice(&shared.seconds.to_be_bytes());
            let secrets = united[..64].to_vec();
            shared.tickets.lock().unwrap().push((ticket, secrets));
            let mut key = shared.settings.aead(&keys, &united);
            key.seal_onto(&ticket, &[], &mut out);
            key.seal_onto(&316_u16.to_be_bytes(), &[], &mut out);
            key.seal_onto(&[0; 300], &[], &mut out);
            self.sealer = Some(Sealer {
                key,
                headers: shared.settings.headers(&united, &ticket),
            });
            self.opener = Some(Opener::new(
                shared.settings.aead(&data, &united),
                shared.settings.headers(&united, &known.iv),
            ));
            self.reading = Reading::PaddingLength(Box::new(known.key));
        }
        wire.down.push(out);
        true
    }

    /// The handshake and the client's padding, then records into `inner`.
    fn receive(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        if let Reading::Hello = self.reading
            && !self.hello(env, wire)
        {
            return Ok(());
        }
        if let Reading::PaddingLength(key) = &mut self.reading {
            let Some(mut length) = wire.up.take(LENGTH) else {
                return Ok(());
            };
            key.open(&[], &mut length).unwrap();
            let length = u16::from_be_bytes([length[0], length[1]]).into();
            let Reading::PaddingLength(key) =
                std::mem::replace(&mut self.reading, Reading::Records)
            else {
                unreachable!();
            };
            // The padding is sealed with the handshake's key, the records with their own.
            self.padding = Some((*key, length));
        }
        if let Some((key, length)) = &mut self.padding {
            let Some(mut padding) = self.collector.take(&mut wire.up, *length) else {
                return Ok(());
            };
            key.open(&[], &mut padding).unwrap();
            assert!(padding.iter().all(|byte| *byte == 0));
            self.padding = None;
        }
        let opener = self.opener.as_mut().unwrap();
        opener.advance(&mut self.collector, &mut wire.up, &mut self.inner.up)
    }
}

impl Service for Server {
    fn advance(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        self.receive(env, wire)?;
        self.target.advance(env, &mut self.inner)?;
        if let Some(sealer) = &mut self.sealer {
            sealer.advance(&mut self.inner.down, &mut wire.down);
        }
        Ok(())
    }
}

#[test]
fn settings_are_read_and_mistakes_named() {
    let x25519 = URL_SAFE_NO_PAD.encode(Private::new('x', 1).public());
    let mlkem = URL_SAFE_NO_PAD.encode(Private::new('m', 1).public());
    let good = [
        format!("{NAME}.native.0rtt.{x25519}"),
        format!("{NAME}.random.1rtt.100-35-35.{x25519}.{mlkem}"),
        format!("{NAME}.xorpub.0rtt.100-90-700.60-0-80.40-0-2000.{mlkem}"),
    ];
    for text in &good {
        assert!(Encryption::parse(text).is_ok(), "{text}");
    }
    let settings = Encryption::parse(&good[1]).unwrap().settings;
    assert_eq!(settings.padding, [Rule::new(100, 35, 35)]);
    assert!(!settings.resumes && settings.look == Look::Random);
    for text in [
        String::new(),
        format!("another.native.0rtt.{x25519}"),
        format!("{NAME}.plain.0rtt.{x25519}"),
        format!("{NAME}.native.600s.{x25519}"),
        format!("{NAME}.native.0rtt"),
        format!("{NAME}.native.0rtt.100-35-35"),
        format!("{NAME}.native.0rtt.99-35-35.{x25519}"),
        format!("{NAME}.native.0rtt.100-34-35.{x25519}"),
        format!("{NAME}.native.0rtt.100-60-50.{x25519}"),
        format!("{NAME}.native.0rtt.100-35.{x25519}"),
        format!("{NAME}.native.0rtt.100-35-65553.0-0-0.50-0-1.{x25519}"),
        format!("{NAME}.native.0rtt.{x25519}.100-35-35"),
        format!("{NAME}.native.0rtt.{x25519}A"),
        format!("{NAME}.native.0rtt.{}", &mlkem[..mlkem.len() - 4]),
    ] {
        let error = Encryption::parse(&text).err().expect(&text);
        assert_eq!(error.reason, Reason::Unsupported);
        assert!(!error.detail.contains(&x25519), "{error}");
    }
}

type Handshakes = Arc<Mutex<Vec<bool>>>;

/// A conversation over a connection of its own.
fn conversation(
    seed: u64,
    (shared, client): (&Arc<Shared>, &Arc<Encryption>),
    path: Path,
    steps: &[Step],
    resumed: &Handshakes,
) -> World<Simple> {
    let (shared, client, resumed) = (shared.clone(), client.clone(), resumed.clone());
    let client = Simple::new(ServerId(0), &[], move || Box::new(client.layer()));
    let mut world = World::new(seed, client);
    let id = world.add_server(path);
    world.listen(id, move || {
        Box::new(Server::new(shared.clone(), resumed.clone()))
    });
    world.client.ask(Duration::ZERO, steps);
    world.run(Duration::from_secs(300));
    assert!(world.client.is_done(), "seed {seed}");
    world
}

#[test]
fn the_first_connection_costs_one_round_trip_and_the_next_none() {
    for look in LOOKS {
        for chain in ["x", "m", "xm", "mx", "xmx"] {
            let (shared, client) = server(look, chain, ".100-100-900.0-0-0.0-0-0", LIFE);
            let client = Arc::new(client);
            let resumed = Handshakes::default();
            for expected in [240, 160, 160] {
                let both = (&shared, &client);
                let world = conversation(1, both, Path::default(), &SESSION[..1], &resumed);
                let first = &world.client.timings()[0];
                let took = first.done.unwrap() - first.asked;
                assert_eq!(took, Duration::from_millis(expected), "{look} {chain}");
            }
            assert_eq!(*resumed.lock().unwrap(), [false, true, true]);
        }
    }
}

#[test]
fn lossy_networks_change_nothing_but_time() {
    for seed in 0..32 {
        let run = || {
            let path = || Path {
                loss: 30,
                loss_run: 300,
                reorder: 20,
                jitter: Duration::from_millis(30),
                rate: Some(400_000),
                ..Path::default()
            };
            let (shared, client) = server(LOOKS[seed as usize % 3], "xm", "", LIFE);
            let client = Arc::new(client);
            let both = (&shared, &client);
            let resumed = Handshakes::default();
            // A full handshake and a short one: each kind carries the long conversation in turn.
            let (first, second) = if seed % 2 == 0 {
                (&SESSION[..2], &SESSION[..])
            } else {
                (&SESSION[..], &SESSION[..2])
            };
            let mut one = conversation(seed, both, path(), first, &resumed);
            let mut two = conversation(seed + 100, both, path(), second, &resumed);
            assert_eq!(*resumed.lock().unwrap(), [false, true], "seed {seed}");
            (one.net().trace().digest(), two.net().trace().digest())
        };
        assert_eq!(run(), run(), "seed {seed}");
    }
}

/// A connection up to the server's whole answer to `question`, not delivered yet.
fn answered(shared: &Arc<Shared>, client: &Encryption, sizes: &[usize]) -> (Encrypted, BytesMut) {
    let mut layer = client.layer();
    let mut server = Server::new(shared.clone(), Arc::default());
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    app.up.push_slice(b"question");
    let mut answer = BytesMut::new();
    with_env(7, |env| {
        layer.advance(env, &mut app, &mut wire).unwrap();
        server.receive(env, &mut wire).unwrap();
        while let Some(piece) = wire.down.pop() {
            answer.unsplit(piece);
        }
        if let Some(sealer) = &mut server.sealer {
            for &size in sizes {
                sealer.record(&vec![b'x'; size], &mut answer);
            }
        }
    });
    (layer, answer)
}

#[test]
fn a_damaged_answer_never_hangs_or_panics() {
    for look in LOOKS {
        let (shared, client) = server(look, "x", ".100-50-50", LIFE);
        // Without a session the first connection is a full handshake; `play` ends it whole and
        // leaves the ticket for the rest, which are short.
        let (mut layer, whole) = answered(&shared, &client, &[MAX_DATA, 1, 700]);
        let end = play(0, &mut layer, b"", &whole);
        assert_eq!(end, End::Finished(MAX_DATA + 701), "{look}");
        for resumes in [true, false] {
            for seed in 1..1_000 {
                let known = lock(&client.session).clone();
                if !resumes {
                    *lock(&client.session) = None;
                }
                let (mut layer, whole) = answered(&shared, &client, &[1, 700, 40]);
                play(seed, &mut layer, b"", &whole);
                drop(layer);
                // A damaged answer costs the ticket: give it back for the next one.
                assert!(known.is_some());
                *lock(&client.session) = known;
            }
        }
    }
}

#[test]
fn every_end_has_its_reason() {
    let reason = |change: fn(&mut BytesMut)| {
        let (shared, client) = server("native", "x", ".100-50-50", 0);
        let (mut layer, mut answer) = answered(&shared, &client, &[50, 60]);
        change(&mut answer);
        match play(0, &mut layer, b"", &answer) {
            End::Failed(error) => error.reason,
            End::Finished(count) => panic!("finished after {count}"),
        }
    };
    assert_eq!(reason(BytesMut::clear), Reason::Closed);
    assert_eq!(reason(|answer| answer[5] ^= 1), Reason::Auth);
    // The ticket, the padding's length and the padding.
    assert_eq!(reason(|answer| answer[1_140] ^= 1), Reason::Protocol);
    assert_eq!(reason(|answer| answer[1_170] ^= 1), Reason::Protocol);
    assert_eq!(reason(|answer| answer[1_300] ^= 1), Reason::Protocol);
    let cut = reason(|answer| answer.truncate(answer.len() - 1));
    assert_eq!(cut, Reason::Closed);
    let changed = reason(|answer| *answer.last_mut().unwrap() ^= 1);
    assert_eq!(changed, Reason::Protocol);
}

#[test]
fn a_ticket_the_server_forgot_is_dropped() {
    for look in LOOKS {
        let (shared, client) = server(look, "x", ".100-50-50", LIFE);
        let (mut layer, answer) = answered(&shared, &client, &[5]);
        assert_eq!(play(0, &mut layer, b"", &answer), End::Finished(5));
        assert!(lock(&client.session).is_some());
        // The server starts anew.
        shared.tickets.lock().unwrap().clear();
        let (mut layer, noise) = answered(&shared, &client, &[]);
        match play(0, &mut layer, b"", &noise) {
            End::Failed(error) => assert_eq!(error.reason, Reason::Closed, "{error}"),
            End::Finished(count) => panic!("finished after {count}"),
        }
        assert!(lock(&client.session).is_none());
        let (mut layer, answer) = answered(&shared, &client, &[5]);
        assert_eq!(play(0, &mut layer, b"", &answer), End::Finished(5));
    }
}

/// The server may reset the connection before the client reads its noise.
#[test]
fn a_ticket_without_an_answer_is_dropped_with_its_connection() {
    let (shared, client) = server("native", "x", ".100-50-50", LIFE);
    let (mut layer, answer) = answered(&shared, &client, &[5]);
    assert_eq!(play(0, &mut layer, b"", &answer), End::Finished(5));
    drop(layer);
    let (mut layer, answer) = answered(&shared, &client, &[5]);
    assert_eq!(play(0, &mut layer, b"", &answer), End::Finished(5));
    drop(layer);
    assert!(
        lock(&client.session).is_some(),
        "a ticket that worked stays"
    );
    drop(client.layer());
    assert!(lock(&client.session).is_some(), "nothing was sent");
    drop(answered(&shared, &client, &[]).0);
    assert!(lock(&client.session).is_none());
}

#[test]
fn a_server_without_tickets_and_a_client_without_resumption_shake_hands_each_time() {
    let (shared, client) = server("native", "x", ".100-50-50", 0);
    let (mut layer, answer) = answered(&shared, &client, &[5]);
    play(0, &mut layer, b"", &answer);
    assert!(lock(&client.session).is_none());
}

/// Vision's direct bytes: whole inner records go through as they are, or with only their
/// headers masked, whatever pieces they come in.
#[test]
fn direct_bytes_pass_unsealed() {
    for look in LOOKS {
        for piece in [1, 3, 6, 5_000] {
            let (shared, client) = server(look, "x", ".100-50-50", 0);
            let mut layer = client.layer();
            let mut server = Server::new(shared, Arc::default());
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            let mut inner = Vec::new();
            for size in [700_u16, 1, 3_000] {
                inner.extend_from_slice(&[23, 3, 3]);
                inner.extend_from_slice(&size.to_be_bytes());
                inner.resize(inner.len() + usize::from(size), 9);
            }
            with_env(3, |env| {
                for _ in 0..3 {
                    layer.advance(env, &mut app, &mut wire).unwrap();
                    server.receive(env, &mut wire).unwrap();
                }
                app.up.push_slice(b"sealed");
                app.up.go_direct();
                for part in inner.chunks(piece) {
                    app.up.push_slice(part);
                }
                layer.advance(env, &mut app, &mut wire).unwrap();
                assert!(!wire.up.is_direct(), "the layer below still counts");
                let sealed = wire.up.pop().unwrap();
                wire.up.set_one_at_a_time(false);
                let raw = wire.up.take(wire.up.len()).unwrap();
                assert_eq!(raw == inner, look != "random");
                assert_eq!(raw.len(), inner.len());
                assert_eq!(raw[5..705], inner[5..705], "bodies stay as they are");

                // The other side reads it back, and so do we with its direct bytes.
                let mut up = Pipe::default();
                up.push(sealed);
                let opener = server.opener.as_mut().unwrap();
                let (mut collector, mut out) = (Collector::default(), Pipe::default());
                opener.advance(&mut collector, &mut up, &mut out).unwrap();
                assert_eq!(out.pop().unwrap(), &b"sealed"[..]);
                out.go_direct();
                for part in raw.chunks(piece) {
                    up.push_slice(part);
                }
                opener.advance(&mut collector, &mut up, &mut out).unwrap();
                assert_eq!(out.take(inner.len()).unwrap(), &inner[..]);
            });
        }
    }
}

/// Over WebSocket and gRPC, whose frames are limited.
#[test]
fn a_sealed_piece_fills_the_frame_below() {
    for look in LOOKS {
        let (shared, client) = server(look, "x", ".100-50-50", 0);
        let mut layer = client.layer();
        assert_eq!(layer.max_piece(usize::MAX), usize::MAX);
        let mut server = Server::new(shared, Arc::default());
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        with_env(3, |env| {
            for _ in 0..3 {
                layer.advance(env, &mut app, &mut wire).unwrap();
                server.receive(env, &mut wire).unwrap();
            }
            wire.up.skip(wire.up.len());
            app.up.push_slice(&vec![1; layer.max_piece(16_376)]);
            layer.advance(env, &mut app, &mut wire).unwrap();
        });
        assert_eq!(wire.up.len(), 16_376, "{look}");
    }
}

/// An end below would come before the rest of the padding.
#[test]
fn padding_that_waits_is_held() {
    let (_, client) = server("native", "x", ".100-50-50.100-20-20.100-60-60", 0);
    let mut layer = client.layer();
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    let begun = Instant::now();
    for (after, is_held) in [(0, true), (19, true), (20, false)] {
        let mut env = Env {
            now: begun + Duration::from_millis(after),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(5),
        };
        layer.advance(&mut env, &mut app, &mut wire).unwrap();
        assert_eq!(layer.holds(), is_held, "after {after} ms");
    }
}
