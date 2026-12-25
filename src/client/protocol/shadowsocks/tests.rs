use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use zray_machine::{Host, SeededRandom};
use zray_simnet::hostile::{End, play};
use zray_simnet::messenger::{SESSION, Simple, Target as Messenger};
use zray_simnet::{Path, ServerId, Service, World};

use super::super::late_end::QUIET;
use super::*;

const METHODS: [ShadowsocksMethod; 7] = [
    ShadowsocksMethod::Aes128Gcm,
    ShadowsocksMethod::Aes256Gcm,
    ShadowsocksMethod::Chacha20IetfPoly1305,
    ShadowsocksMethod::Xchacha20IetfPoly1305,
    ShadowsocksMethod::Blake3Aes128Gcm2022,
    ShadowsocksMethod::Blake3Aes256Gcm2022,
    ShadowsocksMethod::Blake3Chacha20Poly1305_2022,
];

const NOW: Duration = Duration::from_secs(1_800_000_000);

fn cipher(method: ShadowsocksMethod) -> (Cipher, bool) {
    match method {
        ShadowsocksMethod::Aes128Gcm => (Cipher::Aes128Gcm, false),
        ShadowsocksMethod::Aes256Gcm => (Cipher::Aes256Gcm, false),
        ShadowsocksMethod::Blake3Aes128Gcm2022 => (Cipher::Aes128Gcm, true),
        ShadowsocksMethod::Blake3Aes256Gcm2022 => (Cipher::Aes256Gcm, true),
        ShadowsocksMethod::Blake3Chacha20Poly1305_2022 => (Cipher::Chacha20Poly1305, true),
        ShadowsocksMethod::Xchacha20IetfPoly1305 => (Cipher::Xchacha20Poly1305, false),
        _ => (Cipher::Chacha20Poly1305, false),
    }
}

/// A key of the method's length made of one byte, in base64.
fn key(method: ShadowsocksMethod, byte: u8) -> String {
    STANDARD.encode(vec![byte; cipher(method).0.key_len()])
}

/// The AES methods of 2022 get a server's key in front of the user's.
fn settings(method: ShadowsocksMethod) -> ShadowsocksSettings {
    let password = match cipher(method) {
        (_, false) => "a password".to_owned(),
        (Cipher::Chacha20Poly1305, true) => key(method, 7),
        (_, true) => format!("{}:{}", key(method, 5), key(method, 7)),
    };
    ShadowsocksSettings { method, password }
}

fn master(method: ShadowsocksMethod) -> Master {
    let password = settings(method).password;
    match cipher(method) {
        (cipher, true) => Master::from_keys(cipher, &password).unwrap(),
        (cipher, false) => Master::new(cipher, &password),
    }
}

fn target() -> Target {
    Target::new(Host::parse("chat.example"), 443)
}

fn layer(method: ShadowsocksMethod) -> Box<dyn Layer> {
    protocol(&settings(method)).unwrap().tcp(&target()).unwrap()
}

fn with_env<T>(run: impl FnOnce(&mut Env<'_>) -> T) -> T {
    run(&mut Env {
        now: Instant::now(),
        unix_time: NOW,
        random: &mut SeededRandom(5),
    })
}

/// The keys as OpenSSL makes them: `openssl enc -aes-256-cbc -md md5 -nosalt -k password -P`.
#[test]
fn passwords_become_keys() {
    let expected = "5f4dcc3b5aa765d61d8327deb882cf992b95990a9151374abd8ff8c5a7a0fe08";
    let key = |cipher| hex::encode(Master::new(cipher, "password").key);
    assert_eq!(key(Cipher::Aes256Gcm), expected);
    assert_eq!(key(Cipher::Aes128Gcm), expected[..32]);
}

/// The other side, in front of the messenger's target.
struct Server {
    master: Master,
    from_client: Down,
    to_client: Option<Counting>,
    /// The salt of a 2022 request; empty until it came, and before 2022.
    asked: Vec<u8>,
    inner: Duplex,
    is_addressed: bool,
    target: Messenger,
}

/// Reads a 2022 request as the description says: its salt, what is behind the header, and the
/// state for the chunks that follow.
fn accept_2022(
    master: &Master,
    env: &Env<'_>,
    from: &mut Pipe,
) -> Option<(Vec<u8>, BytesMut, Down)> {
    let salt_len = master.cipher.key_len();
    let outer = master.outer.as_ref().unwrap();
    let front = salt_len + 16 * outer.len();
    let head = from.peek(front + 11 + TAG_LEN)?.to_vec();
    let salt = &head[..salt_len];
    if let [outer] = &outer[..] {
        let mut subkey = vec![0; salt_len];
        blake3::derive_key(IDENTITY_CONTEXT, &[&outer[..], salt].concat(), &mut subkey);
        let mut expected = short_hash(&master.key);
        encrypt_block(&subkey, &mut expected);
        assert_eq!(head[salt_len..front], expected);
    }
    let mut key = Counting::new(master.subkey(salt));
    let mut header = BytesMut::from(&head[front..]);
    key.open(&mut header).expect("our key");
    assert_eq!(header[0], FROM_CLIENT);
    check_time(env, &header[1..9]).unwrap();
    let length = usize::from(u16::from_be_bytes([header[9], header[10]]));
    let whole = from.take(head.len() + length + TAG_LEN)?;
    let mut plain = BytesMut::from(&whole[head.len()..]);
    key.open(&mut plain).expect("our key");
    let state = Down {
        next: Next::Length,
        key: Some(key),
        is_known: true,
        ..Down::new()
    };
    // The address stays in front, the padding goes.
    let (_, address) = address::read(&plain).unwrap();
    let padding = usize::from(u16::from_be_bytes([plain[address], plain[address + 1]]));
    assert!(padding <= MAX_PADDING as usize);
    assert!(
        padding > 0 || plain.len() > address + 2,
        "no payload, no padding"
    );
    let mut rest = plain.split_off(address);
    rest.advance(2 + padding);
    plain.extend_from_slice(&rest);
    Some((salt.to_vec(), plain, state))
}

/// Seals `data` for the client, in front of it whatever an answer begins with.
fn reply(
    master: &Master,
    key: &mut Option<Counting>,
    asked: &[u8],
    env: &mut Env<'_>,
    data: &[u8],
) -> BytesMut {
    let mut out = BytesMut::new();
    let mut data = data;
    let key = key.get_or_insert_with(|| {
        out.extend_from_slice(&master.salt(env));
        let mut key = Counting::new(master.subkey(&out));
        if master.outer.is_some() {
            let first;
            (first, data) = data.split_at(data.len().min(u16::MAX.into()));
            let mut header = vec![FROM_SERVER];
            header.extend_from_slice(&env.unix_time.as_secs().to_be_bytes());
            header.extend_from_slice(asked);
            header.extend_from_slice(&(first.len() as u16).to_be_bytes());
            key.seal_onto(&header, &mut out);
            key.seal_onto(first, &mut out);
        }
        key
    });
    seal_chunks(key, data, &mut out);
    out
}

impl Server {
    fn new(method: ShadowsocksMethod) -> Self {
        Self {
            master: master(method),
            from_client: Down::new(),
            to_client: None,
            asked: Vec::new(),
            inner: Duplex::default(),
            is_addressed: false,
            target: Messenger::default(),
        }
    }

    fn receive(&mut self, env: &Env<'_>, from: &mut Pipe) -> Result<(), DialError> {
        if self.master.outer.is_some() && self.asked.is_empty() {
            let Some((salt, plain, state)) = accept_2022(&self.master, env, from) else {
                return Ok(());
            };
            self.asked = salt;
            self.inner.up.push(plain);
            self.from_client = state;
        }
        if self.inner.up.is_ended() {
            return Ok(());
        }
        self.from_client
            .advance(&self.master, &[], env, &mut self.inner.up, from)
    }
}

impl Service for Server {
    fn advance(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        self.receive(env, &mut wire.up)?;
        if !self.is_addressed {
            let mut expected = Vec::new();
            address::put(&mut expected, &target()).unwrap();
            let Some(head) = self.inner.up.take(expected.len()) else {
                return Ok(());
            };
            assert_eq!(head[..], expected[..]);
            self.is_addressed = true;
        }
        self.target.advance(env, &mut self.inner)?;
        while wire.down.room() > 0
            && let Some(plain) = self.inner.down.pop()
        {
            let key = &mut self.to_client;
            wire.down
                .push(reply(&self.master, key, &self.asked, env, &plain));
        }
        if self.inner.down.is_finished() {
            wire.down.finish();
        }
        Ok(())
    }
}

fn session(seed: u64, method: ShadowsocksMethod, path: Path) -> World<Simple> {
    let client = Simple::new(ServerId(0), &[], move || layer(method));
    let mut world = World::new(seed, client);
    let id = world.add_server(path);
    world.listen(id, move || Box::new(Server::new(method)));
    world.client.ask(Duration::ZERO, &SESSION);
    world
}

/// The address and the first question leave together: no round trip of its own.
#[test]
fn shadowsocks_adds_no_round_trip() {
    for method in METHODS {
        let mut world = session(1, method, Path::default());
        world.run(Duration::from_secs(30));
        assert!(world.client.is_done(), "{method:?}");
        let first = &world.client.timings()[0];
        let took = first.done.unwrap() - first.asked;
        assert_eq!(took, Duration::from_millis(160), "{method:?}");
    }
}

#[test]
fn lossy_networks_change_nothing_but_time() {
    for seed in 0..30 {
        let method = METHODS[seed as usize % 7];
        let run = || {
            let path = Path {
                loss: 30,
                loss_run: 300,
                reorder: 20,
                jitter: Duration::from_millis(30),
                rate: Some(400_000),
                ..Path::default()
            };
            let mut world = session(seed, method, path);
            world.run(Duration::from_secs(300));
            assert!(world.client.is_done(), "seed {seed}");
            world.net().trace().digest()
        };
        assert_eq!(run(), run(), "seed {seed}");
    }
}

/// A client past its request and the whole answer to it, one write per size.
fn answered(method: ShadowsocksMethod, sizes: &[usize]) -> (Box<dyn Layer>, BytesMut) {
    let mut client = layer(method);
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    app.up.push_slice(b"question");
    let master = master(method);
    let mut answer = BytesMut::new();
    with_env(|env| {
        client.advance(env, &mut app, &mut wire).unwrap();
        let asked = match master.outer {
            Some(_) => accept_2022(&master, env, &mut wire.up).unwrap().0,
            None => Vec::new(),
        };
        let mut key = None;
        for &size in sizes {
            answer.unsplit(reply(&master, &mut key, &asked, env, &vec![b'x'; size]));
        }
    });
    (client, answer)
}

#[test]
fn a_damaged_answer_never_hangs_or_panics() {
    for method in METHODS {
        // The third write is one chunk of the largest size where the first piece may be so large.
        let (mut client, whole) = answered(method, &[65_535, 700, 40_000, 3]);
        assert_eq!(
            play(0, &mut *client, b"", &whole),
            End::Finished(65_535 + 700 + 40_000 + 3),
            "{method:?}"
        );
        for seed in 1..2_000 {
            let (mut client, whole) = answered(method, &[1, 700, 40]);
            play(seed, &mut *client, b"", &whole);
        }
    }
}

#[test]
fn every_end_has_its_reason() {
    for method in [
        ShadowsocksMethod::Aes256Gcm,
        ShadowsocksMethod::Blake3Aes256Gcm2022,
    ] {
        let reason = |change: fn(&mut BytesMut)| {
            let (mut client, mut answer) = answered(method, &[50, 60]);
            change(&mut answer);
            match play(0, &mut *client, b"", &answer) {
                End::Failed(error) => error.reason,
                End::Finished(count) => panic!("finished after {count}"),
            }
        };
        // Nothing, a salt alone, another key, a cut, a change after a good chunk.
        assert_eq!(reason(BytesMut::clear), Reason::Closed);
        assert_eq!(reason(|answer| answer.truncate(32)), Reason::Closed);
        assert_eq!(reason(|answer| answer.fill(7)), Reason::Auth);
        let cut = reason(|answer| answer.truncate(answer.len() - 1));
        assert_eq!(cut, Reason::Closed);
        let changed = reason(|answer| *answer.last_mut().unwrap() ^= 1);
        assert_eq!(changed, Reason::Protocol);
    }
}

/// Whatever byte is changed, the error is the same: the first unit has another key, a later one is
/// damaged.
#[test]
fn a_damaged_chunk_is_named_whatever_its_size() {
    for method in METHODS {
        for size in [1, 15, 16, 17, 100, 255, 256, 257, 1350, 16_000] {
            let failure = |change: &dyn Fn(&mut BytesMut)| {
                let (mut client, mut answer) = answered(method, &[50, size]);
                change(&mut answer);
                match play(0, &mut *client, b"", &answer) {
                    End::Failed(error) => (error.reason, error.detail),
                    End::Finished(count) => panic!("{method:?}: finished after {count}"),
                }
            };
            // From the end: the tag, the last byte of the payload and its first one.
            for back in [1, TAG_LEN, TAG_LEN + 1, TAG_LEN + size] {
                let changed = failure(&|answer| {
                    let at = answer.len() - back;
                    answer[at] ^= 1;
                });
                assert_eq!(
                    changed,
                    (Reason::Protocol, "a damaged chunk".into()),
                    "{method:?}, byte {back} from the end of {size}"
                );
            }
            // Behind the salt.
            let salt = cipher(method).0.key_len();
            let (reason, _) = failure(&|answer| answer[salt] ^= 1);
            assert_eq!(reason, Reason::Auth, "{method:?}");
        }
    }
}

#[test]
fn a_2022_answer_to_another_request_or_from_another_time_is_refused() {
    let method = ShadowsocksMethod::Blake3Aes128Gcm2022;
    let master = master(method);
    for (is_ours, late, is_good) in [(true, 29, true), (true, 40, false), (false, 0, false)] {
        let mut client = layer(method);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        app.up.push_slice(b"question");
        let result = with_env(|env| {
            client.advance(env, &mut app, &mut wire).unwrap();
            let mut asked = accept_2022(&master, env, &mut wire.up).unwrap().0;
            asked[0] ^= u8::from(!is_ours);
            env.unix_time += Duration::from_secs(late);
            let answer = reply(&master, &mut None, &asked, env, b"answer");
            env.unix_time = NOW;
            wire.down.push(answer);
            client.advance(env, &mut app, &mut wire)
        });
        assert_eq!(result.is_ok(), is_good, "{is_ours} {late}: {result:?}");
    }
}

/// Data that is there before the request went out is no answer to it, whoever sent it.
#[test]
fn a_2022_answer_before_the_request_is_not_read() {
    let method = ShadowsocksMethod::Blake3Aes128Gcm2022;
    let master = master(method);
    let mut client = layer(method);
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    with_env(|env| {
        let other = [7; 16];
        wire.down
            .push(reply(&master, &mut None, &other, env, b"answer"));
        client.advance(env, &mut app, &mut wire).unwrap();
        assert!(app.down.is_empty() && wire.up.is_empty());
        // The application says nothing: the request goes alone, and the answer is not its own.
        env.now = client.wake_at().unwrap();
        let result = client
            .advance(env, &mut app, &mut wire)
            .and_then(|()| client.advance(env, &mut app, &mut wire));
        assert_eq!(result.unwrap_err().reason, Reason::Protocol);
        assert!(app.down.is_empty() && !wire.up.is_empty());
    });
}

/// Every size around the chunk's border comes out whole on the other side, in chunks in limits.
#[test]
fn writes_of_every_size_are_cut_into_chunks() {
    for method in METHODS {
        for size in [0, 1, MAX_CHUNK - 1, MAX_CHUNK, MAX_CHUNK + 1, 60_000] {
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            app.up.push_slice(&vec![b'q'; size]);
            app.up.finish();
            let mut client = layer(method);
            let mut server = Server::new(method);
            server.inner.up = Pipe::new(usize::MAX);
            with_env(|env| {
                client.advance(env, &mut app, &mut wire).unwrap();
                // The end is told late, see `late_end`.
                env.now += QUIET;
                client.advance(env, &mut app, &mut wire).unwrap();
                assert!(wire.up.is_ended());
                server.receive(env, &mut wire.up).unwrap();
            });
            let mut head = Vec::new();
            address::put(&mut head, &target()).unwrap();
            assert_eq!(server.inner.up.len(), head.len() + size, "{method:?}");
            assert!(server.inner.up.is_ended());
        }
    }
}

#[test]
fn wrong_keys_of_2022_are_named_before_connecting() {
    use ShadowsocksMethod::{
        Blake3Aes128Gcm2022 as Short, Blake3Aes256Gcm2022 as Long,
        Blake3Chacha20Poly1305_2022 as Chacha,
    };
    for (method, password) in [
        (Short, "a password".to_owned()),
        (Short, key(Long, 1)),
        (Long, key(Short, 1)),
        (Long, format!("{}:", key(Long, 1))),
        (Chacha, format!("{0}:{0}", key(Chacha, 1))),
    ] {
        let error = protocol(&ShadowsocksSettings { method, password }).unwrap_err();
        assert_eq!(error.reason, Reason::Unsupported);
        assert!(error.detail.starts_with("password: "), "{error}");
    }
    let unpadded = key(Short, 1).trim_end_matches('=').to_owned();
    let settings = ShadowsocksSettings {
        method: Short,
        password: unpadded,
    };
    assert!(protocol(&settings).is_ok());
}

#[test]
fn datagrams_open_with_the_same_password_only() {
    for method in METHODS[..4]
        .iter()
        .copied()
        .chain([ShadowsocksMethod::None])
    {
        let codec = |settings: &ShadowsocksSettings| match protocol(settings)
            .unwrap()
            .udp(&target(), [0; 8])
            .unwrap()
        {
            Udp::Datagrams(codec) => codec,
            Udp::Stream(_) => panic!("not datagrams"),
        };
        let mut ours = codec(&settings(method));
        with_env(|env| {
            let datagram = ours.seal(env, b"payload", &target()).unwrap();
            let packet = ours.open(env, &datagram).unwrap();
            assert_eq!(
                (&packet.payload[..], packet.peer),
                (&b"payload"[..], target())
            );
            for cut in 0..datagram.len() - 7 {
                assert!(
                    ours.open(env, &datagram[..cut]).is_err(),
                    "{method:?} {cut}"
                );
            }
            if method != ShadowsocksMethod::None {
                // A damaged one is refused like one with another key; the right one still opens.
                for at in [0, datagram.len() / 2, datagram.len() - 1] {
                    let mut damaged = datagram.to_vec();
                    damaged[at] ^= 1;
                    let error = ours.open(env, &damaged).unwrap_err();
                    assert_eq!(error.reason, Reason::Auth, "{method:?}, byte {at}");
                }
                assert!(ours.open(env, &datagram).is_ok());
                let mut other = codec(&ShadowsocksSettings {
                    method,
                    password: "another".to_owned(),
                });
                let error = other.open(env, &datagram).unwrap_err();
                assert_eq!(error.reason, Reason::Auth);
            }
        });
    }
}

/// A server's datagram for the client's session, from the description.
fn datagram_2022(master: &Master, ids: [u8; 16], client: &[u8], body: &[u8]) -> Vec<u8> {
    let mut plain = vec![FROM_SERVER];
    plain.extend_from_slice(&NOW.as_secs().to_be_bytes());
    plain.extend_from_slice(client);
    plain.extend_from_slice(&[0, 3, 0, 0, 0]);
    address::put(&mut plain, &target()).unwrap();
    plain.extend_from_slice(body);
    let mut out = BytesMut::new();
    if let Cipher::Chacha20Poly1305 = master.cipher {
        let nonce = [9; 24];
        let long = master.key[..].try_into().unwrap();
        let key = xchacha20poly1305::Key::new(long);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ids);
        out.extend_from_slice(&plain);
        super::super::sealed::seal_long(&key, &nonce, &[], &mut out, 24);
    } else {
        let mut block = ids;
        encrypt_block(&master.key, &mut block);
        out.extend_from_slice(&block);
        out.extend_from_slice(&plain);
        let nonce = ids[4..].try_into().unwrap();
        master.subkey(&ids[..8]).seal(&nonce, &[], &mut out, 16);
    }
    out.into()
}

#[test]
fn datagrams_of_2022_belong_to_a_session_and_pass_once() {
    for method in &METHODS[4..] {
        let master = master(*method);
        let mut codec = udp_2022::Datagrams::new(master.clone());
        with_env(|env| {
            let ids = [[1; 8], 5_u64.to_be_bytes()].concat().try_into().unwrap();
            let early = datagram_2022(&master, ids, &[0; 8], b"early");
            assert!(codec.open(env, &early).is_err());
            let question = codec.seal(env, b"question", &target()).unwrap();
            let ours: [u8; 8] = if let Cipher::Chacha20Poly1305 = master.cipher {
                let nonce = question[..24].try_into().unwrap();
                let long = master.key[..].try_into().unwrap();
                let key = xchacha20poly1305::Key::new(long);
                let mut plain = BytesMut::from(&question[24..]);
                super::super::sealed::open_long(&key, nonce, &[], &mut plain).unwrap();
                plain[..8].try_into().unwrap()
            } else {
                // The outer key opens the block, the identity behind it names the user.
                let mut block: [u8; 16] = question[..16].try_into().unwrap();
                let outer = &master.outer.as_ref().unwrap()[0];
                match Aes128::from_slice(outer) {
                    Ok(key) => key.decrypt_block(&mut block),
                    Err(_) => Aes256::from_slice(outer).unwrap().decrypt_block(&mut block),
                }
                let nonce = block[4..].try_into().unwrap();
                let mut plain = BytesMut::from(&question[32..]);
                let key = master.subkey(&block[..8]);
                key.open(&nonce, &[], &mut plain).unwrap();
                block[..8].try_into().unwrap()
            };
            let answer = datagram_2022(&master, ids, &ours, b"answer");
            for cut in 0..answer.len() {
                assert!(codec.open(env, &answer[..cut]).is_err());
            }
            let mut changed = answer.clone();
            changed[30] ^= 1;
            assert!(codec.open(env, &changed).is_err());
            let packet = codec.open(env, &answer).unwrap();
            assert_eq!(
                (&packet.payload[..], packet.peer),
                (&b"answer"[..], target())
            );
            assert!(codec.open(env, &answer).is_err(), "a repeated datagram");
            let another = datagram_2022(&master, ids, &[3; 8], b"answer");
            assert!(codec.open(env, &another).is_err(), "another session");
        });
    }
}

/// Some servers drop the rest of the answer when our side ends.
#[test]
fn the_end_of_the_question_waits_for_the_answer() {
    let start = Instant::now();
    let sealed = METHODS.map(layer);
    for mut layer in sealed.into_iter().chain([layer(ShadowsocksMethod::None)]) {
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        app.up.push_slice(b"question");
        app.up.finish();
        for (after, is_over) in [(Duration::ZERO, false), (QUIET, true)] {
            let mut env = Env {
                now: start + after,
                unix_time: NOW,
                random: &mut SeededRandom(5),
            };
            layer.advance(&mut env, &mut app, &mut wire).unwrap();
            assert!(!wire.up.is_empty());
            assert_eq!(wire.up.is_ended(), is_over);
            assert_eq!(layer.wake_at(), (!is_over).then_some(start + QUIET));
        }
    }
}

/// Over WebSocket and gRPC, whose frames are limited.
#[test]
fn a_sealed_piece_fills_the_frame_below() {
    for method in METHODS {
        let mut client = layer(method);
        assert_eq!(client.max_piece(usize::MAX), usize::MAX);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        app.up.push_slice(b"first");
        with_env(|env| {
            client.advance(env, &mut app, &mut wire).unwrap();
            wire.up.skip(wire.up.len());
            app.up.push_slice(&vec![1; client.max_piece(16_376)]);
            client.advance(env, &mut app, &mut wire).unwrap();
        });
        assert_eq!(wire.up.len(), 16_376, "{method:?}");
    }
}
