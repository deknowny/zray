//! The TLS layer without a socket, against rustls (its server connection is a machine too):
//! whatever the pieces the bytes arrive in, with HelloRetryRequest, resumption, half-close, bytes
//! around TLS, and broken or cut server flights. The run repeats from its seed.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::crypto::CryptoProvider;
use rustls::crypto::ring::{cipher_suite, kx_group};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use zray_browser_tls::verify::WebPkiVerifier;
use zray_browser_tls::{ClientConfig, Profile, Tls};
use zray_machine::{DialError, Duplex, Env, Layer, Reason, SeededRandom};

struct World {
    now: Instant,
    unix_time: Duration,
    random: SeededRandom,
}

impl World {
    fn new(seed: u64) -> Self {
        Self {
            now: Instant::now(),
            unix_time: std::time::UNIX_EPOCH.elapsed().unwrap(),
            random: SeededRandom(seed),
        }
    }

    fn advance(
        &mut self,
        tls: &mut Tls,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        let mut env = Env {
            now: self.now,
            unix_time: self.unix_time,
            random: &mut self.random,
        };
        tls.advance(&mut env, app, wire)
    }
}

fn setup(profile: Profile, p384_only: bool) -> (ClientConfig, Arc<ServerConfig>) {
    setup_with(
        profile,
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rustls::version::TLS13,
        |provider| {
            if p384_only {
                provider.kx_groups = vec![kx_group::SECP384R1];
            }
        },
    )
}

fn setup_with(
    profile: Profile,
    algorithm: &'static rcgen::SignatureAlgorithm,
    version: &'static rustls::SupportedProtocolVersion,
    adjust: impl FnOnce(&mut CryptoProvider),
) -> (ClientConfig, Arc<ServerConfig>) {
    let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let der = certificate.der().to_vec();
    #[allow(deprecated)] // the groups are chosen here
    let mut provider = rustls::crypto::ring::default_provider();
    adjust(&mut provider);
    let mut server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];
    let (verifier, skipped) = WebPkiVerifier::from_der_certificates(&[der]);
    assert_eq!(skipped, 0);
    (
        ClientConfig::new(profile, Arc::new(verifier)),
        Arc::new(server),
    )
}

/// Everything the client has for the wire, into the server; the server's answer back in pieces of
/// `piece` bytes. Returns what the server decrypted.
fn exchange(server: &mut ServerConnection, wire: &mut Duplex, piece: usize) -> Vec<u8> {
    let mut there = Vec::new();
    while let Some(chunk) = wire.up.pop() {
        let mut rest = &chunk[..];
        while !rest.is_empty() {
            server.read_tls(&mut rest).unwrap();
            server.process_new_packets().unwrap();
            // rustls takes no more while it holds plaintext; reading ends with WouldBlock.
            let _ = server.reader().read_to_end(&mut there);
        }
    }
    let mut out = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut out).unwrap();
    }
    for part in out.chunks(piece) {
        wire.down.push_slice(part);
    }
    there
}

fn received(app: &mut Duplex) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = app.down.pop() {
        out.extend_from_slice(&chunk);
    }
    out
}

/// Runs a connection that sends `data` and gets it back; returns the client.
fn echo(config: &ClientConfig, server: &Arc<ServerConfig>, piece: usize, data: &[u8]) -> Tls {
    let mut world = World::new(piece as u64);
    let mut tls = Tls::new("localhost", config.clone());
    let mut server = ServerConnection::new(server.clone()).unwrap();
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    app.up.push_slice(data);
    let (mut there, mut back) = (Vec::new(), Vec::new());
    for _ in 0..200 {
        world.advance(&mut tls, &mut app, &mut wire).unwrap();
        let request = exchange(&mut server, &mut wire, piece);
        server.writer().write_all(&request).unwrap();
        there.extend(request);
        back.extend(received(&mut app));
        if back.len() >= data.len() {
            break;
        }
    }
    assert!(tls.is_open());
    assert_eq!(there, data);
    assert_eq!(back, data);
    assert_eq!(tls.alpn(), Some("h2"));
    tls
}

#[test]
fn any_pieces_any_profile_with_and_without_a_retry() {
    let data: Vec<u8> = (0..40_000u32).map(|index| (index * 7) as u8).collect();
    for profile in [Profile::Chrome, Profile::Firefox, Profile::Safari] {
        for p384_only in [false, true] {
            for piece in [1, 7, 1400, 65536] {
                let (config, server) = setup(profile, p384_only);
                // Single bytes through a 40 KB echo would only be slow.
                let data = if piece == 1 { &data[..500] } else { &data[..] };
                assert!(!echo(&config, &server, piece, data).is_resumed());
                assert!(echo(&config, &server, piece, data).is_resumed());
            }
        }
    }
}

#[test]
fn the_same_seed_gives_the_same_hello() {
    let (config, _) = setup(Profile::Chrome, false);
    let hello = |seed| {
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let mut tls = Tls::new("localhost", config.clone());
        World::new(seed)
            .advance(&mut tls, &mut app, &mut wire)
            .unwrap();
        wire.up.pop().unwrap()
    };
    assert_eq!(hello(1), hello(1));
    assert_ne!(hello(1), hello(2));
}

/// A connection that is open on both sides.
fn open(seed: u64) -> (World, Tls, ServerConnection, Duplex, Duplex) {
    let (config, server) = setup(Profile::Chrome, false);
    let mut world = World::new(seed);
    let mut tls = Tls::new("localhost", config);
    let mut server = ServerConnection::new(server).unwrap();
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    for _ in 0..4 {
        world.advance(&mut tls, &mut app, &mut wire).unwrap();
        exchange(&mut server, &mut wire, 65536);
    }
    assert!(tls.is_open());
    (world, tls, server, app, wire)
}

#[test]
fn each_direction_ends_on_its_own() {
    let (mut world, mut tls, mut server, mut app, mut wire) = open(3);
    tls.set_close_notify(true);
    app.up.push_slice(b"last");
    app.up.finish();
    world.advance(&mut tls, &mut app, &mut wire).unwrap();
    let request = exchange(&mut server, &mut wire, 65536);
    assert!(wire.up.is_finished());
    assert_eq!(request, b"last");
    server.writer().write_all(b"answer").unwrap();
    server.send_close_notify();
    exchange(&mut server, &mut wire, 65536);
    world.advance(&mut tls, &mut app, &mut wire).unwrap();
    assert_eq!(received(&mut app), b"answer");
    assert!(app.down.is_finished());
}

#[test]
fn bytes_go_around_tls_after_the_mark() {
    let (mut world, mut tls, mut server, mut app, mut wire) = open(4);
    app.up.push_slice(b"sealed");
    app.up.go_direct();
    app.up.push_slice(b"raw up");
    world.advance(&mut tls, &mut app, &mut wire).unwrap();
    let mut record = &wire.up.pop().unwrap()[..];
    server.read_tls(&mut record).unwrap();
    server.process_new_packets().unwrap();
    let mut request = [0; 6];
    server.reader().read_exact(&mut request).unwrap();
    assert_eq!(&request, b"sealed");
    assert_eq!(wire.up.pop().as_deref(), Some(&b"raw up"[..]));

    // The raw bytes arrive glued to the last record.
    app.down.set_one_at_a_time(true);
    server.writer().write_all(b"last record").unwrap();
    let mut out = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut out).unwrap();
    }
    out.extend_from_slice(b"raw down");
    wire.down.push_slice(&out);
    world.advance(&mut tls, &mut app, &mut wire).unwrap();
    assert_eq!(app.down.pop().as_deref(), Some(&b"last record"[..]));
    app.down.go_direct();
    world.advance(&mut tls, &mut app, &mut wire).unwrap();
    assert_eq!(app.down.pop().as_deref(), Some(&b"raw down"[..]));
}

#[test]
fn a_cut_or_damaged_server_flight_is_an_error() {
    let (config, server) = setup(Profile::Safari, false);
    let flight = |world: &mut World, tls: &mut Tls, app: &mut Duplex, wire: &mut Duplex| {
        world.advance(tls, app, wire).unwrap();
        let mut server = ServerConnection::new(server.clone()).unwrap();
        let mut hello = &wire.up.pop().unwrap()[..];
        server.read_tls(&mut hello).unwrap();
        server.process_new_packets().unwrap();
        let mut out = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut out).unwrap();
        }
        out
    };
    for seed in 0..200usize {
        let mut world = World::new(seed as u64);
        let mut tls = Tls::new("localhost", config.clone());
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let mut bytes = flight(&mut world, &mut tls, &mut app, &mut wire);
        // The ServerHello's random is covered by Finished like everything else.
        let mut at = seed * 7919 % bytes.len();
        // Only the minor version of the two plaintext records (ServerHello, ChangeCipherSpec)
        // means nothing to anybody.
        let second = 5 + usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
        if at == 2 || at == second + 2 {
            at += 1;
        }
        if seed % 2 == 0 {
            bytes.truncate(at);
        } else {
            bytes[at] ^= 1 << (seed % 8);
        }
        wire.down.push_slice(&bytes);
        wire.down.finish();
        let error = world
            .advance(&mut tls, &mut app, &mut wire)
            .expect_err("a broken flight");
        assert!(!tls.is_open());
        if seed % 2 == 0 {
            assert_eq!(error.reason, Reason::Closed, "{error}");
        }
    }
}

#[test]
fn the_certificate_is_checked_at_the_given_time() {
    let (config, server) = setup(Profile::Chrome, false);
    let mut world = World::new(5);
    // rcgen's default validity ends in 4096.
    world.unix_time = Duration::from_secs(100_000_000_000);
    let mut tls = Tls::new("localhost", config);
    let mut server = ServerConnection::new(server).unwrap();
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    let refusal = (0..4).find_map(|_| {
        let result = world.advance(&mut tls, &mut app, &mut wire);
        assert!(!tls.is_open(), "an expired certificate was accepted");
        if result.is_ok() {
            exchange(&mut server, &mut wire, 65536);
        }
        result.err()
    });
    assert_eq!(refusal.unwrap().reason, Reason::Certificate);
}

fn tls12(profile: Profile) -> (ClientConfig, Arc<ServerConfig>) {
    let p256 = &rcgen::PKCS_ECDSA_P256_SHA256;
    setup_with(profile, p256, &rustls::version::TLS12, |_| {})
}

#[test]
fn a_tls12_server_with_every_suite_curve_and_key() {
    let data: Vec<u8> = (0..40_000u32).map(|index| (index * 7) as u8).collect();
    let suites = [
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ];
    let groups = [kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    let keys = [
        &rcgen::PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ECDSA_P384_SHA384,
    ];
    for profile in [Profile::Chrome, Profile::Firefox, Profile::Safari] {
        for suite in suites {
            for group in groups {
                for key in keys {
                    let (config, server) =
                        setup_with(profile, key, &rustls::version::TLS12, |provider| {
                            provider.cipher_suites = vec![suite];
                            provider.kx_groups = vec![group];
                        });
                    let tls = echo(&config, &server, 1400, &data);
                    assert!(!tls.is_tls13() && !tls.is_resumed());
                }
            }
        }
    }
    let (config, server) = tls12(Profile::Chrome);
    echo(&config, &server, 1, &data[..500]);
    let (config, server) = setup(Profile::Chrome, false);
    assert!(echo(&config, &server, 1400, &data).is_tls13());
}

/// Runs a TLS 1.2 handshake whose first server flight went through `change`; whether the client
/// ended up open.
fn opens_after(seed: u64, change: impl FnOnce(&mut Vec<u8>)) -> bool {
    let (config, server) = tls12(Profile::Chrome);
    let mut world = World::new(seed);
    let mut tls = Tls::new("localhost", config);
    let mut server = ServerConnection::new(server).unwrap();
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    world.advance(&mut tls, &mut app, &mut wire).unwrap();
    let mut change = Some(change);
    for _ in 0..4 {
        while let Some(chunk) = wire.up.pop() {
            if server.read_tls(&mut &chunk[..]).is_err() || server.process_new_packets().is_err() {
                return tls.is_open();
            }
        }
        let mut flight = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut flight).unwrap();
        }
        if let Some(change) = change.take() {
            change(&mut flight);
        }
        wire.down.push_slice(&flight);
        if world.advance(&mut tls, &mut app, &mut wire).is_err() {
            break;
        }
    }
    tls.is_open()
}

/// Puts `count` copies of `message` into a server's flight, before the first record of `kind` or
/// the first handshake message of `kind`. Every message gets a record of its own.
fn insert(
    flight: &[u8],
    message: &[u8],
    count: usize,
    is_before: impl Fn(u8, u8) -> bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut put = |content_type: u8, body: &[u8]| {
        out.extend_from_slice(&[content_type, 3, 3]);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
    };
    let (mut rest, mut is_done, mut is_sealed) = (flight, false, false);
    while !rest.is_empty() {
        let (header, after) = rest.split_at(5);
        let (body, after) = after.split_at(usize::from(u16::from_be_bytes([header[3], header[4]])));
        rest = after;
        let mut body = body;
        while !body.is_empty() {
            let size = if header[0] == 22 && !is_sealed {
                4 + u32::from_be_bytes([0, body[1], body[2], body[3]]) as usize
            } else {
                body.len()
            };
            let (one, after) = body.split_at(size);
            body = after;
            if !is_done && is_before(header[0], one[0]) {
                is_done = true;
                for _ in 0..count {
                    put(22, message);
                }
            }
            put(header[0], one);
        }
        is_sealed |= header[0] == 20;
    }
    assert!(is_done);
    out
}

/// What the client says to the server's flight `number` after `change`.
fn answer_to(number: usize, change: impl Fn(&[u8]) -> Vec<u8>) -> Result<(), DialError> {
    let (config, server) = tls12(Profile::Chrome);
    let mut world = World::new(1);
    let mut tls = Tls::new("localhost", config);
    let mut server = ServerConnection::new(server).unwrap();
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    world.advance(&mut tls, &mut app, &mut wire).unwrap();
    for turn in 0..=number {
        while let Some(chunk) = wire.up.pop() {
            server.read_tls(&mut &chunk[..]).unwrap();
            server.process_new_packets().unwrap();
        }
        let mut flight = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut flight).unwrap();
        }
        if turn == number {
            flight = change(&flight);
        }
        wire.down.push_slice(&flight);
        let result = world.advance(&mut tls, &mut app, &mut wire);
        if turn == number {
            return result;
        }
        result.unwrap();
    }
    Ok(())
}

/// What comes before the server has proven anything is kept, so none of it may come without end.
#[test]
fn a_tls12_message_that_comes_once_does_not_come_twice() {
    const STATUS: &[u8] = &[22, 0, 0, 5, 1, 0, 0, 1, 0];
    const TICKET: &[u8] = &[4, 0, 0, 7, 0, 0, 0, 0, 0, 1, 0];
    let is_out_of_order = |result: Result<(), DialError>| {
        result.is_err_and(|error| error.detail.contains("out of order"))
    };
    for (count, is_refused) in [(0, false), (1, false), (2, true)] {
        // Before the ServerKeyExchange.
        let status = answer_to(0, |flight| {
            insert(flight, STATUS, count, |kind, message| {
                (kind, message) == (22, 12)
            })
        });
        assert_eq!(status.is_err(), is_refused, "{count}: {status:?}");
        assert_eq!(is_out_of_order(status), is_refused, "{count}");
        // Before the ChangeCipherSpec.
        let ticket = answer_to(1, |flight| {
            insert(flight, TICKET, count, |kind, _| kind == 20)
        });
        assert_eq!(is_out_of_order(ticket), is_refused, "{count}");
    }
}

#[test]
fn a_damaged_tls12_flight_never_opens() {
    assert!(opens_after(0, |_| {}));
    for seed in 0..150usize {
        let opened = opens_after(seed as u64, |flight| {
            // Everything but the version in a record's header counts.
            let mut headers = Vec::new();
            let mut at = 0;
            while at < flight.len() {
                headers.push(at);
                at += 5 + usize::from(u16::from_be_bytes([flight[at + 3], flight[at + 4]]));
            }
            let mut at = seed * 7919 % flight.len();
            while headers
                .iter()
                .any(|header| (1..3).contains(&at.wrapping_sub(*header)))
            {
                at += 1;
            }
            flight[at] ^= 1 << (seed % 8);
        });
        assert!(!opened, "seed {seed}");
    }
}

#[test]
fn a_forced_downgrade_is_noticed() {
    let (config, server) = tls12(Profile::Chrome);
    let mut world = World::new(1);
    let mut tls = Tls::new("localhost", config);
    let mut server = ServerConnection::new(server).unwrap();
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    world.advance(&mut tls, &mut app, &mut wire).unwrap();
    let hello = wire.up.pop().unwrap();
    server.read_tls(&mut &hello[..]).unwrap();
    server.process_new_packets().unwrap();
    let mut flight = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut flight).unwrap();
    }
    // The last bytes of the ServerHello's random.
    flight[5 + 4 + 2 + 24..][..8].copy_from_slice(b"DOWNGRD\x01");
    wire.down.push_slice(&flight);
    let error = world.advance(&mut tls, &mut app, &mut wire).unwrap_err();
    assert!(error.to_string().contains("older TLS"), "{error}");
}
