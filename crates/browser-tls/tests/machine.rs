//! The TLS layer without a socket, against rustls (its server connection is a machine too):
//! whatever the pieces the bytes arrive in, with HelloRetryRequest, resumption, half-close, bytes
//! around TLS, and broken or cut server flights. The run repeats from its seed.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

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
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let der = certificate.der().to_vec();
    #[allow(deprecated)] // the groups are chosen here
    let mut provider = rustls::crypto::ring::default_provider();
    if p384_only {
        provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP384R1];
    }
    let mut server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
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
