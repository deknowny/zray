//! Against a real server: the official Hysteria binary, which is an HTTP/3 server (Go's TLS).
//! `HYSTERIA_BIN` is its path; no traffic leaves this machine.
//!
//! `cargo test -p zray-quic --test reference -- --ignored`

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant, SystemTime};

use zray_browser_tls::profile::{group, scheme, suite};
use zray_browser_tls::verify::{AcceptAnyChain, ServerCertVerifier, WebPkiVerifier};
use zray_machine::{DialError, Env, PortRange, Random, Reason};

use zray_quic::{Config, Dir, Event, Hello, Quic, Read, Sockets, TransportConfig, VarInt};

#[path = "support/hello.rs"]
mod hello;
use hello::PlainHello;

struct SystemRandom;

impl Random for SystemRandom {
    fn fill(&mut self, out: &mut [u8]) {
        zray_browser_tls::rng::fill(out).unwrap();
    }
}

fn with_env<T>(act: impl FnOnce(&mut Env<'_>) -> T) -> T {
    act(&mut Env {
        now: Instant::now(),
        unix_time: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap(),
        random: &mut SystemRandom,
    })
}

struct Server {
    process: Child,
    directory: PathBuf,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn server(name: &str) -> Server {
    let binary = std::env::var_os("HYSTERIA_BIN").expect("HYSTERIA_BIN is the official binary");
    let free = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let directory = std::env::temp_dir().join(format!("zray-quic-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let made = Command::new("openssl")
        .current_dir(&directory)
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
        .args(["ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"])
        .args(["-subj", "/CN=test.invalid", "-keyout", "key.pem"])
        .args(["-out", "cert.pem"])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(made.success());
    let config = format!(
        "listen: 127.0.0.1:{port}\ntls:\n  cert: cert.pem\n  key: key.pem\nauth:\n  type: password\n  password: local-test\n"
    );
    std::fs::write(directory.join("server.yaml"), config).unwrap();
    let process = Command::new(binary)
        .current_dir(&directory)
        .args(["server", "-c", "server.yaml", "--disable-update-check"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    Server {
        process,
        directory,
        port,
    }
}

fn plain(suite: u16, share: u16) -> PlainHello {
    PlainHello {
        alpn: vec!["h3".into()],
        suites: vec![suite],
        groups: vec![group::X25519_MLKEM768, group::X25519, group::SECP256R1],
        share: vec![share],
        schemes: vec![scheme::ECDSA_SECP256R1_SHA256],
    }
}

/// Connects and reads the start of the server's control stream.
async fn first_bytes(
    port: u16,
    hello: PlainHello,
    verifier: Arc<dyn ServerCertVerifier>,
) -> Result<Vec<u8>, DialError> {
    let mut transport = TransportConfig::default();
    transport.max_concurrent_uni_streams(VarInt::from_u32(100));
    let config = Config {
        verify_name: "test.invalid".into(),
        verifier,
        hello: Box::new(hello),
        transport: Arc::new(transport),
        first_id_len: 8,
        mask: None,
        ports: vec![PortRange {
            first: port,
            last: port,
        }],
        hop_interval: Duration::from_secs(30),
        insists: false,
        deadline: None,
        pace: Arc::new(AtomicU64::new(0)),
    };
    let mut quic = with_env(|env| Quic::new(config, env))?;
    let mut sockets = Sockets::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Box::new(|_| {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        }),
    );
    loop {
        with_env(|env| quic.advance(env));
        while let Some(transmit) = with_env(|env| quic.transmit(env)) {
            let _ = sockets.send(&transmit).await;
        }
        while let Some(event) = quic.poll_event() {
            if let Event::Closed(error) = event {
                return Err(error);
            }
        }
        if let Some(stream) = quic.accept(Dir::Uni)
            && let Read::Data(data) = quic.read(stream, 100)
        {
            with_env(|env| quic.close(env, VarInt::from_u32(0x100)));
            while let Some(transmit) = with_env(|env| quic.transmit(env)) {
                let _ = sockets.send(&transmit).await;
            }
            return Ok(data.to_vec());
        }
        let wake = quic
            .wake_at()
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(1));
        tokio::select! {
            (socket, datagram) = sockets.receive() => {
                with_env(|env| quic.receive_on(env, socket, datagram));
            }
            () = tokio::time::sleep_until(wake.into()) => {}
        }
    }
}

#[tokio::test]
#[ignore = "needs the official hysteria binary"]
async fn handshakes_with_the_official_server() {
    let server = server("handshake");
    for suite in [
        suite::AES_128_GCM_SHA256,
        suite::AES_256_GCM_SHA384,
        suite::CHACHA20_POLY1305_SHA256,
    ] {
        for share in [group::X25519_MLKEM768, group::X25519, group::SECP256R1] {
            let got = first_bytes(server.port, plain(suite, share), Arc::new(AcceptAnyChain)).await;
            // An HTTP/3 control stream (0) starts with SETTINGS (4).
            let got = got.unwrap_or_else(|error| panic!("{suite:#x} {share:#x}: {error}"));
            assert_eq!(got[..2], [0, 4], "{suite:#x} {share:#x}");
        }
    }
}

#[tokio::test]
#[ignore = "needs the official hysteria binary"]
async fn a_self_signed_certificate_is_refused() {
    let server = server("certificate");
    let hello = plain(suite::AES_128_GCM_SHA256, group::X25519);
    let verifier = Arc::new(WebPkiVerifier::mozilla());
    let error = first_bytes(server.port, hello, verifier).await.unwrap_err();
    assert_eq!(error.reason, Reason::Certificate, "{error}");
}
