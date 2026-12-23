//! What VLESS promises beyond carrying bytes, against Xray as a black box: whom a datagram came
//! from, the outside port after a reconnect, the largest datagram, the route bytes of a UUID.
//!
//! Needs `XRAY_BIN`; no internet. Run with `cargo test --test vless_reference -- --ignored`.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zray::client::{Platform, outbound};
use zray::link::Link;
use zray_outbound::{Opening, Outbound, Reason, SystemDialer, Target, UdpSession};

const USER: &str = "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f358";
/// The same user with a route number in the 7th and 8th bytes.
const ROUTED: &str = "3f9d2b61-7c05-1234-b1d4-6a7e90c2f358";
const LARGEST: usize = 8192;

struct Xray {
    process: Child,
    port: u16,
}

impl Drop for Xray {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Xray {
    /// `None` (the test is skipped) without `XRAY_BIN`.
    async fn start() -> Option<Self> {
        let program = std::env::var_os("XRAY_BIN")?;
        let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = serde_json::json!({
            "log": { "loglevel": "none" },
            "inbounds": [{
                "listen": "127.0.0.1", "port": port, "protocol": "vless",
                "settings": { "decryption": "none", "clients": [{ "id": USER }] },
            }],
            // Without the rule Xray keeps clients away from the server's own network.
            "outbounds": [{
                "protocol": "freedom",
                "settings": { "finalRules": [{ "action": "allow" }] },
            }],
        });
        let mut process = Command::new(program)
            .args(["run", "-c", "stdin:"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = process.stdin.take().unwrap();
        stdin.write_all(config.to_string().as_bytes()).unwrap();
        drop(stdin);
        let server = Self { process, port };
        for _ in 0..200 {
            let address = (Ipv4Addr::LOCALHOST, port);
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                return Some(server);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("xray does not listen");
    }

    fn client(&self, user: &str) -> Arc<dyn Outbound> {
        let link = format!(
            "vless://{user}@127.0.0.1:{}?encryption=none&type=tcp&security=none",
            self.port
        );
        let link = Link::parse(&link).unwrap();
        outbound(&link.settings, &Platform::new(Arc::new(SystemDialer))).unwrap()
    }
}

/// Echoes datagrams and tells which port each came from.
async fn echo() -> (Target, mpsc::UnboundedReceiver<u16>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address: SocketAddr = socket.local_addr().unwrap();
    let (ports, seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buffer = vec![0; 65_536];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            let _ = ports.send(from.port());
            let _ = socket.send_to(&buffer[..length], from).await;
        }
    });
    (address.into(), seen)
}

async fn open(client: &dyn Outbound, first: &Target, resume: [u8; 8]) -> UdpSession {
    let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
    client.open_udp(first, resume, &opening).await.unwrap()
}

/// Sends one datagram and expects it back from the same peer.
async fn round_trip(session: &mut UdpSession, peer: &Target, payload: &[u8]) {
    let payload = Bytes::copy_from_slice(payload);
    let exchange = async {
        session.sender.send_to(payload.clone(), peer).await.unwrap();
        session.receiver.recv_from().await.unwrap()
    };
    let answer = tokio::time::timeout(Duration::from_secs(10), exchange)
        .await
        .unwrap_or_else(|_| panic!("no answer to {} bytes", payload.len()));
    assert_eq!(answer, Some((payload, peer.clone())));
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn one_session_talks_to_many_peers_up_to_the_largest_datagram() {
    let Some(xray) = Xray::start().await else {
        return;
    };
    let ((one, mut ports), (two, _)) = (echo().await, echo().await);
    let mut session = open(&*xray.client(USER), &one, [1; 8]).await;
    round_trip(&mut session, &one, b"one").await;
    round_trip(&mut session, &two, b"two").await;
    let outside = ports.recv().await.unwrap();
    for size in [1, 1472, LARGEST - 1, LARGEST] {
        round_trip(&mut session, &one, &vec![7; size]).await;
        assert_eq!(ports.recv().await, Some(outside), "{size}");
    }
    let too_large = Bytes::from(vec![7; LARGEST + 1]);
    let error = session.sender.send_to(too_large, &one).await.unwrap_err();
    assert_eq!(error.reason, Reason::DatagramTooLarge);
    round_trip(&mut session, &one, b"still here").await;
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn a_repeated_resume_id_keeps_the_outside_port() {
    let Some(xray) = Xray::start().await else {
        return;
    };
    let (peer, mut ports) = echo().await;
    let client = xray.client(USER);
    let mut before = open(&*client, &peer, *b"socket-1").await;
    round_trip(&mut before, &peer, b"before").await;
    let outside = ports.recv().await.unwrap();

    let mut after = open(&*client, &peer, *b"socket-1").await;
    round_trip(&mut after, &peer, b"after").await;
    assert_eq!(ports.recv().await, Some(outside));
    // The server ended the session on the old connection.
    let ended = tokio::time::timeout(Duration::from_secs(10), before.receiver.recv_from()).await;
    assert!(matches!(ended, Ok(Ok(None))), "{ended:?}");

    let mut other = open(&*client, &peer, *b"socket-2").await;
    round_trip(&mut other, &peer, b"other").await;
    assert_ne!(ports.recv().await, Some(outside));
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn route_bytes_do_not_change_the_user() {
    let Some(xray) = Xray::start().await else {
        return;
    };
    let (peer, _ports) = echo().await;
    let mut session = open(&*xray.client(ROUTED), &peer, [3; 8]).await;
    round_trip(&mut session, &peer, b"routed").await;
}
