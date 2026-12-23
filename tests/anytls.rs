//! AnyTLS from a share link to traffic, against two servers as black boxes: the protocol's own
//! and sing-box.
//!
//! Needs `ANYTLS_BIN`, `SING_BOX_BIN` (a server without its program is skipped) and `openssl`; no
//! internet. Run with `cargo test --test anytls -- --ignored --nocapture`.

mod ports;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use zray::client::{Platform, outbound};
use zray::link::Link;
use zray_outbound::{DialError, Host, Opening, Outbound, Reason, Stage, SystemDialer, Target};

use ports::free_port;

const PASSWORD: &str = "a password";
const BIG: usize = 3 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
enum Program {
    Official,
    SingBox,
}

struct Server {
    process: Child,
    folder: PathBuf,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn certificate(folder: &Path) {
    let status = Command::new("openssl")
        .current_dir(folder)
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
        .args(["ec_paramgen_curve:prime256v1", "-nodes", "-days", "30"])
        .args(["-subj", "/CN=front.test"])
        .args(["-keyout", "key.pem", "-out", "cert.pem"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    assert!(status.unwrap().success());
}

impl Server {
    /// `None` (the test is skipped) without the program.
    async fn start(program: Program, scheme: &[&str]) -> Option<Self> {
        let variable = match program {
            Program::Official => "ANYTLS_BIN",
            Program::SingBox => "SING_BOX_BIN",
        };
        let Some(binary) = std::env::var_os(variable) else {
            println!("{program:?}: skipped, no {variable}");
            return None;
        };
        let port = free_port();
        let folder = std::env::temp_dir().join(format!("zray-anytls-{port}"));
        std::fs::create_dir_all(&folder).unwrap();
        let mut command = Command::new(binary);
        command.current_dir(&folder);
        match program {
            Program::Official => {
                command.args(["-l", &format!("127.0.0.1:{port}"), "-p", PASSWORD]);
            }
            Program::SingBox => {
                certificate(&folder);
                let mut inbound = json!({
                    "type": "anytls", "listen": "127.0.0.1", "listen_port": port,
                    "users": [{ "name": "one", "password": PASSWORD }],
                    "tls": { "enabled": true, "certificate_path": "cert.pem", "key_path": "key.pem" },
                });
                if !scheme.is_empty() {
                    inbound["padding_scheme"] = json!(scheme);
                }
                let config = json!({
                    "log": { "level": "debug" },
                    "inbounds": [inbound],
                    "outbounds": [{ "type": "direct" }],
                });
                std::fs::write(folder.join("config.json"), config.to_string()).unwrap();
                command.args(["run", "-c", "config.json"]);
            }
        }
        let log = std::fs::File::create(folder.join("log")).unwrap();
        command.stdin(Stdio::null());
        command.stdout(log.try_clone().unwrap()).stderr(log);
        let server = Self {
            process: command.spawn().unwrap(),
            folder,
            port,
        };
        for _ in 0..100 {
            let address = (Ipv4Addr::LOCALHOST, port);
            if TcpStream::connect(address).await.is_ok() {
                return Some(server);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{program:?} does not listen: {}", server.log());
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.folder.join("log")).unwrap_or_default()
    }
}

/// Passes connections on to the server and counts them.
async fn counted(server: u16) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::<AtomicUsize>::default();
    let counter = count.clone();
    tokio::spawn(async move {
        while let Ok((mut near, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut far = TcpStream::connect((Ipv4Addr::LOCALHOST, server)).await?;
                tokio::io::copy_bidirectional(&mut near, &mut far).await
            });
        }
    });
    (port, count)
}

/// The certificate is the server's own.
fn client(port: u16, password: &str) -> Arc<dyn Outbound> {
    let password = password.replace(' ', "%20");
    let link = format!("anytls://{password}@127.0.0.1:{port}/?sni=front.test&insecure=1#x");
    let mut platform = Platform::new(Arc::new(SystemDialer));
    platform.allow_unverified = true;
    outbound(&Link::parse(&link).unwrap().settings, &platform).unwrap()
}

fn opening() -> Opening {
    Opening::silent(Instant::now() + Duration::from_secs(10), 1)
}

fn failed(error: std::io::Error) -> DialError {
    DialError::from_io(Stage::Proxy, &error)
}

async fn tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                let _ = writer.shutdown().await;
            });
        }
    });
    address
}

async fn udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0; 65_536];
        while let Ok((count, from)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..count], from).await;
        }
    });
    address
}

async fn there_and_back(
    client: &dyn Outbound,
    echo: SocketAddr,
    size: usize,
) -> Result<(), DialError> {
    let stream = client.connect_tcp(&echo.into(), &opening()).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let data: Vec<u8> = (0..size).map(|place| (place % 251) as u8).collect();
    let writing = async {
        writer.write_all(&data).await.map_err(failed)?;
        writer.flush().await.map_err(failed)
    };
    let mut back = vec![0; size];
    let reading = async { reader.read_exact(&mut back).await.map_err(failed) };
    tokio::try_join!(writing, reading)?;
    assert!(back == data, "other bytes came back");
    Ok(())
}

async fn half_close(client: &dyn Outbound, echo: SocketAddr) -> Result<(), DialError> {
    let mut stream = client.connect_tcp(&echo.into(), &opening()).await?;
    stream.write_all(&vec![7; 100_000]).await.map_err(failed)?;
    stream.shutdown().await.map_err(failed)?;
    let mut back = Vec::new();
    stream.read_to_end(&mut back).await.map_err(failed)?;
    assert_eq!(back.len(), 100_000, "bytes after our end");
    Ok(())
}

/// The target thinks in the middle of its answer, long after our end.
async fn a_pause(client: &dyn Outbound) -> Result<(), DialError> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        stream.read_exact(&mut [0; 8]).await?;
        for part in ["one ", "two ", "three"] {
            stream.write_all(part.as_bytes()).await?;
            tokio::time::sleep(Duration::from_secs(4)).await;
        }
        Ok::<_, std::io::Error>(())
    });
    let mut stream = client.connect_tcp(&target.into(), &opening()).await?;
    stream.write_all(b"question").await.map_err(failed)?;
    stream.shutdown().await.map_err(failed)?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.map_err(failed)?;
    assert_eq!(answer, "one two three");
    Ok(())
}

async fn by_name(client: &dyn Outbound, echo: SocketAddr) -> Result<(), DialError> {
    let target = Target::new(Host::parse("localhost"), echo.port());
    let mut stream = client.connect_tcp(&target, &opening()).await?;
    stream.write_all(b"hello").await.map_err(failed)?;
    let mut back = [0; 5];
    stream.read_exact(&mut back).await.map_err(failed)?;
    assert_eq!(&back, b"hello");
    Ok(())
}

/// One session, two peers, every size.
async fn datagrams(client: &dyn Outbound, peers: [SocketAddr; 2]) -> Result<(), DialError> {
    let first: Target = peers[0].into();
    let mut session = client.open_udp(&first, [9; 8], &opening()).await?;
    for size in [1, 164, 1200, 7000] {
        for peer in peers {
            let (peer, payload) = (Target::from(peer), Bytes::from(vec![size as u8; size]));
            session.sender.send_to(payload.clone(), &peer).await?;
            let answer = session.receiver.recv_from().await?;
            assert!(
                answer == Some((payload, peer)),
                "{size} bytes came back changed"
            );
        }
    }
    Ok(())
}

async fn step(server: &Server, what: &str, step: impl Future<Output = Result<(), DialError>>) {
    let result = tokio::time::timeout(Duration::from_secs(15), step).await;
    println!("{what}: {result:?}");
    assert!(
        matches!(result, Ok(Ok(()))),
        "{what}: {result:?}\n{}",
        server.log()
    );
}

async fn traffic(program: Program, scheme: &[&str]) {
    let Some(server) = Server::start(program, scheme).await else {
        return;
    };
    let (port, connections) = counted(server.port).await;
    let client = client(port, PASSWORD);
    let echo = tcp_echo().await;
    // One after another they share a connection; an answer comes back before the next begins.
    for _ in 0..5 {
        step(&server, "small", there_and_back(&*client, echo, 300)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(connections.load(Ordering::Relaxed), 1, "{}", server.log());
    step(&server, "big", there_and_back(&*client, echo, BIG)).await;
    step(&server, "half-close", half_close(&*client, echo)).await;
    step(&server, "an answer with pauses", a_pause(&*client)).await;
    step(&server, "a name", by_name(&*client, echo)).await;
    let peers = [udp_echo().await, udp_echo().await];
    step(&server, "udp", datagrams(&*client, peers)).await;
    let mut many = tokio::task::JoinSet::new();
    for _ in 0..30 {
        let client = client.clone();
        many.spawn(async move { there_and_back(&*client, echo, 100_000).await });
    }
    let all = async {
        while let Some(one) = many.join_next().await {
            one.unwrap()?;
        }
        Ok(())
    };
    step(&server, "30 at once", all).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires ANYTLS_BIN=/path/to/anytls-server"]
async fn traffic_through_the_official_server() {
    traffic(Program::Official, &[]).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN=/path/to/sing-box"]
async fn traffic_through_sing_box() {
    traffic(Program::SingBox, &[]).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN=/path/to/sing-box"]
async fn a_scheme_of_the_servers_own_works_with_sing_box() {
    traffic(
        Program::SingBox,
        &[
            "stop=4",
            "0=10-20",
            "1=700-900",
            "2=300-300,c,200-200",
            "3=9-9",
        ],
    )
    .await;
}

/// A wrong password ends in an error with a reason, and soon.
async fn refusal(program: Program) {
    let Some(server) = Server::start(program, &[]).await else {
        return;
    };
    let client = client(server.port, "another");
    let echo = tcp_echo().await;
    let attempt =
        tokio::time::timeout(Duration::from_secs(10), there_and_back(&*client, echo, 300));
    let result = attempt.await;
    println!("{program:?}: {result:?}");
    let Ok(Err(error)) = result else {
        panic!("{result:?}\n{}", server.log());
    };
    assert_eq!((error.stage, error.reason), (Stage::Proxy, Reason::Closed));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires ANYTLS_BIN=/path/to/anytls-server"]
async fn the_official_server_refuses_a_wrong_password() {
    refusal(Program::Official).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN=/path/to/sing-box"]
async fn sing_box_refuses_a_wrong_password() {
    refusal(Program::SingBox).await;
}
