//! Hysteria 1 from a share link to traffic, against two servers as black boxes: the last official
//! one of that version and sing-box.
//!
//! Needs `HYSTERIA1_BIN`, `SING_BOX_BIN` (a server without its program is skipped) and `openssl`;
//! no internet. Run with `cargo test --test hysteria1 -- --ignored --nocapture`.

mod last_words;
mod pauses;

use std::fmt::Display;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use zray::client::{Platform, outbound};
use zray::link::Link;
use zray_outbound::{DialError, Host, Opening, Outbound, Reason, Stage, SystemDialer, Target};

const PASSWORD: &str = "a password";
const MASK: &str = "a mask";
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
    has_mask: bool,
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
    async fn start(program: Program, has_mask: bool) -> Option<Self> {
        let variable = match program {
            Program::Official => "HYSTERIA1_BIN",
            Program::SingBox => "SING_BOX_BIN",
        };
        let Some(binary) = std::env::var_os(variable) else {
            println!("{program:?}: skipped, no {variable}");
            return None;
        };
        let free = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let folder = std::env::temp_dir().join(format!("zray-hysteria1-{port}"));
        std::fs::create_dir_all(&folder).unwrap();
        certificate(&folder);
        // They take less than the client offers: 100 up, 200 down.
        let (mut config, arguments) = match program {
            Program::Official => (
                json!({
                    "listen": format!("127.0.0.1:{port}"),
                    "cert": "cert.pem", "key": "key.pem",
                    "up_mbps": 150, "down_mbps": 80,
                    "auth": { "mode": "passwords", "config": [PASSWORD] },
                }),
                &["-c", "config.json", "server"][..],
            ),
            Program::SingBox => (
                json!({
                    "type": "hysteria", "listen": "127.0.0.1", "listen_port": port,
                    "up_mbps": 150, "down_mbps": 80,
                    "users": [{ "name": "one", "auth_str": PASSWORD }],
                    "tls": { "enabled": true, "alpn": ["hysteria"],
                        "certificate_path": "cert.pem", "key_path": "key.pem" },
                }),
                &["run", "-c", "config.json"][..],
            ),
        };
        if has_mask {
            config["obfs"] = MASK.into();
        }
        if matches!(program, Program::SingBox) {
            config = json!({
                "log": { "level": "debug" },
                "inbounds": [config], "outbounds": [{ "type": "direct" }],
            });
        }
        std::fs::write(folder.join("config.json"), config.to_string()).unwrap();
        let log = std::fs::File::create(folder.join("log")).unwrap();
        let mut command = Command::new(binary);
        command.current_dir(&folder).args(arguments);
        command.stdin(Stdio::null());
        command.stdout(log.try_clone().unwrap()).stderr(log);
        let mut server = Self {
            process: command.spawn().unwrap(),
            folder,
            port,
            has_mask,
        };
        for _ in 0..100 {
            // Taken: it listens.
            if UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await.is_err() {
                return Some(server);
            }
            if server.process.try_wait().unwrap().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{program:?} does not listen: {}", server.log());
    }

    fn log(&self) -> String {
        let log = std::fs::read(self.folder.join("log")).unwrap_or_default();
        String::from_utf8_lossy(&log[log.len().saturating_sub(6_000)..]).into_owned()
    }

    fn client(&self, password: &str) -> Arc<dyn Outbound> {
        Self::client_at(self.port, password, self.has_mask)
    }

    /// The certificate is the server's own.
    fn client_at(ports: impl Display, password: &str, has_mask: bool) -> Arc<dyn Outbound> {
        let mask = if has_mask {
            format!("&obfs=xplus&obfsParam={MASK}")
        } else {
            String::new()
        };
        let link = format!(
            "hysteria://127.0.0.1:{ports}?hopInterval=10&auth={password}&peer=front.test&insecure=1&upmbps=100&\
             downmbps=200{mask}#x"
        );
        let mut platform = Platform::new(Arc::new(SystemDialer));
        platform.allow_unverified = true;
        let link = Link::parse(&link.replace(' ', "%20")).unwrap();
        outbound(&link.settings, &platform).unwrap()
    }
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

async fn by_name(client: &dyn Outbound, echo: SocketAddr) -> Result<(), DialError> {
    let target = Target::new(Host::parse("localhost"), echo.port());
    let mut stream = client.connect_tcp(&target, &opening()).await?;
    stream.write_all(b"hello").await.map_err(failed)?;
    let mut back = [0; 5];
    stream.read_exact(&mut back).await.map_err(failed)?;
    assert_eq!(&back, b"hello");
    Ok(())
}

/// One session, two peers, every size up to `largest`.
async fn datagrams(
    client: &dyn Outbound,
    peers: [SocketAddr; 2],
    largest: usize,
) -> Result<(), DialError> {
    let first: Target = peers[0].into();
    let mut session = client.open_udp(&first, [9; 8], &opening()).await?;
    for size in [1, 164, 1200, 2000, largest] {
        for peer in peers {
            let (peer, payload) = (Target::from(peer), Bytes::from(vec![size as u8; size]));
            session.sender.send_to(payload.clone(), &peer).await?;
            let answer = tokio::time::timeout(Duration::from_secs(5), session.receiver.recv_from());
            let answer = answer.await.map_err(|_| {
                let detail = format!("{size} bytes did not come back");
                DialError::new(Stage::Proxy, Reason::Timeout, detail)
            })?;
            assert!(
                answer? == Some((payload, peer)),
                "{size} bytes came back changed"
            );
        }
    }
    Ok(())
}

async fn step(server: &Server, what: &str, step: impl Future<Output = Result<(), DialError>>) {
    let result = tokio::time::timeout(Duration::from_secs(20), step).await;
    println!("{what}: {result:?}");
    assert!(
        matches!(result, Ok(Ok(()))),
        "{what}: {result:?}\n{}",
        server.log()
    );
}

async fn traffic(program: Program, has_mask: bool) {
    let Some(server) = Server::start(program, has_mask).await else {
        return;
    };
    let echo = tcp_echo().await;
    let peers = [udp_echo().await, udp_echo().await];
    println!("{program:?}, xplus: {has_mask}");
    // The official server cuts longer answers to this.
    let largest = match program {
        Program::Official => 4096,
        Program::SingBox => 7000,
    };
    let client = server.client(PASSWORD);
    step(&server, "small", there_and_back(&*client, echo, 300)).await;
    step(&server, "big", there_and_back(&*client, echo, BIG)).await;
    step(&server, "half-close", half_close(&*client, echo)).await;
    step(
        &server,
        "last words",
        last_words::at_once(&*client, opening),
    )
    .await;
    let last = last_words::after_the_targets_end(&*client, opening);
    step(&server, "last words after an end", last).await;
    step(&server, "a name", by_name(&*client, echo)).await;
    step(&server, "udp", datagrams(&*client, peers, largest)).await;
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

/// A stream with nothing to say outlives the servers' patience.
async fn silence(program: Program) {
    let Some(server) = Server::start(program, false).await else {
        return;
    };
    let client = server.client(PASSWORD);
    let echo = tcp_echo().await;
    let quiet = async {
        let mut stream = client.connect_tcp(&echo.into(), &opening()).await?;
        let mut back = [0; 5];
        for pause in [0, 13] {
            tokio::time::sleep(Duration::from_secs(pause)).await;
            stream.write_all(b"hello").await.map_err(failed)?;
            stream.read_exact(&mut back).await.map_err(failed)?;
        }
        Ok(())
    };
    step(&server, "13 s of silence", quiet).await;
}

/// A way to the server that takes 30 ms and loses every `lost`th datagram, both ways. The server
/// sees an address of this way's own. Also how many datagrams the client sent there.
async fn way(server: u16, lost: u64) -> (u16, Arc<AtomicU64>) {
    let near = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let far = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    far.connect((Ipv4Addr::LOCALHOST, server)).await.unwrap();
    let port = near.local_addr().unwrap().port();
    let client = Arc::new(std::sync::Mutex::new(None));
    let sent = Arc::new(AtomicU64::new(0));
    for is_up in [true, false] {
        let (near, far, client) = (near.clone(), far.clone(), client.clone());
        let sent = sent.clone();
        tokio::spawn(async move {
            let mut buffer = vec![0; 65_536];
            for number in 1_u64.. {
                let count = if is_up {
                    let (count, from) = near.recv_from(&mut buffer).await?;
                    *client.lock().unwrap() = Some(from);
                    sent.fetch_add(1, Ordering::Relaxed);
                    count
                } else {
                    far.recv(&mut buffer).await?
                };
                if number % lost == 0 {
                    continue;
                }
                let datagram = buffer[..count].to_vec();
                let (near, far, client) = (near.clone(), far.clone(), client.clone());
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    let to = *client.lock().unwrap();
                    match to {
                        Some(client) if !is_up => near.send_to(&datagram, client).await,
                        _ => far.send(&datagram).await,
                    }
                });
            }
            Ok::<_, std::io::Error>(())
        });
    }
    (port, sent)
}

async fn bad_network(program: Program) {
    let Some(server) = Server::start(program, false).await else {
        return;
    };
    let echo = tcp_echo().await;
    let (port, _) = way(server.port, 15).await;
    let client = Server::client_at(port, PASSWORD, false);
    step(&server, "small", there_and_back(&*client, echo, 300)).await;
    step(&server, "1 MB", there_and_back(&*client, echo, 1_000_000)).await;
    step(&server, "half-close", half_close(&*client, echo)).await;
}

/// The client goes on from other sockets to other ports, and the server sees it move. A stream
/// that lives through three such moves loses nothing.
async fn hopping(program: Program) {
    let Some(server) = Server::start(program, false).await else {
        return;
    };
    let (mut ports, mut ways) = (Vec::new(), Vec::new());
    // Many: ports are drawn, and the same one may come again.
    for _ in 0..20 {
        let (port, sent) = way(server.port, u64::MAX).await;
        ports.push(port.to_string());
        ways.push(sent);
    }
    let client = Server::client_at(ports.join(","), PASSWORD, false);
    let echo = tcp_echo().await;
    let mut stream = client.connect_tcp(&echo.into(), &opening()).await.unwrap();
    let mut slowest = Duration::ZERO;
    for number in 0..70_u8 {
        let began = Instant::now();
        let talk = async {
            stream.write_all(&[number; 1000]).await.map_err(failed)?;
            let mut back = [0; 1000];
            stream.read_exact(&mut back).await.map_err(failed)?;
            assert_eq!(back, [number; 1000]);
            Ok::<_, DialError>(())
        };
        let result = tokio::time::timeout(Duration::from_secs(10), talk).await;
        assert!(
            matches!(result, Ok(Ok(()))),
            "message {number}: {result:?}\n{}",
            server.log()
        );
        slowest = slowest.max(began.elapsed());
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let sent: Vec<u64> = ways
        .iter()
        .map(|sent| sent.load(Ordering::Relaxed))
        .collect();
    println!("{program:?}: sent {sent:?} to the ports, the slowest answer took {slowest:?}");
    assert!(
        sent.iter().filter(|&&count| count > 0).count() > 1,
        "stayed on one port"
    );
}

/// A wrong password, a wrong mask and a target nobody listens at end in an error with a reason.
async fn refusal(program: Program) {
    let Some(server) = Server::start(program, false).await else {
        return;
    };
    let echo = tcp_echo().await;
    let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let nobody = free.local_addr().unwrap();
    drop(free);
    let unmasked = server.client(PASSWORD);
    let masked = Server::client_at(server.port, PASSWORD, true);
    let mut wrong = String::new();
    for (what, client, target, expected) in [
        ("password", server.client("another"), echo, Reason::Auth),
        ("target", unmasked, nobody, Reason::Refused),
        ("mask", masked, echo, Reason::UdpBlocked),
    ] {
        let attempt = there_and_back(&*client, target, 300);
        let began = Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(12), attempt).await;
        println!(
            "{program:?}, wrong {what}: {result:?} in {:?}",
            began.elapsed()
        );
        if !matches!(&result, Ok(Err(error)) if error.reason == expected) {
            wrong.push_str(what);
            wrong.push(' ');
        }
    }
    assert!(wrong.is_empty(), "{wrong}\n{}", server.log());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA1_BIN"]
async fn official_carries_traffic() {
    traffic(Program::Official, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA1_BIN"]
async fn official_carries_masked_traffic() {
    traffic(Program::Official, true).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA1_BIN"]
async fn official_keeps_a_silent_stream() {
    silence(Program::Official).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA1_BIN"]
async fn official_works_over_a_bad_network() {
    bad_network(Program::Official).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA1_BIN"]
async fn official_names_the_refusal() {
    refusal(Program::Official).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_box_carries_traffic() {
    traffic(Program::SingBox, false).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_box_carries_masked_traffic() {
    traffic(Program::SingBox, true).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_box_keeps_a_silent_stream() {
    silence(Program::SingBox).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_box_works_over_a_bad_network() {
    bad_network(Program::SingBox).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_box_names_the_refusal() {
    refusal(Program::SingBox).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA1_BIN"]
async fn official_follows_port_hops() {
    hopping(Program::Official).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_box_follows_port_hops() {
    hopping(Program::SingBox).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA1_BIN"]
async fn official_gets_over_a_pause_of_the_network() {
    let Some(server) = Server::start(Program::Official, false).await else {
        return;
    };
    let echo = tcp_echo().await;
    let client = |port: u16| Server::client_at(port, PASSWORD, false);
    // The rate is agreed: as wide as that.
    let (way, pause) = ((server.port, 1.25e7), Duration::from_secs(15));
    let long = pauses::long("hysteria 1", client, way, echo, (2, [3, 12, 15]));
    let many = pauses::many("hysteria 1", client, way, echo, (20, pause));
    let (long, errors) = tokio::join!(long, many);
    assert!(long.is_empty() && errors.is_empty(), "{long:?} {errors:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires HYSTERIA1_BIN"]
async fn official_answers_requests_beside_an_endless_upload() {
    let Some(server) = Server::start(Program::Official, false).await else {
        return;
    };
    // More than the rate of 80 Mbit/s.
    let road = pauses::Road::new(server.port, 2e7).await;
    let client = Server::client_at(road.port, PASSWORD, false);
    let errors = pauses::beside(client, tcp_echo().await).await;
    assert!(errors.is_empty(), "{errors:?}");
}
