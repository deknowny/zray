//! TUIC v5 from a share link to traffic, against three servers as black boxes: the protocol's own,
//! sing-box and shoes.
//!
//! Needs `TUIC_SERVER_BIN`, `SING_BOX_BIN`, `SHOES_BIN` (a server without its program is skipped)
//! and `openssl`; no internet. Run with `cargo test --test tuic -- --ignored --nocapture`.

mod last_words;
mod pauses;
mod receiver;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use zray::client::{Platform, outbound};
use zray::link::Link;
use zray_outbound::{DialError, Host, Opening, Outbound, Reason, Stage, SystemDialer, Target};

use receiver::Carries;

const USER: &str = "5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a";
const STRANGER: &str = "0e1d2c3b-4a59-4687-9a8b-7c6d5e4f3a2b";
const PASSWORD: &str = "a password";
const BIG: usize = 3 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
enum Program {
    Official,
    SingBox,
    Shoes,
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
    async fn start(program: Program, alpn: &str) -> Option<Self> {
        let variable = match program {
            Program::Official => "TUIC_SERVER_BIN",
            Program::SingBox => "SING_BOX_BIN",
            Program::Shoes => "SHOES_BIN",
        };
        let Some(binary) = std::env::var_os(variable) else {
            println!("{program:?}: skipped, no {variable}");
            return None;
        };
        let free = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let folder = std::env::temp_dir().join(format!("zray-tuic-{port}"));
        std::fs::create_dir_all(&folder).unwrap();
        certificate(&folder);
        let (config, arguments) = match program {
            Program::Official => (
                json!({
                    "server": format!("127.0.0.1:{port}"),
                    "users": { USER: PASSWORD },
                    "certificate": "cert.pem", "private_key": "key.pem",
                    "alpn": [alpn], "udp_relay_ipv6": false, "log_level": "debug",
                    // Its default is to cut answers of more than 1500 bytes.
                    "max_external_packet_size": 65_535,
                }),
                &["-c", "config"][..],
            ),
            Program::SingBox => (
                json!({
                    "log": { "level": "debug" },
                    "inbounds": [{
                        "type": "tuic", "listen": "127.0.0.1", "listen_port": port,
                        "users": [{ "name": "one", "uuid": USER, "password": PASSWORD }],
                        "tls": { "enabled": true, "alpn": [alpn],
                            "certificate_path": "cert.pem", "key_path": "key.pem" },
                    }],
                    "outbounds": [{ "type": "direct" }],
                }),
                &["run", "-c", "config"][..],
            ),
            // JSON is YAML.
            Program::Shoes => (
                json!([{
                    "address": format!("127.0.0.1:{port}"),
                    "transport": "quic",
                    "quic_settings": { "cert": "cert.pem", "key": "key.pem",
                        "alpn_protocols": [alpn] },
                    "protocol": { "type": "tuic", "uuid": USER, "password": PASSWORD },
                    "rules": "allow-all-direct",
                }]),
                &["--threads", "2", "--no-reload", "config"][..],
            ),
        };
        std::fs::write(folder.join("config"), config.to_string()).unwrap();
        let log = std::fs::File::create(folder.join("log")).unwrap();
        let mut command = Command::new(binary);
        command.current_dir(&folder).args(arguments);
        command.env("RUST_LOG", "debug").stdin(Stdio::null());
        command.stdout(log.try_clone().unwrap()).stderr(log);
        let server = Self {
            process: command.spawn().unwrap(),
            folder,
            port,
        };
        for _ in 0..100 {
            // Taken: it listens.
            if UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await.is_err() {
                return Some(server);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{program:?} does not listen: {}", server.log());
    }

    fn log(&self) -> String {
        let log = std::fs::read(self.folder.join("log")).unwrap_or_default();
        String::from_utf8_lossy(&log[log.len().saturating_sub(6_000)..]).into_owned()
    }

    fn client(&self, user: &str, password: &str, parameters: &str) -> Arc<dyn Outbound> {
        Self::client_at(self.port, user, password, parameters)
    }

    /// The certificate is the server's own.
    fn client_at(port: u16, user: &str, password: &str, parameters: &str) -> Arc<dyn Outbound> {
        let password = password.replace(' ', "%20");
        let link = format!(
            "tuic://{user}:{password}@127.0.0.1:{port}?sni=front.test&insecure=1{parameters}#x"
        );
        let mut platform = Platform::new(Arc::new(SystemDialer));
        platform.allow_unverified = true;
        outbound(&Link::parse(&link).unwrap().settings, &platform).unwrap()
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

/// Many streams say their last before the answer has come. All of it comes,
/// and nobody waits for a quiet moment first.
async fn early_ends(client: &dyn Outbound, echo: SocketAddr) -> Result<(), DialError> {
    let started = Instant::now();
    let all = (0..20).map(|_| half_close(client, echo));
    let mut all: Vec<_> = all.map(Box::pin).collect();
    std::future::poll_fn(|cx| {
        let mut failure = None;
        all.retain_mut(|one| match one.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => false,
            Poll::Ready(Err(error)) => {
                failure = Some(error);
                false
            }
            Poll::Pending => true,
        });
        match failure {
            Some(error) => Poll::Ready(Err(error)),
            None if all.is_empty() => Poll::Ready(Ok(())),
            None => Poll::Pending,
        }
    })
    .await?;
    let took = started.elapsed();
    println!("early ends took {took:?}");
    assert!(took < Duration::from_millis(1_900), "{took:?}");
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

/// An upload to a target that is not there never looks delivered.
async fn no_target(client: &dyn Outbound) -> Result<(), DialError> {
    let (_kept, target) = receiver::nobody();
    let target = Target::from(target);
    for size in [100, 300_000] {
        let work = async {
            let mut stream = client.connect_tcp(&target, &opening()).await?;
            stream.write_all(&vec![7; size]).await.map_err(failed)?;
            stream.shutdown().await.map_err(failed)?;
            stream.read(&mut [0; 1]).await.map_err(failed)
        };
        let end = tokio::time::timeout(Duration::from_secs(20), work).await;
        println!("no target, {size} bytes: {end:?}");
        assert!(matches!(end, Ok(Err(_))), "{size} bytes: {end:?}");
    }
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

async fn silent_target(program: Program) {
    let Some(server) = Server::start(program, "h3").await else {
        return;
    };
    let client = server.client(USER, PASSWORD, "");
    let name = format!("{program:?}");
    let carries = match program {
        Program::SingBox => Carries::Nothing,
        Program::Official | Program::Shoes => Carries::Everything,
    };
    let result = receiver::check(&name, &*client, &*client, opening, carries).await;
    assert!(result.is_ok(), "{result:?}\n{}", server.log());
}

async fn traffic(program: Program) {
    let Some(server) = Server::start(program, "h3").await else {
        return;
    };
    let echo = tcp_echo().await;
    let peers = [udp_echo().await, udp_echo().await];
    for parameters in [
        "",
        "&congestion_control=bbr&udp_relay_mode=quic&alpn=h3",
        "&congestion_control=new_reno&disable_sni=1",
    ] {
        println!("{program:?} {parameters}");
        let client = server.client(USER, PASSWORD, parameters);
        step(&server, "small", there_and_back(&*client, echo, 300)).await;
        step(&server, "big", there_and_back(&*client, echo, BIG)).await;
        step(&server, "half-close", half_close(&*client, echo)).await;
        step(&server, "early ends", early_ends(&*client, echo)).await;
        step(
            &server,
            "last words",
            last_words::at_once(&*client, opening),
        )
        .await;
        let last = last_words::after_the_targets_end(&*client, opening);
        step(&server, "last words after an end", last).await;
        step(&server, "no target", no_target(&*client)).await;
        step(&server, "a name", by_name(&*client, echo)).await;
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
}

/// A stream with nothing to say outlives the servers' patience.
async fn silence(program: Program) {
    let Some(server) = Server::start(program, "h3").await else {
        return;
    };
    let client = server.client(USER, PASSWORD, "");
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

/// A way to the server that takes 30 ms and loses every 15th datagram, both ways.
async fn lossy(server: u16) -> u16 {
    let near = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let far = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    far.connect((Ipv4Addr::LOCALHOST, server)).await.unwrap();
    let port = near.local_addr().unwrap().port();
    let client = Arc::new(std::sync::Mutex::new(None));
    for is_up in [true, false] {
        let (near, far, client) = (near.clone(), far.clone(), client.clone());
        tokio::spawn(async move {
            let mut buffer = vec![0; 65_536];
            for number in 1_u64.. {
                let count = if is_up {
                    let (count, from) = near.recv_from(&mut buffer).await?;
                    *client.lock().unwrap() = Some(from);
                    count
                } else {
                    far.recv(&mut buffer).await?
                };
                if number % 15 == 0 {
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
    port
}

async fn bad_network(program: Program) {
    let Some(server) = Server::start(program, "h3").await else {
        return;
    };
    let echo = tcp_echo().await;
    let port = lossy(server.port).await;
    for parameters in ["", "&congestion_control=bbr"] {
        let client = Server::client_at(port, USER, PASSWORD, parameters);
        step(&server, "small", there_and_back(&*client, echo, 300)).await;
        step(&server, "1 MB", there_and_back(&*client, echo, 1_000_000)).await;
        step(&server, "half-close", half_close(&*client, echo)).await;
    }
}

/// The server insists on a protocol that is not HTTP/3.
async fn own_protocol(program: Program) {
    let Some(server) = Server::start(program, "other").await else {
        return;
    };
    let echo = tcp_echo().await;
    let client = server.client(USER, PASSWORD, "&alpn=other");
    step(&server, "alpn", there_and_back(&*client, echo, 300)).await;
    let client = server.client(USER, PASSWORD, "");
    let error = there_and_back(&*client, echo, 300).await.unwrap_err();
    println!("{program:?}, h3 to a server without it: {error}");
    assert_eq!(error.stage, Stage::Security);
}

/// Wrong credentials and a target nobody listens at end in an error with a reason, and soon.
async fn refusal(program: Program) {
    let Some(server) = Server::start(program, "h3").await else {
        return;
    };
    let echo = tcp_echo().await;
    let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let nobody = free.local_addr().unwrap();
    drop(free);
    let mut wrong = String::new();
    for (what, user, password, target, expected) in [
        ("password", USER, "another", echo, Some(Reason::Auth)),
        ("user", STRANGER, PASSWORD, echo, Some(Reason::Auth)),
        ("target", USER, PASSWORD, nobody, None),
    ] {
        let client = server.client(user, password, "");
        let attempt = there_and_back(&*client, target, 300);
        let began = Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(12), attempt).await;
        println!(
            "{program:?}, wrong {what}: {result:?} in {:?}",
            began.elapsed()
        );
        let is_right = match &result {
            Ok(Err(error)) => expected.is_none_or(|reason| error.reason == reason),
            _ => false,
        };
        if !is_right {
            wrong.push_str(what);
            wrong.push(' ');
        }
    }
    assert!(wrong.is_empty(), "{wrong}\n{}", server.log());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUIC_SERVER_BIN"]
async fn official_carries_traffic() {
    traffic(Program::Official).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUIC_SERVER_BIN"]
async fn official_and_a_silent_target() {
    silent_target(Program::Official).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUIC_SERVER_BIN"]
async fn official_keeps_a_silent_stream() {
    silence(Program::Official).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUIC_SERVER_BIN"]
async fn official_has_its_own_protocol() {
    own_protocol(Program::Official).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUIC_SERVER_BIN"]
async fn official_names_the_refusal() {
    refusal(Program::Official).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_box_carries_traffic() {
    traffic(Program::SingBox).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_box_and_a_silent_target() {
    silent_target(Program::SingBox).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_box_keeps_a_silent_stream() {
    silence(Program::SingBox).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_box_has_its_own_protocol() {
    own_protocol(Program::SingBox).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_box_names_the_refusal() {
    refusal(Program::SingBox).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHOES_BIN"]
async fn shoes_carries_traffic() {
    traffic(Program::Shoes).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHOES_BIN"]
async fn shoes_and_a_silent_target() {
    silent_target(Program::Shoes).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHOES_BIN"]
async fn shoes_keeps_a_silent_stream() {
    silence(Program::Shoes).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHOES_BIN"]
async fn shoes_has_its_own_protocol() {
    own_protocol(Program::Shoes).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHOES_BIN"]
async fn shoes_names_the_refusal() {
    refusal(Program::Shoes).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUIC_SERVER_BIN"]
async fn official_works_over_a_bad_network() {
    bad_network(Program::Official).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_box_works_over_a_bad_network() {
    bad_network(Program::SingBox).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHOES_BIN"]
async fn shoes_works_over_a_bad_network() {
    bad_network(Program::Shoes).await;
}

/// The official server gives a client up after 10 s of silence.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUIC_SERVER_BIN"]
async fn official_gets_over_a_pause_of_the_network() {
    let Some(server) = Server::start(Program::Official, "h3").await else {
        return;
    };
    let echo = tcp_echo().await;
    let client = |port: u16| Server::client_at(port, USER, PASSWORD, "");
    let (way, pause) = ((server.port, 400_000.0), Duration::from_secs(5));
    let long = pauses::long("tuic", client, (server.port, 1e6), echo, (8, [2, 4, 5]));
    let many = pauses::many("tuic", client, way, echo, (40, pause));
    let (long, errors) = tokio::join!(long, many);
    // Of long uploads this server lost 8 in 432, with the client's reminder and without it alike.
    let is_rare = long.len() <= 1;
    assert!(is_rare && errors.is_empty(), "{long:?} {errors:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_box_gets_over_a_pause_of_the_network() {
    let Some(server) = Server::start(Program::SingBox, "h3").await else {
        return;
    };
    let echo = tcp_echo().await;
    let client = |port: u16| Server::client_at(port, USER, PASSWORD, "");
    let (way, pause) = ((server.port, 400_000.0), Duration::from_secs(15));
    let errors = pauses::many("tuic of sing-box", client, way, echo, (40, pause)).await;
    assert!(errors.is_empty(), "{errors:?}");
}

/// A measurement.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUIC_SERVER_BIN"]
async fn repeated_pauses() {
    for (seconds, rounds) in [(5, 5), (7, 15)] {
        let mut lost = Vec::new();
        for _ in 0..rounds {
            let server = Server::start(Program::Official, "h3").await.unwrap();
            let echo = tcp_echo().await;
            let client = |port: u16| Server::client_at(port, USER, PASSWORD, "");
            let (way, pause) = ((server.port, 400_000.0), Duration::from_secs(seconds));
            lost.extend(pauses::many("tuic", client, way, echo, (40, pause)).await);
        }
        println!(
            "REPEATED {seconds} s: {} of {} lost: {lost:?}",
            lost.len(),
            rounds * 40
        );
    }
    let mut lost = Vec::new();
    for _ in 0..3 {
        let server = Server::start(Program::Official, "h3").await.unwrap();
        let echo = tcp_echo().await;
        let client = |port: u16| Server::client_at(port, USER, PASSWORD, "");
        lost.extend(pauses::long("tuic", client, (server.port, 1e6), echo, (24, [2, 4, 5])).await);
    }
    println!("REPEATED long: {} of 72 lost: {lost:?}", lost.len());
}

/// A measurement.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUIC_SERVER_BIN"]
async fn fresh_requests() {
    let client = |port: u16| Server::client_at(port, USER, PASSWORD, "");
    for pause in [8, 12, 20] {
        let server = Server::start(Program::Official, "h3").await.unwrap();
        pauses::fresh("tuic", client, server.port, tcp_echo().await, pause, || ()).await;
    }
    for pause in [8, 15] {
        let mut server = Server::start(Program::Official, "h3").await.unwrap();
        let (port, echo) = (server.port, tcp_echo().await);
        let restart = || {
            server.process.kill().unwrap();
            server.process.wait().unwrap();
            let mut command = Command::new(std::env::var_os("TUIC_SERVER_BIN").unwrap());
            command.current_dir(&server.folder).args(["-c", "config"]);
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            server.process = command.spawn().unwrap();
        };
        pauses::fresh("tuic restarted", client, port, echo, pause, restart).await;
    }
}
