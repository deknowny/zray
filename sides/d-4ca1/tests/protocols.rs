//! Shadowsocks, VMess, Trojan and encrypted VLESS from a share link to traffic, against
//! independent servers as black boxes: Xray, shoes and, where shoes has no UDP, sing-box.
//!
//! Needs `XRAY_BIN`, `SHOES_BIN`, `SING_BOX_BIN` (a server without its program is skipped) and
//! `openssl`; no internet. Run with `cargo test --test protocols -- --ignored --nocapture`.

mod ends;
mod ports;

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use zray::client::{Platform, outbound};
use zray::link::Link;
use zray_browser_tls::verify::AcceptAnyChain;
use zray_browser_tls::{ClientConfig, Profile};
use zray_outbound::{
    DialError, Host, Opening, Outbound, Reason, Stage, SystemDialer, Target, UdpSession,
};

use ports::free_port;

const PASSWORD: &str = "a password: with / signs";
const BIG: usize = 3 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Program {
    Xray,
    Shoes,
    SingBox,
}

const USER: &str = "5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a";
const STRANGER: &str = "00000000-93f1-4d27-8c6a-1f2e3d4c5b6a";

/// One protocol setting: how each server is told about it, and the client's link.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Case {
    Shadowsocks(&'static str),
    Trojan,
    Vmess(&'static str),
    /// Encrypted VLESS: the look, the kinds of the chain's keys (`x`, `m`), with Vision.
    Vless(&'static str, &'static str, bool),
}

const CASES: [Case; 19] = [
    Case::Shadowsocks("aes-128-gcm"),
    Case::Shadowsocks("aes-256-gcm"),
    Case::Shadowsocks("chacha20-ietf-poly1305"),
    Case::Shadowsocks("xchacha20-ietf-poly1305"),
    Case::Shadowsocks("none"),
    Case::Shadowsocks("2022-blake3-aes-128-gcm"),
    Case::Shadowsocks("2022-blake3-aes-256-gcm"),
    Case::Shadowsocks("2022-blake3-chacha20-poly1305"),
    Case::Trojan,
    Case::Vmess("aes-128-gcm"),
    Case::Vmess("chacha20-poly1305"),
    Case::Vmess("none"),
    Case::Vmess("zero"),
    Case::Vless("native", "x", false),
    Case::Vless("xorpub", "m", false),
    Case::Vless("random", "xm", false),
    Case::Vless("native", "xmx", true),
    Case::Vless("xorpub", "x", true),
    Case::Vless("random", "m", true),
];

/// The `encryption` and `decryption` settings of a chain; a stranger has other keys.
fn encryption(look: &str, chain: &str, is_known: bool) -> (String, String) {
    let mut client = format!("mlkem768x25519plus.{look}.0rtt");
    let mut server = format!("mlkem768x25519plus.{look}.600s");
    for (kind, place) in chain.chars().zip(1..) {
        let seed = if is_known { place } else { place + 100 };
        let (public, private) = if kind == 'x' {
            let key = rock::x25519::PrivateKey::from_bytes([seed; 32]);
            (key.public_key().as_bytes().to_vec(), vec![seed; 32])
        } else {
            let (_, key) = rock::mlkem::generate(&[seed; 64]);
            (key.as_bytes().to_vec(), vec![seed; 64])
        };
        write!(client, ".{}", URL_SAFE_NO_PAD.encode(public)).unwrap();
        write!(server, ".{}", URL_SAFE_NO_PAD.encode(private)).unwrap();
    }
    (client, server)
}

/// The 2022 methods take keys, the others passwords.
fn password_for(method: &str, is_known: bool) -> String {
    let byte = if is_known { 7 } else { 8 };
    match method {
        "2022-blake3-aes-128-gcm" => STANDARD.encode([byte; 16]),
        _ if method.starts_with("2022") => STANDARD.encode([byte; 32]),
        _ if is_known => PASSWORD.to_owned(),
        _ => "another".to_owned(),
    }
}

impl Case {
    fn link(self, port: u16, is_known: bool) -> String {
        let password = if is_known { PASSWORD } else { "another" };
        let user = if is_known { USER } else { STRANGER };
        let server = format!("127.0.0.1:{port}");
        match self {
            Self::Shadowsocks(method) => {
                let user =
                    URL_SAFE_NO_PAD.encode(format!("{method}:{}", password_for(method, is_known)));
                format!("ss://{user}@{server}#x")
            }
            Self::Trojan => {
                let password: String = password.bytes().map(|b| format!("%{b:02x}")).collect();
                format!("trojan://{password}@{server}?security=none&type=tcp#x")
            }
            Self::Vmess(cipher) => {
                let json = json!({
                    "v": "2", "ps": "x", "add": "127.0.0.1", "port": port, "id": user,
                    "aid": "0", "scy": cipher, "net": "tcp", "type": "none", "tls": "",
                });
                format!("vmess://{}", URL_SAFE_NO_PAD.encode(json.to_string()))
            }
            Self::Vless(look, chain, has_vision) => {
                let encryption = encryption(look, chain, is_known).0;
                let flow = if has_vision {
                    "&flow=xtls-rprx-vision"
                } else {
                    ""
                };
                format!(
                    "vless://{USER}@{server}?type=tcp&security=none&encryption={encryption}{flow}#x"
                )
            }
        }
    }

    /// What a server cannot do by its own words: Xray 26.11.9 answers "unknown security type" to
    /// VMess without a cipher, shoes 0.3.8 "standard format data stream was not requested".
    fn is_known_to(self, program: Program) -> bool {
        match self {
            Self::Shadowsocks("none") | Self::Vmess("zero") => program == Program::SingBox,
            Self::Shadowsocks("xchacha20-ietf-poly1305") => program != Program::Shoes,
            Self::Vmess("none") => program != Program::Xray,
            Self::Vless(..) => program == Program::Xray,
            _ => true,
        }
    }

    /// shoes has no native Shadowsocks UDP and refuses Trojan's "UDP associate".
    fn has_udp_in(self, program: Program) -> bool {
        program != Program::Shoes || matches!(self, Self::Vmess(_))
    }

    /// Xray keeps such a connection open and silent, so that a stranger learns nothing. A slow
    /// target looks the same: there is no reason the client could give.
    fn is_refused_silently_by(self, program: Program) -> bool {
        program == Program::Xray
            && match self {
                Self::Shadowsocks(method) => !method.starts_with("2022"),
                Self::Vmess(_) => true,
                Self::Trojan | Self::Vless(..) => false,
            }
    }

    fn xray(self, port: u16) -> Value {
        let (protocol, settings) = match self {
            Self::Shadowsocks(method) => (
                "shadowsocks",
                json!({ "method": method, "password": password_for(method, true), "network": "tcp,udp" }),
            ),
            Self::Trojan => ("trojan", json!({ "clients": [{ "password": PASSWORD }] })),
            Self::Vmess(_) => ("vmess", json!({ "clients": [{ "id": USER }] })),
            Self::Vless(look, chain, has_vision) => {
                let flow = if has_vision { "xtls-rprx-vision" } else { "" };
                let decryption = encryption(look, chain, true).1;
                let clients = json!([{ "id": USER, "flow": flow }]);
                (
                    "vless",
                    json!({ "clients": clients, "decryption": decryption }),
                )
            }
        };
        json!({
            "listen": "127.0.0.1", "port": port, "protocol": protocol, "settings": settings,
        })
    }

    fn sing_box(self, port: u16) -> Value {
        let mut inbound = match self {
            Self::Shadowsocks(method) => {
                json!({ "type": "shadowsocks", "method": method, "password": password_for(method, true) })
            }
            Self::Trojan => json!({ "type": "trojan", "users": [{ "password": PASSWORD }] }),
            Self::Vmess(_) => json!({ "type": "vmess", "users": [{ "uuid": USER }] }),
            Self::Vless(..) => unreachable!("sing-box has no VLESS encryption"),
        };
        inbound["tag"] = json!(format!("in-{port}"));
        inbound["listen"] = json!("127.0.0.1");
        inbound["listen_port"] = json!(port);
        inbound
    }

    fn shoes(self, port: u16) -> String {
        let protocol = match self {
            Self::Shadowsocks(method) => {
                let password = password_for(method, true);
                // Its own name for this one.
                let cipher = method.replace("2022-blake3-chacha20-", "2022-blake3-chacha20-ietf-");
                format!("type: shadowsocks\n    cipher: {cipher}\n    password: \"{password}\"")
            }
            Self::Trojan => format!("type: trojan\n    password: \"{PASSWORD}\""),
            Self::Vmess(_) => format!("type: vmess\n    cipher: any\n    user_id: \"{USER}\""),
            Self::Vless(..) => unreachable!("shoes has no VLESS encryption"),
        };
        format!("- address: \"127.0.0.1:{port}\"\n  protocol:\n    {protocol}\n")
    }
}

/// A server with a port per case.
struct Server {
    program: Program,
    process: Child,
    binary: OsString,
    folder: PathBuf,
    cases: Vec<(Case, u16)>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

impl Server {
    async fn start(program: Program, test: &str) -> Option<Self> {
        let variable = match program {
            Program::Xray => "XRAY_BIN",
            Program::Shoes => "SHOES_BIN",
            Program::SingBox => "SING_BOX_BIN",
        };
        let Some(binary) = std::env::var_os(variable) else {
            println!("{program:?}: skipped, no {variable}");
            return None;
        };
        let folder = std::env::temp_dir().join(format!(
            "zray-protocols-{test}-{program:?}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&folder).unwrap();
        let cases: Vec<_> = CASES
            .into_iter()
            .filter(|case| case.is_known_to(program))
            .map(|case| (case, free_port()))
            .collect();
        let inbounds = |make: fn(Case, u16) -> Value| -> Vec<Value> {
            cases
                .iter()
                .map(|(case, port)| make(*case, *port))
                .collect()
        };
        let config = match program {
            Program::Xray => json!({
                "log": { "loglevel": "info" },
                "inbounds": inbounds(Case::xray),
                // Without the rule Xray keeps clients away from the server's own network.
                "outbounds": [{
                    "protocol": "freedom",
                    "settings": { "finalRules": [{ "action": "allow" }] },
                }],
            })
            .to_string(),
            Program::SingBox => json!({
                "inbounds": inbounds(Case::sing_box),
                "outbounds": [{ "type": "direct" }],
            })
            .to_string(),
            Program::Shoes => cases.iter().map(|(case, port)| case.shoes(*port)).collect(),
        };
        let path = folder.join("config.json");
        std::fs::write(&path, config).unwrap();
        let process = Self::spawn(program, &binary, &folder);
        let server = Self {
            program,
            process,
            binary,
            folder,
            cases,
        };
        server.wait_for_all().await;
        Some(server)
    }

    fn spawn(program: Program, binary: &OsStr, folder: &Path) -> Child {
        let mut command = Command::new(binary);
        match program {
            Program::Xray | Program::SingBox => command.args(["run", "-c"]),
            Program::Shoes => command.args(["--threads", "2", "--no-reload"]),
        };
        let log = std::fs::File::create(folder.join("log")).unwrap();
        command
            .arg(folder.join("config.json"))
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap()
    }

    /// The same server without its memory.
    async fn restart(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        self.process = Self::spawn(self.program, &self.binary, &self.folder);
        self.wait_for_all().await;
    }

    async fn wait_for_all(&self) {
        for (_, port) in &self.cases {
            self.wait_for(*port).await;
        }
    }

    async fn wait_for(&self, port: u16) {
        for _ in 0..100 {
            let address = (Ipv4Addr::LOCALHOST, port);
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "{:?} does not listen on {port}: {}",
            self.program,
            self.log()
        );
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.folder.join("log")).unwrap_or_default()
    }
}

/// Sends everything back; the end of the input ends the output.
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
        let mut buffer = [0; 65536];
        while let Ok((count, from)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..count], from).await;
        }
    });
    address
}

fn client(link: &str) -> Arc<dyn Outbound> {
    let link = Link::parse(link).unwrap();
    outbound(&link.settings, &Platform::new(Arc::new(SystemDialer))).unwrap()
}

fn opening() -> Opening {
    Opening::silent(Instant::now() + Duration::from_secs(10), 1)
}

fn failed(error: std::io::Error) -> DialError {
    DialError::from_io(Stage::Proxy, &error)
}

/// Writes of many sizes there and back.
async fn there_and_back(outbound: &dyn Outbound, echo: SocketAddr) -> Result<(), DialError> {
    let stream = outbound.connect_tcp(&echo.into(), &opening()).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let data: Vec<u8> = (0..BIG).map(|place| (place % 251) as u8).collect();
    let writing = async {
        let mut rest = &data[..];
        for size in [1, 2, 700, 16_383, 16_384, 16_385, 100_000]
            .into_iter()
            .cycle()
        {
            let (part, after) = rest.split_at(size.min(rest.len()));
            writer.write_all(part).await.map_err(failed)?;
            rest = after;
            if rest.is_empty() {
                break;
            }
        }
        writer.flush().await.map_err(failed)
    };
    let mut back = vec![0; BIG];
    let reading = async { reader.read_exact(&mut back).await.map_err(failed) };
    tokio::try_join!(writing, reading)?;
    assert!(back == data, "other bytes came back");
    Ok(())
}

/// Our end first: what was sent must still come back, and then the other end.
async fn half_close(outbound: &dyn Outbound, echo: SocketAddr) -> Result<(), DialError> {
    let mut stream = outbound.connect_tcp(&echo.into(), &opening()).await?;
    let data = vec![7; 100_000];
    stream.write_all(&data).await.map_err(failed)?;
    stream.shutdown().await.map_err(failed)?;
    let mut back = Vec::new();
    stream.read_to_end(&mut back).await.map_err(failed)?;
    assert_eq!(back.len(), data.len(), "bytes after our end");
    Ok(())
}

async fn datagrams(outbound: &dyn Outbound, echo: SocketAddr) -> Result<(), DialError> {
    let echo: Target = echo.into();
    let mut session = outbound.open_udp(&echo, [9; 8], &opening()).await?;
    for size in [1, 164, 1200, 7000] {
        let payload = Bytes::from(vec![size as u8; size]);
        session.sender.send_to(payload.clone(), &echo).await?;
        let answer = session.receiver.recv_from().await?;
        if answer != Some((payload, echo.clone())) {
            let detail = format!("{size} bytes came back as {answer:?}");
            return Err(DialError::new(Stage::Target, Reason::Protocol, detail));
        }
    }
    Ok(())
}

/// A web server on both of this machine's addresses: a name may mean either.
async fn site() -> u16 {
    let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = first.local_addr().unwrap().port();
    let second = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await;
    for listener in [Some(first), second.ok()].into_iter().flatten() {
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    match stream.read_u8().await {
                        Ok(byte) => request.push(byte),
                        Err(_) => break,
                    }
                }
                let answer: &[u8] = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(answer).await;
            }
        });
    }
    port
}

/// A web request to a name, which the server resolves.
async fn request_by_name(outbound: &dyn Outbound, port: u16) -> Result<(), DialError> {
    let target = Target::new(Host::parse("localhost"), port);
    let mut stream = outbound.connect_tcp(&target, &opening()).await?;
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    stream.write_all(request).await.map_err(failed)?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.map_err(failed)?;
    assert!(answer.starts_with(b"HTTP/1.1 204"), "{answer:?}");
    Ok(())
}

/// A TLS 1.3 server that has a big file; with Vision its records go around the encryption.
struct Inner {
    process: Child,
    folder: PathBuf,
    port: u16,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

impl Inner {
    async fn start() -> Self {
        let port = free_port();
        let folder = std::env::temp_dir().join(format!("zray-inner-tls-{port}"));
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("big"), vec![b'z'; BIG]).unwrap();
        let openssl = |arguments: &str| {
            let mut command = Command::new("openssl");
            command.current_dir(&folder).args(arguments.split(' '));
            command.stdin(Stdio::null()).stdout(Stdio::null());
            command.stderr(Stdio::null());
            command
        };
        let certificate = "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
                           -days 30 -subj /CN=inner.test -keyout key.pem -out cert.pem";
        assert!(openssl(certificate).status().unwrap().success());
        let serve =
            format!("s_server -WWW -tls1_3 -cert cert.pem -key key.pem -accept 127.0.0.1:{port}");
        let process = openssl(&serve).spawn().unwrap();
        for _ in 0..100 {
            let address = (Ipv4Addr::LOCALHOST, port);
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Self {
            process,
            folder,
            port,
        }
    }

    async fn fetch(&self, outbound: &dyn Outbound) -> Result<(), DialError> {
        let target: Target = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)).into();
        let stream = outbound.connect_tcp(&target, &opening()).await?;
        let mut config = ClientConfig::new(Profile::Chrome, Arc::new(AcceptAnyChain));
        config.alpn = Some(vec!["http/1.1".to_owned()]);
        let tls = zray_browser_tls::connect(stream, "inner.test", &config).await;
        let mut stream = tls.map_err(|error| {
            let detail = format!("the inner handshake: {error}");
            DialError::new(Stage::Target, Reason::Protocol, detail)
        })?;
        let request = b"GET /big HTTP/1.0\r\n\r\n";
        stream.write_all(request).await.map_err(failed)?;
        let mut answer = Vec::new();
        let result = stream.read_to_end(&mut answer).await;
        let body = answer.iter().filter(|&&byte| byte == b'z').count();
        if body < BIG {
            let detail = format!("{body} of {BIG} bytes, {result:?}");
            return Err(DialError::new(Stage::Target, Reason::Protocol, detail));
        }
        Ok(())
    }
}

async fn verdict(step: impl Future<Output = Result<(), DialError>>) -> String {
    match tokio::time::timeout(Duration::from_secs(20), step).await {
        Ok(Ok(())) => "ok".to_owned(),
        Ok(Err(error)) => error.to_string(),
        Err(_) => "hangs".to_owned(),
    }
}

/// Everything is tried before the verdict: one run shows the whole table.
async fn traffic(program: Program) {
    let Some(server) = Server::start(program, "traffic").await else {
        return;
    };
    let (tcp, udp, site) = (tcp_echo().await, udp_echo().await, site().await);
    let inner = Inner::start().await;
    let mut wrong = String::new();
    for (case, port) in &server.cases {
        let outbound = client(&case.link(*port, true));
        let mut steps = vec![
            ("tcp", verdict(there_and_back(&*outbound, tcp)).await),
            ("half-close", verdict(half_close(&*outbound, tcp)).await),
            (
                "both ends",
                verdict(ends::both(&format!("{case:?}"), &*outbound, opening)).await,
            ),
            ("a name", verdict(request_by_name(&*outbound, site)).await),
        ];
        if case.has_udp_in(program) {
            steps.push(("udp", verdict(datagrams(&*outbound, udp)).await));
        }
        if let Case::Vless(..) = case {
            steps.push(("tls inside", verdict(inner.fetch(&*outbound)).await));
        }
        for (what, verdict) in steps {
            println!("{program:?}, {case:?}, {what}: {verdict}");
            if verdict != "ok" {
                writeln!(wrong, "{case:?}, {what}: {verdict}").unwrap();
            }
        }
    }
    assert!(wrong.is_empty(), "{program:?}\n{wrong}\n{}", server.log());
}

/// A wrong password or user ends in an error with a reason, and soon.
async fn refusal(program: Program) {
    let Some(server) = Server::start(program, "refusal").await else {
        return;
    };
    let echo = tcp_echo().await;
    let mut attempts = tokio::task::JoinSet::new();
    for (case, port) in server.cases.clone() {
        if case == Case::Shadowsocks("none") {
            continue;
        }
        attempts.spawn(async move {
            let outbound = client(&case.link(port, false));
            let attempt = async {
                let mut stream = outbound.connect_tcp(&echo.into(), &opening()).await?;
                stream.write_all(b"hello").await.map_err(failed)?;
                stream.read_u8().await.map_err(failed).map(drop)
            };
            let start = Instant::now();
            let result = tokio::time::timeout(Duration::from_secs(12), attempt).await;
            println!("{program:?}, {case:?}: {result:?} in {:?}", start.elapsed());
            (case, result)
        });
    }
    let mut wrong = String::new();
    while let Some(attempt) = attempts.join_next().await {
        let (case, result) = attempt.unwrap();
        let is_expected = match &result {
            Ok(Err(error)) => error.reason == Reason::Closed,
            Err(_) => case.is_refused_silently_by(program),
            Ok(Ok(())) => false,
        };
        if !is_expected {
            writeln!(wrong, "{case:?}: {result:?}").unwrap();
        }
    }
    assert!(wrong.is_empty(), "{program:?}\n{wrong}\n{}", server.log());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn links_carry_traffic_through_xray() {
    traffic(Program::Xray).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHOES_BIN=/path/to/shoes"]
async fn links_carry_traffic_through_shoes() {
    traffic(Program::Shoes).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN=/path/to/sing-box"]
async fn links_carry_traffic_through_sing_box() {
    traffic(Program::SingBox).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn xray_refuses_a_wrong_password() {
    refusal(Program::Xray).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHOES_BIN=/path/to/shoes"]
async fn shoes_refuses_a_wrong_password() {
    refusal(Program::Shoes).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SING_BOX_BIN=/path/to/sing-box"]
async fn sing_box_refuses_a_wrong_password() {
    refusal(Program::SingBox).await;
}

/// The largest datagram of a Mux frame.
const LARGEST: usize = 8192;

/// Echoes datagrams and tells which port each came from.
async fn watched_echo() -> (Target, mpsc::UnboundedReceiver<u16>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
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

/// Sends one datagram and expects it back from the same peer.
async fn round_trip(session: &mut UdpSession, peer: &Target, size: usize) {
    let payload = Bytes::from(vec![7; size]);
    let exchange = async {
        session.sender.send_to(payload.clone(), peer).await.unwrap();
        session.receiver.recv_from().await.unwrap()
    };
    let answer = tokio::time::timeout(Duration::from_secs(10), exchange)
        .await
        .unwrap_or_else(|_| panic!("no answer to {size} bytes"));
    assert_eq!(answer, Some((payload, peer.clone())));
}

/// VMess carries datagrams in the Mux frames of VLESS, but enters the server by another door:
/// the limits and the resume id are checked here on their own.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn vmess_datagrams_keep_limits_and_the_outside_port_at_xray() {
    let Some(server) = Server::start(Program::Xray, "vmess-datagrams").await else {
        return;
    };
    for (case, port) in &server.cases {
        let Case::Vmess(cipher) = case else {
            continue;
        };
        println!("vmess {cipher}");
        let client = client(&case.link(*port, true));
        let ((one, mut ports), (two, _)) = (watched_echo().await, watched_echo().await);
        // The server remembers ids: every cipher gets its own.
        let mut resume = [0; 8];
        resume[..4].copy_from_slice(&cipher.as_bytes()[..4]);
        let mut before = client.open_udp(&one, resume, &opening()).await.unwrap();
        round_trip(&mut before, &one, 3).await;
        round_trip(&mut before, &two, 3).await;
        let outside = ports.recv().await.unwrap();
        for size in [1, 1472, LARGEST - 1, LARGEST] {
            round_trip(&mut before, &one, size).await;
            assert_eq!(ports.recv().await, Some(outside), "{size}");
        }
        let too_large = Bytes::from(vec![7; LARGEST + 1]);
        let error = before.sender.send_to(too_large, &one).await.unwrap_err();
        assert_eq!(error.reason, Reason::DatagramTooLarge);
        round_trip(&mut before, &one, 10).await;
        assert_eq!(ports.recv().await, Some(outside));

        let mut after = client.open_udp(&one, resume, &opening()).await.unwrap();
        round_trip(&mut after, &one, 5).await;
        assert_eq!(ports.recv().await, Some(outside), "a repeated resume id");
        // The server ended the session on the old connection.
        let ended = tokio::time::timeout(Duration::from_secs(10), before.receiver.recv_from());
        let ended = ended.await;
        assert!(matches!(ended, Ok(Ok(None))), "{ended:?}");

        resume[7] = 1;
        let mut other = client.open_udp(&one, resume, &opening()).await.unwrap();
        round_trip(&mut other, &one, 5).await;
        assert_ne!(ports.recv().await, Some(outside), "another resume id");
    }
}

/// The first connection makes a session, the next ones use it. A server that lost its memory
/// costs one connection, and the one after it makes a new session.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn vless_encryption_survives_a_restart_of_xray() {
    let Some(mut server) = Server::start(Program::Xray, "restart").await else {
        return;
    };
    let echo = tcp_echo().await;
    let mut clients = Vec::new();
    for (case, port) in server.cases.clone() {
        if let Case::Vless(..) = case {
            let client = client(&case.link(port, true));
            for _ in 0..3 {
                there_and_back(&*client, echo).await.unwrap();
            }
            clients.push((case, client));
        }
    }
    server.restart().await;
    for (case, client) in &clients {
        let limit = Duration::from_secs(10);
        let first = tokio::time::timeout(limit, there_and_back(&**client, echo)).await;
        println!("{case:?} after the restart: {first:?}");
        assert!(matches!(first, Ok(Err(_))), "the ticket cannot work");
        there_and_back(&**client, echo).await.unwrap();
    }
}
