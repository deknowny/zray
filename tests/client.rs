//! The client from a share link to real traffic, against Xray as a black box.
//!
//! Needs `XRAY_BIN` and `openssl` (a TLS 1.3 server behind the proxy); no internet. Run with
//! `cargo test --test client -- --ignored`.

mod ports;
mod receiver;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use zray::client::{Platform, outbound};
use zray::link::Link;
use zray::reality::PrivateKey;
use zray_browser_tls::verify::AcceptAnyChain;
use zray_browser_tls::{ClientConfig, Profile};
use zray_outbound::{Opening, Outbound, Reason, SystemDialer, Target};

use ports::free_port;
use receiver::Carries;

const USER: &str = "5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a";
const STRANGER: &str = "00000000-93f1-4d27-8c6a-1f2e3d4c5b6a";
const BIG: usize = 3 * 1024 * 1024;

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(command: &mut Command) -> Process {
    Process(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

async fn wait_for(port: u16) {
    for _ in 0..100 {
        if tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("nothing listens on {port}");
}

/// Xray with one inbound per combination, and what is behind it.
struct Stand {
    dir: PathBuf,
    _processes: [Process; 2],
    plain: u16,
    tls: u16,
    reality: u16,
    vision: u16,
    tls_vision: u16,
    inner_tls: u16,
    tcp_echo: SocketAddr,
    udp_echo: SocketAddr,
    public_key: String,
    pin: String,
}

impl Drop for Stand {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn certificate(dir: &Path) -> String {
    let status = Command::new("openssl")
        .current_dir(dir)
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
        .args(["ec_paramgen_curve:prime256v1", "-nodes", "-days", "30"])
        .args(["-subj", "/CN=front.test"])
        .args(["-addext", "subjectAltName=DNS:front.test"])
        .args(["-keyout", "key.pem", "-out", "cert.pem"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    let der = Command::new("openssl")
        .current_dir(dir)
        .args(["x509", "-in", "cert.pem", "-outform", "DER"])
        .output()
        .unwrap()
        .stdout;
    hex::encode(rock::sha2::sha256(&der))
}

impl Stand {
    /// `None` (the test is skipped) without `XRAY_BIN`.
    async fn start(name: &str) -> Option<Self> {
        let xray = std::env::var_os("XRAY_BIN")?;
        let dir = std::env::temp_dir().join(format!("zray-client-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pin = certificate(&dir);
        std::fs::write(dir.join("big"), vec![b'z'; BIG]).unwrap();

        let private = PrivateKey::from_bytes([0x42; 32]);
        let [plain, tls, reality, vision, tls_vision, inner_tls] =
            std::array::from_fn(|_| free_port());
        let tls_settings = serde_json::json!({
            "network": "raw", "security": "tls",
            "tlsSettings": { "certificates": [{
                "certificateFile": dir.join("cert.pem"), "keyFile": dir.join("key.pem"),
            }]},
        });
        let reality_settings = serde_json::json!({
            "network": "raw", "security": "reality",
            "realitySettings": {
                "target": format!("127.0.0.1:{tls}"),
                "serverNames": ["front.test"],
                "privateKey": URL_SAFE_NO_PAD.encode(private.as_bytes()),
                "shortIds": ["c0de"],
            },
        });
        let inbound = |port: u16, flow: &str, stream: serde_json::Value| {
            serde_json::json!({
                "listen": "127.0.0.1", "port": port, "protocol": "vless",
                "settings": { "decryption": "none", "clients": [{ "id": USER, "flow": flow }] },
                "streamSettings": stream,
            })
        };
        let flow = "xtls-rprx-vision";
        let config = serde_json::json!({
            "log": { "loglevel": "warning" },
            "inbounds": [
                inbound(plain, "", serde_json::json!({ "network": "raw" })),
                inbound(tls, "", tls_settings.clone()),
                inbound(reality, "", reality_settings.clone()),
                inbound(vision, flow, reality_settings),
                inbound(tls_vision, flow, tls_settings),
            ],
            // Without the rule Xray silently holds connections to local addresses.
            "outbounds": [{
                "protocol": "freedom",
                "settings": { "finalRules": [{ "action": "allow" }] },
            }],
        });
        std::fs::write(dir.join("xray.json"), config.to_string()).unwrap();
        let processes = [
            spawn(
                Command::new(xray)
                    .args(["run", "-c"])
                    .arg(dir.join("xray.json")),
            ),
            spawn(
                Command::new("openssl")
                    .current_dir(&dir)
                    .args(["s_server", "-WWW", "-tls1_3", "-cert", "cert.pem"])
                    .args([
                        "-key",
                        "key.pem",
                        "-accept",
                        &format!("127.0.0.1:{inner_tls}"),
                    ]),
            ),
        ];
        wait_for(plain).await;
        wait_for(vision).await;
        wait_for(inner_tls).await;
        Some(Self {
            dir,
            _processes: processes,
            plain,
            tls,
            reality,
            vision,
            tls_vision,
            inner_tls,
            tcp_echo: tcp_echo().await,
            udp_echo: udp_echo().await,
            public_key: URL_SAFE_NO_PAD.encode(private.public_key().as_bytes()),
            pin,
        })
    }

    /// A link per combination.
    fn links(&self) -> Vec<(&'static str, String)> {
        let link = |port: u16, rest: &str| {
            format!("vless://{USER}@127.0.0.1:{port}?encryption=none&type=tcp&{rest}#x")
        };
        let key = &self.public_key;
        let tls = format!("security=tls&sni=front.test&pcs={}", self.pin);
        let reality = format!("security=reality&sni=front.test&pbk={key}&sid=c0de&fp=chrome");
        vec![
            ("plain", link(self.plain, "security=none")),
            ("tls", link(self.tls, &tls)),
            ("reality", link(self.reality, &reality)),
            (
                "tls+vision",
                link(self.tls_vision, &format!("{tls}&flow=xtls-rprx-vision")),
            ),
            (
                "reality+vision",
                link(self.vision, &format!("{reality}&flow=xtls-rprx-vision")),
            ),
        ]
    }
}

async fn tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                // The end of the input ends the output: the client's half-close is visible.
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
    Opening::silent(Instant::now() + Duration::from_secs(20), 1)
}

async fn limited<T>(name: &str, step: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), step)
        .await
        .unwrap_or_else(|_| panic!("{name}: timed out"))
}

/// Writes of every size there and back, then a half-close: all of it must come back.
async fn echo(name: &str, outbound: &dyn Outbound, echo: SocketAddr) {
    let stream = outbound
        .connect_tcp(&echo.into(), &opening())
        .await
        .unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let data: Vec<u8> = (0..BIG).map(|i| (i % 251) as u8).collect();
    let sent = data.clone();
    let writing = tokio::spawn(async move {
        let mut rest = &sent[..];
        for size in [1, 2, 700, 7916, 7917, 16384, 16385, 100_000]
            .into_iter()
            .cycle()
        {
            let (part, after) = rest.split_at(size.min(rest.len()));
            writer.write_all(part).await.unwrap();
            rest = after;
            if rest.is_empty() {
                break;
            }
        }
        writer.shutdown().await.unwrap();
        writer
    });
    let mut received = Vec::new();
    let result = reader.read_to_end(&mut received).await;
    let _writer = writing.await.unwrap();
    assert!(
        result.is_ok(),
        "{name}: {result:?} after {}",
        received.len()
    );
    assert!(
        received == data,
        "{name}: {} of {BIG} bytes",
        received.len()
    );
}

/// A TLS 1.3 connection of the application's own: with Vision both sides go below the outer TLS.
async fn inner_tls(name: &str, outbound: &dyn Outbound, port: u16) {
    let target: Target = SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into();
    let stream = outbound.connect_tcp(&target, &opening()).await.unwrap();
    let mut config = ClientConfig::new(Profile::Chrome, Arc::new(AcceptAnyChain));
    config.alpn = Some(vec!["http/1.1".to_owned()]);
    let mut stream = zray_browser_tls::connect(stream, "front.test", &config)
        .await
        .unwrap_or_else(|error| panic!("{name}: inner handshake: {error}"));
    stream
        .write_all(b"GET /big HTTP/1.0\r\n\r\n")
        .await
        .unwrap();
    let mut answer = Vec::new();
    let result = stream.read_to_end(&mut answer).await;
    let body = answer.iter().filter(|&&byte| byte == b'z').count();
    assert!(body >= BIG, "{name}: {body} of {BIG} bytes, {result:?}");
}

async fn datagrams(name: &str, outbound: &dyn Outbound, echo: SocketAddr) {
    let echo: Target = echo.into();
    let mut session = outbound.open_udp(&echo, [9; 8], &opening()).await.unwrap();
    for size in [1, 1200, 7000] {
        let payload = Bytes::from(vec![size as u8; size]);
        session
            .sender
            .send_to(payload.clone(), &echo)
            .await
            .unwrap();
        let answer = session.receiver.recv_from().await.unwrap();
        assert_eq!(answer, Some((payload, echo.clone())), "{name}: {size}");
    }
    let error = session
        .sender
        .send_to(Bytes::from(vec![0; 60_000]), &echo)
        .await
        .unwrap_err();
    assert_eq!(error.reason, Reason::DatagramTooLarge, "{name}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires XRAY_BIN=/path/to/xray and openssl"]
async fn links_carry_traffic_through_xray() {
    let Some(stand) = Stand::start("traffic").await else {
        return;
    };
    for (name, link) in stand.links() {
        let outbound = client(&link);
        limited(name, echo(name, &*outbound, stand.tcp_echo)).await;
        println!("{name}: tcp");
        limited(name, inner_tls(name, &*outbound, stand.inner_tls)).await;
        println!("{name}: tls inside");
        limited(name, datagrams(name, &*outbound, stand.udp_echo)).await;
        println!("{name}: udp");
    }
}

/// An upload to a target that is not there must not look delivered.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires XRAY_BIN=/path/to/xray and openssl"]
async fn a_missing_target_is_an_error() {
    let Some(stand) = Stand::start("missing").await else {
        return;
    };
    let missing = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
    let mut silent = Vec::new();
    for (name, link) in stand.links() {
        for size in [100, 300_000] {
            let outbound = client(&link);
            let attempt = async {
                let mut stream = outbound
                    .connect_tcp(&missing.into(), &opening())
                    .await
                    .map_err(|error| error.to_string())?;
                let io = |error: std::io::Error| error.to_string();
                stream.write_all(&vec![7; size]).await.map_err(io)?;
                stream.shutdown().await.map_err(io)?;
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).await.map_err(io)
            };
            let end = limited(name, attempt).await;
            println!("{name}, {size} bytes: {end:?}");
            if end.is_ok() {
                silent.push((name, size));
            }
        }
    }
    assert!(silent.is_empty(), "looked delivered: {silent:?}");
}

/// See `tests/transports.rs`; here with Vision, too.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires XRAY_BIN=/path/to/xray and openssl"]
async fn a_silent_target_gets_the_whole_upload() {
    let Some(stand) = Stand::start("silent").await else {
        return;
    };
    let mut wrong = Vec::new();
    let mut all = tokio::task::JoinSet::new();
    for (name, link) in stand.links() {
        all.spawn(async move {
            let outbound = client(&link);
            // Without Vision the server closes a TLS connection with the target's end.
            let carries = if name == "tls" {
                Carries::Nothing
            } else {
                Carries::Moving
            };
            receiver::check(name, &*outbound, &*outbound, opening, carries).await
        });
    }
    while let Some(row) = all.join_next().await {
        wrong.extend(row.unwrap().err());
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Every way to be refused ends in an error that says what happened, and soon.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires XRAY_BIN=/path/to/xray and openssl"]
async fn refusals_have_reasons() {
    let Some(stand) = Stand::start("refusals").await else {
        return;
    };
    let other_key =
        URL_SAFE_NO_PAD.encode(PrivateKey::from_bytes([0x43; 32]).public_key().as_bytes());
    let other_pin = "00".repeat(32);
    for (name, link) in stand.links() {
        let mut cases = vec![("stranger", link.replace(USER, STRANGER), Reason::Closed)];
        if name.starts_with("reality") {
            let link = link.replace(&stand.public_key, &other_key);
            cases.push(("wrong key", link, Reason::RealityRejected));
        }
        if name.starts_with("tls") {
            let unpinned = link.replace(&format!("&pcs={}", stand.pin), "");
            cases.push(("unknown issuer", unpinned, Reason::Certificate));
            let insecure = link.replace(&format!("pcs={}", stand.pin), "allowInsecure=1");
            cases.push(("no permission", insecure, Reason::Unverified));
            let link = link.replace(&stand.pin, &other_pin);
            cases.push(("wrong pin", link, Reason::Certificate));
        }
        for (case, link, expected) in cases {
            let outbound = client(&link);
            let attempt = async {
                let mut stream = outbound
                    .connect_tcp(&stand.tcp_echo.into(), &opening())
                    .await?;
                let io =
                    |error| zray_outbound::DialError::from_io(zray_outbound::Stage::Proxy, &error);
                stream.write_all(b"hello").await.map_err(io)?;
                stream.read_u8().await.map_err(io)
            };
            let error = limited(name, attempt).await.unwrap_err();
            assert_eq!(error.reason, expected, "{name}, {case}: {error}");
        }
    }
}
