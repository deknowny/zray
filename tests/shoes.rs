//! The client against a second independent server, shoes, as a black box: the same share links
//! that `tests/client.rs` runs against Xray. Where the two servers disagree, the protocol's
//! description decides.
//!
//! Needs `SHOES_BIN` and `openssl`; no internet. Run with `cargo test --test shoes -- --ignored`.

mod ports;

use std::fmt::Write as _;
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
use zray::transport::reality::PrivateKey;
use zray_outbound::{DialError, Opening, Outbound, Reason, Stage, SystemDialer, Target};

use ports::free_port;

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

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// shoes with one listener per combination, a site for REALITY to borrow, and echoes behind.
struct Stand {
    _processes: [Process; 2],
    folder: Folder,
    links: Vec<(&'static str, String)>,
    tcp_echo: SocketAddr,
    udp_echo: SocketAddr,
}

async fn wait_for(port: u16, folder: &Path) {
    for _ in 0..100 {
        let address = (Ipv4Addr::LOCALHOST, port);
        if tokio::net::TcpStream::connect(address).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let log = std::fs::read_to_string(folder.join("shoes.log")).unwrap_or_default();
    panic!("nothing listens on {port}: {log}");
}

/// Makes `cert.pem` and `key.pem`; returns the certificate's SHA-256.
fn certificate(folder: &Path) -> String {
    let status = Command::new("openssl")
        .current_dir(folder)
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
        .current_dir(folder)
        .args(["x509", "-in", "cert.pem", "-outform", "DER"])
        .output()
        .unwrap()
        .stdout;
    hex::encode(rock::sha2::sha256(&der))
}

/// A listener of shoes: VLESS inside `security`, a mapping of its TLS protocol, or alone.
fn listener(port: u16, security: Option<&str>) -> String {
    let vless = |indent: &str| {
        format!("{indent}type: vless\n{indent}user_id: \"{USER}\"\n{indent}udp_enabled: true\n")
    };
    let mut out = format!("- address: \"127.0.0.1:{port}\"\n  protocol:\n");
    match security {
        None => out.push_str(&vless("    ")),
        Some(security) => {
            write!(out, "    type: tls\n{security}        protocol:\n").unwrap();
            out.push_str(&vless("          "));
        }
    }
    out
}

impl Stand {
    /// `None` (the test is skipped) without `SHOES_BIN`.
    async fn start(name: &str) -> Option<Self> {
        let shoes = std::env::var_os("SHOES_BIN")?;
        let path = std::env::temp_dir().join(format!("zray-shoes-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        let folder = Folder(path);
        let dir = &folder.0;
        let pin = certificate(dir);
        let private = PrivateKey::from_bytes([0x42; 32]);
        let [plain, tls, reality, tls_vision, vision, site] = std::array::from_fn(|_| free_port());

        let tls_target = format!(
            "    tls_targets:\n      \"front.test\":\n        cert: \"{0}/cert.pem\"\n        key: \"{0}/key.pem\"\n",
            dir.display()
        );
        // shoes refuses an address here: "REALITY requires a hostname destination".
        let reality_target = format!(
            "    reality_targets:\n      \"front.test\":\n        private_key: \"{}\"\n        short_ids: [\"c0de\"]\n        dest: \"localhost:{site}\"\n",
            URL_SAFE_NO_PAD.encode(private.as_bytes())
        );
        let with_vision = |target: &str| format!("{target}        vision: true\n");
        let config = [
            listener(plain, None),
            listener(tls, Some(&tls_target)),
            listener(reality, Some(&reality_target)),
            listener(tls_vision, Some(&with_vision(&tls_target))),
            listener(vision, Some(&with_vision(&reality_target))),
        ];
        std::fs::write(dir.join("shoes.yaml"), config.concat()).unwrap();
        let log = std::fs::File::create(dir.join("shoes.log")).unwrap();
        let processes = [
            Command::new("openssl")
                .current_dir(dir)
                .args(["s_server", "-www", "-tls1_3", "-cert", "cert.pem"])
                .args(["-key", "key.pem", "-accept", &format!("127.0.0.1:{site}")])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn(),
            Command::new(shoes)
                .args(["--threads", "2", "--no-reload"])
                .arg(dir.join("shoes.yaml"))
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn(),
        ]
        .map(|child| Process(child.unwrap()));
        for port in [site, plain, tls, reality, tls_vision, vision] {
            wait_for(port, dir).await;
        }

        let link = |port: u16, rest: &str| {
            format!("vless://{USER}@127.0.0.1:{port}?encryption=none&type=tcp&{rest}#x")
        };
        let key = URL_SAFE_NO_PAD.encode(private.public_key().as_bytes());
        let by_pin = format!("security=tls&sni=front.test&pcs={pin}");
        let by_key = format!("security=reality&sni=front.test&pbk={key}&sid=c0de&fp=chrome");
        let flow = "flow=xtls-rprx-vision";
        let links = vec![
            ("plain", link(plain, "security=none")),
            ("tls", link(tls, &by_pin)),
            ("reality", link(reality, &by_key)),
            ("tls+vision", link(tls_vision, &format!("{by_pin}&{flow}"))),
            ("reality+vision", link(vision, &format!("{by_key}&{flow}"))),
        ];
        Some(Self {
            _processes: processes,
            folder,
            links,
            tcp_echo: tcp_echo().await,
            udp_echo: udp_echo().await,
        })
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.folder.0.join("shoes.log")).unwrap_or_default()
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
        for size in [1, 2, 700, 7916, 7917, 16384, 16385, 100_000]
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
        assert_eq!(answer, Some((payload, echo.clone())), "{size}");
    }
    Ok(())
}

async fn verdict(step: impl Future<Output = Result<(), DialError>>) -> String {
    match tokio::time::timeout(Duration::from_secs(12), step).await {
        Ok(Ok(())) => "ok".to_owned(),
        Ok(Err(error)) => error.to_string(),
        Err(_) => "hangs".to_owned(),
    }
}

/// Everything is tried before the verdict: one run shows the whole table.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHOES_BIN=/path/to/shoes and openssl"]
async fn links_carry_traffic_through_shoes() {
    let Some(stand) = Stand::start("traffic").await else {
        return;
    };
    let mut wrong = String::new();
    for (name, link) in &stand.links {
        let outbound = client(link);
        for (what, verdict) in [
            (
                "tcp",
                verdict(there_and_back(&*outbound, stand.tcp_echo)).await,
            ),
            (
                "half-close",
                verdict(half_close(&*outbound, stand.tcp_echo)).await,
            ),
            ("udp", verdict(datagrams(&*outbound, stand.udp_echo)).await),
        ] {
            println!("{name}, {what}: {verdict}");
            if verdict != "ok" {
                writeln!(wrong, "{name}, {what}: {verdict}").unwrap();
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong}\n{}", stand.log());
}

/// A stranger is refused with a reason and soon.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires SHOES_BIN=/path/to/shoes and openssl"]
async fn a_stranger_is_refused_by_shoes() {
    let Some(stand) = Stand::start("stranger").await else {
        return;
    };
    for (name, link) in &stand.links {
        let outbound = client(&link.replace(USER, STRANGER));
        let attempt = async {
            let target = stand.tcp_echo.into();
            let mut stream = outbound.connect_tcp(&target, &opening()).await?;
            stream.write_all(b"hello").await.map_err(failed)?;
            stream.read_u8().await.map_err(failed)
        };
        let error = tokio::time::timeout(Duration::from_secs(12), attempt)
            .await
            .unwrap_or_else(|_| panic!("{name}: hangs"))
            .unwrap_err();
        assert_eq!(error.reason, Reason::Closed, "{name}: {error}");
    }
}
