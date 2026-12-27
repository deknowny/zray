//! Every transport against independent servers as black boxes: Xray, sing-box and shoes, each
//! where it has the transport. Share links in, real traffic through.
//!
//! Needs `openssl` and any of `XRAY_BIN`, `SING_BOX_BIN`, `SHOES_BIN`; no internet. Run with
//! `cargo test --test transports -- --ignored`.

mod ends;
mod own_grpc;
mod ports;
mod receiver;

use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use zray::client::{Platform, outbound};
use zray::link::Link;
use zray::reality::PrivateKey;
use zray_browser_tls::verify::WebPkiVerifier;
use zray_outbound::{DialError, Opening, Outbound, Reason, Stage, SystemDialer, Target};

use ports::free_port;
use receiver::Carries;

const USER: &str = "5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a";
const STRANGER: &str = "00000000-93f1-4d27-8c6a-1f2e3d4c5b6a";
const BIG: usize = 1024 * 1024;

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

/// One server with one transport, and the link to it.
#[derive(Clone)]
struct Row {
    name: String,
    link: String,
    /// The server hears of our end and makes its own; otherwise the client ends the connection
    /// itself, some seconds after the answer.
    half_close: bool,
}

struct Stand {
    _processes: Vec<Process>,
    folder: Folder,
    rows: Vec<Row>,
    tcp_echo: SocketAddr,
    udp_echo: SocketAddr,
}

async fn listens(port: u16) -> bool {
    for _ in 0..150 {
        let address = (Ipv4Addr::LOCALHOST, port);
        if tokio::net::TcpStream::connect(address).await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// The same for a server on QUIC: its port is taken.
async fn listens_on_udp(port: u16) -> bool {
    for _ in 0..150 {
        let address = (Ipv4Addr::LOCALHOST, port);
        if tokio::net::UdpSocket::bind(address).await.is_err() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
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

/// Ways to protect the connection.
#[derive(Clone, Copy, PartialEq)]
enum Guard {
    None,
    Tls,
    /// TLS inside QUIC, for HTTP/3.
    Quic,
    Reality,
}

struct Keys {
    pin: String,
    private: PrivateKey,
    /// The sites REALITY borrows, one for every server: `s_server` talks to one visitor at a
    /// time.
    sites: RefCell<Vec<u16>>,
}

impl Keys {
    fn query(&self, guard: Guard) -> String {
        match guard {
            Guard::None => "security=none".to_owned(),
            Guard::Tls => format!("security=tls&sni=front.test&pcs={}", self.pin),
            Guard::Quic => format!("{}&alpn=h3", self.query(Guard::Tls)),
            Guard::Reality => {
                let key = URL_SAFE_NO_PAD.encode(self.private.public_key().as_bytes());
                format!("security=reality&sni=front.test&pbk={key}&sid=c0de&fp=chrome")
            }
        }
    }

    fn site(&self) -> u16 {
        let port = free_port();
        self.sites.borrow_mut().push(port);
        port
    }

    /// Starts the sites asked for since the last time.
    async fn open_sites(&self, dir: &Path, processes: &mut Vec<Process>) -> Result<(), String> {
        for port in self.sites.take() {
            let site = format!("127.0.0.1:{port}");
            processes.push(start(
                &format!("site{port}"),
                Command::new("openssl")
                    .args(["s_server", "-www", "-tls1_3", "-alpn", "h2,http/1.1"])
                    .args(["-cert", "cert.pem", "-key", "key.pem", "-accept", &site]),
                dir,
            ));
            if !listens(port).await {
                let log = std::fs::read(dir.join(format!("site{port}.log"))).unwrap_or_default();
                return Err(format!("the site: {}", String::from_utf8_lossy(&log)));
            }
        }
        Ok(())
    }

    fn private(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.private.as_bytes())
    }
}

/// For a link's query.
fn escape(text: &str) -> String {
    let escaped = |b: u8| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => char::from(b).to_string(),
        other => format!("%{other:02X}"),
    };
    text.bytes().map(escaped).collect()
}

/// Transports, their settings for the server and their part of the link.
fn xray_kinds() -> Vec<(&'static str, Guard, Value, &'static str, bool)> {
    let ws = json!({ "network": "ws", "wsSettings": { "path": "/w" } });
    let grpc = |name: &str| json!({ "network": "grpc", "grpcSettings": { "serviceName": name } });
    let xhttp = json!({ "network": "xhttp", "xhttpSettings": { "path": "/x" } });
    let upgrade = json!({ "network": "httpupgrade", "httpupgradeSettings": { "path": "/u" } });
    let header = json!({ "network": "raw", "rawSettings": { "header": {
        "type": "http", "request": { "path": ["/h"] },
    } } });
    let mut kinds = Vec::new();
    for (guard, name) in [
        (Guard::Tls, "tls"),
        (Guard::Quic, "h3"),
        (Guard::Reality, "reality"),
    ] {
        for (mode, half_close) in [
            // Over TLS it is `packet-up`, which has no way to say that the upload ended.
            ("auto", matches!(guard, Guard::Reality)),
            ("stream-one", true),
            ("stream-up", true),
            ("packet-up", false),
        ] {
            let name = format!("xhttp {mode} {name}").leak();
            let link = format!("type=xhttp&path=/x&mode={mode}").leak();
            kinds.push((&*name, guard, xhttp.clone(), &*link, half_close));
        }
        if guard == Guard::Quic {
            continue;
        }
        let name = format!("grpc {name}").leak();
        let link = "type=grpc&serviceName=a%20b";
        kinds.push((&*name, guard, grpc("a b"), link, true));
    }
    // A long upload wears out one connection after another.
    for (guard, name) in [
        (Guard::Tls, "xhttp short-lived connections tls"),
        (Guard::Quic, "xhttp short-lived connections h3"),
    ] {
        let extra = json!({ "xmux": { "hMaxRequestTimes": 8 }, "scMinPostsIntervalMs": 1,
            "scMaxEachPostBytes": 20_000 });
        let extra = escape(&extra.to_string());
        let link = format!("type=xhttp&path=/x&mode=packet-up&extra={extra}");
        kinds.push((name, guard, xhttp.clone(), link.leak(), false));
    }
    // One `extra` for both sides, as a link carries it.
    for (name, extra) in [
        (
            "xhttp hidden in headers",
            json!({ "xPaddingObfsMode": true, "xPaddingMethod": "tokenish",
                "xPaddingPlacement": "header", "xPaddingHeader": "X-Media-Token",
                "uplinkHTTPMethod": "GET", "sessionIDPlacement": "cookie", "sessionIDKey": "auth",
                "seqPlacement": "query", "seqKey": "part", "uplinkDataPlacement": "header",
                "uplinkDataKey": "X-Media-Chunk", "scMinPostsIntervalMs": 1 }),
        ),
        (
            "xhttp hidden in cookies",
            json!({ "xPaddingObfsMode": true, "xPaddingPlacement": "cookie", "xPaddingKey": "_t",
                "sessionIDPlacement": "query", "seqPlacement": "header",
                "uplinkDataPlacement": "cookie", "scMinPostsIntervalMs": 1 }),
        ),
        (
            "xhttp hidden in query",
            json!({ "xPaddingObfsMode": true, "xPaddingPlacement": "queryInHeader",
                "xPaddingMethod": "tokenish", "sessionIDPlacement": "header",
                "sessionIDTable": "Base62", "sessionIDLength": "16-32",
                "seqPlacement": "cookie", "uplinkHTTPMethod": "PUT" }),
        ),
    ] {
        let mut stream = xhttp.clone();
        stream["xhttpSettings"]["mode"] = "packet-up".into();
        stream["xhttpSettings"]["extra"] = extra.clone();
        let extra = extra.to_string().replace(' ', "");
        let link = format!("type=xhttp&path=/x&mode=packet-up&extra={}", escape(&extra));
        kinds.push((name, Guard::Tls, stream, link.leak(), false));
    }
    kinds.push((
        "xhttp alpn=http/1.1",
        Guard::Tls,
        xhttp,
        "type=xhttp&path=/x&alpn=http%2F1.1",
        false,
    ));
    let custom = "type=grpc&mode=multi&serviceName=/my/x/One%7CTwo";
    // The hello in records of 60 and of 20 to 39 bytes, the first write in five pieces.
    let ws_in_pieces = concat!(
        "type=ws&path=/w&fm=",
        "%7B%22tcp%22:%5B%7B%22type%22:%22fragment%22,%22settings%22:%7B%22packets%22:%22tlshello%22,%22lengths%22:%5B%2260%22,%2220-40%22%5D,%22delays%22:%5B%220%22%5D%7D%7D,%7B%22type%22:%22fragment%22,%22settings%22:%7B%22packets%22:%221-1%22,%22lengths%22:%5B%2290%22,%225%22%5D,%22delays%22:%5B%222%22%5D,%22maxSplit%22:%225%22%7D%7D%5D%7D",
    );
    let grpc_in_pieces = concat!(
        "type=grpc&serviceName=name&fm=",
        "%7B%22tcp%22:%5B%7B%22type%22:%22fragment%22,%22settings%22:%7B%22packets%22:%22tlshello%22,%22lengths%22:%5B%2260%22,%2220-40%22%5D,%22delays%22:%5B%220%22%5D%7D%7D,%7B%22type%22:%22fragment%22,%22settings%22:%7B%22packets%22:%221-1%22,%22lengths%22:%5B%2290%22,%225%22%5D,%22delays%22:%5B%222%22%5D,%22maxSplit%22:%225%22%7D%7D%5D%7D",
    );
    kinds.extend([
        ("ws in pieces", Guard::Tls, ws.clone(), ws_in_pieces, false),
        (
            "grpc reality in pieces",
            Guard::Reality,
            grpc("name"),
            grpc_in_pieces,
            true,
        ),
        (
            "grpc multi",
            Guard::Tls,
            grpc("/my/x/One|Two"),
            custom,
            true,
        ),
        ("ws", Guard::None, ws.clone(), "type=ws&path=/w", false),
        ("ws tls", Guard::Tls, ws.clone(), "type=ws&path=/w", false),
        (
            "ws early data",
            Guard::Tls,
            ws,
            "type=ws&path=/w%3Fed%3D2560",
            false,
        ),
        (
            "httpupgrade",
            Guard::Tls,
            upgrade,
            "type=httpupgrade&path=/u",
            false,
        ),
        (
            "raw http",
            Guard::None,
            header,
            "type=tcp&headerType=http&path=/h&host=h.test",
            true,
        ),
    ]);
    kinds
}

fn link(port: u16, guard: &str, transport: &str) -> String {
    format!("vless://{USER}@127.0.0.1:{port}?encryption=none&{transport}&{guard}#x")
}

/// Starts a program; its output goes to `<name>.log`.
fn start(name: &str, command: &mut Command, dir: &Path) -> Process {
    let log = std::fs::File::create(dir.join(format!("{name}.log"))).unwrap();
    let child = command
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn();
    Process(child.unwrap())
}

fn xray(dir: &Path, keys: &Keys) -> (Value, Vec<(u16, Row)>) {
    let mut inbounds = Vec::new();
    let mut rows = Vec::new();
    for (name, guard, mut stream, transport, half_close) in xray_kinds() {
        let port = free_port();
        match guard {
            Guard::None => {}
            Guard::Tls | Guard::Quic => {
                stream["security"] = "tls".into();
                stream["tlsSettings"] = json!({ "certificates": [{
                    "certificateFile": dir.join("cert.pem"), "keyFile": dir.join("key.pem"),
                }] });
                if guard == Guard::Quic {
                    stream["tlsSettings"]["alpn"] = json!(["h3"]);
                }
            }
            Guard::Reality => {
                stream["security"] = "reality".into();
                stream["realitySettings"] = json!({
                    "target": format!("127.0.0.1:{}", keys.site()),
                    "serverNames": ["front.test"],
                    "privateKey": keys.private(),
                    "shortIds": ["c0de"],
                });
            }
        }
        inbounds.push(json!({
            "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": { "decryption": "none", "clients": [{ "id": USER }] },
            "streamSettings": stream,
        }));
        rows.push((
            port,
            Row {
                name: format!("xray, {name}"),
                link: link(port, &keys.query(guard), transport),
                half_close,
            },
        ));
    }
    let config = json!({
        "log": { "loglevel": "info" },
        "inbounds": inbounds,
        // Without the rule Xray silently holds connections to local addresses.
        "outbounds": [{
            "protocol": "freedom",
            "settings": { "finalRules": [{ "action": "allow" }] },
        }],
    });
    (config, rows)
}

fn sing_box(keys: &Keys) -> (Value, Vec<(u16, Row)>) {
    let mut inbounds = Vec::new();
    let mut rows = Vec::new();
    for (name, transport, query, half_close) in [
        (
            "h2",
            json!({ "type": "http", "path": "/h2" }),
            "type=http&path=/h2",
            true,
        ),
        (
            "grpc",
            json!({ "type": "grpc", "service_name": "name" }),
            "type=grpc&serviceName=name",
            true,
        ),
        (
            "ws",
            json!({ "type": "ws", "path": "/w" }),
            "type=ws&path=/w",
            false,
        ),
        (
            "httpupgrade",
            json!({ "type": "httpupgrade", "path": "/u" }),
            "type=httpupgrade&path=/u",
            false,
        ),
    ] {
        let port = free_port();
        inbounds.push(json!({
            "type": "vless", "tag": name, "listen": "127.0.0.1", "listen_port": port,
            "users": [{ "uuid": USER }],
            "tls": { "enabled": true, "certificate_path": "cert.pem", "key_path": "key.pem" },
            "transport": transport,
        }));
        rows.push((
            port,
            Row {
                name: format!("sing-box, {name}"),
                link: link(port, &keys.query(Guard::Tls), query),
                half_close,
            },
        ));
    }
    let config = json!({ "inbounds": inbounds, "outbounds": [{ "type": "direct" }] });
    (config, rows)
}

fn shoes(keys: &Keys) -> (String, Vec<(u16, Row)>) {
    let ws = "type: websocket\n          targets:\n            - matching_path: /w\n              protocol:\n                ";
    let xhttp =
        "type: xhttp\n          path: /x\n          mode: auto\n          protocol:\n            ";
    let vless = |indent: usize| {
        let indent = " ".repeat(indent);
        format!("type: vless\n{indent}user_id: \"{USER}\"\n{indent}udp_enabled: true\n")
    };
    let mut config = String::new();
    let mut rows = Vec::new();
    for (name, guard, transport, indent, query, half_close) in [
        ("ws", Guard::Tls, ws, 16, "type=ws&path=/w", false),
        (
            "ws reality",
            Guard::Reality,
            ws,
            16,
            "type=ws&path=/w",
            false,
        ),
        (
            "xhttp one",
            Guard::Tls,
            xhttp,
            12,
            "type=xhttp&path=/x&mode=stream-one",
            true,
        ),
        (
            "xhttp up",
            Guard::Tls,
            xhttp,
            12,
            "type=xhttp&path=/x&mode=stream-up",
            true,
        ),
        (
            "xhttp packet",
            Guard::Tls,
            xhttp,
            12,
            "type=xhttp&path=/x&mode=packet-up",
            false,
        ),
        (
            "xhttp reality",
            Guard::Reality,
            xhttp,
            12,
            "type=xhttp&path=/x&mode=auto",
            true,
        ),
    ] {
        let port = free_port();
        let target = match guard {
            Guard::Reality => format!(
                "    reality_targets:\n      \"front.test\":\n        private_key: \"{}\"\n        short_ids: [\"c0de\"]\n        dest: \"localhost:{}\"\n",
                keys.private(),
                keys.site()
            ),
            _ => "    tls_targets:\n      \"front.test\":\n        cert: cert.pem\n        key: key.pem\n"
                .to_owned(),
        };
        write!(
            config,
            "- address: \"127.0.0.1:{port}\"\n  protocol:\n    type: tls\n{target}        protocol:\n          {transport}{}",
            vless(indent)
        )
        .unwrap();
        rows.push((
            port,
            Row {
                name: format!("shoes, {name}"),
                link: link(port, &keys.query(guard), query),
                half_close,
            },
        ));
    }
    (config, rows)
}

impl Stand {
    /// The servers there are programs for; without any the test is skipped.
    async fn start(name: &str) -> Option<Self> {
        let program = |name: &str| std::env::var_os(name).filter(|path| !path.is_empty());
        let programs = ["XRAY_BIN", "SING_BOX_BIN", "SHOES_BIN"].map(program);
        if programs.iter().all(Option::is_none) {
            return None;
        }
        let path = std::env::temp_dir().join(format!("zray-paths-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        let folder = Folder(path);
        let dir = &folder.0;
        let keys = Keys {
            pin: certificate(dir),
            private: PrivateKey::from_bytes([0x42; 32]),
            sites: RefCell::default(),
        };
        let mut attempt = 1;
        loop {
            let started = Self::start_servers(dir, &keys, &programs).await;
            let is_taken = is_port_taken(dir);
            match started {
                Ok((processes, rows)) if !is_taken => {
                    return Some(Self {
                        _processes: processes,
                        folder,
                        rows,
                        tcp_echo: tcp_echo().await,
                        udp_echo: udp_echo().await,
                    });
                }
                _ if is_taken && attempt < ATTEMPTS => {
                    println!(
                        "attempt {attempt}: a port of the servers was taken, again with others"
                    );
                    attempt += 1;
                }
                Err(error) => panic!("{error}"),
                Ok(_) => panic!("a port is taken in every attempt\n{}", logs(dir)),
            }
        }
    }

    /// All the servers, each on ports of its own that were free a moment ago.
    async fn start_servers(
        dir: &Path,
        keys: &Keys,
        programs: &[Option<OsString>; 3],
    ) -> Result<(Vec<Process>, Vec<Row>), String> {
        for name in log_files(dir) {
            std::fs::remove_file(name).unwrap();
        }
        let mut processes = Vec::new();
        let mut started = Vec::new();
        let [xray_bin, sing_box_bin, shoes_bin] = programs;
        if let Some(program) = xray_bin {
            let (config, rows) = xray(dir, keys);
            keys.open_sites(dir, &mut processes).await?;
            std::fs::write(dir.join("xray.json"), config.to_string()).unwrap();
            let mut command = Command::new(program);
            processes.push(start("xray", command.args(["run", "-c", "xray.json"]), dir));
            started.extend(rows);
        }
        if let Some(program) = sing_box_bin {
            let (config, rows) = sing_box(keys);
            std::fs::write(dir.join("box.json"), config.to_string()).unwrap();
            let mut command = Command::new(program);
            processes.push(start(
                "sing-box",
                command.args(["run", "-c", "box.json"]),
                dir,
            ));
            started.extend(rows);
        }
        if let Some(program) = shoes_bin {
            let (config, rows) = shoes(keys);
            keys.open_sites(dir, &mut processes).await?;
            std::fs::write(dir.join("shoes.yaml"), config).unwrap();
            let mut command = Command::new(program);
            let args = ["--threads", "2", "--no-reload", "shoes.yaml"];
            processes.push(start("shoes", command.args(args), dir));
            started.extend(rows);
        }
        let mut rows = Vec::new();
        for (port, row) in started {
            let is_there = if row.link.contains("alpn=h3") {
                listens_on_udp(port).await
            } else {
                listens(port).await
            };
            if !is_there {
                return Err(format!("{}: {}", row.name, logs(dir)));
            }
            rows.push(row);
        }
        Ok((processes, rows))
    }

    fn logs(&self) -> String {
        logs(&self.folder.0)
    }
}

/// How often the servers are started when somebody took one of their ports in the meantime.
const ATTEMPTS: usize = 3;

fn log_files(dir: &Path) -> Vec<PathBuf> {
    let files = std::fs::read_dir(dir).unwrap();
    let files = files.map(|file| file.unwrap().path());
    files
        .filter(|path| path.extension().is_some_and(|end| end == "log"))
        .collect()
}

/// A server says that it could not have its port.
fn is_port_taken(dir: &Path) -> bool {
    log_files(dir).iter().any(|path| {
        let log = std::fs::read(path).unwrap_or_default();
        let log = String::from_utf8_lossy(&log).to_lowercase();
        log.contains("address already in use")
    })
}

fn logs(dir: &Path) -> String {
    let mut out = String::new();
    for name in ["xray", "sing-box", "shoes"] {
        let log = std::fs::read(dir.join(format!("{name}.log"))).unwrap_or_default();
        let tail = &log[log.len().saturating_sub(6000)..];
        writeln!(out, "---- {name}\n{}", String::from_utf8_lossy(tail)).unwrap();
    }
    out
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
async fn there_and_back(
    outbound: &dyn Outbound,
    echo: SocketAddr,
    size: usize,
) -> Result<(), DialError> {
    let stream = outbound.connect_tcp(&echo.into(), &opening()).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let data: Vec<u8> = (0..size).map(|place| (place % 251) as u8).collect();
    let writing = async {
        let mut rest = &data[..];
        for size in [1, 2, 700, 7916, 16384, 16385, 100_000].into_iter().cycle() {
            let (part, after) = rest.split_at(size.min(rest.len()));
            writer.write_all(part).await.map_err(failed)?;
            rest = after;
            if rest.is_empty() {
                break;
            }
        }
        writer.flush().await.map_err(failed)
    };
    let mut back = vec![0; size];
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
    if back != data {
        let detail = format!("{} bytes came back after our end", back.len());
        return Err(DialError::new(Stage::Target, Reason::Closed, detail));
    }
    Ok(())
}

/// The application leaves and the target would listen for ever: it must see the end. With
/// `is_told` our stream is only shut down and has to end by itself, otherwise it is dropped.
async fn leaves(outbound: &dyn Outbound, is_told: bool) -> Result<(), DialError> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0; 1000];
        stream.read_exact(&mut buffer).await.unwrap();
        stream.write_all(&buffer).await.unwrap();
        while matches!(stream.read(&mut buffer).await, Ok(1..)) {}
    });
    let mut stream = outbound.connect_tcp(&target.into(), &opening()).await?;
    let mut data = [7; 1000];
    stream.write_all(&data).await.map_err(failed)?;
    stream.flush().await.map_err(failed)?;
    stream.read_exact(&mut data).await.map_err(failed)?;
    if is_told {
        stream.shutdown().await.map_err(failed)?;
        let more = stream.read(&mut data).await.map_err(failed)?;
        assert_eq!(more, 0, "nobody sent more");
    }
    drop(stream);
    serving.await.expect("no panic");
    Ok(())
}

/// `session` differs for every caller: Xray hands a session it knows over to the newest one.
async fn datagrams(
    outbound: &dyn Outbound,
    echo: SocketAddr,
    session: u8,
) -> Result<(), DialError> {
    let echo: Target = echo.into();
    let mut session = outbound.open_udp(&echo, [session; 8], &opening()).await?;
    for size in [1, 164, 1200, 7000] {
        let payload = Bytes::from(vec![size as u8; size]);
        session.sender.send_to(payload.clone(), &echo).await?;
        let answer = session.receiver.recv_from().await?;
        if answer != Some((payload, echo.clone())) {
            let got = answer.map(|(payload, from)| (payload.len(), from));
            let detail = format!("{size} bytes came back as {got:?}");
            return Err(DialError::new(Stage::Target, Reason::Protocol, detail));
        }
    }
    Ok(())
}

/// Many at once share connections and do not mix.
async fn crowd(outbound: &Arc<dyn Outbound>, echo: SocketAddr) -> Result<(), DialError> {
    let mut all = JoinSet::new();
    for number in 0..40 {
        let outbound = outbound.clone();
        all.spawn(async move { there_and_back(&*outbound, echo, 1000 * number + 1).await });
    }
    while let Some(one) = all.join_next().await {
        one.expect("no panic")?;
    }
    Ok(())
}

async fn verdict(step: impl Future<Output = Result<(), DialError>>) -> String {
    match tokio::time::timeout(Duration::from_secs(45), step).await {
        Ok(Ok(())) => "ok".to_owned(),
        Ok(Err(error)) => error.to_string(),
        Err(_) => "hangs".to_owned(),
    }
}

/// All rows run before the verdict, a few at a time: the timeouts are for the servers, not for
/// a machine that has too much to do.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires openssl and XRAY_BIN, SING_BOX_BIN or SHOES_BIN"]
async fn every_transport_carries_traffic() {
    let Some(stand) = Stand::start("traffic").await else {
        return;
    };
    let (tcp, udp) = (stand.tcp_echo, stand.udp_echo);
    let mut all = JoinSet::new();
    let turns = Arc::new(Semaphore::new(6));
    for (number, row) in stand.rows.clone().into_iter().enumerate() {
        let turns = turns.clone();
        all.spawn(async move {
            let _turn = turns.acquire_owned().await;
            let outbound = client(&row.link);
            let began = Instant::now();
            let mut steps = vec![("tcp", verdict(there_and_back(&*outbound, tcp, BIG)).await)];
            let took = began.elapsed().as_millis();
            let what = if row.half_close {
                "half-close"
            } else {
                "parting"
            };
            steps.push((what, verdict(half_close(&*outbound, tcp)).await));
            if !row.half_close {
                steps.push(("end", verdict(leaves(&*outbound, true)).await));
            }
            steps.push(("drop", verdict(leaves(&*outbound, false)).await));
            steps.push((
                "both ends",
                verdict(ends::both(&row.name, &*outbound, opening)).await,
            ));
            steps.push((
                "udp",
                verdict(datagrams(&*outbound, udp, number as u8)).await,
            ));
            steps.push(("crowd", verdict(crowd(&outbound, tcp)).await));
            (row.name, took, steps)
        });
    }
    let mut wrong = String::new();
    while let Some(row) = all.join_next().await {
        let (name, took, steps) = row.unwrap();
        println!("{name}: {steps:?}, {took} ms for {BIG} bytes there and back");
        for (what, verdict) in steps.iter().filter(|(_, verdict)| verdict != "ok") {
            writeln!(wrong, "{name}, {what}: {verdict}").unwrap();
        }
    }
    assert!(wrong.is_empty(), "\n{wrong}\n{}", stand.logs());
}

/// A way to the server that carries so many bytes a second up, and any number down.
async fn narrow(server: u16, rate: usize) -> u16 {
    narrow_after(server, rate, 0).await
}

/// The same, but each connection carries so much at full speed before.
async fn narrow_after(server: u16, rate: usize, before: usize) -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    println!("PORT {port} | a slow way to {server}");
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            tokio::spawn(async move {
                let far = TcpStream::connect((Ipv4Addr::LOCALHOST, server)).await?;
                let (mut near_reader, mut near_writer) = near.into_split();
                let (mut far_reader, mut far_writer) = far.into_split();
                tokio::spawn(
                    async move { tokio::io::copy(&mut far_reader, &mut near_writer).await },
                );
                let mut buffer = vec![0; rate / 10];
                let mut carried = 0;
                loop {
                    let count = near_reader.read(&mut buffer).await?;
                    if count == 0 {
                        return far_writer.shutdown().await;
                    }
                    far_writer.write_all(&buffer[..count]).await?;
                    carried += count;
                    if carried > before {
                        // As long as these bytes take: on loopback every other read is a short one,
                        // the rest of a segment of 64 KB.
                        let time = Duration::from_secs(1) * u32::try_from(count).unwrap();
                        tokio::time::sleep(time / u32::try_from(rate).unwrap()).await;
                    }
                }
            });
        }
    });
    port
}

/// The target says something first, then takes an upload that needs longer than the client's
/// patience, and answers when it has all of it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires openssl and XRAY_BIN"]
async fn a_slow_upload_is_not_cut() {
    const SIZE: usize = 120_000;
    let Some(stand) = Stand::start("slow").await else {
        return;
    };
    let Some(row) = stand
        .rows
        .iter()
        .find(|row| row.name == "xray, xhttp packet-up tls")
    else {
        println!("skipped: only Xray's row is tried");
        return;
    };
    let (before, after) = row.link.split_once("@127.0.0.1:").unwrap();
    let (port, after) = after.split_once('?').unwrap();
    let port = narrow(port.trim_end_matches('/').parse().unwrap(), 3_000).await;
    let outbound = client(&format!("{before}@127.0.0.1:{port}?{after}"));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"go on").await.unwrap();
        let mut upload = vec![0; SIZE];
        stream.read_exact(&mut upload).await.unwrap();
        stream.write_all(b"thanks").await.unwrap();
        // It does not end the connection.
        let _ = stream.read(&mut upload).await;
    });
    let began = Instant::now();
    let work = async {
        let opening = Opening::silent(Instant::now() + Duration::from_secs(20), 1);
        let mut stream = outbound.connect_tcp(&target.into(), &opening).await?;
        let mut first = [0; 5];
        stream.read_exact(&mut first).await.map_err(failed)?;
        stream.write_all(&vec![7; SIZE]).await.map_err(failed)?;
        stream.shutdown().await.map_err(failed)?;
        let ended = began.elapsed();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.map_err(failed)?;
        Ok::<_, DialError>((ended, rest))
    };
    let result = tokio::time::timeout(Duration::from_secs(120), work).await;
    let took = began.elapsed();
    println!("{result:?} in {took:?}");
    let Ok(Ok((ended, rest))) = result else {
        panic!("{result:?}\n{}", stand.logs());
    };
    assert_eq!(rest, b"thanks");
    assert!(
        took - ended > Duration::from_secs(30),
        "too fast to prove anything"
    );
}

/// A fast line gets slow in the middle of an upload, and the target has ended its side at once:
/// everything arrives. With 1 MB in each `POST`, 5 of 12 such uploads broke off.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires openssl and XRAY_BIN"]
async fn an_upload_survives_a_line_that_gets_slow() {
    const SIZE: usize = 26_000_000;
    let Some(stand) = Stand::start("slower").await else {
        return;
    };
    let mut rows = stand.rows.iter();
    let Some(row) = rows.find(|row| row.name == "xray, xhttp packet-up tls") else {
        println!("skipped: only Xray's row is tried");
        return;
    };
    let (user, after) = row.link.split_once("@127.0.0.1:").unwrap();
    let (server, after) = after.split_once('?').unwrap();
    let server = server.trim_end_matches('/').parse().unwrap();
    let mut all = JoinSet::new();
    for turn in 0..5 {
        let port = narrow_after(server, 700_000, 20_000_000 + turn * 200_000).await;
        let link = format!("{user}@127.0.0.1:{port}?{after}");
        all.spawn(async move {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let target = listener.local_addr().unwrap();
            let hearing = async {
                let (mut arrival, _) = listener.accept().await.unwrap();
                arrival.shutdown().await.unwrap();
                let (mut buffer, mut got) = (vec![0; 65_536], 0);
                while got < SIZE
                    && let Ok(more @ 1..) = arrival.read(&mut buffer).await
                {
                    got += more;
                }
                got
            };
            let sending = async {
                let outbound = client(&link);
                let mut stream = outbound.connect_tcp(&target.into(), &opening()).await?;
                stream.write_all(&vec![7; SIZE]).await.map_err(failed)?;
                stream.flush().await.map_err(failed)?;
                // Open until the target has everything.
                let _ = stream.read(&mut [0; 1]).await;
                Ok::<_, DialError>(())
            };
            let work = async { tokio::join!(hearing, sending) };
            let result = tokio::time::timeout(Duration::from_secs(60), work).await;
            (turn, result)
        });
    }
    let mut wrong = String::new();
    while let Some(row) = all.join_next().await {
        let (turn, result) = row.unwrap();
        println!("{turn}: {result:?}");
        if !matches!(result, Ok((SIZE, _))) {
            writeln!(wrong, "{turn}: {result:?}").unwrap();
        }
    }
    assert!(wrong.is_empty(), "\n{wrong}\n{}", stand.logs());
}

/// The application has said its last, and the answer goes on with pauses for longer than any one
/// of them: every byte comes, and then the end that the server never makes.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires openssl and XRAY_BIN, SING_BOX_BIN or SHOES_BIN"]
async fn an_answer_that_goes_on_is_not_cut() {
    const PARTS: u8 = 5;
    let Some(stand) = Stand::start("pauses").await else {
        return;
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                stream.read_exact(&mut [0; 8]).await?;
                for part in 0..PARTS {
                    stream.write_all(&[part]).await?;
                    tokio::time::sleep(Duration::from_secs(4)).await;
                }
                // It does not end the connection.
                stream.read(&mut [0; 8]).await
            });
        }
    });
    let mut all = JoinSet::new();
    // Those that cannot tell the server that our side ended.
    for row in stand.rows.iter().filter(|row| !row.half_close).cloned() {
        all.spawn(async move {
            let outbound = client(&row.link);
            let work = async {
                let mut stream = outbound.connect_tcp(&target.into(), &opening()).await?;
                stream.write_all(b"question").await.map_err(failed)?;
                stream.shutdown().await.map_err(failed)?;
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).await.map_err(failed)?;
                Ok::<_, DialError>(answer)
            };
            let answer = tokio::time::timeout(Duration::from_secs(60), work).await;
            (row.name, answer)
        });
    }
    assert!(!all.is_empty());
    let whole: Vec<u8> = (0..PARTS).collect();
    let mut wrong = String::new();
    while let Some(row) = all.join_next().await {
        let (name, answer) = row.unwrap();
        if !matches!(&answer, Ok(Ok(answer)) if *answer == whole) {
            writeln!(wrong, "{name}: {answer:?}").unwrap();
        }
    }
    assert!(wrong.is_empty(), "\n{wrong}\n{}", stand.logs());
}

/// The first answer to `hello` through this link.
async fn refusal(link: String, echo: SocketAddr) -> Result<DialError, &'static str> {
    let outbound = client(&link);
    let attempt = async {
        let mut stream = outbound.connect_tcp(&echo.into(), &opening()).await?;
        stream.write_all(b"hello").await.map_err(failed)?;
        stream.read_u8().await.map_err(failed)
    };
    match tokio::time::timeout(Duration::from_secs(12), attempt).await {
        Ok(Ok(_)) => Err("accepted"),
        Ok(Err(error)) => Ok(error),
        Err(_) => Err("hangs"),
    }
}

/// A wrong user and a wrong path are refused soon, and the error says which it was.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires openssl and XRAY_BIN, SING_BOX_BIN or SHOES_BIN"]
async fn every_transport_names_the_refusal() {
    let Some(stand) = Stand::start("refusal").await else {
        return;
    };
    let echo = stand.tcp_echo;
    let mut all = JoinSet::new();
    for row in stand.rows.clone() {
        all.spawn(async move {
            let user = refusal(row.link.replace(USER, STRANGER), echo).await;
            let lost = row
                .link
                .replace("path=/", "path=/lost")
                .replace("serviceName=", "serviceName=lost");
            (row.name, user, refusal(lost, echo).await)
        });
    }
    let mut wrong = String::new();
    while let Some(row) = all.join_next().await {
        let (name, user, lost) = row.unwrap();
        println!("{name}: a stranger: {user:?}; a wrong path: {lost:?}");
        // Xray's raw HTTP answers "bad request" for whatever ended before it began.
        let expected = [Reason::Closed, Reason::HttpStatus(400)];
        if !matches!(&user, Ok(error) if expected.contains(&error.reason)) {
            writeln!(wrong, "{name}, a stranger: {user:?}").unwrap();
        }
        if !matches!(&lost, Ok(error) if error.stage == Stage::Transport) {
            writeln!(wrong, "{name}, a wrong path: {lost:?}").unwrap();
        }
    }
    assert!(wrong.is_empty(), "\n{wrong}\n{}", stand.logs());
}

/// Uploads `size` bytes to a target that says nothing: what it got, and how that ended here.
async fn unanswered(link: &str, size: usize, is_there: bool) -> (usize, Option<DialError>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (_kept, missing) = receiver::nobody();
    let target = if is_there {
        listener.local_addr().unwrap()
    } else {
        missing
    };
    let taking = tokio::spawn(async move {
        if !is_there {
            return 0;
        }
        let (mut stream, _) = listener.accept().await.unwrap();
        let (mut buffer, mut all) = (vec![0; 65_536], 0);
        while all < size {
            match stream.read(&mut buffer).await {
                Ok(more @ 1..) => all += more,
                _ => break,
            }
        }
        all
    });
    let outbound = client(link);
    let work = async {
        let mut stream = outbound.connect_tcp(&target.into(), &opening()).await?;
        stream.write_all(&vec![7; size]).await.map_err(failed)?;
        stream.shutdown().await.map_err(failed)?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.map_err(failed)?;
        assert!(answer.is_empty());
        Ok::<_, DialError>(())
    };
    let end = tokio::time::timeout(Duration::from_secs(40), work).await;
    let got = tokio::time::timeout(Duration::from_secs(5), taking).await;
    let got = got.map_or(0, Result::unwrap);
    (got, end.expect("an end within 40 s").err())
}

/// An upload to a target that is not there never looks delivered, however the server puts it.
/// One that is taken arrives whole.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires openssl and XRAY_BIN, SING_BOX_BIN or SHOES_BIN"]
async fn every_transport_tells_a_missing_target() {
    let Some(stand) = Stand::start("missing").await else {
        return;
    };
    let mut all = JoinSet::new();
    for row in stand.rows.clone() {
        for size in [100, 300_000] {
            let row = row.clone();
            all.spawn(async move {
                let missing = unanswered(&row.link, size, false).await.1;
                (
                    row.name,
                    size,
                    missing,
                    unanswered(&row.link, size, true).await,
                )
            });
        }
    }
    let mut wrong = String::new();
    while let Some(row) = all.join_next().await {
        let (name, size, missing, (got, end)) = row.unwrap();
        println!("{name}, {size} bytes: missing: {missing:?}; there: {got}, {end:?}");
        if missing.is_none() || got != size {
            writeln!(
                wrong,
                "{name}, {size} bytes: missing: {missing:?}; there: {got}"
            )
            .unwrap();
        }
    }
    assert!(wrong.is_empty(), "\n{wrong}\n{}", stand.logs());
}

/// When a target first closed a connection.
type Closed = Arc<Mutex<Option<Instant>>>;

/// Reads `takes` bytes, answers with [`ANSWER`] bytes and leaves; if `lingers`, only after a while, so
/// that what it does not read does not destroy the answer.
async fn leaving(takes: usize, lingers: bool) -> (SocketAddr, Closed) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let closed = Closed::default();
    let first = closed.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let first = first.clone();
            tokio::spawn(async move {
                let mut request = vec![0; takes];
                if stream.read_exact(&mut request).await.is_ok() {
                    let _ = stream.write_all(&[9; ANSWER]).await;
                    let _ = stream.shutdown().await;
                }
                if lingers {
                    tokio::time::sleep(LINGERS).await;
                }
                drop(stream);
                first.lock().unwrap().get_or_insert_with(Instant::now);
            });
        }
    });
    (address, closed)
}

const ANSWER: usize = 50_000;

/// What became of one upload.
struct Asked {
    /// How much of the answer came.
    got: usize,
    /// How that ended.
    read: Option<String>,
    /// How our own side did.
    ours: Option<String>,
    /// How long our end took.
    took: Duration,
    /// After the end of the answer: when the writer had written all or got its error, and when its end was made.
    after: [Duration; 2],
}

/// Reads to the end, always into an empty buffer. `read_to_end` keeps what it has read in the same one: that
/// looks like a reader who has yet to pass it on, and the writer's error waits 2 s for those.
async fn read_all(reader: &mut (impl AsyncRead + Unpin)) -> (usize, std::io::Result<()>) {
    let mut part = vec![0; 16 * 1024];
    let mut got = 0;
    loop {
        match reader.read(&mut part).await {
            Ok(0) => return (got, Ok(())),
            Ok(size) => got += size,
            Err(error) => return (got, Err(error)),
        }
    }
}

/// Sends `size` bytes and reads to the end. Our own end is made at once if `is_early`, otherwise after the
/// answer.
async fn asks(
    outbound: &dyn Outbound,
    target: SocketAddr,
    size: usize,
    is_early: bool,
) -> Result<Asked, DialError> {
    let stream = outbound.connect_tcp(&target.into(), &opening()).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let limit = Duration::from_secs(40);
    let reading = async {
        let mut got = 0;
        let read = tokio::time::timeout(limit, async {
            let (count, end) = read_all(&mut reader).await;
            got = count;
            end
        });
        let read = match read.await {
            Ok(read) => read.err().map(|error| error.to_string()),
            Err(_) => Some("the answer hangs".to_owned()),
        };
        (got, read, Instant::now())
    };
    let writing = async {
        let written = tokio::time::timeout(limit, async {
            writer.write_all(&vec![5; size]).await?;
            writer.flush().await?;
            let begun = Instant::now();
            if is_early {
                writer.shutdown().await?;
            }
            std::io::Result::Ok(begun.elapsed())
        });
        (written.await, Instant::now())
    };
    let ((got, read, ended), (written, wrote)) = tokio::join!(reading, writing);
    let answered = Instant::now();
    let (ours, took) = match written {
        Err(_) => (Some("the upload hangs".to_owned()), limit),
        Ok(written) => {
            let (shut, took) = match &written {
                Ok(took) if is_early => (Ok(()), *took),
                _ => (writer.shutdown().await, answered.elapsed()),
            };
            let error = written.and(shut).err();
            (error.map(|error| error.to_string()), took)
        }
    };
    let after = [wrote, Instant::now()].map(|at| at.saturating_duration_since(ended));
    Ok(Asked {
        got,
        read,
        ours,
        took,
        after,
    })
}

/// Whoever hears within this time after the target has gone that the upload was cut has waited for nothing.
const NO_WAIT: Duration = Duration::from_secs(1);
/// So long after its answer a target goes. A client without a word from the server waits at least 2 s from the
/// answer, so with this it hears 1.5 s after the target has gone, and that is not near [`NO_WAIT`].
const LINGERS: Duration = Duration::from_millis(500);

/// Whether somebody who heard then that the upload was cut has waited for that. Not if it was before the target
/// was `closed`.
fn has_waited(closed: Option<Instant>, heard: Instant) -> bool {
    closed.is_some_and(|at| heard.saturating_duration_since(at) >= NO_WAIT)
}

#[test]
fn only_a_long_time_after_the_target_is_a_wait() {
    let closed = Instant::now();
    let after = |ms| closed + Duration::from_millis(ms);
    assert!(!has_waited(None, after(5_000)));
    assert!(!has_waited(Some(after(300)), closed));
    assert!(!has_waited(Some(closed), after(900)));
    assert!(has_waited(Some(closed), after(1_100)));
}

/// What became of some uploads over one transport.
#[derive(Default)]
struct CutSome {
    /// Answers in part.
    partial: usize,
    /// About uploads that the target took to their end.
    errors: usize,
    /// Those of them that the server may have caused.
    refused: usize,
    /// Cut, and nobody was told.
    silent: usize,
    /// Cut, and somebody was told without a wait.
    quick: usize,
    /// How long our end took after the answer, and at once.
    ends: [Vec<Duration>; 2],
    /// [`Asked::after`] of those that were cut.
    after: Vec<[Duration; 2]>,
    words: std::collections::BTreeMap<String, usize>,
}

/// `count` small uploads that a target takes and answers, and `cuts` of `cut_size` that it leaves in the
/// middle, `at_once` at the same time.
async fn cut_some(
    outbound: &Arc<dyn Outbound>,
    count: usize,
    cuts: usize,
    cut_size: usize,
    at_once: usize,
) -> CutSome {
    let (whole, _) = leaving(300, false).await;
    let turns = Arc::new(Semaphore::new(at_once));
    let mut all = JoinSet::new();
    for number in 0..count + cuts {
        let (outbound, turns) = (outbound.clone(), turns.clone());
        all.spawn(async move {
            let _turn = turns.acquire_owned().await;
            let is_cut = number >= count;
            // Each of these has a target of its own, that tells when it has gone.
            let (target, size, closed) = if is_cut {
                let (cut, closed) = leaving(100_000, true).await;
                (cut, cut_size, closed)
            } else {
                (whole, 300, Closed::default())
            };
            let is_early = number % 2 == 0;
            let asked = asks(&*outbound, target, size, is_early);
            let limit = Duration::from_secs(90);
            let asked = tokio::time::timeout(limit, asked).await;
            let closed = *closed.lock().unwrap();
            (is_cut, is_early, asked, has_waited(closed, Instant::now()))
        });
    }
    let mut seen = CutSome::default();
    while let Some(asked) = all.join_next().await {
        let (is_cut, is_early, asked, has_waited) = asked.unwrap();
        let (got, read, ours) = match asked {
            Ok(Ok(asked)) => {
                if is_cut {
                    seen.after.push(asked.after);
                } else {
                    seen.ends[usize::from(is_early)].push(asked.took);
                }
                (asked.got, asked.read, asked.ours)
            }
            Ok(Err(error)) => (0, Some(error.to_string()), None),
            Err(_) => (0, Some("hangs".to_owned()), None),
        };
        let is_told = is_cut
            && read
                .as_ref()
                .is_some_and(|word| word.contains("whole upload"));
        if got != ANSWER
            || read.is_some() && !is_told
            || ours.as_deref() == Some("the upload hangs")
        {
            seen.partial += 1;
        }
        seen.errors += usize::from(!is_cut && ours.is_some());
        let is_refused = (ours.as_ref()).is_some_and(|word| word.contains("whole upload"));
        seen.refused += usize::from(!is_cut && got == ANSWER && read.is_none() && is_refused);
        // The reader hears it, or the writer.
        seen.quick += usize::from(is_cut && (is_told || ours.is_some()) && !has_waited);
        seen.silent += usize::from(is_cut && ours.is_none() && read.is_none());
        for word in read.into_iter().chain(ours) {
            *seen
                .words
                .entry(format!("cut {is_cut}: {word}"))
                .or_default() += 1;
        }
    }
    seen
}

/// The next test finds a server that says nothing: with our own one, that refuses the rest or says nothing of it,
/// everybody is told at once, or nobody. Ours still answers a `PING`: it is silent about the upload, not dead.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_does_not_refuse_the_rest_is_found_out() {
    const CUTS: usize = 5;
    // The target takes less than the server, and the client holds what is left. So the application has written all
    // before anybody ends: nobody has to tell one that is still in the middle of a write.
    const SIZE: usize = own_grpc::TAKES + 30_000;
    for resets in [true, false] {
        let server = own_grpc::start(resets).await;
        let link = format!(
            "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@{server}\
             ?encryption=none&security=none&type=grpc&serviceName=p#own"
        );
        // Each over a connection of its own: one may ask only so often. After a whole upload the end comes late,
        // else early.
        let one = |number: usize| {
            let client = client(&link);
            async move { cut_some(&client, number % 2, 1, SIZE, 1).await }
        };
        let all: JoinSet<CutSome> = (0..CUTS).map(one).collect();
        let (mut counts, mut words) = ([0; 4], Vec::new());
        for seen in all.join_all().await {
            for (count, more) in
                counts
                    .iter_mut()
                    .zip([seen.partial, seen.errors, seen.silent, seen.quick])
            {
                *count += more;
            }
            words.push((seen.words, seen.after));
        }
        let quick = if resets { CUTS } else { 0 };
        assert_eq!(
            counts,
            [0, 0, 0, quick],
            "resets: {resets}, what was heard, and the writer after the answer: {words:?}"
        );
    }
}

/// A target that takes a request, answers and leaves is no failure. One that leaves in the middle of an
/// upload is, and over XHTTP that is told, to the writer or after the whole answer. Over gRPC it is told
/// at once.
/// `REQUESTS`: how many of the first kind, 40 if not set. `AT_ONCE`: how many at the same time.
/// `ROWS`: only the transports with this in their names. `CUTS`: how many are cut, 5 if not set, and
/// `CUT_SIZE`: the size of those.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires openssl and XRAY_BIN, SING_BOX_BIN or SHOES_BIN"]
async fn every_transport_tells_a_cut_upload_from_a_whole_one() {
    let Some(stand) = Stand::start("cut").await else {
        return;
    };
    let count = std::env::var("REQUESTS").map_or(40, |count| count.parse().unwrap());
    let cuts = std::env::var("CUTS").map_or(5, |count| count.parse().unwrap());
    // More than a server takes in advance: it says that it has a `POST`, not that the target does.
    let cut_size = std::env::var("CUT_SIZE").map_or(60_000_000, |size| size.parse().unwrap());
    let mut wrong = String::new();
    let at_once = std::env::var("AT_ONCE").map_or(10, |count| count.parse().unwrap());
    let chosen = std::env::var("ROWS").unwrap_or_default();
    for row in stand.rows.iter().filter(|row| row.name.contains(&chosen)) {
        let seen = cut_some(&client(&row.link), count, cuts, cut_size, at_once).await;
        let CutSome {
            partial,
            errors,
            refused,
            silent,
            quick,
            ends,
            words,
            // Only our own server's times are shown.
            after: _,
        } = seen;
        let name = &row.name;
        println!(
            "CUT {name}: {count} whole, {errors} false errors; {cuts} cut, {silent} in silence; {partial} answers in part; {words:?}"
        );
        for (when, mut ends) in ["after the answer", "at once"].into_iter().zip(ends) {
            ends.sort();
            let at = |percent: usize| ends.get(ends.len().saturating_sub(1) * percent / 100);
            // An answer that never came costs 2 s.
            let whole_wait = Duration::from_millis(1_900);
            let waited = ends.iter().filter(|took| **took >= whole_wait).count();
            println!(
                "CUT {name}: our end {when} takes {:.1?}, 95 of 100 {:.1?}, at most {:.1?}; {waited} of {} waited in vain",
                at(50),
                at(95),
                at(100),
                ends.len()
            );
        }
        // This one resets a `POST` it has not answered when the target ends its side, and nothing tells such a
        // `POST` from a lost one: see the known limit in docs/transports.md. The answer is whole all the same. More
        // than two are taken for our fault.
        let is_theirs = name == "shoes, xhttp packet" && refused <= 2;
        let ours = if is_theirs { errors - refused } else { errors };
        if name.contains("xhttp") && ours + partial + silent > 0 {
            writeln!(wrong, "{name}: {errors}, {silent}, {partial}; {words:?}").unwrap();
        }
        // Without a word from the server it may take 90 s, see "A cut upload" in `docs/transports.md`.
        if name.contains("grpc") && quick < cuts {
            writeln!(wrong, "{name}: a cut upload is not told of at once").unwrap();
        }
    }
    assert!(wrong.is_empty(), "\n{wrong}\n{}", stand.logs());
}

/// How much came over every connection, and whether that ended in order.
type Seen = Arc<Mutex<Vec<(usize, bool)>>>;

/// Reads `rate` bytes a second and answers with a stream that does not end. How much it got of every
/// connection, and whether that ended in order.
async fn slow_and_talkative(rate: usize) -> (SocketAddr, Seen) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let results = seen.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let results = results.clone();
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let talks = tokio::spawn(async move {
                    while writer.write_all(&[1; 16 * 1024]).await.is_ok() {}
                });
                let (mut got, mut part) = (0, vec![0; rate / 20]);
                let is_whole = loop {
                    match reader.read(&mut part).await {
                        Ok(0) => break true,
                        Ok(count) => got += count,
                        Err(_) => break false,
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                };
                talks.abort();
                results.lock().unwrap().push((got, is_whole));
            });
        }
    });
    (address, seen)
}

/// Somebody cancels a download 3 s after a megabyte went up, and the target needs 10 s for that. Shows
/// how much of it arrives: see "A cut upload" in `docs/transports.md`. Only with `ROWS`, for
/// the transports with that in their names.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires openssl and XRAY_BIN, SING_BOX_BIN or SHOES_BIN"]
async fn what_a_slow_target_gets_of_a_cancelled_exchange() {
    const SIZE: usize = 1_000_000;
    // Some 15 s for a transport, and nothing to fail.
    let Ok(chosen) = std::env::var("ROWS") else {
        return;
    };
    let Some(stand) = Stand::start("slow").await else {
        return;
    };
    for row in stand.rows.iter().filter(|row| row.name.contains(&chosen)) {
        let (target, seen) = slow_and_talkative(100_000).await;
        let outbound = client(&row.link);
        let exchange = async {
            let stream = outbound.connect_tcp(&target.into(), &opening()).await?;
            let (mut reader, mut writer) = tokio::io::split(stream);
            let mut part = vec![0; 64 * 1024];
            let began = Instant::now();
            let up = async {
                let sent = writer.write_all(&vec![7; SIZE]).await;
                tokio::time::sleep(Duration::from_secs(3)).await;
                sent
            };
            let down = async { while reader.read(&mut part).await.is_ok_and(|count| count > 0) {} };
            tokio::select! {
                sent = up => sent.map_err(failed)?,
                () = down => {}
            }
            let took = began.elapsed();
            let _ = tokio::time::timeout(Duration::from_millis(10), writer.shutdown()).await;
            Ok::<_, DialError>(took)
        };
        let took = exchange.await;
        // The target's own system may still hold much when the server has let go.
        for _ in 0..300 {
            if !seen.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let seen = seen.lock().unwrap().clone();
        println!(
            "SLOW {}: left after {took:?}; of {SIZE} bytes the target got {seen:?}",
            row.name
        );
    }
}

/// An application that ends a minute after the answer, to a target that waits for it, hears of no
/// error.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires openssl and XRAY_BIN, SING_BOX_BIN or SHOES_BIN"]
async fn every_transport_ends_a_minute_after_the_answer() {
    let Some(stand) = Stand::start("late").await else {
        return;
    };
    let echo = stand.tcp_echo;
    let mut all = JoinSet::new();
    for row in &stand.rows {
        let outbound = client(&row.link);
        for _ in 0..20 {
            let (name, outbound) = (row.name.clone(), outbound.clone());
            all.spawn(async move {
                let ended = async {
                    let stream = outbound.connect_tcp(&echo.into(), &opening()).await;
                    let mut stream = stream.map_err(|error| error.to_string())?;
                    let said = async {
                        stream.write_all(&[5; 300]).await?;
                        stream.flush().await?;
                        stream.read_exact(&mut [0; 300]).await?;
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        stream.shutdown().await
                    };
                    said.await.map_err(|error| error.to_string())
                };
                let ended = tokio::time::timeout(Duration::from_secs(80), ended).await;
                (name, ended.unwrap_or_else(|_| Err("hangs".to_owned())))
            });
        }
    }
    let mut wrong = String::new();
    while let Some(ended) = all.join_next().await {
        if let (name, Err(error)) = ended.unwrap() {
            writeln!(wrong, "{name}: {error}").unwrap();
        }
    }
    assert!(wrong.is_empty(), "\n{wrong}\n{}", stand.logs());
}

/// Those that pass nothing on close the connection, or refuse the rest of the stream together with
/// their end.
fn carries(name: &str) -> Carries {
    let is_cut = name.starts_with("sing-box") || name == "shoes, xhttp packet";
    if is_cut || name.contains(" ws") || name.contains(" grpc") {
        Carries::Nothing
    } else if name.starts_with("shoes") {
        Carries::Everything
    } else {
        Carries::Moving
    }
}

/// How long a server waits for the next `POST` after the target's end, a little less for the clocks
/// of the test.
const SERVER_WAITS: Duration = Duration::from_millis(900);
/// What would wait for longer than this on the slow way is lost.
const LONGEST_QUEUE: Duration = Duration::from_secs(2);
/// A loss may seem to come a little before the pause it makes: the clocks of the test are not exact.
const NEAR: Duration = Duration::from_millis(300);

/// Whether the way lost something that may have made this pause. A pause with nothing lost is the
/// client's own.
fn is_by_loss((from, to): receiver::Pause, losses: &[(Instant, u64)]) -> bool {
    to - from >= SERVER_WAITS && losses.iter().any(|(at, _)| *at + NEAR >= from && *at <= to)
}

#[test]
fn only_a_loss_near_a_long_pause_explains_it() {
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let pause = (at(5_000), at(6_000));
    assert!(is_by_loss(pause, &[(at(4_800), 1)]));
    assert!(is_by_loss(pause, &[(at(1_000), 1), (at(5_900), 1)]));
    assert!(!is_by_loss(pause, &[]));
    assert!(!is_by_loss(pause, &[(at(4_600), 1), (at(6_001), 1)]));
    assert!(!is_by_loss((at(5_000), at(5_800)), &[(at(5_000), 1)]));
}

/// A target may end its side at once without a word and read on. The upload goes on, also after a
/// long pause; a target that is not there is seen at once.
///
/// With `packet-up` a lost datagram may keep a `POST` back for longer than the server waits, see
/// `docs/transports.md`. One such row is no failure if the way did lose something then.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires openssl and XRAY_BIN, SING_BOX_BIN or SHOES_BIN"]
async fn every_transport_uploads_to_a_silent_target() {
    let Some(stand) = Stand::start("silent").await else {
        return;
    };
    let mut all = JoinSet::new();
    for row in stand.rows.clone() {
        all.spawn(async move {
            let (before, after) = row.link.split_once("@127.0.0.1:").unwrap();
            let (port, after) = after.split_once('?').unwrap();
            let server = port.trim_end_matches('/').parse().unwrap();
            let (port, losses) = if row.link.contains("alpn=h3") {
                let way = over_udp(server, 2_000_000).await;
                (way.port, Some(way.losses))
            } else {
                (narrow(server, 2_000_000).await, None)
            };
            let slow = client(&format!("{before}@127.0.0.1:{port}?{after}"));
            let carries = carries(&row.name);
            let checked =
                receiver::check(&row.name, &*client(&row.link), &*slow, opening, carries).await;
            let losses = losses.map(|losses| losses.lock().unwrap().clone());
            (row.name, checked, losses)
        });
    }
    let (mut wrong, mut explained) = (String::new(), 0);
    while let Some(row) = all.join_next().await {
        let (name, checked, losses) = row.unwrap();
        if let Some(losses) = &losses {
            let lost: u64 = losses.iter().map(|(_, count)| count).sum();
            println!("{name}: the slow way lost {lost} datagrams");
        }
        let Err(error) = checked else {
            continue;
        };
        // The others send the upload in one request.
        let is_in_parts = !name.contains("stream-");
        let is_by_loss = is_in_parts
            && error
                .cut
                .zip(losses)
                .is_some_and(|(pause, losses)| is_by_loss(pause, &losses));
        explained += usize::from(is_by_loss);
        if is_by_loss && explained == 1 {
            println!("{name}: cut after a loss on the way");
        } else {
            writeln!(wrong, "{error:?}").unwrap();
        }
    }
    assert!(wrong.is_empty(), "\n{wrong}\n{}", stand.logs());
}

/// A way to the server that counts the connections.
async fn counted(server: u16) -> (u16, Arc<Mutex<usize>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(Mutex::new(0));
    let counter = count.clone();
    tokio::spawn(async move {
        while let Ok((mut near, _)) = listener.accept().await {
            *counter.lock().unwrap() += 1;
            tokio::spawn(async move {
                let mut far = TcpStream::connect((Ipv4Addr::LOCALHOST, server)).await?;
                tokio::io::copy_bidirectional(&mut near, &mut far).await
            });
        }
    });
    (port, count)
}

/// A way for QUIC.
struct Way {
    port: u16,
    /// Of connections.
    count: Arc<Mutex<usize>>,
    /// How many datagrams of the client it lost, and when the server misses them: once the queue
    /// before them has gone by.
    losses: Arc<Mutex<Vec<(Instant, u64)>>>,
}

/// How many datagrams the system has dropped because the socket on this port did not read them in
/// time. Nobody tells where there is no `/proc`.
fn dropped_unread(port: u16) -> Option<u64> {
    let table = std::fs::read_to_string("/proc/net/udp").ok()?;
    let port = format!(":{port:04X}");
    let row = table.lines().map(str::split_whitespace).find(|row| {
        row.clone()
            .nth(1)
            .is_some_and(|address| address.ends_with(&port))
    })?;
    row.last()?.parse().ok()
}

/// The same for QUIC, where each connection has a socket of its own. Carries `rate` bytes a second
/// up, in their order, and any number down. What would wait for longer than [`LONGEST_QUEUE`] is lost.
async fn over_udp(server: u16, rate: u32) -> Way {
    let near = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let port = near.local_addr().unwrap().port();
    let count = Arc::new(Mutex::new(0));
    let counter = count.clone();
    let losses = Arc::new(Mutex::new(Vec::new()));
    let (unread, too_late) = (losses.clone(), losses.clone());
    // When the line has sent what waits.
    let free_at = Arc::new(Mutex::new(tokio::time::Instant::now()));
    let queue_end = free_at.clone();
    tokio::spawn(async move {
        let mut before = 0;
        while let Some(now) = dropped_unread(port) {
            if now > before {
                let missed = (*queue_end.lock().unwrap()).max(tokio::time::Instant::now());
                let loss = (missed.into_std(), now - before);
                unread.lock().unwrap().push(loss);
                before = now;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let (sender, mut queue) =
        tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Arc<UdpSocket>, Vec<u8>)>();
    tokio::spawn(async move {
        while let Some((at, far, datagram)) = queue.recv().await {
            tokio::time::sleep_until(at).await;
            let _ = far.send(&datagram).await;
        }
    });
    tokio::spawn(async move {
        let mut clients: Vec<(SocketAddr, Arc<UdpSocket>)> = Vec::new();
        let mut buffer = vec![0; 65_536];
        loop {
            let Ok((size, from)) = near.recv_from(&mut buffer).await else {
                continue;
            };
            let known = clients.iter().find(|(client, _)| *client == from);
            let far = if let Some((_, far)) = known {
                far.clone()
            } else {
                let far = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
                far.connect((Ipv4Addr::LOCALHOST, server)).await.unwrap();
                clients.push((from, far.clone()));
                *counter.lock().unwrap() += 1;
                let (near, far_reader) = (near.clone(), far.clone());
                tokio::spawn(async move {
                    let mut buffer = vec![0; 65_536];
                    while let Ok(size) = far_reader.recv(&mut buffer).await {
                        let _ = near.send_to(&buffer[..size], from).await;
                    }
                });
                far
            };
            let now = tokio::time::Instant::now();
            let at = (*free_at.lock().unwrap()).max(now);
            if at <= now + LONGEST_QUEUE {
                *free_at.lock().unwrap() =
                    at + Duration::from_secs(1) * u32::try_from(size).unwrap() / rate;
                let _ = sender.send((at, far, buffer[..size].to_vec()));
            } else {
                too_late.lock().unwrap().push((at.into_std(), 1));
            }
        }
    });
    Way {
        port,
        count,
        losses,
    }
}

/// Where streams share a connection, one to a missing target harms neither its neighbour nor the
/// connection.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires openssl and XRAY_BIN, SING_BOX_BIN or SHOES_BIN"]
async fn every_transport_that_shares_goes_on_after_a_missing_target() {
    let Some(stand) = Stand::start("shares").await else {
        return;
    };
    let echo = stand.tcp_echo;
    let mut wrong = String::new();
    for row in &stand.rows {
        let is_shared = ["grpc", "xhttp", "h2"]
            .iter()
            .any(|kind| row.name.contains(kind));
        // Some connections are given up after a few requests, whatever became of those.
        if !is_shared || row.name.contains("short-lived") {
            continue;
        }
        let (before, after) = row.link.split_once("@127.0.0.1:").unwrap();
        let (port, after) = after.split_once('?').unwrap();
        let server = port.trim_end_matches('/').parse().unwrap();
        let (port, count) = if row.link.contains("alpn=h3") {
            let way = over_udp(server, u32::MAX).await;
            (way.port, way.count)
        } else {
            counted(server).await
        };
        let outbound = client(&format!("{before}@127.0.0.1:{port}?{after}"));
        let step = Cell::new("the neighbour");
        let work = async {
            let mut neighbour = outbound.connect_tcp(&echo.into(), &opening()).await?;
            let mut data = [7; 1000];
            neighbour.write_all(&data).await.map_err(failed)?;
            neighbour.read_exact(&mut data).await.map_err(failed)?;
            let first = *count.lock().unwrap();

            let (_kept, missing) = receiver::nobody();
            step.set("the lost stream opens");
            let mut lost = outbound.connect_tcp(&missing.into(), &opening()).await?;
            // The refusal may be here before all is written.
            let mut told = "nowhere";
            if lost.write_all(&data).await.is_err() {
                told = "a write";
            } else if lost.shutdown().await.is_err() {
                told = "our end";
            } else if lost.read(&mut data).await.is_err() {
                told = "a read";
            }
            drop(lost);

            step.set("the neighbour goes on");
            neighbour.write_all(&data).await.map_err(failed)?;
            neighbour.read_exact(&mut data).await.map_err(failed)?;
            step.set("a new stream");
            there_and_back(&*outbound, echo, 100_000).await?;
            let last = *count.lock().unwrap();
            Ok::<_, DialError>((told, first, last))
        };
        let result = tokio::time::timeout(Duration::from_secs(20), work).await;
        println!(
            "{}: told, connections before and after: {result:?}, the last step: {}",
            row.name,
            step.get()
        );
        if !matches!(result, Ok(Ok((told, first, last))) if told != "nowhere" && first == last) {
            writeln!(wrong, "{}, {}: {result:?}", row.name, step.get()).unwrap();
        }
    }
    assert!(wrong.is_empty(), "\n{wrong}\n{}", stand.logs());
}

/// Runs `openssl` in `folder` and returns what it said.
fn openssl(folder: &Path, line: &str) -> Vec<u8> {
    let mut command = Command::new("openssl");
    let done = command.current_dir(folder).args(line.split(' ')).output();
    let done = done.unwrap();
    let said = String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success(), "{line}: {said}");
    done.stdout
}

/// Passes connections on to `port` and shows the first bytes of the latest one.
async fn witness(port: u16) -> (u16, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let own = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let shown = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let shown = shown.clone();
            tokio::spawn(async move {
                let mut hello = vec![0; 16384];
                let count = client.read(&mut hello).await.unwrap_or(0);
                hello.truncate(count);
                shown.lock().unwrap().clone_from(&hello);
                let address = (Ipv4Addr::LOCALHOST, port);
                let mut server = tokio::net::TcpStream::connect(address).await.unwrap();
                server.write_all(&hello).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    (own, seen)
}

/// Behind a CDN three names differ: the one in the ClientHello, the one the request asks for,
/// and the one in the certificate. The requests are the plainest XHTTP can make.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires openssl and XRAY_BIN"]
async fn transport_sni_host_and_certificate_have_their_own_names() {
    let Some(program) = std::env::var_os("XRAY_BIN").filter(|path| !path.is_empty()) else {
        return;
    };
    let path = std::env::temp_dir().join(format!("zray-names-{}", std::process::id()));
    std::fs::create_dir_all(&path).unwrap();
    let folder = Folder(path);
    let dir = &folder.0;
    let new = "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30";
    openssl(
        dir,
        &format!("{new} -subj /CN=root.test -keyout root.key -out root.pem"),
    );
    openssl(
        dir,
        &format!(
            "{new} -CA root.pem -CAkey root.key -subj /CN=cert.test -keyout key.pem -out cert.pem \
             -addext subjectAltName=DNS:cert.test -addext basicConstraints=critical,CA:FALSE"
        ),
    );
    let root = openssl(dir, "x509 -in root.pem -outform DER");
    let (roots, _) = WebPkiVerifier::from_der_certificates(&[root]);
    assert_eq!(roots.anchor_count(), 1);
    let mut platform = Platform::new(Arc::new(SystemDialer));
    platform.certificates = Arc::new(roots);

    let extra = json!({ "xPaddingObfsMode": true, "xPaddingMethod": "tokenish",
        "xPaddingPlacement": "header", "sessionIDPlacement": "header",
        "seqPlacement": "header" });
    let port = free_port();
    let config = json!({
        "log": { "loglevel": "info" },
        "inbounds": [{
            "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": { "decryption": "none", "clients": [{ "id": USER }] },
            "streamSettings": {
                "network": "xhttp",
                "xhttpSettings": { "host": "site.test", "path": "/files", "mode": "packet-up",
                    "extra": extra },
                "security": "tls",
                "tlsSettings": { "certificates": [{
                    "certificateFile": dir.join("cert.pem"), "keyFile": dir.join("key.pem"),
                }] },
            },
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": { "finalRules": [{ "action": "allow" }] },
        }],
    });
    std::fs::write(dir.join("xray.json"), config.to_string()).unwrap();
    let mut command = Command::new(program);
    let _server = start("xray", command.args(["run", "-c", "xray.json"]), dir);
    let log = || std::fs::read_to_string(dir.join("xray.log")).unwrap_or_default();
    assert!(listens(port).await, "{}", log());
    let (port, seen) = witness(port).await;
    let echo = tcp_echo().await;

    let extra = escape(&extra.to_string());
    let attempt = async |names: &str| {
        let transport = format!("type=xhttp&path=/files&mode=packet-up&extra={extra}");
        let link = link(port, &format!("security=tls&{names}"), &transport);
        let link = Link::parse(&link).unwrap();
        let outbound = outbound(&link.settings, &platform).unwrap();
        let limit = Duration::from_secs(15);
        let tried = tokio::time::timeout(limit, there_and_back(&*outbound, echo, 200_000)).await;
        tried.expect("an answer in time")
    };

    let good = attempt("sni=edge.test&host=site.test&vcn=cert.test").await;
    assert!(good.is_ok(), "{good:?}\n{}", log());
    let hello = String::from_utf8_lossy(&seen.lock().unwrap()).into_owned();
    assert!(hello.contains("edge.test"));
    assert!(!hello.contains("site.test") && !hello.contains("cert.test"));

    for names in [
        "sni=edge.test&host=site.test",
        "sni=edge.test&host=site.test&vcn=other.test",
    ] {
        let error = attempt(names).await.unwrap_err();
        assert_eq!(error.reason, Reason::Certificate, "{names}: {error}");
    }
    let error = attempt("sni=edge.test&host=other.test&vcn=cert.test").await;
    let error = error.unwrap_err();
    assert_eq!(error.stage, Stage::Transport, "{error}");
}
