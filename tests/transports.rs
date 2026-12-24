//! Every transport against independent servers as black boxes: Xray, sing-box and shoes, each
//! where it has the transport. Share links in, real traffic through.
//!
//! Needs `openssl` and any of `XRAY_BIN`, `SING_BOX_BIN`, `SHOES_BIN`; no internet. Run with
//! `cargo test --test transports -- --ignored`.

mod ends;
mod ports;
mod receiver;

use std::cell::RefCell;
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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    async fn open_sites(&self, dir: &Path, processes: &mut Vec<Process>) {
        for port in self.sites.take() {
            let site = format!("127.0.0.1:{port}");
            processes.push(start(
                &format!("site{port}"),
                Command::new("openssl")
                    .args(["s_server", "-www", "-tls1_3", "-alpn", "h2,http/1.1"])
                    .args(["-cert", "cert.pem", "-key", "key.pem", "-accept", &site]),
                dir,
            ));
            assert!(listens(port).await);
        }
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
    for (guard, name) in [(Guard::Tls, "tls"), (Guard::Reality, "reality")] {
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
        let name = format!("grpc {name}").leak();
        let link = "type=grpc&serviceName=a%20b";
        kinds.push((&*name, guard, grpc("a b"), link, true));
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
            Guard::Tls => {
                stream["security"] = "tls".into();
                stream["tlsSettings"] = json!({ "certificates": [{
                    "certificateFile": dir.join("cert.pem"), "keyFile": dir.join("key.pem"),
                }] });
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
        let mut processes = Vec::new();
        let mut started = Vec::new();
        let [xray_bin, sing_box_bin, shoes_bin] = programs;
        if let Some(program) = xray_bin {
            let (config, rows) = xray(dir, &keys);
            keys.open_sites(dir, &mut processes).await;
            std::fs::write(dir.join("xray.json"), config.to_string()).unwrap();
            let mut command = Command::new(program);
            processes.push(start("xray", command.args(["run", "-c", "xray.json"]), dir));
            started.extend(rows);
        }
        if let Some(program) = sing_box_bin {
            let (config, rows) = sing_box(&keys);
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
            let (config, rows) = shoes(&keys);
            keys.open_sites(dir, &mut processes).await;
            std::fs::write(dir.join("shoes.yaml"), config).unwrap();
            let mut command = Command::new(program);
            let args = ["--threads", "2", "--no-reload", "shoes.yaml"];
            processes.push(start("shoes", command.args(args), dir));
            started.extend(rows);
        }
        let mut stand = Self {
            _processes: processes,
            folder,
            rows: Vec::new(),
            tcp_echo: tcp_echo().await,
            udp_echo: udp_echo().await,
        };
        for (port, row) in started {
            assert!(listens(port).await, "{}: {}", row.name, stand.logs());
            stand.rows.push(row);
        }
        Some(stand)
    }

    fn logs(&self) -> String {
        let mut out = String::new();
        for name in ["xray", "sing-box", "shoes"] {
            let log = std::fs::read(self.folder.0.join(format!("{name}.log"))).unwrap_or_default();
            let tail = &log[log.len().saturating_sub(6000)..];
            writeln!(out, "---- {name}\n{}", String::from_utf8_lossy(tail)).unwrap();
        }
        out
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
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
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
                loop {
                    let count = near_reader.read(&mut buffer).await?;
                    if count == 0 {
                        return far_writer.shutdown().await;
                    }
                    far_writer.write_all(&buffer[..count]).await?;
                    tokio::time::sleep(Duration::from_millis(100)).await;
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
    let target = listener.local_addr().unwrap();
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
    if !is_there {
        while !taking.is_finished() {
            tokio::task::yield_now().await;
        }
    }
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

/// A target may end its side at once without a word and read on. The upload goes on, also after a
/// long pause; a target that is not there is seen at once.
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
            let port = narrow(port.trim_end_matches('/').parse().unwrap(), 1_000_000).await;
            let slow = client(&format!("{before}@127.0.0.1:{port}?{after}"));
            let carries = carries(&row.name);
            receiver::check(&row.name, &*client(&row.link), &*slow, opening, carries).await
        });
    }
    let mut wrong = String::new();
    while let Some(row) = all.join_next().await {
        if let Err(error) = row.unwrap() {
            writeln!(wrong, "{error}").unwrap();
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
        if !is_shared {
            continue;
        }
        let (before, after) = row.link.split_once("@127.0.0.1:").unwrap();
        let (port, after) = after.split_once('?').unwrap();
        let (port, count) = counted(port.trim_end_matches('/').parse().unwrap()).await;
        let outbound = client(&format!("{before}@127.0.0.1:{port}?{after}"));
        let work = async {
            let mut neighbour = outbound.connect_tcp(&echo.into(), &opening()).await?;
            let mut data = [7; 1000];
            neighbour.write_all(&data).await.map_err(failed)?;
            neighbour.read_exact(&mut data).await.map_err(failed)?;
            let first = *count.lock().unwrap();

            let gone = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let missing = gone.local_addr().unwrap();
            drop(gone);
            let mut lost = outbound.connect_tcp(&missing.into(), &opening()).await?;
            lost.write_all(&data).await.map_err(failed)?;
            lost.shutdown().await.map_err(failed)?;
            let end = lost.read(&mut data).await;
            drop(lost);

            neighbour.write_all(&data).await.map_err(failed)?;
            neighbour.read_exact(&mut data).await.map_err(failed)?;
            there_and_back(&*outbound, echo, 100_000).await?;
            let last = *count.lock().unwrap();
            Ok::<_, DialError>((end.is_err(), first, last))
        };
        let result = tokio::time::timeout(Duration::from_secs(20), work).await;
        println!(
            "{}: told, connections before and after: {result:?}",
            row.name
        );
        if !matches!(result, Ok(Ok((true, first, last))) if first == last) {
            writeln!(wrong, "{}: {result:?}", row.name).unwrap();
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
