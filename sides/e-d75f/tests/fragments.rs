//! Hellos cut the way a link asks (`fm`), next to Xray as a black box and in front of OpenSSL.
//!
//! Needs `openssl`, the comparison also `XRAY_BIN`; no internet. Run with
//! `cargo test --test fragments -- --ignored`.

mod ports;

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use zray::client::{Alpn, Connector, Platform, ServerSettings};
use zray::link::Link;
use zray_outbound::{Opening, SystemDialer};

use ports::free_port;

const USER: &str = "5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a";
/// Pieces that come closer together than this were one write. All pauses here are longer.
const TOGETHER: Duration = Duration::from_millis(25);

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("zray-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What it says goes to [`LOG`] in `dir`.
fn start(program: impl AsRef<std::ffi::OsStr>, args: &[&str], dir: &Path) -> Process {
    let log = std::fs::File::create(dir.join(LOG)).unwrap();
    let child = Command::new(program)
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn();
    Process(child.unwrap())
}

const LOG: &str = "output.log";

fn mask(packets: &str, lengths: &[&str], delays: &[&str], most: &str) -> Value {
    json!({ "type": "fragment", "settings": {
        "packets": packets, "lengths": lengths, "delays": delays, "maxSplit": most,
    } })
}

fn link(port: u16, masks: &[Value], rest: &str) -> String {
    let masks = json!({ "tcp": masks }).to_string().replace('"', "%22");
    format!(
        "vless://{USER}@127.0.0.1:{port}?security=tls&sni=front.test&fp=chrome&fm={masks}{rest}"
    )
}

/// A connector with everything the link says.
fn connector(link: &str) -> Connector {
    let ServerSettings::Stream(server) = Link::parse(link).unwrap().settings else {
        panic!("a stream server");
    };
    let platform = Platform::new(Arc::new(SystemDialer));
    Connector::new(server.server, &server.security, &platform)
        .unwrap()
        .with_fragments(server.fragments)
}

fn opening() -> Opening {
    Opening::silent(Instant::now() + Duration::from_secs(10), 1)
}

/// Sizes of the writes and of the TLS records of the first connection, without the last of each:
/// hellos differ in length.
async fn shape(listener: TcpListener) -> (Vec<usize>, Vec<usize>) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let (mut writes, mut bytes, mut last) = (Vec::new(), Vec::new(), None::<Instant>);
    let mut buffer = vec![0; 64 * 1024];
    while let Ok(Ok(count @ 1..)) =
        timeout(Duration::from_millis(600), stream.read(&mut buffer)).await
    {
        let now = Instant::now();
        match writes.last_mut() {
            Some(write) if last.is_some_and(|last| now - last < TOGETHER) => *write += count,
            _ => writes.push(count),
        }
        last = Some(now);
        bytes.extend_from_slice(&buffer[..count]);
    }
    let (mut records, mut rest) = (Vec::new(), &bytes[..]);
    while let [22, _, _, high, low, after @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*high, *low]));
        records.push(len);
        rest = &after[len..];
    }
    assert!(rest.is_empty(), "something else than records");
    writes.pop();
    records.pop();
    (writes, records)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn pieces_are_those_of_the_reference() {
    let Some(xray) = std::env::var_os("XRAY_BIN") else {
        return;
    };
    let cases = [
        vec![
            mask("tlshello", &["300"], &["0", "50"], "0"),
            mask("1-1", &["100"], &["50"], "0"),
        ],
        vec![
            mask("tlshello", &["300"], &["0", "0"], "0"),
            mask("1-1", &["100"], &["50"], "0"),
        ],
        vec![
            mask("tlshello", &["300"], &["0"], "0"),
            mask("1-1", &["100"], &["50"], "0"),
        ],
        vec![
            mask("tlshello", &["0", "60", "11"], &["0"], "0"),
            mask("1-1", &["90", "3"], &["50"], "6"),
        ],
        vec![
            mask("1-1", &["90", "3"], &["50"], "6"),
            mask("tlshello", &["60"], &["0"], "0"),
        ],
        vec![mask("tlshello", &["400"], &["50"], "0")],
        vec![mask("tlshello", &["400"], &["0", "50"], "4")],
        vec![
            mask("tlshello", &["400"], &["50"], "0"),
            mask("1-2", &["150", "0", "150"], &["50"], "0"),
        ],
        vec![mask("1", &["400-401"], &["50"], "2-3")],
        vec![
            mask("1-1", &["300", "0", "5000"], &["0"], "0"),
            mask("2-2", &["100"], &["50"], "0"),
        ],
        vec![
            mask("tlshello", &["700"], &["0"], "0"),
            mask("tlshello", &["100"], &["0"], "0"),
            mask("1-1", &["800"], &["50"], "0"),
        ],
    ];
    let folder = Folder::new("fragments");
    let (mut inbounds, mut outbounds, mut rules, mut rows) = (vec![], vec![], vec![], vec![]);
    for (number, masks) in cases.into_iter().enumerate() {
        let theirs = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (entry, name) = (free_port(), format!("case{number}"));
        inbounds.push(json!({ "tag": name, "listen": "127.0.0.1", "port": entry,
            "protocol": "dokodemo-door",
            "settings": { "address": "192.0.2.1", "port": 80, "network": "tcp" } }));
        outbounds.push(
            json!({ "tag": name, "protocol": "vless", "settings": { "vnext": [{
                "address": "127.0.0.1", "port": theirs.local_addr().unwrap().port(),
                "users": [{ "id": USER, "encryption": "none" }] }] },
            "streamSettings": { "network": "raw", "security": "tls",
                "tlsSettings": { "serverName": "front.test", "fingerprint": "chrome" },
                "finalmask": { "tcp": masks } } }),
        );
        rules.push(json!({ "inboundTag": [name], "outboundTag": name }));
        rows.push((entry, theirs, masks));
    }
    let config = json!({ "log": { "loglevel": "warning" }, "inbounds": inbounds,
        "outbounds": outbounds, "routing": { "rules": rules } });
    std::fs::write(folder.0.join("xray.json"), config.to_string()).unwrap();
    let _xray = start(xray, &["run", "-c", "xray.json"], &folder.0);
    for (entry, theirs, masks) in rows {
        // The recorders read from the start: what waits in a socket runs together.
        let recorder = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let connector = connector(&link(recorder.local_addr().unwrap().port(), &masks, ""));
        let opening = opening();
        // Nobody answers; the recorder hangs up after a while.
        let connecting = connector.connect(Alpn::Default, &opening);
        let (ours, _) = tokio::join!(shape(recorder), connecting);
        let (theirs, _app) = tokio::join!(shape(theirs), ask(entry, &folder.0));
        let masks = Value::from(masks);
        assert_same(&ours.0, &theirs.0, 1, &masks);
        assert_same(&ours.1, &theirs.1, 10, &masks);
        println!("{masks}: writes {:?}, {} records", ours.0, ours.1.len());
    }
}

/// Makes the reference client open a connection.
async fn ask(entry: u16, dir: &Path) -> TcpStream {
    for _ in 0..100 {
        if let Ok(mut app) = TcpStream::connect((Ipv4Addr::LOCALHOST, entry)).await {
            app.write_all(b"x").await.unwrap();
            return app;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let said = std::fs::read(dir.join(LOG)).unwrap();
    let said = String::from_utf8_lossy(&said);
    panic!("the reference client does not listen on {entry}: {said}");
}

/// The same sizes as far as both go. A longer hello has some more at the end.
fn assert_same(ours: &[usize], theirs: &[usize], more: usize, masks: &Value) {
    let common = ours.len().min(theirs.len());
    assert_eq!(ours[..common], theirs[..common], "{masks}");
    assert!(
        ours.len().abs_diff(theirs.len()) <= more,
        "{} and {}: {masks}",
        ours.len(),
        theirs.len()
    );
}

/// An empty record first: Go refuses that, OpenSSL and what is built on it does not.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires openssl"]
async fn openssl_answers_a_hello_in_pieces() {
    let folder = Folder::new("fragments-openssl");
    let made = Command::new("openssl")
        .current_dir(&folder.0)
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
        ])
        .args(["-nodes", "-days", "30", "-subj", "/CN=front.test"])
        .args(["-addext", "subjectAltName=DNS:front.test"])
        .args(["-keyout", "key.pem", "-out", "cert.pem"])
        .output();
    assert!(made.unwrap().status.success());
    let der = Command::new("openssl")
        .current_dir(&folder.0)
        .args(["x509", "-in", "cert.pem", "-outform", "DER"])
        .output();
    let pin = format!(
        "&pcs={}",
        hex::encode(rock::sha2::sha256(&der.unwrap().stdout))
    );
    let masks = [
        mask("tlshello", &["0", "60", "1"], &["0"], "0"),
        mask("1-1", &["90", "2"], &["1"], "9"),
    ];
    // The second asks for another key share first, and that hello goes out whole.
    for groups in ["X25519", "P-384"] {
        let port = free_port();
        let address = format!("127.0.0.1:{port}");
        let server = [
            "s_server", "-www", "-tls1_3", "-cert", "cert.pem", "-key", "key.pem",
        ];
        let args = [&server[..], &["-groups", groups, "-accept", &address]].concat();
        let _server = start("openssl", &args, &folder.0);
        for _ in 0..100 {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let connector = connector(&link(port, &masks, &pin));
        let connection = connector.connect(Alpn::Default, &opening()).await;
        let mut stream = connection
            .unwrap_or_else(|error| panic!("{groups}: {error}"))
            .stream;
        stream.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        stream.flush().await.unwrap();
        let mut answer = [0; 15];
        let reading = stream.read_exact(&mut answer);
        timeout(Duration::from_secs(5), reading)
            .await
            .expect("an answer")
            .unwrap();
        assert_eq!(&answer, b"HTTP/1.0 200 ok", "{groups}");
    }
}
