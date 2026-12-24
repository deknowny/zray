//! `zray run -links` and Xray given the same link: what each refuses to start with, and what
//! datagrams look like to a SOCKS5 client in front of them.
//!
//! Needs `XRAY_BIN`; no internet. Run with `cargo test --test local -- --ignored`.

mod ports;

use std::ffi::OsString;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use zray::client::{Platform, outbound};
use zray::link::Link;
use zray_outbound::SystemDialer;

use ports::free_port;

const USER: &str = "5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a";
/// The public half of a test key, 32 bytes of 0x43.
const PUBLIC_KEY: &str = "EyxEK-AQ-9V-cmAzKKp25x_MwVA6riGTJ9FNnJmT9HI";

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("zray-local-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts a program and waits until it accepts connections on `port`.
async fn start(command: &mut Command, port: u16) -> Process {
    let quiet = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let process = Process(quiet.spawn().unwrap());
    for _ in 0..200 {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok()
        {
            return process;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("nothing listens on {port}: {command:?}");
}

/// `None` (the test is skipped) without `XRAY_BIN`.
fn xray() -> Option<OsString> {
    std::env::var_os("XRAY_BIN")
}

fn vless(port: u16, stream: &Value) -> Value {
    json!({
        "protocol": "vless",
        "settings": { "vnext": [{
            "address": "127.0.0.1", "port": port,
            "users": [{ "id": USER, "encryption": "none" }],
        }]},
        "streamSettings": stream,
    })
}

/// Whether Xray would start with this REALITY client.
fn xray_takes(xray: &OsString, folder: &Folder, fingerprint: &str, spider_x: &str) -> bool {
    let stream = json!({
        "network": "raw", "security": "reality",
        "realitySettings": {
            "serverName": "front.test", "publicKey": PUBLIC_KEY, "shortId": "c0de",
            "fingerprint": fingerprint, "spiderX": spider_x,
        },
    });
    let config = json!({ "outbounds": [vless(443, &stream)] });
    let path = folder.write("check.json", &config.to_string());
    let output = Command::new(xray)
        .args(["run", "-test", "-c"])
        .arg(path)
        .output()
        .unwrap();
    output.status.success()
}

/// Whether the same client starts here. `spx` is written as in a link, percent-encoded.
fn zray_takes(fingerprint: &str, spx: &str) -> bool {
    let link = format!(
        "vless://{USER}@127.0.0.1:443?encryption=none&type=tcp&security=reality&sni=front.test\
         &pbk={PUBLIC_KEY}&sid=c0de&fp={fingerprint}&spx={spx}#x"
    );
    Link::parse(&link)
        .is_ok_and(|link| outbound(&link.settings, &Platform::new(Arc::new(SystemDialer))).is_ok())
}

/// Names of exact versions (`hellochrome_120`) are left out: only Xray has them.
#[test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
fn fingerprints_are_taken_and_refused_as_by_xray() {
    let Some(xray) = xray() else { return };
    let folder = Folder::new("fp");
    let known = [
        "",
        "chrome",
        "Chrome",
        "firefox",
        "safari",
        "ios",
        "android",
        "edge",
        "360",
        "qq",
        "random",
        "randomized",
    ];
    let unknown = ["netscape", "unsafe", "hellogolang"];
    let cases = known.map(|name| (name, true));
    for (name, is_known) in cases.into_iter().chain(unknown.map(|name| (name, false))) {
        assert_eq!(
            xray_takes(&xray, &folder, name, "/"),
            is_known,
            "xray: {name:?}"
        );
        assert_eq!(zray_takes(name, "%2F"), is_known, "zray: {name:?}");
    }
}

#[test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
fn a_spider_path_starts_with_a_slash_as_in_xray() {
    let Some(xray) = xray() else { return };
    let folder = Folder::new("spx");
    for (path, in_link, is_right) in [
        ("", "", true),
        ("/", "%2F", true),
        ("/a?p=1", "%2Fa%3Fp%3D1", true),
        ("a", "a", false),
        ("a/b", "a%2Fb", false),
        ("?a", "%3Fa", false),
        ("http://x/", "http%3A%2F%2Fx%2F", false),
    ] {
        assert_eq!(
            xray_takes(&xray, &folder, "chrome", path),
            is_right,
            "xray: {path:?}"
        );
        assert_eq!(zray_takes("chrome", in_link), is_right, "zray: {path:?}");
    }
}

/// Sends back what it gets, with its own first byte: answers of two of them differ.
async fn marked_echo(mark: u8) -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0; 65_536];
        while let Ok((count, from)) = socket.recv_from(&mut buffer).await {
            buffer[0] = mark;
            let _ = socket.send_to(&buffer[..count], from).await;
        }
    });
    address
}

/// RFC 1928, section 7: nothing reserved, no fragments, an IPv4 address.
fn header(peer: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(peer) = peer else {
        panic!("{peer} is not IPv4")
    };
    let mut header = vec![0, 0, 0, 1];
    header.extend(peer.ip().octets());
    header.extend(peer.port().to_be_bytes());
    header
}

/// One SOCKS5 association that talks to two peers in turn.
async fn associate(name: &str, port: u16, peers: [(u8, SocketAddr); 2]) {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0], "{name}");
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut answer = [0; 10];
    control.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer[..4], [5, 0, 0, 1], "{name}");
    let relay = SocketAddr::from((
        [answer[4], answer[5], answer[6], answer[7]],
        u16::from_be_bytes([answer[8], answer[9]]),
    ));

    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut buffer = vec![0; 65_536];
    for size in [1, 1200, 7000] {
        for (mark, peer) in peers {
            let mut expected = header(peer);
            let mut datagram = expected.clone();
            datagram.resize(datagram.len() + size, b'u');
            socket.send_to(&datagram, relay).await.unwrap();
            expected.push(mark);
            expected.resize(datagram.len(), b'u');
            let answer =
                tokio::time::timeout(Duration::from_secs(10), socket.recv_from(&mut buffer));
            let (count, _) = answer
                .await
                .unwrap_or_else(|_| panic!("{name}: no answer to {size} bytes from {peer}"))
                .unwrap();
            assert!(buffer[..count] == expected, "{name}: {size} bytes, {peer}");
        }
    }
}

fn xray_client(folder: &Folder, listen: u16, server: u16) -> PathBuf {
    let config = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "listen": "127.0.0.1", "port": listen, "protocol": "socks",
            "settings": { "udp": true, "ip": "127.0.0.1" },
        }],
        "outbounds": [vless(server, &json!({ "network": "raw" }))],
    });
    folder.write("client.json", &config.to_string())
}

fn xray_server(folder: &Folder, listen: u16) -> PathBuf {
    let config = json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "listen": "127.0.0.1", "port": listen, "protocol": "vless",
            "settings": { "decryption": "none", "clients": [{ "id": USER }] },
        }],
        // Without the rule Xray silently holds connections to local addresses.
        "outbounds": [{
            "protocol": "freedom",
            "settings": { "finalRules": [{ "action": "allow" }] },
        }],
    });
    folder.write("server.json", &config.to_string())
}

fn run(program: impl AsRef<std::ffi::OsStr>, config: &Path) -> Command {
    let mut command = Command::new(program);
    command.args(["run", "-c"]).arg(config);
    command
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn socks_datagrams_pass_as_through_xray() {
    let Some(xray) = xray() else { return };
    let folder = Folder::new("udp");
    let [server, reference, own] = std::array::from_fn(|_| free_port());
    let _server = start(&mut run(&xray, &xray_server(&folder, server)), server).await;
    let _reference = start(
        &mut run(&xray, &xray_client(&folder, reference, server)),
        reference,
    )
    .await;
    // Nobody listens at the first one: the second takes its place.
    let link =
        |port| format!("vless://{USER}@127.0.0.1:{port}?encryption=none&type=tcp&security=none#x");
    let links = [link(free_port()), link(server)].join("\n");
    let _own = start(
        Command::new(env!("CARGO_BIN_EXE_zray"))
            .args(["run", "-links"])
            .arg(folder.write("links.txt", &links))
            .args(["-listen", &format!("127.0.0.1:{own}")]),
        own,
    )
    .await;

    let peers = [
        (b'1', marked_echo(b'1').await),
        (b'2', marked_echo(b'2').await),
    ];
    // Xray first: if it fails, the test itself is wrong.
    associate("xray", reference, peers).await;
    associate("zray", own, peers).await;
}
