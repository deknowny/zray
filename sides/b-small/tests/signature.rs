//! REALITY's second signature, ML-DSA-65 (`pqv`), as Xray makes it.
//!
//! Needs `XRAY_BIN` and `openssl` (a certificate for the site that REALITY borrows); no internet. Run with
//! `cargo test --test signature -- --ignored`.

mod ports;

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zray::client::{Platform, outbound};
use zray::link::Link;
use zray::reality::PrivateKey;
use zray_outbound::{DialError, Opening, Reason, Stage, SystemDialer};

use ports::free_port;

const USER: &str = "5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a";

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(command: &mut Command) -> Process {
    Process(command.stdin(Stdio::null()).spawn().unwrap())
}

struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn wait_for(port: u16) {
    for _ in 0..100 {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("nothing listens on {port}");
}

/// A certificate for the borrowed site, a long one: the server hides in its place one with a
/// signature of 3309 bytes.
fn certificate(folder: &Path) {
    let names: Vec<_> = (0..120)
        .map(|n| format!("DNS:name-number-{n}.front.test"))
        .collect();
    let status = Command::new("openssl")
        .current_dir(folder)
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
        .args(["ec_paramgen_curve:prime256v1", "-nodes", "-days", "30"])
        .args(["-subj", "/CN=front.test", "-addext"])
        .arg(format!("subjectAltName=DNS:front.test,{}", names.join(",")))
        .args(["-keyout", "key.pem", "-out", "cert.pem"])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
}

/// The seed for the server and the key for the link, from Xray's own command.
fn keys(xray: &Path) -> (String, String) {
    let output = Command::new(xray).arg("mldsa65").output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let mut values = text
        .lines()
        .filter_map(|line| Some(line.split_once(':')?.1.trim().to_owned()));
    let pair = (values.next().unwrap(), values.next().unwrap());
    assert_eq!(URL_SAFE_NO_PAD.decode(&pair.0).unwrap().len(), 32);
    assert_eq!(URL_SAFE_NO_PAD.decode(&pair.1).unwrap().len(), 1952);
    pair
}

async fn echo() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    port
}

async fn talk(link: &str, port: u16) -> Result<(), DialError> {
    let link = Link::parse(link).unwrap();
    let outbound = outbound(&link.settings, &Platform::new(Arc::new(SystemDialer)))?;
    let opening = Opening::silent(Instant::now() + Duration::from_secs(15), 1);
    let target = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into();
    let mut stream = outbound.connect_tcp(&target, &opening).await?;
    let io = |error| DialError::from_io(Stage::Proxy, &error);
    stream.write_all(b"hello").await.map_err(io)?;
    let mut answer = [0; 5];
    stream.read_exact(&mut answer).await.map_err(io)?;
    assert_eq!(&answer, b"hello");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires XRAY_BIN=/path/to/xray and openssl"]
async fn the_servers_second_signature_is_checked() {
    let Some(xray) = std::env::var_os("XRAY_BIN").map(PathBuf::from) else {
        return;
    };
    let folder = Folder(std::env::temp_dir().join(format!("zray-pqv-{}", std::process::id())));
    std::fs::create_dir_all(&folder.0).unwrap();
    let [site_port, signing, silent] = std::array::from_fn(|_| free_port());
    certificate(&folder.0);

    let (seed, verify) = keys(&xray);
    let (_, stranger) = keys(&xray);
    let private = PrivateKey::from_bytes([0x42; 32]);
    let inbound = |port: u16, seed: &str| {
        serde_json::json!({
            "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": { "decryption": "none", "clients": [{ "id": USER }] },
            "streamSettings": {
                "network": "raw", "security": "reality",
                "realitySettings": {
                    "target": format!("127.0.0.1:{site_port}"),
                    "serverNames": ["front.test"],
                    "privateKey": private.to_base64_url(),
                    "shortIds": ["c0de"],
                    "mldsa65Seed": seed,
                },
            },
        })
    };
    let site = serde_json::json!({
        "listen": "127.0.0.1", "port": site_port, "protocol": "vless",
        "settings": { "decryption": "none", "clients": [{ "id": USER }] },
        "streamSettings": {
            "network": "raw", "security": "tls",
            "tlsSettings": { "certificates": [{
                "certificateFile": folder.0.join("cert.pem"),
                "keyFile": folder.0.join("key.pem"),
            }]},
        },
    });
    let config = serde_json::json!({
        "log": { "loglevel": "warning" },
        "inbounds": [site, inbound(signing, &seed), inbound(silent, "")],
        // Without the rule Xray silently holds connections to local addresses.
        "outbounds": [{
            "protocol": "freedom",
            "settings": { "finalRules": [{ "action": "allow" }] },
        }],
    });
    let path = folder.0.join("xray.json");
    std::fs::write(&path, config.to_string()).unwrap();
    let _xray = spawn(Command::new(&xray).args(["run", "-c"]).arg(&path));
    wait_for(site_port).await;
    wait_for(signing).await;
    wait_for(silent).await;

    let key = private.public_key().to_base64_url();
    let link = |port: u16, rest: &str| {
        format!(
            "vless://{USER}@127.0.0.1:{port}?encryption=none&type=tcp&security=reality\
             &sni=front.test&pbk={key}&sid=c0de&fp=chrome{rest}#x"
        )
    };
    let port = echo().await;
    // Several times: every handshake has its own key and its own signature.
    for attempt in 0..4 {
        if let Err(error) = talk(&link(signing, &format!("&pqv={verify}")), port).await {
            panic!("attempt {attempt}: {error}");
        }
    }
    // Who does not ask for the signature is not bothered by it.
    talk(&link(signing, ""), port).await.unwrap();
    talk(&link(silent, ""), port).await.unwrap();
    for (case, server, key) in [
        ("another key", signing, &stranger),
        ("a server that does not sign", silent, &verify),
    ] {
        let error = talk(&link(server, &format!("&pqv={key}")), port)
            .await
            .unwrap_err();
        assert_eq!(error.reason, Reason::RealityRejected, "{case}: {error}");
        assert!(error.to_string().contains("pqv"), "{case}: {error}");
    }
}
