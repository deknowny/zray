// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zray::ZrayError;
use zray::config::{Config, InboundProtocol, OutboundProtocol, XrayConfig};
use zray::net::{Destination, Host};
use zray::proxy::{AcceptContext, socks};
use zray::proxy::vless::{
    Inbound, InboundSettings, Outbound, OutboundSettings, OutboundStream, User, read_udp_packet,
    write_udp_packet,
};
use zray::runtime::RuntimeState;
use zray::session::{Flow, UserId};
use zray::transport::{ClientTransport, ServerTransport};
use zray::transport::reality::{
    Client as RealityClient, ClientSettings as RealityClientSettings, 
    PrivateKey, Server as RealityServer, ServerSettings, ShortId,
};

const PRIVATE_KEY: &str = "SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg";
const PUBLIC_KEY: &str = "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ";
const USER_ID: &str = "00112233-4455-6677-8899-aabbccddeeff";
static LIVE_COMPAT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
fn xray_accepts_vless_reality_outbound_config_normalized_by_zray() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let json = vless_reality_outbound_config("chrome", "/?p=1-2&c=1&t=1&i=0&r=0");

    assert_xray_config_ok(&xray, &json);
    let normalized = Config::normalize(XrayConfig::from_json(&json).unwrap()).unwrap();

    let OutboundProtocol::Vless {
        settings,
        reality,
        ..
    } = &normalized.outbounds[0].protocol
    else {
        panic!("expected vless outbound");
    };
    assert_eq!(
        settings
            .flow
            .as_ref()
            .map(zray::session::Flow::as_xray_str),
        Some("xtls-rprx-vision")
    );
    let reality = reality.as_ref().unwrap();
    assert_eq!(reality.fingerprint.as_deref(), Some("chrome"));
}

#[test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
fn xray_accepts_vless_reality_inbound_config_normalized_by_zray() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let json = vless_reality_inbound_config();

    assert_xray_config_ok(&xray, &json);
    let normalized = Config::normalize(XrayConfig::from_json(&json).unwrap()).unwrap();

    let InboundProtocol::Vless { settings, reality } = &normalized.inbounds[0].protocol else {
        panic!("expected vless inbound");
    };
    assert_eq!(settings.users.len(), 1);
    let reality = reality.as_ref().unwrap();
    assert_eq!(reality.server_names, vec!["www.google.com".to_owned()]);
    assert_eq!(reality.short_ids[0].to_hex(), "5eed0f1a2b3c4d6e");
    assert_eq!(reality.xver, 2);
    assert!(matches!(
        normalized.outbounds[0].protocol,
        OutboundProtocol::Freedom(_)
    ));
}

#[test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
fn xray_and_zray_reject_invalid_reality_fingerprint() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let json = vless_reality_outbound_config("unsafe", "/");

    assert!(matches!(
        Config::normalize(XrayConfig::from_json(&json).unwrap()),
        Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "fingerprint is unknown"
        })
    ));
    assert_xray_config_err(&xray, &json);
}

#[test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
fn xray_and_zray_reject_invalid_reality_spider_x() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let json = vless_reality_outbound_config("chrome", "relative");

    assert!(matches!(
        Config::normalize(XrayConfig::from_json(&json).unwrap()),
        Err(ZrayError::Protocol {
            protocol: "config",
            reason: "reality spider x is invalid"
        })
    ));
    assert_xray_config_err(&xray, &json);
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn zray_vless_tcp_outbound_proxies_through_xray_vless_server() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let _guard = live_compat_guard().await;
    let echo_addr = start_tcp_echo().await;
    let mut xray = start_xray_on_reserved_port(&xray, vless_freedom_server_config).await;
    let xray_port = xray.port();

    let destination = Destination::tcp(Host::Ip(echo_addr.ip()), echo_addr.port());
    let outbound = zray_vless_outbound();
    let mut stream = connect_localhost_with_retry(xray_port).await;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    outbound
        .write_request(&mut stream, destination.clone())
        .await
        .unwrap();
    stream.write_all(b"tcp compatibility").await.unwrap();
    let _response = tokio::time::timeout(Duration::from_secs(5), outbound.read_response(&mut stream))
        .await
        .expect("timed out waiting for vless tcp response header")
        .unwrap();
    let mut received = [0; 17];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .expect("timed out waiting for tcp echo")
        .unwrap();

    xray.stop();
    assert_eq!(&received, b"tcp compatibility");
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn zray_vless_udp_outbound_proxies_through_xray_vless_server() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let _guard = live_compat_guard().await;
    let echo_addr = start_udp_echo().await;
    let mut xray = start_xray_on_reserved_port(&xray, vless_freedom_server_config).await;
    let xray_port = xray.port();

    let destination = Destination::udp(Host::Ip(echo_addr.ip()), echo_addr.port());
    let outbound = zray_vless_outbound();
    let mut stream = connect_localhost_with_retry(xray_port).await;

    outbound
        .write_request(&mut stream, destination.clone())
        .await
        .unwrap();
    write_udp_packet(&mut stream, b"udp compatibility")
        .await
        .unwrap();
    let _response = tokio::time::timeout(Duration::from_secs(5), outbound.read_response(&mut stream))
        .await
        .expect("timed out waiting for vless udp response header")
        .unwrap();
    let received = tokio::time::timeout(Duration::from_secs(5), read_udp_packet(&mut stream))
        .await
        .expect("timed out waiting for udp echo")
        .unwrap();

    xray.stop();
    assert_eq!(received.as_ref(), b"udp compatibility");
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn xray_socks_udp_inbound_proxies_to_udp_echo_baseline() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let _guard = live_compat_guard().await;
    let echo_addr = start_udp_echo().await;
    let mut xray = start_xray_on_reserved_port(&xray, socks_freedom_server_config).await;

    let received = socks_udp_roundtrip(xray.port(), echo_addr, b"xray socks udp").await;

    xray.stop();
    assert_eq!(received.as_ref(), b"xray socks udp");
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn zray_socks_udp_inbound_matches_xray_baseline() {
    let Some(_xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let _guard = live_compat_guard().await;
    let echo_addr = start_udp_echo().await;
    let (port, shutdown, runtime_task) =
        start_zray_runtime_on_reserved_port(socks_freedom_server_config, "socks-udp").await;

    let received = socks_udp_roundtrip(port, echo_addr, b"zray socks udp").await;

    shutdown.cancel();
    runtime_task.await.unwrap().unwrap();
    assert_eq!(received.as_ref(), b"zray socks udp");
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn zray_socks_udp_inbound_proxies_through_xray_vless_udp_server() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let _guard = live_compat_guard().await;
    let echo_addr = start_udp_echo().await;
    let mut xray = start_xray_on_reserved_port(&xray, vless_freedom_server_config).await;
    let (port, shutdown, runtime_task) =
        start_zray_runtime_on_reserved_port(
            |port| socks_to_vless_udp_client_config(port, xray.port()),
            "socks-vless-udp",
        )
        .await;

    let received = socks_udp_roundtrip(port, echo_addr, b"zray vless udp").await;

    xray.stop();
    shutdown.cancel();
    runtime_task.await.unwrap().unwrap();
    assert_eq!(received.as_ref(), b"zray vless udp");
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn xray_socks_udp_client_proxies_through_zray_xudp_server() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let _guard = live_compat_guard().await;
    let echo_addr = start_udp_echo().await;
    let (zray_port, shutdown, runtime_task) =
        start_zray_runtime_on_reserved_port(vless_freedom_server_config, "xudp").await;
    let mut xray = start_xray_on_reserved_port(&xray, |socks_port| {
        xray_socks_to_vless_xudp_client_config(socks_port, zray_port)
    })
    .await;

    let received = socks_udp_roundtrip(xray.port(), echo_addr, b"xray xudp").await;

    xray.stop();
    shutdown.cancel();
    runtime_task.await.unwrap().unwrap();
    assert_eq!(received.as_ref(), b"xray xudp");
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn xray_socks_udp_client_proxies_through_zray_reality_xudp_server() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let _guard = live_compat_guard().await;
    let echo_addr = start_udp_echo().await;
    let (zray_port, shutdown, runtime_task) =
        start_zray_runtime_on_reserved_port(vless_reality_freedom_server_config, "reality-xudp")
            .await;
    let mut xray = start_xray_on_reserved_port(&xray, |socks_port| {
        xray_socks_to_vless_reality_xudp_client_config(socks_port, zray_port)
    })
    .await;

    let received = socks_udp_roundtrip(xray.port(), echo_addr, b"xray reality xudp").await;

    xray.stop();
    shutdown.cancel();
    runtime_task.await.unwrap().unwrap();
    assert_eq!(received.as_ref(), b"xray reality xudp");
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn zray_vless_reality_tcp_outbound_proxies_through_xray_reality_server() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let _guard = live_compat_guard().await;
    let echo_addr = start_tcp_echo().await;
    let mut xray = start_xray_on_reserved_port(&xray, vless_reality_freedom_server_config).await;
    let xray_port = xray.port();

    let destination = Destination::tcp(Host::Ip(echo_addr.ip()), echo_addr.port());
    let outbound = zray_vless_reality_outbound();
    let stream = connect_localhost_with_retry(xray_port).await;
    let reality = outbound.reality().unwrap();
    let stream = tokio::time::timeout(
        Duration::from_secs(5),
        reality.wrap_client(stream, "www.google.com"),
    )
    .await
    .expect("timed out waiting for reality handshake")
    .unwrap();

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut session = outbound
        .connect_stream_lazy(
            stream,
            destination.clone(),
            zray::proxy::ConnectContext { metadata: None },
        )
        .await
        .unwrap();
    session.stream.write_all(b"reality compatibility").await.unwrap();
    let mut received = [0; 21];
    tokio::time::timeout(Duration::from_secs(15), session.stream.read_exact(&mut received))
        .await
        .expect("timed out waiting for reality tcp echo")
        .unwrap();

    xray.stop();
    assert_eq!(&received, b"reality compatibility");
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn xray_vless_reality_tcp_outbound_proxies_through_zray_reality_server() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let _guard = live_compat_guard().await;
    let echo_addr = start_tcp_echo().await;
    let zray_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let zray_addr = zray_listener.local_addr().unwrap();
    let zray_server = tokio::spawn(async move {
        let (stream, _) = zray_listener.accept().await.unwrap();
        let reality = zray_reality_server();
        let stream = reality.wrap_server(stream).await.unwrap();
        let inbound = zray_vless_reality_inbound();
        let session = inbound
            .accept_with_response(stream, AcceptContext { metadata: None }, Default::default())
            .await
            .unwrap();
        let user = session.metadata.user.clone().unwrap();
        let mut client = OutboundStream::new_vision_body(session.stream, user);
        let mut target = tokio::net::TcpStream::connect(echo_addr).await.unwrap();
        zray::copy_bidirectional(&mut client, &mut target)
            .await
            .unwrap()
    });

    let mut xray = start_xray_on_reserved_port(&xray, |socks_port| {
        xray_socks_to_vless_reality_client_config(socks_port, zray_addr.port())
    })
    .await;
    let socks_port = xray.port();

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = socks_connect(socks_port, echo_addr).await;
    stream.write_all(b"zray server compatibility").await.unwrap();
    let mut received = [0; 25];
    tokio::time::timeout(Duration::from_secs(15), stream.read_exact(&mut received))
        .await
        .expect("timed out waiting for zray reality tcp echo")
        .unwrap();
    stream.shutdown().await.unwrap();

    xray.stop();
    let _ = zray_server.await.unwrap();
    assert_eq!(&received, b"zray server compatibility");
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn xray_vless_reality_tcp_outbound_proxies_through_zray_runtime_config() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let _guard = live_compat_guard().await;
    let echo_addr = start_tcp_echo().await;
    let (port, shutdown, runtime_task) =
        start_zray_runtime_on_reserved_port(vless_reality_freedom_server_config, "reality").await;

    let mut xray = start_xray_on_reserved_port(&xray, |socks_port| {
        xray_socks_to_vless_reality_client_config(socks_port, port)
    })
    .await;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = socks_connect(xray.port(), echo_addr).await;
    stream.write_all(b"runtime reality compatibility")
        .await
        .unwrap();
    let mut received = [0; 29];
    tokio::time::timeout(Duration::from_secs(15), stream.read_exact(&mut received))
        .await
        .expect("timed out waiting for zray runtime reality echo")
        .unwrap();
    stream.shutdown().await.unwrap();

    xray.stop();
    shutdown.cancel();
    runtime_task.await.unwrap().unwrap();
    assert_eq!(&received, b"runtime reality compatibility");
}

#[tokio::test]
#[ignore = "requires XRAY_BIN=/path/to/xray"]
async fn xray_vless_mux_tcp_outbound_proxies_through_zray_runtime_config() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping compatibility test: XRAY_BIN is not set");
        return;
    };
    let _guard = live_compat_guard().await;
    let echo_addr = start_tcp_echo().await;
    let (port, shutdown, runtime_task) =
        start_zray_runtime_on_reserved_port(vless_freedom_server_config, "mux").await;

    let mut xray = start_xray_on_reserved_port(&xray, |socks_port| {
        xray_socks_to_vless_mux_client_config(socks_port, port)
    })
    .await;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = socks_connect(xray.port(), echo_addr).await;
    stream.write_all(b"mux compatibility").await.unwrap();
    let mut received = [0; 17];
    tokio::time::timeout(Duration::from_secs(15), stream.read_exact(&mut received))
        .await
        .expect("timed out waiting for zray mux echo")
        .unwrap();
    stream.shutdown().await.unwrap();

    xray.stop();
    shutdown.cancel();
    runtime_task.await.unwrap().unwrap();
    assert_eq!(&received, b"mux compatibility");
}

fn assert_xray_config_ok(xray: &Path, json: &str) {
    let output = run_xray_config_test(xray, json);
    assert!(
        output.status.success(),
        "xray rejected config\nstatus: {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn live_compat_guard() -> tokio::sync::MutexGuard<'static, ()> {
    LIVE_COMPAT_LOCK.lock().await
}

async fn start_zray_runtime_on_reserved_port(
    mut config_for_port: impl FnMut(u16) -> String,
    context: &'static str,
) -> (
    u16,
    zray::runtime::ShutdownToken,
    tokio::task::JoinHandle<zray::Result<()>>,
) {
    let mut last_port = 0;
    for _ in 0..10 {
        let reserved_port = ReservedTcpPort::bind_localhost();
        let port = reserved_port.port();
        last_port = port;
        let config_json = config_for_port(port);
        let config = Config::normalize(XrayConfig::from_json(&config_json).unwrap()).unwrap();
        reserved_port.release();

        let runtime = RuntimeState::new();
        let shutdown = runtime.shutdown.clone();
        let runtime_task = tokio::spawn(async move { runtime.run_config(config).await });
        tokio::time::sleep(Duration::from_millis(500)).await;
        if !runtime_task.is_finished() {
            return (port, shutdown, runtime_task);
        }

        let result = runtime_task.await.unwrap();
        eprintln!("zray runtime {context} exited on port {port}: {result:?}");
    }

    panic!("zray runtime {context} exited before accepting connections, last port {last_port}");
}

fn assert_xray_config_err(xray: &Path, json: &str) {
    let output = run_xray_config_test(xray, json);
    assert!(
        !output.status.success(),
        "xray accepted invalid config\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_xray_config_test(xray: &Path, json: &str) -> Output {
    let config_path = write_temp_config(json);
    let output = Command::new(xray)
        .arg("run")
        .arg("-test")
        .arg("-config")
        .arg(&config_path)
        .output()
        .unwrap_or_else(|err| panic!("failed to run xray at {}: {err}", xray.display()));
    let _ = fs::remove_file(config_path);
    output
}

fn write_temp_config(json: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time must be after unix epoch")
        .as_nanos();
    path.push(format!("zray-xray-compat-{}-{nanos}.json", std::process::id()));
    fs::write(&path, json).unwrap_or_else(|err| {
        panic!("failed to write compatibility config {}: {err}", path.display())
    });
    path
}

fn xray_bin() -> Option<PathBuf> {
    std::env::var_os("XRAY_BIN").map(PathBuf::from)
}

struct XrayProcess {
    child: Child,
}

impl XrayProcess {
    fn start(xray: &Path, config_path: &Path) -> Self {
        let child = Command::new(xray)
            .arg("run")
            .arg("-config")
            .arg(config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|err| panic!("failed to start xray at {}: {err}", xray.display()));
        Self { child }
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn has_exited(&mut self) -> bool {
        self.child.try_wait().is_ok_and(|status| status.is_some())
    }
}

impl Drop for XrayProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

struct RunningXray {
    process: XrayProcess,
    config_path: PathBuf,
    port: u16,
}

impl RunningXray {
    const fn port(&self) -> u16 {
        self.port
    }

    fn stop(&mut self) {
        self.process.stop();
        let _ = fs::remove_file(&self.config_path);
    }
}

impl Drop for RunningXray {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn start_xray_on_reserved_port(
    xray: &Path,
    mut config_for_port: impl FnMut(u16) -> String,
) -> RunningXray {
    let mut last_port = 0;
    for _ in 0..10 {
        let reserved_port = ReservedTcpPort::bind_localhost();
        let port = reserved_port.port();
        last_port = port;
        // The echo servers are on 127.0.0.1, which Xray's freedom blocks unless told otherwise.
        let config = config_for_port(port).replace(
            r#""protocol": "freedom""#,
            r#""protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}"#,
        );
        let config_path = write_temp_config(&config);
        reserved_port.release();
        let mut process = XrayProcess::start(xray, &config_path);
        tokio::time::sleep(Duration::from_millis(500)).await;
        if !process.has_exited() {
            return RunningXray {
                process,
                config_path,
                port,
            };
        }
        let _ = fs::remove_file(config_path);
    }

    panic!("xray exited before accepting connections, last port {last_port}");
}

async fn start_tcp_echo() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0; 4096];
            if let Ok(read) = stream.read(&mut buf).await {
                let _ = stream.write_all(&buf[..read]).await;
                let _ = stream.shutdown().await;
            }
        }
    });
    addr
}

async fn start_udp_echo() -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0; 4096];
        if let Ok((read, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..read], peer).await;
        }
    });
    addr
}

struct ReservedTcpPort {
    listener: Option<std::net::TcpListener>,
    port: u16,
}

impl ReservedTcpPort {
    fn bind_localhost() -> Self {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        Self {
            listener: Some(listener),
            port,
        }
    }

    const fn port(&self) -> u16 {
        self.port
    }

    fn release(mut self) {
        drop(self.listener.take());
    }
}

async fn connect_localhost_with_retry(port: u16) -> tokio::net::TcpStream {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut last_error = None;
    while tokio::time::Instant::now() < deadline {
        match tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await {
            Ok(stream) => return stream,
            Err(err) => last_error = Some(err),
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "timed out connecting to xray listener on port {port}: {}",
        last_error
            .map(|err| err.to_string())
            .unwrap_or_else(|| "no connection attempt was made".to_owned())
    );
}

async fn socks_connect(socks_port: u16, destination: SocketAddr) -> tokio::net::TcpStream {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = connect_localhost_with_retry(socks_port).await;
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);

    let mut request = Vec::new();
    request.extend_from_slice(&[0x05, 0x01, 0x00]);
    match destination {
        SocketAddr::V4(addr) => {
            request.push(0x01);
            request.extend_from_slice(&addr.ip().octets());
            request.extend_from_slice(&addr.port().to_be_bytes());
        }
        SocketAddr::V6(addr) => {
            request.push(0x04);
            request.extend_from_slice(&addr.ip().octets());
            request.extend_from_slice(&addr.port().to_be_bytes());
        }
    }
    stream.write_all(&request).await.unwrap();
    let mut header = [0; 4];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header[0], 0x05);
    assert_eq!(header[1], 0x00);
    let address_len = match header[3] {
        0x01 => 4,
        0x03 => {
            let mut len = [0; 1];
            stream.read_exact(&mut len).await.unwrap();
            len[0] as usize
        }
        0x04 => 16,
        other => panic!("unexpected socks address type {other}"),
    };
    let mut rest = vec![0; address_len + 2];
    stream.read_exact(&mut rest).await.unwrap();
    stream
}

async fn socks_udp_roundtrip(socks_port: u16, destination: SocketAddr, payload: &[u8]) -> bytes::Bytes {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut control = connect_localhost_with_retry(socks_port).await;
    control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut header = [0; 4];
    control.read_exact(&mut header).await.unwrap();
    assert_eq!(header[0], 0x05);
    assert_eq!(header[1], 0x00);
    let relay = match header[3] {
        0x01 => {
            let mut rest = [0; 6];
            control.read_exact(&mut rest).await.unwrap();
            SocketAddr::from((
                Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]),
                u16::from_be_bytes([rest[4], rest[5]]),
            ))
        }
        other => panic!("unexpected socks udp relay address type {other}"),
    };
    let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let packet = socks::encode_udp_datagram(&zray::session::Datagram::new(
        Destination::udp(Host::Ip(destination.ip()), destination.port()),
        bytes::Bytes::copy_from_slice(payload),
    ))
    .unwrap();
    udp.send_to(&packet, relay).await.unwrap();
    let mut response = [0; 4096];
    let (read, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut response))
        .await
        .expect("timed out waiting for socks udp response")
        .unwrap();
    control.shutdown().await.unwrap();
    socks::decode_udp_datagram(&response[..read]).unwrap().payload
}

fn zray_vless_outbound() -> Outbound {
    let user = User {
        id: UserId {
            uuid: uuid::Uuid::parse_str(USER_ID).unwrap(),
        },
        email: None,
        flow: None,
    };
    Outbound::new(OutboundSettings { user, flow: None }, None)
}

fn zray_vless_reality_outbound() -> Outbound {
    let user = User {
        id: UserId {
            uuid: uuid::Uuid::parse_str(USER_ID).unwrap(),
        },
        email: None,
        flow: Some(Flow::XtlsRprxVision),
    };
    let reality = RealityClient::new(RealityClientSettings {
        server_name: "www.google.com".to_owned(),
        public_key: zray::transport::reality::PublicKeyBytes::from_base64_url(PUBLIC_KEY).unwrap(),
        short_id: Some(zray::transport::reality::ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap()),
        fingerprint: Some("chrome".to_owned()),
        spider_x: Some("/".to_owned()),
    });
    Outbound::new(
        OutboundSettings {
            user,
            flow: Some(Flow::XtlsRprxVision),
        },
        Some(reality),
    )
}

fn zray_vless_reality_inbound() -> Inbound {
    let user = User {
        id: UserId {
            uuid: uuid::Uuid::parse_str(USER_ID).unwrap(),
        },
        email: None,
        flow: Some(Flow::XtlsRprxVision),
    };
    Inbound::new(InboundSettings { users: vec![user] }).unwrap()
}

fn zray_reality_server() -> RealityServer {
    RealityServer::new(ServerSettings {
        private_key: PrivateKey::from_base64_url(PRIVATE_KEY).unwrap(),
        server_names: vec!["www.google.com".to_owned()],
        short_ids: vec![ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap()],
        min_client_version: None,
        max_client_version: None,
        max_time_diff_secs: Some(120),
        destination: "www.google.com:443".to_owned(),
        xver: 0,
    })
}

fn vless_reality_outbound_config(fingerprint: &str, spider_x: &str) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "outbounds": [{{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {{
                    "vnext": [{{
                        "address": "www.google.com",
                        "port": 443,
                        "users": [{{
                            "id": "{USER_ID}",
                            "encryption": "none",
                            "flow": "xtls-rprx-vision"
                        }}]
                    }}]
                }},
                "streamSettings": {{
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {{
                        "serverName": "www.google.com",
                        "publicKey": "{PUBLIC_KEY}",
                        "shortId": "5eed0f1a2b3c4d6e",
                        "fingerprint": "{fingerprint}",
                        "spiderX": "{spider_x}"
                    }}
                }}
            }}]
        }}"#
    )
}

fn vless_reality_inbound_config() -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": 12345,
                "protocol": "vless",
                "settings": {{
                    "decryption": "none",
                    "clients": [{{
                        "id": "{USER_ID}",
                        "flow": "xtls-rprx-vision"
                    }}]
                }},
                "streamSettings": {{
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {{
                        "dest": "www.google.com:443",
                        "serverNames": ["www.google.com"],
                        "privateKey": "{PRIVATE_KEY}",
                        "shortIds": ["5eed0f1a2b3c4d6e"],
                        "minClientVer": "1.8.0",
                        "maxClientVer": "1.9.0",
                        "maxTimeDiff": 30,
                        "xver": 2
                    }}
                }}
            }}],
            "outbounds": [{{
                "tag": "direct",
                "protocol": "freedom"
            }}]
        }}"#
    )
}

fn xray_socks_to_vless_reality_client_config(socks_port: u16, zray_port: u16) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": {socks_port},
                "protocol": "socks",
                "settings": {{
                    "auth": "noauth",
                    "udp": false
                }}
            }}],
            "outbounds": [{{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {{
                    "vnext": [{{
                        "address": "127.0.0.1",
                        "port": {zray_port},
                        "users": [{{
                            "id": "{USER_ID}",
                            "encryption": "none",
                            "flow": "xtls-rprx-vision"
                        }}]
                    }}]
                }},
                "streamSettings": {{
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {{
                        "serverName": "www.google.com",
                        "publicKey": "{PUBLIC_KEY}",
                        "shortId": "5eed0f1a2b3c4d6e",
                        "fingerprint": "chrome",
                        "spiderX": "/"
                    }}
                }}
            }}]
        }}"#
    )
}

fn xray_socks_to_vless_xudp_client_config(socks_port: u16, zray_port: u16) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": {socks_port},
                "protocol": "socks",
                "settings": {{
                    "auth": "noauth",
                    "udp": true
                }}
            }}],
            "outbounds": [{{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {{
                    "vnext": [{{
                        "address": "127.0.0.1",
                        "port": {zray_port},
                        "users": [{{
                            "id": "{USER_ID}",
                            "encryption": "none"
                        }}]
                    }}]
                }},
                "mux": {{
                    "enabled": false,
                    "xudpConcurrency": 4,
                    "xudpProxyUDP443": "allow"
                }}
            }}]
        }}"#
    )
}

fn xray_socks_to_vless_reality_xudp_client_config(socks_port: u16, zray_port: u16) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": {socks_port},
                "protocol": "socks",
                "settings": {{
                    "auth": "noauth",
                    "udp": true
                }}
            }}],
            "outbounds": [{{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {{
                    "vnext": [{{
                        "address": "127.0.0.1",
                        "port": {zray_port},
                        "users": [{{
                            "id": "{USER_ID}",
                            "encryption": "none",
                            "flow": "xtls-rprx-vision"
                        }}]
                    }}]
                }},
                "streamSettings": {{
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {{
                        "serverName": "www.google.com",
                        "publicKey": "{PUBLIC_KEY}",
                        "shortId": "5eed0f1a2b3c4d6e",
                        "fingerprint": "chrome",
                        "spiderX": "/"
                    }}
                }},
                "mux": {{
                    "enabled": false,
                    "xudpConcurrency": 4,
                    "xudpProxyUDP443": "allow"
                }}
            }}]
        }}"#
    )
}

fn socks_freedom_server_config(port: u16) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": {port},
                "protocol": "socks",
                "settings": {{
                    "auth": "noauth",
                    "udp": true
                }}
            }}],
            "outbounds": [{{
                "tag": "direct",
                "protocol": "freedom"
            }}]
        }}"#
    )
}

fn socks_to_vless_udp_client_config(socks_port: u16, xray_port: u16) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": {socks_port},
                "protocol": "socks",
                "settings": {{
                    "auth": "noauth",
                    "udp": true
                }}
            }}],
            "outbounds": [{{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {{
                    "vnext": [{{
                        "address": "127.0.0.1",
                        "port": {xray_port},
                        "users": [{{
                            "id": "{USER_ID}",
                            "encryption": "none"
                        }}]
                    }}]
                }}
            }}]
        }}"#
    )
}

fn xray_socks_to_vless_mux_client_config(socks_port: u16, zray_port: u16) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": {socks_port},
                "protocol": "socks",
                "settings": {{
                    "auth": "noauth",
                    "udp": false
                }}
            }}],
            "outbounds": [{{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {{
                    "vnext": [{{
                        "address": "127.0.0.1",
                        "port": {zray_port},
                        "users": [{{
                            "id": "{USER_ID}",
                            "encryption": "none"
                        }}]
                    }}]
                }},
                "mux": {{
                    "enabled": true,
                    "concurrency": 8
                }}
            }}]
        }}"#
    )
}

fn vless_freedom_server_config(port: u16) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": {port},
                "protocol": "vless",
                "settings": {{
                    "decryption": "none",
                    "clients": [{{
                        "id": "{USER_ID}"
                    }}]
                }}
            }}],
            "outbounds": [{{
                "tag": "direct",
                "protocol": "freedom"
            }}]
        }}"#
    )
}

fn vless_reality_freedom_server_config(port: u16) -> String {
    format!(
        r#"{{
            "log": {{ "loglevel": "warning" }},
            "inbounds": [{{
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "port": {port},
                "protocol": "vless",
                "settings": {{
                    "decryption": "none",
                    "clients": [{{
                        "id": "{USER_ID}",
                        "flow": "xtls-rprx-vision"
                    }}]
                }},
                "streamSettings": {{
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {{
                        "dest": "www.google.com:443",
                        "serverNames": ["www.google.com"],
                        "privateKey": "{PRIVATE_KEY}",
                        "shortIds": ["5eed0f1a2b3c4d6e"],
                        "maxTimeDiff": 5000
                    }}
                }}
            }}],
            "outbounds": [{{
                "tag": "direct",
                "protocol": "freedom"
            }}]
        }}"#
    )
}
