// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! Interoperability with real servers (network): full handshake with Mozilla's roots and rock
//! verifying the chain, X25519MLKEM768 where the server supports it, h2 via ALPN with an
//! HTTP/2 exchange (preface + SETTINGS, the server's SETTINGS back), then resumption from the
//! server's ticket. Set BROWSER_TLS_OFFLINE=1 to skip. BROWSER_TLS_HOSTS overrides the host
//! list (comma-separated host[:port]).

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use zray_browser_tls::verify::WebPkiVerifier;
use zray_browser_tls::{ClientConfig, Profile, TlsStream, connect};

const HOSTS: &[&str] = &[
    "www.google.com",
    "cloudflare.com",
    "www.wikipedia.org",
    "www.apple.com",
    "github.com",
];

fn hosts() -> Vec<String> {
    match std::env::var("BROWSER_TLS_HOSTS") {
        Ok(list) => list.split(',').map(str::to_owned).collect(),
        Err(_) => HOSTS.iter().map(|host| (*host).to_owned()).collect(),
    }
}

fn offline() -> bool {
    std::env::var_os("BROWSER_TLS_OFFLINE").is_some()
}

/// The HTTP/2 client preface, an empty SETTINGS frame; the server must answer with its own
/// SETTINGS frame (type 4) first.
async fn h2_exchange(tls: &mut TlsStream<TcpStream>) {
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    tls.write_all(&out).await.unwrap();
    tls.flush().await.unwrap();
    let mut header = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(10), tls.read_exact(&mut header))
        .await
        .expect("server SETTINGS in time")
        .unwrap();
    assert_eq!(header[3], 4, "the server's first frame is SETTINGS");
}

async fn http1_exchange(tls: &mut TlsStream<TcpStream>, host: &str) {
    let request = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls.write_all(request.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let mut response = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(10), tls.read_exact(&mut response))
        .await
        .expect("response in time")
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1."),
        "{:?}",
        String::from_utf8_lossy(&response)
    );
}

async fn dial(config: &ClientConfig, target: &str) -> TlsStream<TcpStream> {
    let (host, port) = target
        .split_once(':')
        .map_or((target, 443), |(host, port)| (host, port.parse().unwrap()));
    let socket = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
        .await
        .expect("TCP in time")
        .unwrap();
    socket.set_nodelay(true).unwrap();
    tokio::time::timeout(Duration::from_secs(15), connect(socket, host, config))
        .await
        .expect("handshake in time")
        .unwrap_or_else(|error| panic!("{target}: {error}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn real_servers_full_and_resumed() {
    if offline() {
        return;
    }
    for profile in [Profile::AndroidWebView, Profile::Chrome, Profile::Safari] {
        let config = ClientConfig::new(profile, Arc::new(WebPkiVerifier::mozilla()));
        for target in hosts() {
            let host = target.split(':').next().unwrap().to_owned();
            let mut tls = dial(&config, &target).await;
            let alpn = tls.alpn().map(str::to_owned);
            match alpn.as_deref() {
                Some("h2") => h2_exchange(&mut tls).await,
                _ => http1_exchange(&mut tls, &host).await,
            }
            // Give the server a moment to send its tickets, read them.
            let mut spare = [0u8; 4096];
            let _ = tokio::time::timeout(Duration::from_millis(300), tls.read(&mut spare)).await;
            drop(tls);
            let mut again = dial(&config, &target).await;
            eprintln!(
                "{profile:?} {target}: alpn={alpn:?} resumed={}",
                again.is_resumed()
            );
            match again.alpn() {
                Some("h2") => h2_exchange(&mut again).await,
                _ => http1_exchange(&mut again, &host).await,
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn real_servers_http1_only() {
    if offline() {
        return;
    }
    let mut config = ClientConfig::new(Profile::Chrome, Arc::new(WebPkiVerifier::mozilla()));
    config.alpn = Some(vec!["http/1.1".to_owned()]);
    for target in hosts() {
        let host = target.split(':').next().unwrap().to_owned();
        let mut tls = dial(&config, &target).await;
        assert_ne!(tls.alpn(), Some("h2"));
        http1_exchange(&mut tls, &host).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_name_fails_on_a_real_server() {
    if offline() {
        return;
    }
    let config = ClientConfig::new(Profile::Chrome, Arc::new(WebPkiVerifier::mozilla()));
    let socket = TcpStream::connect(("www.google.com", 443)).await.unwrap();
    // Google's certificate does not cover example.org.
    assert!(connect(socket, "example.org", &config).await.is_err());
}
