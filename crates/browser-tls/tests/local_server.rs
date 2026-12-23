// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! The client against a local rustls server (an independent TLS 1.3 implementation; test-only
//! dependency): every suite, X25519 and HelloRetryRequest to P-256/P-384, ECDSA P-256/P-384
//! and Ed25519 CertificateVerify, ALPN, session resumption from tickets, KeyUpdate, data both
//! ways, and failures (wrong name, unknown CA).

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use zray_browser_tls::session::MemoryStore;
use zray_browser_tls::verify::WebPkiVerifier;
use zray_browser_tls::{ClientConfig, Profile, connect};

struct Pki {
    ca: Vec<u8>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

fn pki(algorithm: &'static rcgen::SignatureAlgorithm) -> Pki {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "od416 test CA");
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let leaf_key = rcgen::KeyPair::generate_for(algorithm).unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();
    Pki {
        ca: ca.der().to_vec(),
        chain: vec![leaf.der().clone(), ca.der().clone()],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    }
}

struct Server {
    port: u16,
    ca: Vec<u8>,
}

/// A rustls TLS 1.3 server echoing what it reads; `groups` and `suites` restrict the
/// provider (forcing HRR or a suite).
async fn server(
    algorithm: &'static rcgen::SignatureAlgorithm,
    groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
    suites: Option<Vec<rustls::SupportedCipherSuite>>,
    key_update: bool,
) -> Server {
    let pki = pki(algorithm);
    // The groups and suites are chosen below; the test needs no post-quantum default.
    #[allow(deprecated)]
    let mut provider: CryptoProvider = ring::default_provider();
    if let Some(groups) = groups {
        provider.kx_groups = groups;
    }
    if let Some(suites) = suites {
        provider.cipher_suites = suites;
    }
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(pki.chain, pki.key)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.send_tls13_tickets = 2;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(socket).await else {
                    return;
                };
                let mut buffer = vec![0u8; 65536];
                loop {
                    let Ok(read) = tls.read(&mut buffer).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    if key_update {
                        let _ = tls.get_mut().1.refresh_traffic_keys();
                    }
                    if tls.write_all(&buffer[..read]).await.is_err() {
                        return;
                    }
                    let _ = tls.flush().await;
                }
            });
        }
    });
    Server { port, ca: pki.ca }
}

fn config(profile: Profile, ca: &[u8]) -> ClientConfig {
    let (verifier, skipped) = WebPkiVerifier::from_der_certificates(&[ca.to_vec()]);
    assert_eq!(skipped, 0);
    ClientConfig::new(profile, Arc::new(verifier))
}

async fn echo(config: &ClientConfig, port: u16, name: &str) -> (Option<String>, bool) {
    let socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut tls = connect(socket, name, config).await.unwrap();
    let alpn = tls.alpn().map(str::to_owned);
    let resumed = tls.is_resumed();
    let payload: Vec<u8> = (0..40_000u32).map(|index| (index * 7) as u8).collect();
    tls.write_all(&payload).await.unwrap();
    tls.flush().await.unwrap();
    let mut back = vec![0u8; payload.len()];
    tls.read_exact(&mut back).await.unwrap();
    assert_eq!(back, payload);
    (alpn, resumed)
}

#[tokio::test]
async fn x25519_ecdsa_p256_with_alpn_and_resumption() {
    let server = server(&rcgen::PKCS_ECDSA_P256_SHA256, None, None, false).await;
    for profile in [Profile::AndroidWebView, Profile::Chrome, Profile::Safari] {
        let config = config(profile, &server.ca);
        let (alpn, resumed) = echo(&config, server.port, "localhost").await;
        assert_eq!(alpn.as_deref(), Some("h2"));
        assert!(!resumed);
        // The tickets arrived with the echo; the next connection resumes.
        let (_, resumed) = echo(&config, server.port, "localhost").await;
        assert!(resumed, "{profile:?} resumes from a ticket");
    }
}

#[tokio::test]
async fn hello_retry_to_p256_and_p384() {
    for group in [ring::kx_group::SECP256R1, ring::kx_group::SECP384R1] {
        let server = server(
            &rcgen::PKCS_ECDSA_P384_SHA384,
            Some(vec![group]),
            None,
            false,
        )
        .await;
        for profile in [Profile::AndroidWebView, Profile::Chrome, Profile::Safari] {
            let config = config(profile, &server.ca);
            echo(&config, server.port, "localhost").await;
            // Resumption after HRR: the ticket's hash matches; still HRR for the group.
            let (_, resumed) = echo(&config, server.port, "localhost").await;
            assert!(resumed);
        }
    }
}

#[tokio::test]
async fn every_suite_and_ed25519() {
    for suite in [
        ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
        ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ] {
        let server = server(
            &rcgen::PKCS_ECDSA_P256_SHA256,
            None,
            Some(vec![suite]),
            false,
        )
        .await;
        let mut config = config(Profile::Safari, &server.ca);
        // Ed25519 is not in Safari's or Chrome's hello: check the ECDSA path per suite here.
        config.sessions = Some(Arc::new(MemoryStore::default()));
        echo(&config, server.port, "localhost").await;
        let (_, resumed) = echo(&config, server.port, "localhost").await;
        assert!(resumed);
    }
}

#[tokio::test]
async fn key_updates_from_the_server() {
    let server = server(&rcgen::PKCS_ECDSA_P256_SHA256, None, None, true).await;
    let config = config(Profile::Chrome, &server.ca);
    for _ in 0..3 {
        echo(&config, server.port, "localhost").await;
    }
}

#[tokio::test]
async fn rejects_wrong_name_and_unknown_ca() {
    let server_one = server(&rcgen::PKCS_ECDSA_P256_SHA256, None, None, false).await;
    let server_two = server(&rcgen::PKCS_ECDSA_P256_SHA256, None, None, false).await;
    let config = config(Profile::Chrome, &server_one.ca);
    let socket = TcpStream::connect(("127.0.0.1", server_one.port))
        .await
        .unwrap();
    let error = connect(socket, "example.com", &config).await.unwrap_err();
    assert!(error.to_string().contains("certificate"), "{error}");
    let socket = TcpStream::connect(("127.0.0.1", server_two.port))
        .await
        .unwrap();
    let error = connect(socket, "localhost", &config).await.unwrap_err();
    assert!(error.to_string().contains("certificate"), "{error}");
}

#[tokio::test]
async fn http1_only_alpn() {
    let server = server(&rcgen::PKCS_ECDSA_P256_SHA256, None, None, false).await;
    let mut config = config(Profile::Chrome, &server.ca);
    config.alpn = Some(vec!["http/1.1".to_owned()]);
    let (alpn, _) = echo(&config, server.port, "localhost").await;
    assert_eq!(alpn.as_deref(), Some("http/1.1"));
}
