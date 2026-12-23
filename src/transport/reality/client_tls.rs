//! REALITY client on the shared browser TLS (`zray-browser-tls`).
//!
//! The ClientHello is the configured fingerprint's browser hello byte for byte (Chrome for the
//! Chromium family, Safari for Apple's); REALITY seals its metadata into the session ID
//! with the key derived from the hello's standalone X25519 share ([`RealitySeal`]), and the
//! server's synthetic certificate is accepted by its HMAC-signed Ed25519 key
//! ([`RealityVerifier`]) instead of a Web PKI chain. Everything else (key exchange incl.
//! X25519MLKEM768, key schedule, records, the client flight) is the browser TLS client.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::{debug, warn};
use zray_browser_tls::verify::{ServerCertVerifier, ServerKey, VerifyContext};
use zray_browser_tls::{ClientConfig, HelloMutator};

use crate::error::{Result, ZrayError};
use crate::io::StreamIo;

use super::tls13::parse_reality_certificate;
use super::{AuthKey, Client, ClientHello, PrivateKey, verify_certificate_public_key};

/// The REALITY client stream: the browser TLS stream.
pub type RealityClientStream<S> = zray_browser_tls::TlsStream<S>;

/// The client version in the sealed metadata: that of the official client whose exchange we were
/// compared with. A server may demand a minimum and answers an older client as the real site.
const REALITY_CLIENT_VERSION: [u8; 3] = [26, 11, 9];

/// Seals REALITY's metadata into the hello's session ID.
struct RealitySeal {
    client: Client,
}

impl HelloMutator for RealitySeal {
    fn mutate(
        &self,
        client_hello: &mut [u8],
        x25519_private: &[u8; 32],
    ) -> std::result::Result<(), zray_browser_tls::Error> {
        let unix_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| zray_browser_tls::Error::InvalidInput("system time is invalid"))?
            .as_secs() as u32;
        self.client
            .seal_client_hello_at(
                client_hello,
                &PrivateKey::from_bytes(*x25519_private),
                REALITY_CLIENT_VERSION,
                unix_time,
            )
            .map(|_| ())
            .map_err(|error| {
                warn!(%error, "reality hello sealing failed");
                zray_browser_tls::Error::InvalidInput("reality hello sealing failed")
            })
    }
}

/// Accepts REALITY's synthetic certificate: its Ed25519 key signed with the auth key.
#[derive(Debug)]
struct RealityVerifier {
    client: Client,
}

impl ServerCertVerifier for RealityVerifier {
    fn verify(
        &self,
        context: &VerifyContext<'_>,
    ) -> std::result::Result<ServerKey, zray_browser_tls::Error> {
        let fail =
            |reason: &str| zray_browser_tls::Error::Certificate(format!("reality: {reason}"));
        let private = context
            .x25519_private
            .ok_or_else(|| fail("no x25519 share"))?;
        let leaf = context
            .chain
            .first()
            .ok_or_else(|| fail("no certificate"))?;
        let hello = ClientHello::parse(context.client_hello).map_err(|_| fail("client hello"))?;
        let shared =
            PrivateKey::from_bytes(private).diffie_hellman(&self.client.settings().public_key);
        let auth_key = AuthKey::derive(&shared, hello.random());
        let parts =
            parse_reality_certificate(leaf).map_err(|_| fail("certificate is not REALITY's"))?;
        let verified =
            verify_certificate_public_key(&auth_key, &parts.public_key, &parts.signature)
                .map_err(|_| fail("certificate signature"))?;
        if !verified {
            // The peer is the real site, not a REALITY server: the connection fails.
            return Err(fail("certificate public key verification failed"));
        }
        debug!(cert_len = leaf.len(), "reality certificate verified");
        Ok(ServerKey::Ed25519(parts.public_key))
    }
}

/// The browser TLS configuration for a REALITY client: its fingerprint's profile, the
/// REALITY seal and verifier, no resumption (REALITY servers issue no tickets).
fn config(client: &Client, post_quantum: bool) -> Result<ClientConfig> {
    let browser = client.browser()?;
    if browser.stand_in {
        warn!(
            fingerprint = browser.name,
            "no hello of this browser here; using chrome"
        );
    }
    let mut config = ClientConfig::new(
        browser.profile,
        Arc::new(RealityVerifier {
            client: client.clone(),
        }),
    );
    config.post_quantum = post_quantum;
    config.sessions = None;
    config.hello_mutator = Some(Arc::new(RealitySeal {
        client: client.clone(),
    }));
    Ok(config)
}

/// The handshake with the TLS layer's own error (the outer error: unusable settings).
pub(crate) async fn handshake<S>(
    stream: S,
    client: &Client,
    server_name: &str,
    post_quantum: bool,
) -> Result<std::result::Result<RealityClientStream<S>, zray_browser_tls::Error>>
where
    S: StreamIo + 'static,
{
    let config = config(client, post_quantum)?;
    Ok(zray_browser_tls::connect(stream, server_name, &config).await)
}

/// REALITY client handshake over `stream` to `server_name`.
pub async fn connect<S>(
    stream: S,
    client: &Client,
    server_name: &str,
) -> Result<RealityClientStream<S>>
where
    S: StreamIo + 'static,
{
    handshake(stream, client, server_name, true)
        .await?
        .map_err(|error| {
            warn!(%error, "reality tls handshake failed");
            match error {
                zray_browser_tls::Error::Io(source) => {
                    ZrayError::io("reality tls handshake", source)
                }
                zray_browser_tls::Error::Certificate(_) => ZrayError::Protocol {
                    protocol: "reality",
                    reason: "certificate public key verification failed",
                },
                _ => ZrayError::Protocol {
                    protocol: "tls13",
                    reason: "reality tls handshake failed",
                },
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::reality::{
        ClientSettings, PublicKeyBytes, Server, ServerSettings, ShortId,
    };
    use zray_browser_tls::hello::{HelloOptions, build};

    const PRIVATE_KEY: &str = "SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg";
    const PUBLIC_KEY: &str = "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ";

    fn client(fingerprint: &str) -> Client {
        Client::new(ClientSettings {
            server_name: "www.google.com".to_owned(),
            public_key: PublicKeyBytes::from_base64_url(PUBLIC_KEY).unwrap(),
            short_id: Some(ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap()),
            fingerprint: Some(fingerprint.to_owned()),
            spider_x: Some("/".to_owned()),
        })
    }

    fn server() -> Server {
        Server::new(ServerSettings {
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

    /// The sealed browser hello passes the REALITY server's policy (short ID, time, version
    /// in the session ID; key from the standalone X25519 share) for both profiles.
    #[test]
    fn sealed_browser_hello_is_accepted_by_reality_server_policy() {
        for fingerprint in ["chrome", "safari", "ios", "android", "edge"] {
            let client = client(fingerprint);
            let profile = client.browser().unwrap().profile;
            let (_, shares, mut encoded) =
                build(profile, HelloOptions::new(Some("www.google.com"))).unwrap();
            let private = shares
                .iter()
                .find_map(|share| share.x25519_private())
                .unwrap();
            RealitySeal {
                client: client.clone(),
            }
            .mutate(&mut encoded.message, &private)
            .unwrap();
            server()
                .accept_client_hello_record(&encoded.record())
                .unwrap();
        }
    }
}
