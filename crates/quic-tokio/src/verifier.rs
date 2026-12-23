//! Which certificate the server may show.
//!
//! | link | accepted |
//! |---|---|
//! | `pinSHA256` | exactly this certificate; its name, dates and issuer do not matter |
//! | `insecure=1` | any; the host has allowed it before |
//! | neither | what the system trusts for the server name |
//!
//! The handshake's signature is verified against the certificate's key in every case: anybody
//! can send a copy of a certificate.

use std::sync::Arc;

use zray_browser_tls::Error;
use zray_browser_tls::crypto::HashAlg;
use zray_browser_tls::verify::{AcceptAnyChain, ServerCertVerifier, ServerKey, VerifyContext};
use zray_outbound::QuicTls;

/// The check that `tls` asks for; `system` is the ordinary one.
pub fn verifier(tls: &QuicTls, system: Arc<dyn ServerCertVerifier>) -> Arc<dyn ServerCertVerifier> {
    match tls.pin_sha256 {
        Some(sha256) => Arc::new(Pinned { sha256 }),
        None if tls.insecure => Arc::new(AcceptAnyChain),
        None => system,
    }
}

#[derive(Debug)]
struct Pinned {
    sha256: [u8; 32],
}

impl ServerCertVerifier for Pinned {
    fn verify(&self, context: &VerifyContext<'_>) -> Result<ServerKey, Error> {
        let leaf = context
            .chain
            .first()
            .ok_or_else(|| Error::Certificate("the server sent no certificate".into()))?;
        if HashAlg::Sha256.digest(leaf) != self.sha256 {
            return Err(Error::Certificate("not the certificate of the link".into()));
        }
        Ok(ServerKey::Certificate(leaf.clone()))
    }
}
