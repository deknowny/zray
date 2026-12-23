// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! Server certificate verification.
//!
//! The client asks a [`ServerCertVerifier`] about the chain and then checks CertificateVerify
//! against the key it returns ([`ServerKey`]). Implementations here:
//!
//! - [`WebPkiVerifier`]: path building, validity, EKU and name checks by webpki, every
//!   signature by rock ([`crate::sigalgs`]), over a trust anchor set: Mozilla's roots
//!   (`webpki-roots` feature, tests) or anchors the host passes in (DER certificates of the
//!   system store).
//! - [`HostVerifier`]: the host's platform verifier decides (Android: X509TrustManager through
//!   FFI); CertificateVerify is still checked here against the leaf's key.
//! - REALITY's verifier lives in `zray` (`transport::reality`): it checks the HMAC-signed
//!   Ed25519 certificate and returns [`ServerKey::Ed25519`].

use std::sync::Arc;

use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};

use crate::Error;

/// What a verifier sees.
#[derive(Debug)]
pub struct VerifyContext<'a> {
    /// The SNI sent (or the IP address as text when none was sent).
    pub server_name: &'a str,
    /// The chain as the server sent it: leaf first, DER.
    pub chain: &'a [Vec<u8>],
    /// The stapled OCSP response of the leaf, if any.
    pub ocsp: Option<&'a [u8]>,
    /// The first ClientHello message (REALITY derives its key from its random).
    pub client_hello: &'a [u8],
    /// The standalone X25519 private key of the hello (REALITY).
    pub x25519_private: Option<[u8; 32]>,
}

/// The key CertificateVerify must verify under.
#[derive(Clone, Debug)]
pub enum ServerKey {
    /// The leaf certificate (its SubjectPublicKeyInfo).
    Certificate(Vec<u8>),
    /// A raw Ed25519 key (REALITY's synthetic certificate).
    Ed25519([u8; 32]),
}

/// Decides whether the server's chain is acceptable.
pub trait ServerCertVerifier: Send + Sync + std::fmt::Debug {
    fn verify(&self, context: &VerifyContext<'_>) -> Result<ServerKey, Error>;
}

/// Webpki over a trust anchor set, signatures by rock.
#[derive(Debug)]
pub struct WebPkiVerifier {
    anchors: Vec<TrustAnchor<'static>>,
}

impl WebPkiVerifier {
    /// Mozilla's root store.
    #[cfg(feature = "webpki-roots")]
    #[must_use]
    pub fn mozilla() -> Self {
        Self {
            anchors: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        }
    }

    /// Anchors from DER certificates (the platform's store); unparsable ones are skipped and
    /// counted in the second value.
    #[must_use]
    pub fn from_der_certificates(certificates: &[Vec<u8>]) -> (Self, usize) {
        let mut anchors = Vec::new();
        let mut skipped = 0;
        for der in certificates {
            let certificate = CertificateDer::from(der.as_slice());
            match webpki::anchor_from_trusted_cert(&certificate) {
                Ok(anchor) => anchors.push(anchor.to_owned()),
                Err(_) => skipped += 1,
            }
        }
        (Self { anchors }, skipped)
    }

    #[must_use]
    pub fn anchor_count(&self) -> usize {
        self.anchors.len()
    }
}

/// Checks name and chain with webpki at `now`.
fn webpki_verify(
    anchors: &[TrustAnchor<'_>],
    server_name: &str,
    chain: &[Vec<u8>],
    now: UnixTime,
) -> Result<(), Error> {
    let Some((leaf, intermediates)) = chain.split_first() else {
        return Err(Error::Certificate("empty certificate chain".into()));
    };
    let leaf = CertificateDer::from(leaf.as_slice());
    let intermediates: Vec<CertificateDer<'_>> = intermediates
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    let certificate = webpki::EndEntityCert::try_from(&leaf)
        .map_err(|error| Error::Certificate(format!("leaf: {error}")))?;
    certificate
        .verify_for_usage(
            crate::sigalgs::ALL,
            anchors,
            &intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|error| Error::Certificate(format!("chain: {error}")))?;
    let name = ServerName::try_from(server_name)
        .map_err(|_| Error::Certificate("invalid server name".into()))?;
    certificate
        .verify_is_valid_for_subject_name(&name)
        .map_err(|error| Error::Certificate(format!("name: {error}")))?;
    Ok(())
}

impl ServerCertVerifier for WebPkiVerifier {
    fn verify(&self, context: &VerifyContext<'_>) -> Result<ServerKey, Error> {
        webpki_verify(
            &self.anchors,
            context.server_name,
            context.chain,
            UnixTime::now(),
        )?;
        Ok(ServerKey::Certificate(context.chain[0].clone()))
    }
}

/// The host's verdict on a chain: `Ok(())` to trust it.
pub type HostVerifyFn = dyn Fn(&str, &[Vec<u8>]) -> Result<(), String> + Send + Sync;

/// The host's platform verifier decides (Android's system trust through FFI).
#[derive(Clone)]
pub struct HostVerifier {
    verify: Arc<HostVerifyFn>,
}

impl std::fmt::Debug for HostVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("HostVerifier")
    }
}

impl HostVerifier {
    #[must_use]
    pub fn new(verify: Arc<HostVerifyFn>) -> Self {
        Self { verify }
    }
}

impl ServerCertVerifier for HostVerifier {
    fn verify(&self, context: &VerifyContext<'_>) -> Result<ServerKey, Error> {
        if context.chain.is_empty() {
            return Err(Error::Certificate("empty certificate chain".into()));
        }
        (self.verify)(context.server_name, context.chain).map_err(Error::Certificate)?;
        Ok(ServerKey::Certificate(context.chain[0].clone()))
    }
}

/// Accepts any chain (the key CertificateVerify proves is still the leaf's). Only for
/// transports that authenticate another way (MTProxy over WEB, whose payload is MTProto with
/// its own server authentication) and for tests.
#[derive(Debug, Default)]
pub struct AcceptAnyChain;

impl ServerCertVerifier for AcceptAnyChain {
    fn verify(&self, context: &VerifyContext<'_>) -> Result<ServerKey, Error> {
        let leaf = context
            .chain
            .first()
            .ok_or_else(|| Error::Certificate("empty certificate chain".into()))?;
        Ok(ServerKey::Certificate(leaf.clone()))
    }
}

/// The content CertificateVerify signs (RFC 8446 §4.4.3).
#[must_use]
pub fn certificate_verify_message(transcript_hash: &[u8]) -> Vec<u8> {
    let mut message = vec![0x20u8; 64];
    message.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    message.push(0);
    message.extend_from_slice(transcript_hash);
    message
}

/// Checks the server's CertificateVerify signature under `key` with `scheme`, which must be
/// one the hello offered.
pub fn check_certificate_verify(
    key: &ServerKey,
    signature_scheme: u16,
    offered: &[u16],
    signature: &[u8],
    transcript_hash: &[u8],
) -> Result<(), Error> {
    use crate::error::Alert;
    // REALITY's server signs with its Ed25519 key whatever the browser hello offered (Xray's
    // REALITY server does), so a raw Ed25519 key skips the offer check.
    if matches!(key, ServerKey::Certificate(_)) && !offered.contains(&signature_scheme) {
        return Err(Error::protocol(
            Alert::IllegalParameter,
            "CertificateVerify scheme was not offered",
        ));
    }
    let message = certificate_verify_message(transcript_hash);
    let bad = || Error::protocol(Alert::DecryptError, "CertificateVerify does not verify");
    match key {
        ServerKey::Ed25519(public) => {
            if signature_scheme != crate::profile::scheme::ED25519 {
                return Err(bad());
            }
            if crate::sigalgs::verify_ed25519(public, &message, signature) {
                Ok(())
            } else {
                Err(bad())
            }
        }
        ServerKey::Certificate(leaf) => {
            let algorithm =
                crate::sigalgs::for_certificate_verify(signature_scheme).ok_or(Error::protocol(
                    Alert::HandshakeFailure,
                    "unsupported CertificateVerify scheme",
                ))?;
            let leaf = CertificateDer::from(leaf.as_slice());
            let certificate = webpki::EndEntityCert::try_from(&leaf)
                .map_err(|error| Error::Certificate(format!("leaf: {error}")))?;
            certificate
                .verify_signature(algorithm, &message, signature)
                .map_err(|_| bad())
        }
    }
}
