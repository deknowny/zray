//! The server's proof, hidden in its certificate.
//!
//! The certificate is made for the connection and holds an Ed25519 key. Where a CA's signature
//! belongs, it has HMAC-SHA512 of that key, under the secret of the hello. Names, dates and
//! issuers mean nothing here. The TLS client then checks the handshake against the key as usual.

use rock::hmac;
use rock::sha2::Sha512;
use zray_browser_tls::Error;
use zray_browser_tls::verify::{ServerCertVerifier, ServerKey, VerifyContext};

use super::keys::PublicKeyBytes;
use super::mark::secret;
use crate::der::{find, tag};

/// id-Ed25519, 1.3.101.112 (RFC 8410).
const ED25519: [u8; 3] = [0x2b, 0x65, 0x70];

/// Accepts one server, by its proof alone.
#[derive(Debug)]
pub(super) struct Verifier {
    pub server: PublicKeyBytes,
}

impl ServerCertVerifier for Verifier {
    fn verify(&self, context: &VerifyContext<'_>) -> Result<ServerKey, Error> {
        let private = context.x25519_private.ok_or(Error::InvalidInput(
            "REALITY: a hello without an X25519 key",
        ))?;
        let secret = secret(context.client_hello, &private, &self.server)?;
        context
            .chain
            .first()
            .and_then(|certificate| proven_key(certificate, &secret))
            .map(ServerKey::Ed25519)
            .ok_or_else(|| {
                Error::Certificate(
                    "not the REALITY server but a website: pbk or sid is wrong, the clock is off, \
                     or somebody is in between"
                        .into(),
                )
            })
    }
}

/// The certificate's key, if whoever made the certificate knows the secret.
fn proven_key(certificate: &[u8], secret: &[u8; 32]) -> Option<[u8; 32]> {
    let (key, signature) = key_and_signature(certificate)?;
    hmac::verify(&hmac::Key::<Sha512>::new(secret), &key, signature).ok()?;
    Some(key)
}

/// Takes an Ed25519 certificate apart (RFC 5280, 4.1).
fn key_and_signature(mut certificate: &[u8]) -> Option<([u8; 32], &[u8])> {
    let mut outer = find(&mut certificate, tag::SEQUENCE)?;
    let mut body = find(&mut outer, tag::SEQUENCE)?;
    let signature = whole_bytes(find(&mut outer, tag::BIT_STRING)?)?;
    // Before the key: signature algorithm, issuer, dates, subject.
    for _ in 0..4 {
        find(&mut body, tag::SEQUENCE)?;
    }
    let mut key_info = find(&mut body, tag::SEQUENCE)?;
    let mut algorithm = find(&mut key_info, tag::SEQUENCE)?;
    if find(&mut algorithm, tag::OBJECT_ID)? != ED25519 {
        return None;
    }
    let key = whole_bytes(find(&mut key_info, tag::BIT_STRING)?)?;
    Some((key.try_into().ok()?, signature))
}

/// A bit string starts with the number of bits to drop at its end.
const fn whole_bytes(bits: &[u8]) -> Option<&[u8]> {
    match bits {
        [0, bytes @ ..] => Some(bytes),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::keys::PrivateKey;
    use super::*;

    const CLIENT: [u8; 32] = [0x17; 32];
    const SERVER: [u8; 32] = [0x42; 32];
    const KEY: [u8; 32] = [0x5a; 32];

    fn der(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
        let contents = contents.concat();
        let mut out = vec![tag, 0x82];
        out.extend((contents.len() as u16).to_be_bytes());
        out.extend(contents);
        out
    }

    fn certificate(algorithm: &[u8], key: &[u8], signature: &[u8]) -> Vec<u8> {
        let algorithm = der(tag::SEQUENCE, &[&der(tag::OBJECT_ID, &[algorithm])]);
        let empty = der(tag::SEQUENCE, &[]);
        let key_info = der(
            tag::SEQUENCE,
            &[&algorithm, &der(tag::BIT_STRING, &[&[0], key])],
        );
        let version = der(0xa0, &[&[2, 1, 2]]);
        let body = der(
            tag::SEQUENCE,
            &[
                &version,
                &[2, 1, 0],
                &algorithm,
                &empty,
                &empty,
                &empty,
                &key_info,
            ],
        );
        der(
            tag::SEQUENCE,
            &[&body, &algorithm, &der(tag::BIT_STRING, &[&[0], signature])],
        )
    }

    fn hello() -> Vec<u8> {
        let mut hello = vec![7; 300];
        hello[38] = 32;
        hello
    }

    /// The signature a server puts under `key`.
    fn proof(key: &[u8]) -> Vec<u8> {
        let client = PrivateKey::from_bytes(CLIENT).public_key();
        let secret = secret(&hello(), &SERVER, &client).unwrap();
        hmac::sign(&hmac::Key::<Sha512>::new(&secret[..]), key)
            .as_bytes()
            .to_vec()
    }

    fn judge(chain: &[Vec<u8>], private: Option<[u8; 32]>) -> Result<ServerKey, Error> {
        let verifier = Verifier {
            server: PrivateKey::from_bytes(SERVER).public_key(),
        };
        verifier.verify(&VerifyContext {
            chain,
            server_name: "site.test",
            ocsp: None,
            client_hello: &hello(),
            x25519_private: private,
            unix_time: Duration::ZERO,
        })
    }

    #[test]
    fn the_server_is_known_by_its_proof() {
        let chain = [certificate(&ED25519, &KEY, &proof(&KEY))];
        assert!(matches!(judge(&chain, Some(CLIENT)), Ok(ServerKey::Ed25519(key)) if key == KEY));
    }

    #[test]
    fn everybody_else_is_refused() {
        let good = proof(&KEY);
        let mut bent = good.clone();
        bent[63] ^= 1;
        for (case, chain) in [
            ("no certificate", vec![]),
            ("not a certificate", vec![vec![0x30]]),
            ("a changed proof", vec![certificate(&ED25519, &KEY, &bent)]),
            (
                "a cut proof",
                vec![certificate(&ED25519, &KEY, &good[..63])],
            ),
            ("no proof", vec![certificate(&ED25519, &KEY, &[])]),
            ("another key", vec![certificate(&ED25519, &[1; 32], &good)]),
            (
                "another kind of key",
                vec![certificate(&[0x2b, 0x65, 0x71], &KEY, &good)],
            ),
            (
                "a short key",
                vec![certificate(&ED25519, &KEY[1..], &proof(&KEY[1..]))],
            ),
            (
                "the proof in the second certificate",
                vec![
                    certificate(&ED25519, &KEY, &bent),
                    certificate(&ED25519, &KEY, &good),
                ],
            ),
        ] {
            let verdict = judge(&chain, Some(CLIENT));
            assert!(matches!(verdict, Err(Error::Certificate(_))), "{case}");
        }
        let chain = [certificate(&ED25519, &KEY, &good)];
        assert!(matches!(
            judge(&chain, Some([9; 32])),
            Err(Error::Certificate(_))
        ));
        assert!(matches!(judge(&chain, None), Err(Error::InvalidInput(_))));
    }

    #[test]
    fn a_cut_certificate_is_no_certificate() {
        let whole = certificate(&ED25519, &KEY, &proof(&KEY));
        for length in 0..whole.len() {
            assert!(
                judge(&[whole[..length].to_vec()], Some(CLIENT)).is_err(),
                "{length}"
            );
        }
    }
}
