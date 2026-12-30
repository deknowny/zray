//! A server that says what the fuzzer wants, to the handshake alone: without packets there is no
//! encryption in the way. It knows the session's secrets, so it can also say the right thing, and
//! the fuzzer gets to every stage.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use quinn_proto::crypto::Session as _;
use zray_browser_tls::Error;
use zray_browser_tls::codec::{
    handshake_message, push_block8, push_block16, push_block24, push_u16,
};
use zray_browser_tls::crypto::CipherSuite;
use zray_browser_tls::keyshare::Share;
use zray_browser_tls::profile::{ext, group, scheme, suite};
use zray_browser_tls::verify::{
    AcceptAnyChain, ServerCertVerifier, ServerKey, VerifyContext, certificate_verify_message,
};

use crate::arrivals::Arrivals;

use super::{
    CERTIFICATE, CERTIFICATE_VERIFY, ClientConfig, ENCRYPTED_EXTENSIONS, FINISHED, Hello,
    MAX_MESSAGE, SERVER_HELLO, Session, TRANSPORT_PARAMETERS,
};

const SEED: [u8; 32] = [7; 32];
const SUITES: [CipherSuite; 3] = [
    CipherSuite::Aes128GcmSha256,
    CipherSuite::Aes256GcmSha384,
    CipherSuite::Chacha20Poly1305Sha256,
];

/// The certificate does not matter, the key does.
#[derive(Debug)]
struct Pinned;

impl ServerCertVerifier for Pinned {
    fn verify(&self, _: &VerifyContext<'_>) -> Result<ServerKey, Error> {
        let key = rock::ed25519::SigningKey::from_seed(&SEED).public_key();
        let mut raw = [0; 32];
        raw.copy_from_slice(key.as_bytes());
        Ok(ServerKey::Ed25519(raw))
    }
}

/// What it offers matters, how it looks does not: nobody reads it.
struct AnyHello {
    alpn: [String; 1],
}

impl Hello for AnyHello {
    fn suites(&self) -> &[u16] {
        &[
            suite::AES_128_GCM_SHA256,
            suite::AES_256_GCM_SHA384,
            suite::CHACHA20_POLY1305_SHA256,
        ]
    }
    fn groups(&self) -> &[u16] {
        &[group::X25519, group::SECP256R1]
    }
    fn share_groups(&self) -> &[u16] {
        &[group::X25519]
    }
    fn schemes(&self) -> &[u16] {
        &[
            scheme::ED25519,
            scheme::ECDSA_SECP256R1_SHA256,
            scheme::RSA_PSS_RSAE_SHA256,
        ]
    }
    fn certificate_compression(&self) -> &[u16] {
        // zlib, Brotli and zstd (RFC 8879 §3).
        &[1, 2, 3]
    }
    fn alpn(&self) -> &[String] {
        &self.alpn
    }
    fn encode(&self, shares: &[Share], cookie: Option<&[u8]>, parameters: &[u8]) -> Vec<u8> {
        let mut body = parameters.to_vec();
        for share in shares {
            push_block16(&mut body, &share.public);
        }
        push_block16(&mut body, cookie.unwrap_or_default());
        handshake_message(1, &body)
    }
}

fn extension(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u16(&mut out, kind);
    push_block16(&mut out, data);
    out
}

/// ServerHello with these extensions and whatever the fuzzer adds.
fn server_hello(suite: CipherSuite, random: &[u8], extensions: &[&[u8]]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(random);
    push_block8(&mut body, &[]);
    push_u16(&mut body, suite.id());
    body.push(0);
    let version = extension(ext::SUPPORTED_VERSIONS, &[3, 4]);
    push_block16(&mut body, &[&version, &extensions.concat()[..]].concat());
    handshake_message(SERVER_HELLO, &body)
}

/// The right message for a stage, with `data` somewhere in it. The last two have no place for
/// it: they prove who the server is, and that is what [`handshake`] watches.
fn right(session: &Session, stage: u8, suite: CipherSuite, data: &[u8]) -> Option<Vec<u8>> {
    let sha256 = CipherSuite::Aes128GcmSha256.hash();
    Some(match stage {
        0 => {
            let ours = session.shares.first()?;
            let share = Share::generate(ours.group).ok()?;
            let mut entry = share.group.to_be_bytes().to_vec();
            push_block16(&mut entry, &share.public);
            // The session finds the secret itself; the schedule is read from it afterwards.
            server_hello(suite, &[5; 32], &[&extension(ext::KEY_SHARE, &entry), data])
        }
        1 => {
            let group = extension(ext::KEY_SHARE, &group::SECP256R1.to_be_bytes());
            // This "random" is what makes it a request (RFC 8446 §4.1.3).
            let random = sha256.digest(b"HelloRetryRequest");
            server_hello(suite, &random, &[&group, data])
        }
        2 => {
            let alpn = extension(ext::ALPN, b"\x00\x03\x02h3");
            let list = [alpn, extension(TRANSPORT_PARAMETERS, data)].concat();
            let mut body = Vec::new();
            push_block16(&mut body, &list);
            handshake_message(ENCRYPTED_EXTENSIONS, &body)
        }
        3 => {
            let mut entry = Vec::new();
            push_block24(&mut entry, data);
            push_block16(&mut entry, &[]);
            let mut body = vec![0];
            push_block24(&mut body, &entry);
            handshake_message(CERTIFICATE, &body)
        }
        4 => {
            let hash = session.handshake.as_ref()?.suite.hash();
            let signed = certificate_verify_message(&hash.digest(&session.transcript));
            let signature = rock::ed25519::SigningKey::from_seed(&SEED).sign(&signed);
            let mut body = scheme::ED25519.to_be_bytes().to_vec();
            push_block16(&mut body, signature.as_bytes());
            handshake_message(CERTIFICATE_VERIFY, &body)
        }
        _ => {
            let handshake = session.handshake.as_ref()?;
            let hash = handshake.suite.hash();
            let verify = hash.finished(&handshake.server, &hash.digest(&session.transcript));
            handshake_message(FINISHED, &verify)
        }
    })
}

/// Plays a server: the first byte chooses how the certificate is checked and the suite, then
/// come steps of a kind, a length and that many bytes. True: the handshake was completed.
///
/// # Panics
///
/// When something happens that must not, whatever the server says.
#[must_use]
pub fn handshake(data: &[u8]) -> bool {
    let [first, steps @ ..] = data else {
        return false;
    };
    let is_pinned = first % 2 == 0;
    let suite = SUITES[usize::from(first / 2) % SUITES.len()];
    let verifier: Arc<dyn ServerCertVerifier> = if is_pinned {
        Arc::new(Pinned)
    } else {
        Arc::new(AcceptAnyChain)
    };
    let hello = AnyHello {
        alpn: ["h3".to_owned()],
    };
    let config = ClientConfig {
        verify_name: "front.test".to_owned(),
        verifier,
        unix_time: Duration::ZERO,
        hello: Mutex::new(Some(Box::new(hello))),
        failure: Arc::new(OnceLock::new()),
        patience: Arc::new(OnceLock::new()),
        arrivals: Arrivals::default(),
    };
    let mut session = Session::new(Arc::new(config), b"parameters".to_vec()).expect("a session");
    let mut proofs = (false, false);
    let mut keys = 0;
    let mut steps = steps;
    while let [kind, length, rest @ ..] = steps {
        let (data, rest) = rest.split_at(rest.len().min(usize::from(*length)));
        steps = rest;
        let stage = kind % 8;
        let message = match stage {
            // The proofs count only when nothing half-said is before them.
            0..=5 => {
                let message = right(&session, stage, suite, data);
                if message.is_some() && session.incoming.is_empty() {
                    proofs.0 |= stage == 4;
                    proofs.1 |= stage == 5;
                }
                message.unwrap_or_default()
            }
            // A whole message of any type.
            6 => match data {
                [kind, body @ ..] => handshake_message(*kind, body),
                [] => continue,
            },
            _ => data.to_vec(),
        };
        // Half of the messages come in two pieces.
        let cut = if kind & 8 == 0 { 0 } else { message.len() / 2 };
        let (head, tail) = message.split_at(cut);
        for piece in [head, tail] {
            if session.read_handshake(piece).is_err() {
                assert!(session.config.failure.get().is_some(), "an unnamed failure");
                return false;
            }
            assert!(session.incoming.len() < MAX_MESSAGE, "a pile of data");
        }
        let mut out = Vec::new();
        while !session.outgoing.is_empty() {
            keys += usize::from(session.write_handshake(&mut out).is_some());
        }
        let is_done = !session.is_handshaking();
        let mut secret = [0; 32];
        let is_exported = session
            .export_keying_material(&mut secret, b"label", b"context")
            .is_ok();
        assert_eq!(is_exported, is_done);
        assert_eq!(session.next_1rtt_keys().is_some(), is_done);
        if is_done {
            assert_eq!(proofs, (true, true), "a server without proof");
            assert!(is_pinned && keys == 2);
            assert!(session.alpn.is_some() && session.peer_parameters.is_some());
        }
    }
    !session.is_handshaking()
}

#[cfg(test)]
mod tests {
    use super::handshake;

    /// The fuzzer can get to the end, and from there on.
    #[test]
    fn right_messages_complete_the_handshake() {
        for first in [0, 2, 4] {
            let direct = [first, 0, 0, 2, 0, 3, 1, 9, 4, 0, 5, 0];
            assert!(handshake(&direct));
            // In pieces, and with a ticket at the end.
            let pieces = [first, 8, 0, 10, 0, 11, 1, 9, 12, 0, 13, 0, 14, 1, 4];
            assert!(handshake(&pieces));
            let retry = [first, 1, 0, 0, 0, 2, 0, 3, 1, 9, 4, 0, 5, 0];
            assert!(handshake(&retry));
        }
    }

    #[test]
    fn a_missing_proof_does_not() {
        assert!(!handshake(&[0, 0, 0, 2, 0, 3, 1, 9, 5, 0]));
        assert!(!handshake(&[0, 0, 0, 2, 0, 3, 1, 9, 4, 0, 6, 1, 20]));
        assert!(!handshake(&[1, 0, 0, 2, 0, 3, 1, 9, 4, 0, 5, 0]));
    }
}
