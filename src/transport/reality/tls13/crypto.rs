// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! TLS 1.3 HKDF, transcript, and AEAD helpers.

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce, Tag};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::{debug, warn};

use crate::error::{Result, ZrayError};

const HASH_LEN: usize = 32;
const AEAD_KEY_LEN: usize = 16;
const AEAD_IV_LEN: usize = 12;
const TLS13_PREFIX: &[u8] = b"tls13 ";

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug)]
pub struct Transcript {
    bytes: Vec<u8>,
}

impl Transcript {
    pub fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    pub fn append(&mut self, message: &[u8]) {
        self.bytes.extend_from_slice(message);
    }

    pub fn hash(&self) -> [u8; HASH_LEN] {
        Sha256::digest(&self.bytes).into()
    }
}

#[derive(Clone)]
pub struct TrafficKeys {
    cipher: Aes128Gcm,
    iv: [u8; AEAD_IV_LEN],
}

impl TrafficKeys {
    pub fn from_secret(secret: &[u8]) -> Result<Self> {
        let key = expand_label(secret, "key", &[], AEAD_KEY_LEN)?;
        let iv = expand_label(secret, "iv", &[], AEAD_IV_LEN)?;
        let cipher = Aes128Gcm::new_from_slice(&key).map_err(|_| {
            warn!(key_len = key.len(), "tls13 traffic key length is invalid");
            ZrayError::Protocol {
                protocol: "tls13",
                reason: "traffic key length is invalid",
            }
        })?;
        let mut fixed_iv = [0; AEAD_IV_LEN];
        fixed_iv.copy_from_slice(&iv);
        debug!(
            key_len = key.len(),
            iv_len = iv.len(),
            "tls13 traffic keys derived"
        );
        Ok(Self {
            cipher,
            iv: fixed_iv,
        })
    }

    pub fn seal(&self, sequence: u64, header: &[u8; 5], plaintext: &mut Vec<u8>) -> Result<()> {
        let nonce = self.nonce(sequence);
        let tag = self
            .cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), header, plaintext)
            .map_err(|_| {
                warn!(
                    plain_len = plaintext.len(),
                    "tls13 record encryption failed"
                );
                ZrayError::Protocol {
                    protocol: "tls13",
                    reason: "record encryption failed",
                }
            })?;
        plaintext.extend_from_slice(&tag);
        Ok(())
    }

    pub fn open(&self, sequence: u64, header: &[u8; 5], ciphertext: &mut Vec<u8>) -> Result<()> {
        if ciphertext.len() < 16 {
            warn!(
                cipher_len = ciphertext.len(),
                "tls13 record ciphertext is too short"
            );
            return Err(ZrayError::Protocol {
                protocol: "tls13",
                reason: "record ciphertext is too short",
            });
        }
        let tag_offset = ciphertext.len() - 16;
        let tag = Tag::clone_from_slice(&ciphertext[tag_offset..]);
        ciphertext.truncate(tag_offset);
        let nonce = self.nonce(sequence);
        self.cipher
            .decrypt_in_place_detached(Nonce::from_slice(&nonce), header, ciphertext, &tag)
            .map_err(|_| {
                warn!(
                    cipher_len = ciphertext.len(),
                    "tls13 record decryption failed"
                );
                ZrayError::Protocol {
                    protocol: "tls13",
                    reason: "record decryption failed",
                }
            })
    }

    fn nonce(&self, sequence: u64) -> [u8; AEAD_IV_LEN] {
        let mut nonce = self.iv;
        let seq = sequence.to_be_bytes();
        for (dst, src) in nonce[AEAD_IV_LEN - 8..].iter_mut().zip(seq) {
            *dst ^= src;
        }
        nonce
    }
}

#[derive(Clone, Debug)]
pub struct KeySchedule {
    handshake_secret: Vec<u8>,
}

impl KeySchedule {
    pub fn new(shared_secret: &[u8]) -> Result<Self> {
        let early_secret = hkdf_extract(&[0; HASH_LEN], &[]);
        let derived = derive_secret(&early_secret, "derived", &empty_hash())?;
        let handshake_secret = hkdf_extract(shared_secret, &derived);
        Ok(Self { handshake_secret })
    }

    pub fn handshake_traffic_secrets(
        &self,
        transcript_hash: &[u8; HASH_LEN],
    ) -> Result<(Vec<u8>, Vec<u8>, MasterSecret)> {
        let client = derive_secret(&self.handshake_secret, "c hs traffic", transcript_hash)?;
        let server = derive_secret(&self.handshake_secret, "s hs traffic", transcript_hash)?;
        let derived = derive_secret(&self.handshake_secret, "derived", &empty_hash())?;
        let master_secret = hkdf_extract(&[0; HASH_LEN], &derived);
        Ok((
            client,
            server,
            MasterSecret {
                secret: master_secret,
            },
        ))
    }
}

#[derive(Clone, Debug)]
pub struct MasterSecret {
    secret: Vec<u8>,
}

impl MasterSecret {
    pub fn application_traffic_secrets(
        &self,
        transcript_hash: &[u8; HASH_LEN],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let client = derive_secret(&self.secret, "c ap traffic", transcript_hash)?;
        let server = derive_secret(&self.secret, "s ap traffic", transcript_hash)?;
        Ok((client, server))
    }
}

pub fn finished_verify_data(base_key: &[u8], transcript_hash: &[u8; HASH_LEN]) -> Result<Vec<u8>> {
    let finished_key = expand_label(base_key, "finished", &[], HASH_LEN)?;
    let mut mac = <HmacSha256 as hmac::KeyInit>::new_from_slice(&finished_key).map_err(|_| {
        warn!(
            key_len = finished_key.len(),
            "tls13 finished key length is invalid"
        );
        ZrayError::Protocol {
            protocol: "tls13",
            reason: "finished key length is invalid",
        }
    })?;
    mac.update(transcript_hash);
    Ok(mac.finalize().into_bytes().to_vec())
}

pub fn verify_finished(
    base_key: &[u8],
    transcript_hash: &[u8; HASH_LEN],
    received: &[u8],
) -> Result<()> {
    let expected = finished_verify_data(base_key, transcript_hash)?;
    if expected.ct_eq(received).into() {
        debug!(verify_len = received.len(), "tls13 finished verified");
        Ok(())
    } else {
        warn!(
            verify_len = received.len(),
            "tls13 finished verification failed"
        );
        Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "finished verification failed",
        })
    }
}

pub fn expand_label(secret: &[u8], label: &str, context: &[u8], len: usize) -> Result<Vec<u8>> {
    if TLS13_PREFIX.len() + label.len() > u8::MAX as usize || context.len() > u8::MAX as usize {
        warn!(
            label_len = label.len(),
            context_len = context.len(),
            "tls13 hkdf label is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "hkdf label is invalid",
        });
    }
    let mut info = Vec::with_capacity(2 + 1 + TLS13_PREFIX.len() + label.len() + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((TLS13_PREFIX.len() + label.len()) as u8);
    info.extend_from_slice(TLS13_PREFIX);
    info.extend_from_slice(label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let hkdf = Hkdf::<Sha256>::from_prk(secret).map_err(|_| {
        warn!(secret_len = secret.len(), "tls13 hkdf secret is invalid");
        ZrayError::Protocol {
            protocol: "tls13",
            reason: "hkdf secret is invalid",
        }
    })?;
    let mut out = vec![0; len];
    hkdf.expand(&info, &mut out).map_err(|_| {
        warn!(output_len = len, "tls13 hkdf expand failed");
        ZrayError::Protocol {
            protocol: "tls13",
            reason: "hkdf expand failed",
        }
    })?;
    Ok(out)
}

fn derive_secret(secret: &[u8], label: &str, transcript_hash: &[u8; HASH_LEN]) -> Result<Vec<u8>> {
    expand_label(secret, label, transcript_hash, HASH_LEN)
}

fn hkdf_extract(input_key_material: &[u8], salt: &[u8]) -> Vec<u8> {
    Hkdf::<Sha256>::extract(Some(salt), input_key_material)
        .0
        .to_vec()
}

fn empty_hash() -> [u8; HASH_LEN] {
    Sha256::digest([]).into()
}

impl core::fmt::Debug for TrafficKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TrafficKeys")
            .field("iv_len", &self.iv.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8448, section 3 (simple 1-RTT handshake).
    const SHARED_SECRET: &str = "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d";
    const HELLO_HASH: &str = "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8";
    const CLIENT_SECRET: &str = "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21";
    const SERVER_SECRET: &str = "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38";
    const MASTER_SECRET: &str = "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919";

    #[test]
    fn handshake_secrets_match_rfc_8448() {
        let shared = hex::decode(SHARED_SECRET).unwrap();
        let hash: [u8; HASH_LEN] = hex::decode(HELLO_HASH).unwrap().try_into().unwrap();
        let (client, server, master) = KeySchedule::new(&shared)
            .unwrap()
            .handshake_traffic_secrets(&hash)
            .unwrap();
        assert_eq!(hex::encode(client), CLIENT_SECRET);
        assert_eq!(hex::encode(server), SERVER_SECRET);
        assert_eq!(hex::encode(master.secret), MASTER_SECRET);
    }

    #[test]
    fn server_handshake_keys_match_rfc_8448() {
        let secret = hex::decode(SERVER_SECRET).unwrap();
        let key = expand_label(&secret, "key", &[], 16).unwrap();
        let iv = expand_label(&secret, "iv", &[], 12).unwrap();
        assert_eq!(hex::encode(key), "3fce516009c21727d0f2e4e86ee403bc");
        assert_eq!(hex::encode(iv), "5d313eb2671276ee13000b30");
    }
}
