// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! TLS 1.3 cryptography on rock: the suite's hash, HKDF-Expand-Label, the key schedule
//! (RFC 8446 §7.1) and the record AEADs.

use rock::aead::aes_gcm::{self, Aes128Gcm, Aes256Gcm};
use rock::aead::chacha20poly1305;
use rock::hash::Hash;
use rock::hkdf;
use rock::hmac;
use rock::sha2::{Sha256, Sha384};

use crate::Error;
use crate::error::Alert;
use crate::profile::suite;

/// The suite's hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
}

impl HashAlg {
    #[must_use]
    #[allow(clippy::len_without_is_empty)] // the length of a digest is never zero
    pub const fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// Hash of `data`.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).as_bytes().to_vec(),
            Self::Sha384 => Sha384::digest(data).as_bytes().to_vec(),
        }
    }

    /// HKDF-Extract(salt, ikm).
    #[must_use]
    pub fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        // RFC 5869: HMAC(salt, ikm); rock's Prk keeps it opaque, so compute the HMAC directly.
        self.hmac(salt, &[ikm])
    }

    /// HMAC(key, concat(parts)).
    #[must_use]
    pub fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        fn run<H: Hash>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let key = hmac::Key::<H>::new(key);
            let mut context = hmac::Context::with_key(&key);
            for part in parts {
                context.update(part);
            }
            context.finish().as_bytes().to_vec()
        }
        match self {
            Self::Sha256 => run::<Sha256>(key, parts),
            Self::Sha384 => run::<Sha384>(key, parts),
        }
    }

    /// HKDF-Expand(prk, info, len).
    pub fn expand(self, prk: &[u8], info: &[&[u8]], len: usize) -> Vec<u8> {
        fn run<H: Hash>(prk: &[u8], info: &[&[u8]], len: usize) -> Vec<u8> {
            let prk = hkdf::Prk::<H>::from_secret(prk);
            let mut out = vec![0u8; len];
            prk.expand(info, &mut out)
                .expect("TLS labels are far below 255 hash lengths");
            out
        }
        match self {
            Self::Sha256 => run::<Sha256>(prk, info, len),
            Self::Sha384 => run::<Sha384>(prk, info, len),
        }
    }

    /// HKDF-Expand-Label(secret, label, context, len) (RFC 8446 §7.1).
    #[must_use]
    pub fn expand_label(self, secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        let length = (len as u16).to_be_bytes();
        let label_len = [(6 + label.len()) as u8];
        let context_len = [context.len() as u8];
        self.expand(
            secret,
            &[&length, &label_len, b"tls13 ", label, &context_len, context],
            len,
        )
    }

    /// Derive-Secret(secret, label, transcript hash).
    #[must_use]
    pub fn derive_secret(self, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
        self.expand_label(secret, label, transcript_hash, self.len())
    }

    /// Finished verify data: HMAC(finished_key(base_key), transcript hash).
    #[must_use]
    pub fn finished(self, base_key: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
        let key = self.expand_label(base_key, b"finished", b"", self.len());
        self.hmac(&key, &[transcript_hash])
    }
}

/// A TLS 1.3 cipher suite this client implements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    Chacha20Poly1305Sha256,
}

impl CipherSuite {
    pub fn from_id(id: u16) -> Result<Self, Error> {
        match id {
            suite::AES_128_GCM_SHA256 => Ok(Self::Aes128GcmSha256),
            suite::AES_256_GCM_SHA384 => Ok(Self::Aes256GcmSha384),
            suite::CHACHA20_POLY1305_SHA256 => Ok(Self::Chacha20Poly1305Sha256),
            _ => Err(Error::protocol(
                Alert::IllegalParameter,
                "server chose a cipher suite we did not offer",
            )),
        }
    }

    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => suite::AES_128_GCM_SHA256,
            Self::Aes256GcmSha384 => suite::AES_256_GCM_SHA384,
            Self::Chacha20Poly1305Sha256 => suite::CHACHA20_POLY1305_SHA256,
        }
    }

    #[must_use]
    pub const fn hash(self) -> HashAlg {
        match self {
            Self::Aes256GcmSha384 => HashAlg::Sha384,
            _ => HashAlg::Sha256,
        }
    }

    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            _ => 32,
        }
    }
}

/// An AEAD key with its static IV.
pub enum Aead {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    Chacha(chacha20poly1305::Key),
}

impl std::fmt::Debug for Aead {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Aead(<key redacted>)")
    }
}

/// Tag length of every TLS 1.3 AEAD here.
pub const TAG_LEN: usize = 16;

impl Aead {
    fn new(suite: CipherSuite, key: &[u8]) -> Self {
        match suite {
            CipherSuite::Aes128GcmSha256 => {
                Self::Aes128(Aes128Gcm::from_slice(key).expect("16-byte key"))
            }
            CipherSuite::Aes256GcmSha384 => {
                Self::Aes256(Aes256Gcm::from_slice(key).expect("32-byte key"))
            }
            CipherSuite::Chacha20Poly1305Sha256 => {
                Self::Chacha(chacha20poly1305::Key::copy_from_slice(key).expect("32-byte key"))
            }
        }
    }

    /// Encrypts `buffer` in place and appends the tag.
    fn seal(&self, nonce: [u8; 12], aad: &[u8], buffer: &mut Vec<u8>) {
        let tag: [u8; TAG_LEN] = match self {
            Self::Aes128(key) => {
                key.seal_in_place_detached(&nonce, aad, buffer)
                    .expect("record below the AEAD limit")
                    .0
            }
            Self::Aes256(key) => {
                key.seal_in_place_detached(&nonce, aad, buffer)
                    .expect("record below the AEAD limit")
                    .0
            }
            Self::Chacha(key) => {
                let tag = key
                    .seal_in_place_detached(chacha20poly1305::Nonce::from(nonce), aad, buffer)
                    .expect("record below the AEAD limit");
                *tag.as_bytes()
            }
        };
        buffer.extend_from_slice(&tag);
    }

    /// Checks and strips the tag, decrypting `buffer` in place.
    fn open(&self, nonce: [u8; 12], aad: &[u8], buffer: &mut Vec<u8>) -> Result<(), Error> {
        let bad = || Error::protocol(Alert::BadRecordMac, "record authentication failed");
        if buffer.len() < TAG_LEN {
            return Err(bad());
        }
        let split = buffer.len() - TAG_LEN;
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&buffer[split..]);
        buffer.truncate(split);
        match self {
            Self::Aes128(key) => key
                .open_in_place_detached(&nonce, aad, buffer, &aes_gcm::Tag(tag))
                .map_err(|_| bad()),
            Self::Aes256(key) => key
                .open_in_place_detached(&nonce, aad, buffer, &aes_gcm::Tag(tag))
                .map_err(|_| bad()),
            Self::Chacha(key) => key
                .open_in_place_detached(
                    chacha20poly1305::Nonce::from(nonce),
                    aad,
                    buffer,
                    &chacha20poly1305::Tag::from(tag),
                )
                .map_err(|_| bad()),
        }
    }
}

/// One direction's record protection: key, IV, sequence number.
#[derive(Debug)]
pub struct DirectionKeys {
    aead: Aead,
    iv: [u8; 12],
    sequence: u64,
    suite: CipherSuite,
    secret: Vec<u8>,
}

impl DirectionKeys {
    /// Keys from a traffic secret (RFC 8446 §7.3).
    #[must_use]
    pub fn new(suite: CipherSuite, secret: &[u8]) -> Self {
        let hash = suite.hash();
        let key = hash.expand_label(secret, b"key", b"", suite.key_len());
        let iv_bytes = hash.expand_label(secret, b"iv", b"", 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_bytes);
        Self {
            aead: Aead::new(suite, &key),
            iv,
            sequence: 0,
            suite,
            secret: secret.to_vec(),
        }
    }

    /// The next traffic secret after a KeyUpdate.
    #[must_use]
    pub fn updated(&self) -> Self {
        let next = self.suite.hash().expand_label(
            &self.secret,
            b"traffic upd",
            b"",
            self.suite.hash().len(),
        );
        Self::new(self.suite, &next)
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        for (byte, sequence) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
            *byte ^= sequence;
        }
        nonce
    }

    /// Protects one record: `inner` is the plaintext with its content type and padding
    /// appended (TLSInnerPlaintext); returns the full record with header.
    pub fn seal_record(&mut self, mut inner: Vec<u8>) -> Vec<u8> {
        let length = inner.len() + TAG_LEN;
        let header = [0x17, 0x03, 0x03, (length >> 8) as u8, length as u8];
        let nonce = self.nonce();
        self.sequence += 1;
        self.aead.seal(nonce, &header, &mut inner);
        let mut record = Vec::with_capacity(5 + inner.len());
        record.extend_from_slice(&header);
        record.extend_from_slice(&inner);
        record
    }

    /// Opens a record body under `header`; returns TLSInnerPlaintext.
    pub fn open_record(&mut self, header: &[u8; 5], mut body: Vec<u8>) -> Result<Vec<u8>, Error> {
        let nonce = self.nonce();
        self.aead.open(nonce, header, &mut body)?;
        self.sequence += 1;
        Ok(body)
    }
}

/// The key schedule's secrets for one connection.
#[derive(Debug)]
pub struct Schedule {
    pub hash: HashAlg,
    early: Vec<u8>,
    handshake: Option<Vec<u8>>,
    master: Option<Vec<u8>>,
}

impl Schedule {
    /// Starts from a PSK (resumption) or none.
    #[must_use]
    pub fn new(hash: HashAlg, psk: Option<&[u8]>) -> Self {
        let zeros = vec![0u8; hash.len()];
        let early = hash.extract(&zeros, psk.unwrap_or(&zeros));
        Self {
            hash,
            early,
            handshake: None,
            master: None,
        }
    }

    /// The PSK binder key for resumption ("res binder").
    #[must_use]
    pub fn resumption_binder_key(&self) -> Vec<u8> {
        let empty = self.hash.digest(b"");
        self.hash.derive_secret(&self.early, b"res binder", &empty)
    }

    /// Mixes in the (EC)DHE shared secret; returns (client, server) handshake traffic secrets.
    pub fn handshake(&mut self, shared: &[u8], transcript_hash: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let empty = self.hash.digest(b"");
        let derived = self.hash.derive_secret(&self.early, b"derived", &empty);
        let handshake = self.hash.extract(&derived, shared);
        let client = self
            .hash
            .derive_secret(&handshake, b"c hs traffic", transcript_hash);
        let server = self
            .hash
            .derive_secret(&handshake, b"s hs traffic", transcript_hash);
        self.handshake = Some(handshake);
        (client, server)
    }

    /// The master secret; returns (client, server) application traffic secrets for the
    /// transcript through the server Finished.
    pub fn application(&mut self, transcript_hash: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let handshake = self.handshake.as_ref().expect("handshake secret first");
        let empty = self.hash.digest(b"");
        let derived = self.hash.derive_secret(handshake, b"derived", &empty);
        let zeros = vec![0u8; self.hash.len()];
        let master = self.hash.extract(&derived, &zeros);
        let client = self
            .hash
            .derive_secret(&master, b"c ap traffic", transcript_hash);
        let server = self
            .hash
            .derive_secret(&master, b"s ap traffic", transcript_hash);
        self.master = Some(master);
        (client, server)
    }

    /// The resumption master secret for the transcript through the client Finished.
    #[must_use]
    pub fn resumption_master(&self, transcript_hash: &[u8]) -> Vec<u8> {
        let master = self.master.as_ref().expect("master secret first");
        self.hash
            .derive_secret(master, b"res master", transcript_hash)
    }
}

/// The PSK of a ticket: HKDF-Expand-Label(resumption_master, "resumption", nonce, Hash.len).
#[must_use]
pub fn ticket_psk(hash: HashAlg, resumption_master: &[u8], nonce: &[u8]) -> Vec<u8> {
    hash.expand_label(resumption_master, b"resumption", nonce, hash.len())
}
