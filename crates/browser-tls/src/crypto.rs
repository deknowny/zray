//! TLS cryptography on rock: the suite's hash, HKDF-Expand-Label, the key schedule
//! (RFC 8446 §7.1), the TLS 1.2 PRF (RFC 5246 §5) and the record AEADs of both versions.

use rock::aead::aes_gcm::{self, Aes128Gcm, Aes256Gcm};
use rock::aead::chacha20poly1305;
use rock::hash::Hash;
use rock::hkdf;
use rock::hmac;
use rock::sha2::{Sha256, Sha384};
use zeroize::Zeroizing;

use crate::Error;
use crate::error::Alert;
use crate::profile::suite;

/// Secret bytes, wiped when dropped. They live on the heap, so a move (out of a `Result`, into a
/// struct) copies the pointer and leaves nothing behind.
pub type SecretBytes = Zeroizing<Vec<u8>>;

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
    pub fn extract(self, salt: &[u8], ikm: &[u8]) -> SecretBytes {
        // RFC 5869: HMAC(salt, ikm); rock's Prk keeps it opaque, so compute the HMAC directly.
        self.hmac(salt, &[ikm]).into()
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

    /// The TLS 1.2 PRF: P_hash(secret, label + seed) (RFC 5246 §5).
    #[must_use]
    pub fn prf(self, secret: &[u8], label: &[u8], seed: &[&[u8]], len: usize) -> SecretBytes {
        let mut seeds = vec![label];
        seeds.extend_from_slice(seed);
        let mut chain = self.hmac(secret, &seeds);
        // Never grows: that would leave the old buffer behind.
        let mut out = SecretBytes::new(Vec::with_capacity(len + self.len()));
        while out.len() < len {
            let mut parts = vec![&chain[..]];
            parts.extend_from_slice(&seeds);
            out.extend_from_slice(&SecretBytes::new(self.hmac(secret, &parts)));
            chain = self.hmac(secret, &[&chain]);
        }
        out.truncate(len);
        out
    }

    /// HKDF-Expand(prk, info, len).
    pub fn expand(self, prk: &[u8], info: &[&[u8]], len: usize) -> SecretBytes {
        fn run<H: Hash>(prk: &[u8], info: &[&[u8]], len: usize) -> SecretBytes {
            let prk = hkdf::Prk::<H>::from_secret(prk);
            let mut out = SecretBytes::new(vec![0; len]);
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
    pub fn expand_label(
        self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> SecretBytes {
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
    pub fn derive_secret(self, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> SecretBytes {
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
    /// The key is built in place: `from_slice(..).expect(..)` would move it out of its `Result` and
    /// leave a copy behind.
    fn new(suite: CipherSuite, key: &[u8]) -> Self {
        match suite {
            CipherSuite::Aes128GcmSha256 => {
                Self::Aes128(Aes128Gcm::new(key.try_into().expect("16-byte key")))
            }
            CipherSuite::Aes256GcmSha384 => {
                Self::Aes256(Aes256Gcm::new(key.try_into().expect("32-byte key")))
            }
            CipherSuite::Chacha20Poly1305Sha256 => Self::Chacha(chacha20poly1305::Key::new(
                *<&[u8; 32]>::try_from(key).expect("32-byte key"),
            )),
        }
    }

    /// Encrypts `buffer` in place and appends the tag.
    fn seal(&self, nonce: [u8; 12], aad: &[u8], buffer: &mut Vec<u8>) {
        let tag = self.seal_in_place(nonce, aad, buffer);
        buffer.extend_from_slice(&tag);
    }

    /// Encrypts `buffer` in place; returns the tag.
    fn seal_in_place(&self, nonce: [u8; 12], aad: &[u8], buffer: &mut [u8]) -> [u8; TAG_LEN] {
        match self {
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
        }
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

/// How a record is laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Layout {
    /// The content type is encrypted; the header is the AAD.
    Tls13,
    /// The content type is in the header; with AES-GCM the nonce's last 8 bytes go in front of
    /// the ciphertext (RFC 5288, RFC 7905).
    Tls12 { explicit_nonce: bool },
}

/// Length of the explicit nonce of AES-GCM in TLS 1.2.
const EXPLICIT_NONCE_LEN: usize = 8;

/// One direction's record protection: key, IV, sequence number.
pub struct DirectionKeys {
    aead: Aead,
    iv: [u8; 12],
    sequence: u64,
    suite: CipherSuite,
    secret: SecretBytes,
    layout: Layout,
}

impl std::fmt::Debug for DirectionKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DirectionKeys")
            .field("suite", &self.suite)
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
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
            secret: secret.to_vec().into(),
            layout: Layout::Tls13,
        }
    }

    /// TLS 1.2 keys: `suite` stands for its AEAD and hash; `iv` has 4 bytes for AES-GCM and 12
    /// for ChaCha20-Poly1305.
    pub(crate) fn tls12(suite: CipherSuite, key: &[u8], iv: &[u8]) -> Self {
        let mut full = [0u8; 12];
        full[..iv.len()].copy_from_slice(iv);
        Self {
            aead: Aead::new(suite, key),
            iv: full,
            sequence: 0,
            suite,
            secret: SecretBytes::default(),
            layout: Layout::Tls12 {
                explicit_nonce: suite != CipherSuite::Chacha20Poly1305Sha256,
            },
        }
    }

    #[must_use]
    pub fn is_tls13(&self) -> bool {
        self.layout == Layout::Tls13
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
    /// appended (TLSInnerPlaintext); returns the full record with header. TLS 1.2 has no padding:
    /// there it is dropped.
    pub fn seal_record(&mut self, inner: Vec<u8>) -> Vec<u8> {
        if let Layout::Tls12 { explicit_nonce } = self.layout {
            return self.seal_tls12(inner, explicit_nonce);
        }
        let mut record = Vec::new();
        self.seal_tls13(&[&inner], 0, &mut record);
        record
    }

    /// Appends one protected record to `out`: `content` of this type with `padding` zeros after
    /// it. The same record as of [`DirectionKeys::seal_record`], without a copy on the way.
    pub fn seal_into(&mut self, content: &[u8], kind: u8, padding: usize, out: &mut Vec<u8>) {
        if let Layout::Tls12 { explicit_nonce } = self.layout {
            let inner = [content, &[kind]].concat();
            out.extend_from_slice(&self.seal_tls12(inner, explicit_nonce));
        } else {
            self.seal_tls13(&[content, &[kind]], padding, out);
        }
    }

    /// `inner` in parts, with `padding` zeros after it, encrypted where it is written.
    /// Until then `out` holds plaintext: a failure must stay a panic, or it could be sent.
    fn seal_tls13(&mut self, inner: &[&[u8]], padding: usize, out: &mut Vec<u8>) {
        let length = inner.iter().map(|part| part.len()).sum::<usize>() + padding + TAG_LEN;
        let header = [0x17, 0x03, 0x03, (length >> 8) as u8, length as u8];
        out.reserve(header.len() + length);
        out.extend_from_slice(&header);
        let start = out.len();
        for part in inner {
            out.extend_from_slice(part);
        }
        out.resize(out.len() + padding, 0);
        let nonce = self.nonce();
        self.sequence += 1;
        let tag = self.aead.seal_in_place(nonce, &header, &mut out[start..]);
        out.extend_from_slice(&tag);
    }

    /// A record sealed step by step in buffers of its own, to compare with.
    #[cfg(test)]
    pub(crate) fn seal_apart(&mut self, content: &[u8], kind: u8, padding: usize) -> Vec<u8> {
        let mut inner = [content, &[kind], &vec![0; padding]].concat();
        if let Layout::Tls12 { explicit_nonce } = self.layout {
            return self.seal_tls12(inner, explicit_nonce);
        }
        let length = inner.len() + TAG_LEN;
        let header = [0x17, 0x03, 0x03, (length >> 8) as u8, length as u8];
        let nonce = self.nonce();
        self.sequence += 1;
        self.aead.seal(nonce, &header, &mut inner);
        [&header[..], &inner].concat()
    }

    fn seal_tls12(&mut self, mut content: Vec<u8>, explicit_nonce: bool) -> Vec<u8> {
        while content.last() == Some(&0) {
            content.pop();
        }
        let content_type = content.pop().expect("a content type ends the plaintext");
        let nonce = self.nonce();
        let aad = self.tls12_aad(content_type, content.len());
        self.sequence += 1;
        self.aead.seal(nonce, &aad, &mut content);
        // With AES-GCM the IV ends in zeros, so the nonce ends in the sequence number, which is
        // what browsers send.
        let explicit = if explicit_nonce { &nonce[4..] } else { &[] };
        let length = explicit.len() + content.len();
        let mut record = Vec::with_capacity(5 + length);
        record.extend_from_slice(&[content_type, 3, 3, (length >> 8) as u8, length as u8]);
        record.extend_from_slice(explicit);
        record.extend_from_slice(&content);
        record
    }

    fn tls12_aad(&self, content_type: u8, length: usize) -> [u8; 13] {
        let mut aad = [0u8; 13];
        aad[..8].copy_from_slice(&self.sequence.to_be_bytes());
        aad[8..].copy_from_slice(&[content_type, 3, 3, (length >> 8) as u8, length as u8]);
        aad
    }

    fn open_tls12(
        &mut self,
        content_type: u8,
        mut body: Vec<u8>,
        explicit_nonce: bool,
    ) -> Result<Vec<u8>, Error> {
        let explicit = if explicit_nonce {
            EXPLICIT_NONCE_LEN
        } else {
            0
        };
        if body.len() < explicit + TAG_LEN {
            return Err(Error::protocol(Alert::BadRecordMac, "record too short"));
        }
        let mut nonce = self.nonce();
        if explicit_nonce {
            nonce[4..].copy_from_slice(&body[..explicit]);
            body.drain(..explicit);
        }
        let aad = self.tls12_aad(content_type, body.len() - TAG_LEN);
        self.aead.open(nonce, &aad, &mut body)?;
        self.sequence += 1;
        body.push(content_type);
        Ok(body)
    }

    /// Whether a record with this type in its header carries ciphertext (`false`: skip it).
    pub(crate) fn expects(&self, content_type: u8) -> Result<bool, Error> {
        match (content_type, self.is_tls13()) {
            (crate::record::CHANGE_CIPHER_SPEC, true) => Ok(false),
            (crate::record::APPLICATION_DATA, _)
            | (crate::record::ALERT | crate::record::HANDSHAKE, false) => Ok(true),
            _ => Err(Error::protocol(
                Alert::UnexpectedMessage,
                "unexpected record after the handshake",
            )),
        }
    }

    /// Opens a record body under `header`; returns TLSInnerPlaintext (with TLS 1.2 the content
    /// and the header's type).
    pub fn open_record(&mut self, header: &[u8; 5], mut body: Vec<u8>) -> Result<Vec<u8>, Error> {
        if let Layout::Tls12 { explicit_nonce } = self.layout {
            return self.open_tls12(header[0], body, explicit_nonce);
        }
        let nonce = self.nonce();
        self.aead.open(nonce, header, &mut body)?;
        self.sequence += 1;
        Ok(body)
    }
}

/// The key schedule's secrets for one connection.
pub struct Schedule {
    pub hash: HashAlg,
    early: SecretBytes,
    handshake: Option<SecretBytes>,
    master: Option<SecretBytes>,
}

impl std::fmt::Debug for Schedule {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Schedule")
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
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
    pub fn resumption_binder_key(&self) -> SecretBytes {
        let empty = self.hash.digest(b"");
        self.hash.derive_secret(&self.early, b"res binder", &empty)
    }

    /// Mixes in the (EC)DHE shared secret; returns (client, server) handshake traffic secrets.
    pub fn handshake(
        &mut self,
        shared: &[u8],
        transcript_hash: &[u8],
    ) -> (SecretBytes, SecretBytes) {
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
    pub fn application(&mut self, transcript_hash: &[u8]) -> (SecretBytes, SecretBytes) {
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

    /// The exporter master secret for the transcript through the server Finished.
    #[must_use]
    pub fn exporter_master(&self, transcript_hash: &[u8]) -> SecretBytes {
        let master = self.master.as_ref().expect("master secret first");
        self.hash
            .derive_secret(master, b"exp master", transcript_hash)
    }

    /// The resumption master secret for the transcript through the client Finished.
    #[must_use]
    pub fn resumption_master(&self, transcript_hash: &[u8]) -> SecretBytes {
        let master = self.master.as_ref().expect("master secret first");
        self.hash
            .derive_secret(master, b"res master", transcript_hash)
    }
}

/// The PSK of a ticket: HKDF-Expand-Label(resumption_master, "resumption", nonce, Hash.len).
#[must_use]
pub fn ticket_psk(hash: HashAlg, resumption_master: &[u8], nonce: &[u8]) -> SecretBytes {
    hash.expand_label(resumption_master, b"resumption", nonce, hash.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sealed where it is sent from, a record is the same as sealed apart.
    #[test]
    fn a_record_is_the_same_wherever_it_is_sealed() {
        for suite in [
            CipherSuite::Aes128GcmSha256,
            CipherSuite::Aes256GcmSha384,
            CipherSuite::Chacha20Poly1305Sha256,
        ] {
            let iv = if suite == CipherSuite::Chacha20Poly1305Sha256 {
                12
            } else {
                4
            };
            let tls13 = || DirectionKeys::new(suite, &[1; 48][..suite.hash().len()]);
            let tls12 = || DirectionKeys::tls12(suite, &[4; 32][..suite.key_len()], &[5; 12][..iv]);
            for (version, mut apart, mut in_place) in
                [("1.3", tls13(), tls13()), ("1.2", tls12(), tls12())]
            {
                let (mut expected, mut out) = (b"before".to_vec(), b"before".to_vec());
                for (size, padding) in [(1, 0), (100, 31), (16_383, 1), (16_384, 0)] {
                    let content = vec![0; size];
                    expected.extend(apart.seal_apart(&content, 23, padding));
                    in_place.seal_into(&content, 23, padding, &mut out);
                    let inner = [&content[..], &[23], &vec![0; padding]].concat();
                    expected.extend(apart.seal_apart(&content, 23, padding));
                    out.extend(in_place.seal_record(inner));
                }
                assert!(out == expected, "{suite:?}, TLS {version}");
            }
        }
    }

    /// The published test vector of the TLS 1.2 PRF with SHA-256 (IETF TLS list, 2009).
    #[test]
    fn the_prf_gives_the_published_vector() {
        let secret = hex::decode("9bbe436ba940f017b17652849a71db35").unwrap();
        let seed = hex::decode("a0ba9f936cda311827a6f796ffd5198c").unwrap();
        let out = HashAlg::Sha256.prf(&secret, b"test label", &[&seed], 100);
        assert_eq!(
            hex::encode(out),
            "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a\
             6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab\
             4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff701\
             87347b66"
        );
    }

    /// Whatever byte is changed, the error is the same, and it does not spend the record's number.
    #[test]
    fn a_damaged_record_is_named_and_the_right_one_still_opens() {
        let suites = [
            CipherSuite::Aes128GcmSha256,
            CipherSuite::Aes256GcmSha384,
            CipherSuite::Chacha20Poly1305Sha256,
        ];
        for suite in suites {
            let iv = if suite == CipherSuite::Chacha20Poly1305Sha256 {
                12
            } else {
                4
            };
            let tls13 = || DirectionKeys::new(suite, &[3; 48][..suite.hash().len()]);
            let tls12 = || DirectionKeys::tls12(suite, &[4; 32][..suite.key_len()], &[5; 12][..iv]);
            let pairs = [(tls13(), tls13()), (tls12(), tls12())];
            for (mut sealer, mut opener) in pairs {
                for len in [1, 15, 16, 17, 100, 255, 256, 257, 1350, 16_384] {
                    let mut inner = vec![7; len];
                    inner.push(crate::record::APPLICATION_DATA);
                    let record = sealer.seal_record(inner.clone());
                    let header = *record.first_chunk::<5>().unwrap();
                    let body = record[5..].to_vec();
                    for at in [0, body.len() / 2, body.len() - 17, body.len() - 1] {
                        let mut damaged = body.clone();
                        damaged[at] ^= 1;
                        let error = opener.open_record(&header, damaged).unwrap_err();
                        assert_eq!(
                            error.to_string(),
                            "tls: record authentication failed (BadRecordMac)",
                            "{suite:?}, byte {at} of {len}"
                        );
                    }
                    assert_eq!(opener.open_record(&header, body).unwrap(), inner);
                }
            }
        }
    }
}
