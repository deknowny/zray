//! Signature verification on rock for X.509 chains (webpki's
//! [`SignatureVerificationAlgorithm`]) and for TLS 1.3 CertificateVerify schemes.

use rustls_pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};

use crate::profile::scheme;

#[derive(Debug, Clone, Copy)]
enum Kind {
    Ecdsa(&'static rock::ecdsa::VerificationAlgorithm),
    RsaPkcs1(rock::rsa::Digest),
    RsaPss(rock::rsa::Digest),
    Ed25519,
}

/// One rock-backed algorithm for webpki.
#[derive(Debug)]
pub struct RockAlgorithm {
    kind: Kind,
    public_key_alg: AlgorithmIdentifier,
    signature_alg: AlgorithmIdentifier,
}

/// RSA `subjectPublicKey`: DER RSAPublicKey (SEQUENCE { INTEGER n, INTEGER e }).
fn parse_rsa_public_key(der: &[u8]) -> Option<(&[u8], &[u8])> {
    fn read(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, rest) = input.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = if first & 0x80 == 0 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 3 || rest.len() < count {
                return None;
            }
            let mut len = 0usize;
            for &byte in &rest[..count] {
                len = (len << 8) | usize::from(byte);
            }
            (len, &rest[count..])
        };
        if rest.len() < len {
            return None;
        }
        Some((tag, &rest[..len], &rest[len..]))
    }
    let (tag, sequence, rest) = read(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (tag, n, rest) = read(sequence)?;
    if tag != 0x02 {
        return None;
    }
    let (tag, e, rest) = read(rest)?;
    if tag != 0x02 || !rest.is_empty() {
        return None;
    }
    Some((n, e))
}

fn verify(
    kind: Kind,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    match kind {
        Kind::Ecdsa(algorithm) => algorithm
            .verify(public_key, message, signature)
            .map_err(|_| InvalidSignature),
        Kind::RsaPkcs1(digest) | Kind::RsaPss(digest) => {
            let (n, e) = parse_rsa_public_key(public_key).ok_or(InvalidSignature)?;
            let key = rock::rsa::PublicKey::from_be_bytes(n, e).map_err(|_| InvalidSignature)?;
            let result = if matches!(kind, Kind::RsaPss(_)) {
                key.verify_pss(digest, message, signature)
            } else {
                key.verify_pkcs1v15(digest, message, signature)
            };
            result.map_err(|_| InvalidSignature)
        }
        Kind::Ed25519 => {
            rock::ed25519::verify(public_key, message, signature).map_err(|_| InvalidSignature)
        }
    }
}

impl SignatureVerificationAlgorithm for RockAlgorithm {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify(self.kind, public_key, message, signature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key_alg
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg
    }
}

use rock::ecdsa::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA384_ASN1, ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1,
};
use rock::rsa::Digest;

pub static ECDSA_P256_SHA256: RockAlgorithm = RockAlgorithm {
    kind: Kind::Ecdsa(&ECDSA_P256_SHA256_ASN1),
    public_key_alg: alg_id::ECDSA_P256,
    signature_alg: alg_id::ECDSA_SHA256,
};
pub static ECDSA_P256_SHA384: RockAlgorithm = RockAlgorithm {
    kind: Kind::Ecdsa(&ECDSA_P256_SHA384_ASN1),
    public_key_alg: alg_id::ECDSA_P256,
    signature_alg: alg_id::ECDSA_SHA384,
};
pub static ECDSA_P384_SHA256: RockAlgorithm = RockAlgorithm {
    kind: Kind::Ecdsa(&ECDSA_P384_SHA256_ASN1),
    public_key_alg: alg_id::ECDSA_P384,
    signature_alg: alg_id::ECDSA_SHA256,
};
pub static ECDSA_P384_SHA384: RockAlgorithm = RockAlgorithm {
    kind: Kind::Ecdsa(&ECDSA_P384_SHA384_ASN1),
    public_key_alg: alg_id::ECDSA_P384,
    signature_alg: alg_id::ECDSA_SHA384,
};
pub static RSA_PKCS1_SHA256: RockAlgorithm = RockAlgorithm {
    kind: Kind::RsaPkcs1(Digest::Sha256),
    public_key_alg: alg_id::RSA_ENCRYPTION,
    signature_alg: alg_id::RSA_PKCS1_SHA256,
};
pub static RSA_PKCS1_SHA384: RockAlgorithm = RockAlgorithm {
    kind: Kind::RsaPkcs1(Digest::Sha384),
    public_key_alg: alg_id::RSA_ENCRYPTION,
    signature_alg: alg_id::RSA_PKCS1_SHA384,
};
pub static RSA_PKCS1_SHA512: RockAlgorithm = RockAlgorithm {
    kind: Kind::RsaPkcs1(Digest::Sha512),
    public_key_alg: alg_id::RSA_ENCRYPTION,
    signature_alg: alg_id::RSA_PKCS1_SHA512,
};
pub static RSA_PSS_SHA256: RockAlgorithm = RockAlgorithm {
    kind: Kind::RsaPss(Digest::Sha256),
    public_key_alg: alg_id::RSA_ENCRYPTION,
    signature_alg: alg_id::RSA_PSS_SHA256,
};
pub static RSA_PSS_SHA384: RockAlgorithm = RockAlgorithm {
    kind: Kind::RsaPss(Digest::Sha384),
    public_key_alg: alg_id::RSA_ENCRYPTION,
    signature_alg: alg_id::RSA_PSS_SHA384,
};
pub static RSA_PSS_SHA512: RockAlgorithm = RockAlgorithm {
    kind: Kind::RsaPss(Digest::Sha512),
    public_key_alg: alg_id::RSA_ENCRYPTION,
    signature_alg: alg_id::RSA_PSS_SHA512,
};
pub static ED25519: RockAlgorithm = RockAlgorithm {
    kind: Kind::Ed25519,
    public_key_alg: alg_id::ED25519,
    signature_alg: alg_id::ED25519,
};

/// Every algorithm for chain verification (webpki's `supported_sig_algs`).
pub static ALL: &[&dyn SignatureVerificationAlgorithm] = &[
    &ECDSA_P256_SHA256,
    &ECDSA_P256_SHA384,
    &ECDSA_P384_SHA256,
    &ECDSA_P384_SHA384,
    &RSA_PKCS1_SHA256,
    &RSA_PKCS1_SHA384,
    &RSA_PKCS1_SHA512,
    &RSA_PSS_SHA256,
    &RSA_PSS_SHA384,
    &RSA_PSS_SHA512,
    &ED25519,
];

/// The algorithm a TLS 1.3 CertificateVerify scheme uses (RFC 8446 §4.2.3: ECDSA schemes fix
/// the curve; RSA only PSS with an rsaEncryption key; PKCS#1 v1.5 is not allowed). `None`
/// for schemes we cannot verify.
#[must_use]
pub fn for_certificate_verify(signature_scheme: u16) -> Option<&'static RockAlgorithm> {
    Some(match signature_scheme {
        scheme::ECDSA_SECP256R1_SHA256 => &ECDSA_P256_SHA256,
        scheme::ECDSA_SECP384R1_SHA384 => &ECDSA_P384_SHA384,
        scheme::RSA_PSS_RSAE_SHA256 => &RSA_PSS_SHA256,
        scheme::RSA_PSS_RSAE_SHA384 => &RSA_PSS_SHA384,
        scheme::RSA_PSS_RSAE_SHA512 => &RSA_PSS_SHA512,
        scheme::ED25519 => &ED25519,
        _ => return None,
    })
}

/// The algorithms a TLS 1.2 ServerKeyExchange scheme may mean: there ECDSA schemes do not fix the
/// curve and RSA may use PKCS#1 v1.5. Empty for schemes we cannot verify.
#[must_use]
pub fn for_server_key_exchange(signature_scheme: u16) -> Vec<&'static RockAlgorithm> {
    match signature_scheme {
        scheme::ECDSA_SECP256R1_SHA256 => vec![&ECDSA_P256_SHA256, &ECDSA_P384_SHA256],
        scheme::ECDSA_SECP384R1_SHA384 => vec![&ECDSA_P384_SHA384, &ECDSA_P256_SHA384],
        scheme::RSA_PSS_RSAE_SHA256 => vec![&RSA_PSS_SHA256],
        scheme::RSA_PSS_RSAE_SHA384 => vec![&RSA_PSS_SHA384],
        scheme::RSA_PSS_RSAE_SHA512 => vec![&RSA_PSS_SHA512],
        scheme::RSA_PKCS1_SHA256 => vec![&RSA_PKCS1_SHA256],
        scheme::RSA_PKCS1_SHA384 => vec![&RSA_PKCS1_SHA384],
        scheme::RSA_PKCS1_SHA512 => vec![&RSA_PKCS1_SHA512],
        _ => vec![],
    }
}

/// Verifies a raw-key signature (REALITY's Ed25519 key, not inside a certificate).
pub fn verify_ed25519(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify(Kind::Ed25519, public_key, message, signature).is_ok()
}
