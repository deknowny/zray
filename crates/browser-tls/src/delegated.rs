//! Delegated credentials (RFC 9345): Firefox offers them, so a server may prove itself with a
//! short-lived key that its certificate signed instead of with the certificate's own key.

use std::time::Duration;

use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm};

use crate::Error;
use crate::codec::Reader;
use crate::error::Alert;
use crate::sigalgs::for_certificate_verify;
use crate::verify::certificate_verify_message;

/// A credential may be valid for at most 7 more days.
const MAX_VALIDITY: u64 = 7 * 24 * 3600;
/// id-pe-delegationUsage, 1.3.6.1.4.1.44363.44: the certificate may sign credentials.
const DELEGATION_USAGE: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xda, 0x4b, 0x2c];
/// id-ce-keyUsage.
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];

const SEQUENCE: u8 = 0x30;
const BIT_STRING: u8 = 0x03;

/// A credential the certificate vouches for.
#[derive(Debug)]
pub(crate) struct DelegatedCredential {
    /// SubjectPublicKeyInfo, DER.
    public_key: Vec<u8>,
    /// The only scheme CertificateVerify may use.
    scheme: u16,
}

fn refused(reason: &'static str) -> Error {
    Error::protocol(Alert::IllegalParameter, reason)
}

impl DelegatedCredential {
    /// Checks the `delegated_credential` extension of the certificate `leaf`, which itself has
    /// been verified. `accepted`: the schemes offered for credentials; `offered`: the hello's
    /// signature algorithms, for the certificate's signature over the credential.
    pub(crate) fn check(
        extension: &[u8],
        leaf: &[u8],
        accepted: &[u16],
        offered: &[u16],
        unix_time: Duration,
    ) -> Result<Self, Error> {
        if accepted.is_empty() {
            return Err(Error::protocol(
                Alert::UnsupportedExtension,
                "delegated credential was not offered",
            ));
        }
        let mut reader = Reader::new(extension);
        let valid_time = u64::from(reader.u32()?);
        let scheme = reader.u16()?;
        let public_key = reader.block24()?;
        let algorithm = reader.u16()?;
        // Credential and algorithm: what the certificate signs.
        let signed = &extension[..extension.len() - reader.rest().len()];
        let signature = reader.block16()?;
        reader.finish()?;
        if !accepted.contains(&scheme) || !offered.contains(&algorithm) {
            return Err(refused("delegated credential scheme was not offered"));
        }

        let facts = Facts::read(leaf).ok_or(refused("delegated credential: certificate"))?;
        if !facts.may_delegate {
            return Err(refused("the certificate may not delegate"));
        }
        let expires = facts.not_before.saturating_add(valid_time);
        let now = unix_time.as_secs();
        if expires <= now || expires - now > MAX_VALIDITY {
            return Err(refused("delegated credential is not valid now"));
        }

        let mut message = vec![0x20u8; 64];
        message.extend_from_slice(b"TLS, server delegated credentials\0");
        message.extend_from_slice(leaf);
        message.extend_from_slice(signed);
        let bad = || Error::protocol(Alert::DecryptError, "delegated credential does not verify");
        let certificate = CertificateDer::from(leaf);
        webpki::EndEntityCert::try_from(&certificate)
            .map_err(|_| bad())?
            .verify_signature(
                for_certificate_verify(algorithm).ok_or_else(bad)?,
                &message,
                signature,
            )
            .map_err(|_| bad())?;
        Ok(Self {
            public_key: public_key.to_vec(),
            scheme,
        })
    }

    /// Checks CertificateVerify under the credential's key.
    pub(crate) fn check_certificate_verify(
        &self,
        scheme: u16,
        signature: &[u8],
        transcript_hash: &[u8],
    ) -> Result<(), Error> {
        if scheme != self.scheme {
            return Err(refused("CertificateVerify scheme is not the credential's"));
        }
        let bad = || Error::protocol(Alert::DecryptError, "CertificateVerify does not verify");
        let algorithm = for_certificate_verify(scheme).ok_or_else(bad)?;
        let key = key_bits(&self.public_key, algorithm.public_key_alg_id().as_ref());
        algorithm
            .verify_signature(
                key.ok_or_else(bad)?,
                &certificate_verify_message(transcript_hash),
                signature,
            )
            .map_err(|_| bad())
    }
}

/// The key inside a SubjectPublicKeyInfo of the wanted algorithm.
fn key_bits<'a>(spki: &'a [u8], algorithm: &[u8]) -> Option<&'a [u8]> {
    let mut outer = Der(spki);
    let mut spki = Der(outer.expect(SEQUENCE)?);
    if !outer.0.is_empty() || spki.expect(SEQUENCE)? != algorithm {
        return None;
    }
    match spki.expect(BIT_STRING)?.split_first()? {
        (0, key) if spki.0.is_empty() => Some(key),
        _ => None,
    }
}

/// What a certificate says about delegation.
struct Facts {
    not_before: u64,
    may_delegate: bool,
}

impl Facts {
    fn read(certificate: &[u8]) -> Option<Self> {
        const VERSION: u8 = 0xa0;
        const EXTENSIONS: u8 = 0xa3;
        const OBJECT_ID: u8 = 0x06;
        const OCTET_STRING: u8 = 0x04;
        let mut fields = Der(Der(Der(certificate).expect(SEQUENCE)?).expect(SEQUENCE)?);
        if fields.0.first() == Some(&VERSION) {
            fields.next()?;
        }
        // Serial number, signature algorithm, issuer.
        for _ in 0..3 {
            fields.next()?;
        }
        let (tag, not_before) = Der(fields.expect(SEQUENCE)?).next()?;
        let not_before = seconds(tag, not_before)?;
        let (mut usage, mut signs) = (false, false);
        while let Some((tag, value)) = fields.next() {
            if tag != EXTENSIONS {
                continue;
            }
            let mut list = Der(Der(value).expect(SEQUENCE)?);
            while !list.0.is_empty() {
                let mut extension = Der(list.expect(SEQUENCE)?);
                let id = extension.expect(OBJECT_ID)?;
                let (mut tag, mut value) = extension.next()?;
                if tag != OCTET_STRING {
                    // The critical flag came first.
                    (tag, value) = extension.next()?;
                }
                if tag != OCTET_STRING {
                    return None;
                }
                usage |= id == DELEGATION_USAGE;
                // digitalSignature is the first bit, after the count of unused ones.
                signs |= id == KEY_USAGE && Der(value).expect(BIT_STRING)?.get(1)? & 0x80 != 0;
            }
        }
        Some(Self {
            not_before,
            may_delegate: usage && signs,
        })
    }
}

/// DER values one after another.
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let (&[tag, first], mut rest) = self.0.split_first_chunk::<2>()?;
        let mut len = usize::from(first);
        if first & 0x80 != 0 {
            let count = usize::from(first & 0x7f);
            if !(1..=3).contains(&count) || rest.len() < count {
                return None;
            }
            len = rest[..count]
                .iter()
                .fold(0, |len, byte| (len << 8) | usize::from(*byte));
            rest = &rest[count..];
        }
        if rest.len() < len {
            return None;
        }
        let (value, rest) = rest.split_at(len);
        self.0 = rest;
        Some((tag, value))
    }

    fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        self.next()
            .and_then(|(found, value)| (found == tag).then_some(value))
    }
}

/// Seconds since the Unix epoch of a UTCTime or GeneralizedTime; `None` before it.
fn seconds(tag: u8, text: &[u8]) -> Option<u64> {
    const UTC_TIME: u8 = 0x17;
    const GENERALIZED_TIME: u8 = 0x18;
    let digits = text.strip_suffix(b"Z")?;
    let wanted = match tag {
        UTC_TIME => 12,
        GENERALIZED_TIME => 14,
        _ => return None,
    };
    if digits.len() != wanted || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let pairs: Vec<u64> = digits
        .chunks(2)
        .map(|pair| u64::from(pair[0] - b'0') * 10 + u64::from(pair[1] - b'0'))
        .collect();
    let (year, rest) = if tag == UTC_TIME {
        let century = if pairs[0] >= 50 { 1900 } else { 2000 };
        (century + pairs[0], &pairs[1..])
    } else {
        (pairs[0] * 100 + pairs[1], &pairs[2..])
    };
    let &[month, day, hour, minute, second] = rest else {
        return None;
    };
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Days in the Gregorian calendar, with years that start in March.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = year * 365 + year / 4 - year / 100 + year / 400 + (month * 153 + 2) / 5 + day - 1;
    let days = days.checked_sub(719_468)?;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{Profile, scheme};
    use rcgen::{CustomExtension, KeyPair, KeyUsagePurpose};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    const P256: u16 = scheme::ECDSA_SECP256R1_SHA256;

    /// A certificate, its key, the credential's key; the certificate starts at `START`.
    struct Server {
        leaf: Vec<u8>,
        key: KeyPair,
        delegate: KeyPair,
    }

    /// ECDSA P-256 with SHA-256 by an implementation other than ours.
    fn sign(key: &KeyPair, message: &[u8]) -> Vec<u8> {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        rustls::crypto::ring::sign::any_ecdsa_type(&key)
            .unwrap()
            .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
            .unwrap()
            .sign(message)
            .unwrap()
    }

    /// 2026-12-01 00:00:00 UTC.
    const START: u64 = 1_796_083_200;

    fn server(may_delegate: bool) -> Server {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["a.example".to_owned()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 12, 1);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        if may_delegate {
            params.custom_extensions = vec![CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 44363, 44],
                vec![0x05, 0x00],
            )];
        }
        Server {
            leaf: params.self_signed(&key).unwrap().der().to_vec(),
            key,
            delegate: KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(),
        }
    }

    impl Server {
        fn credential(&self, valid_time: u32, scheme: u16) -> Vec<u8> {
            let mut out = valid_time.to_be_bytes().to_vec();
            out.extend_from_slice(&scheme.to_be_bytes());
            crate::codec::push_block24(&mut out, &self.delegate.public_key_der());
            out.extend_from_slice(&P256.to_be_bytes());
            let mut message = vec![0x20u8; 64];
            message.extend_from_slice(b"TLS, server delegated credentials\0");
            message.extend_from_slice(&self.leaf);
            message.extend_from_slice(&out);
            let signature = sign(&self.key, &message);
            crate::codec::push_block16(&mut out, &signature);
            out
        }

        fn check(&self, credential: &[u8], now: u64) -> Result<DelegatedCredential, Error> {
            DelegatedCredential::check(
                credential,
                &self.leaf,
                Profile::Firefox.delegated_schemes(),
                &Profile::Firefox.signature_schemes(),
                Duration::from_secs(now),
            )
        }
    }

    #[test]
    fn a_credential_signs_for_its_certificate() {
        let server = server(true);
        let credential = server.credential(86_400, P256);
        let accepted = server.check(&credential, START + 100).unwrap();
        let hash = [7; 32];
        let message = certificate_verify_message(&hash);
        let signature = sign(&server.delegate, &message);
        accepted
            .check_certificate_verify(P256, &signature, &hash)
            .unwrap();
        // The certificate's own key no longer signs, nor does another scheme or transcript pass.
        for (scheme, signature, hash) in [
            (P256, sign(&server.key, &message), hash),
            (scheme::ECDSA_SECP384R1_SHA384, signature.clone(), hash),
            (P256, signature, [8; 32]),
        ] {
            assert!(
                accepted
                    .check_certificate_verify(scheme, &signature, &hash)
                    .is_err()
            );
        }
    }

    #[test]
    fn a_credential_is_refused_outside_its_time() {
        let server = server(true);
        let day = server.credential(86_400, P256);
        assert!(server.check(&day, START + 86_399).is_ok());
        assert!(server.check(&day, START + 86_400).is_err());
        let month = server.credential(30 * 86_400, P256);
        assert!(
            server.check(&month, START).is_err(),
            "more than 7 days left"
        );
        assert!(server.check(&month, START + 24 * 86_400).is_ok());
    }

    #[test]
    fn a_credential_needs_a_willing_certificate_and_its_signature() {
        let unwilling = server(false);
        let credential = unwilling.credential(86_400, P256);
        assert!(unwilling.check(&credential, START).is_err());

        let server = server(true);
        let credential = server.credential(86_400, scheme::RSA_PSS_RSAE_SHA256);
        assert!(server.check(&credential, START).is_err(), "not offered");
        let credential = server.credential(86_400, P256);
        for at in 0..credential.len() {
            let mut damaged = credential.clone();
            damaged[at] ^= 1;
            assert!(server.check(&damaged, START).is_err(), "byte {at}");
            assert!(server.check(&credential[..at], START).is_err());
        }
        let refused = DelegatedCredential::check(
            &credential,
            &server.leaf,
            Profile::Chrome.delegated_schemes(),
            &Profile::Chrome.signature_schemes(),
            Duration::from_secs(START),
        );
        assert!(refused.is_err(), "Chrome does not offer credentials");
    }

    #[test]
    fn times_are_read_as_x509_writes_them() {
        assert_eq!(seconds(0x17, b"700101000000Z"), Some(0));
        assert_eq!(seconds(0x17, b"261201000000Z"), Some(START));
        assert_eq!(seconds(0x18, b"20261201000000Z"), Some(START));
        assert_eq!(seconds(0x18, b"20000229235959Z"), Some(951_868_799));
        assert_eq!(seconds(0x17, b"261301000000Z"), None);
        assert_eq!(seconds(0x17, b"2612010000Z"), None);
    }
}
