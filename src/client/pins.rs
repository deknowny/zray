//! Which certificates a TLS server may show: the link's `pcs` and `vcn`.
//!
//! | set | accepted |
//! |---|---|
//! | nothing | what the system trusts for the server name |
//! | `pcs` names the leaf | exactly this certificate; its name, dates and issuer do not matter |
//! | `pcs` names a CA of the chain | a leaf this CA vouches for, with a valid name and dates |
//! | `pcs` names neither | nothing |
//! | only `vcn` | what the system trusts for one of these names |
//!
//! "A valid name" is any of `vcn`, or the server name without it. `allowInsecure` lifts the
//! checks only when neither parameter is set.
//!
//! The TLS client verifies the handshake signature against the leaf's key in every case. That is
//! what makes a pin worth something: anybody can send a copy of a certificate.
//!
//! A pinned CA has to be within its own dates too; webpki does not look at an anchor's.

use std::sync::Arc;

use zray_browser_tls::Error;
use zray_browser_tls::crypto::HashAlg;
use zray_browser_tls::verify::{
    AcceptAnyChain, ServerCertVerifier, ServerKey, VerifyContext, WebPkiVerifier,
};

use super::settings::TlsSettings;

/// The verifier for a server's settings. `system` decides where no pin applies: the platform's
/// verifier on a phone, a root store elsewhere.
///
/// A resumed TLS session skips the certificate, so tickets must not be shared between servers
/// whose `pcs` or `vcn` differ.
pub(super) fn verifier(
    settings: &TlsSettings,
    system: Arc<dyn ServerCertVerifier>,
) -> Arc<dyn ServerCertVerifier> {
    let restricted = !settings.pinned_sha256.is_empty() || !settings.verify_names.is_empty();
    match (restricted, settings.insecure) {
        (true, _) => Arc::new(Restricted {
            pins: settings.pinned_sha256.clone(),
            names: settings.verify_names.clone(),
            system,
        }),
        (false, true) => Arc::new(AcceptAnyChain),
        (false, false) => system,
    }
}

/// `pcs`, `vcn`, or both.
#[derive(Debug)]
struct Restricted {
    pins: Vec<[u8; 32]>,
    names: Vec<String>,
    system: Arc<dyn ServerCertVerifier>,
}

impl Restricted {
    fn is_pinned(&self, certificate: &[u8]) -> bool {
        let hash = HashAlg::Sha256.digest(certificate);
        self.pins.iter().any(|pin| pin[..] == hash[..])
    }

    /// Asks `judge` about the chain under each acceptable name until one passes.
    fn check_names(
        &self,
        judge: &dyn ServerCertVerifier,
        context: &VerifyContext<'_>,
    ) -> Result<ServerKey, Error> {
        if self.names.is_empty() {
            return judge.verify(context);
        }
        let mut refusal = Error::Certificate("no name to verify".into());
        for name in &self.names {
            let renamed = VerifyContext {
                server_name: name,
                ..*context
            };
            match judge.verify(&renamed) {
                Ok(key) => return Ok(key),
                Err(error) => refusal = error,
            }
        }
        Err(refusal)
    }
}

impl ServerCertVerifier for Restricted {
    fn verify(&self, context: &VerifyContext<'_>) -> Result<ServerKey, Error> {
        if self.pins.is_empty() {
            return self.check_names(self.system.as_ref(), context);
        }
        let Some((leaf, issuers)) = context.chain.split_first() else {
            return Err(Error::Certificate("empty certificate chain".into()));
        };
        if self.is_pinned(leaf) {
            return Ok(ServerKey::Certificate(leaf.clone()));
        }
        let now = context.unix_time.as_secs();
        let anchors: Vec<Vec<u8>> = issuers
            .iter()
            .filter(|der| self.is_pinned(der) && is_ca(der) && is_current(der, now))
            .cloned()
            .collect();
        let (judge, _) = WebPkiVerifier::from_der_certificates(&anchors);
        if judge.anchor_count() == 0 {
            return Err(Error::Certificate(
                "pcs: neither the server's certificate nor a valid CA in its chain is pinned"
                    .into(),
            ));
        }
        self.check_names(&judge, context)
    }
}

/// DER tags (X.690) met on the way to the basic constraints.
mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const OCTET_STRING: u8 = 0x04;
    pub const OBJECT_ID: u8 = 0x06;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const SEQUENCE: u8 = 0x30;
    /// `[3] EXPLICIT`, the extensions of a TBSCertificate.
    pub const EXTENSIONS: u8 = 0xa3;
}

/// id-ce-basicConstraints, 2.5.29.19.
const BASIC_CONSTRAINTS: [u8; 3] = [0x55, 0x1d, 0x13];

/// Splits the first DER element off `input`: its tag and its contents.
fn element<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (&[tag, short], mut rest) = input.split_first_chunk::<2>()?;
    let length = match short {
        0..=0x7f => usize::from(short),
        // Longer lengths take one to three bytes; no certificate needs more.
        0x81..=0x83 => {
            let (digits, after) = rest.split_at_checked(usize::from(short & 0x0f))?;
            rest = after;
            digits
                .iter()
                .fold(0, |length, &digit| length << 8 | usize::from(digit))
        }
        _ => return None,
    };
    let (contents, after) = rest.split_at_checked(length)?;
    *input = after;
    Some((tag, contents))
}

/// The contents of the next element with this tag; others before it are skipped.
fn find<'a>(input: &mut &'a [u8], wanted: u8) -> Option<&'a [u8]> {
    loop {
        let (tag, contents) = element(input)?;
        if tag == wanted {
            return Some(contents);
        }
    }
}

/// Whether the certificate says it is a CA (RFC 5280, 4.2.1.9). webpki takes any certificate as
/// an anchor, so a pinned leaf in the middle of a chain has to be told apart here.
fn is_ca(certificate: &[u8]) -> bool {
    fn says_ca(mut certificate: &[u8]) -> Option<bool> {
        let mut signed = find(&mut certificate, tag::SEQUENCE)?;
        let mut body = find(&mut signed, tag::SEQUENCE)?;
        let mut wrapper = find(&mut body, tag::EXTENSIONS)?;
        let mut extensions = find(&mut wrapper, tag::SEQUENCE)?;
        while let Some(mut extension) = find(&mut extensions, tag::SEQUENCE) {
            if find(&mut extension, tag::OBJECT_ID)? != BASIC_CONSTRAINTS {
                continue;
            }
            let mut value = find(&mut extension, tag::OCTET_STRING)?;
            let mut constraints = find(&mut value, tag::SEQUENCE)?;
            return Some(find(&mut constraints, tag::BOOLEAN)? == [0xff]);
        }
        None
    }
    says_ca(certificate).unwrap_or(false)
}

/// Whether `now` (Unix seconds) lies within the certificate's dates. Unreadable dates do not count.
fn is_current(certificate: &[u8], now: u64) -> bool {
    fn dates(mut certificate: &[u8]) -> Option<(u64, u64)> {
        let mut signed = find(&mut certificate, tag::SEQUENCE)?;
        let mut body = find(&mut signed, tag::SEQUENCE)?;
        // The signature algorithm and the issuer come first.
        find(&mut body, tag::SEQUENCE)?;
        find(&mut body, tag::SEQUENCE)?;
        let mut validity = find(&mut body, tag::SEQUENCE)?;
        Some((moment(&mut validity)?, moment(&mut validity)?))
    }
    dates(certificate).is_some_and(|(from, until)| (from..=until).contains(&now))
}

/// Reads a time in one of the two forms RFC 5280 (4.1.2.5) allows, both in UTC and to the second:
/// `YYMMDDhhmmssZ` for 1950 to 2049, `YYYYMMDDhhmmssZ` for later years. The result is in Unix
/// seconds; a moment before 1970 becomes 0.
fn moment(input: &mut &[u8]) -> Option<u64> {
    let (tag, text) = element(input)?;
    let digits = text.strip_suffix(b"Z")?;
    if !digits.len().is_multiple_of(2) || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let pairs: Vec<u64> = digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u64::from(pair[0] - b'0') * 10 + u64::from(pair[1] - b'0'))
        .collect();
    let (year, rest) = match (tag, &pairs[..]) {
        (tag::UTC_TIME, [year, rest @ ..]) => (year + if *year < 50 { 2000 } else { 1900 }, rest),
        (tag::GENERALIZED_TIME, [century, year, rest @ ..]) => (century * 100 + year, rest),
        _ => return None,
    };
    let &[month @ 1..=12, day @ 1..=31, hour, minute, second] = rest else {
        return None;
    };
    if year < 1970 {
        return Some(0);
    }
    let is_leap = |year: u64| {
        year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
    };
    let leap_days = (1970..year).filter(|&year| is_leap(year)).count() as u64;
    let before_month = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334][month as usize - 1];
    let days = (year - 1970) * 365
        + leap_days
        + before_month
        + u64::from(month > 2 && is_leap(year))
        + (day - 1);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::*;

    /// Trusts a chain when it is asked about the one name it knows.
    #[derive(Debug)]
    struct Knows(&'static str);

    impl ServerCertVerifier for Knows {
        fn verify(&self, context: &VerifyContext<'_>) -> Result<ServerKey, Error> {
            if context.server_name == self.0 {
                Ok(ServerKey::Certificate(context.chain[0].clone()))
            } else {
                Err(Error::Certificate(format!("not {}", context.server_name)))
            }
        }
    }

    fn settings(pins: &[&[u8]], names: &[&str], insecure: bool) -> TlsSettings {
        TlsSettings {
            server_name: "sni.test".into(),
            alpn: Vec::new(),
            fingerprint: String::new(),
            post_quantum: true,
            insecure,
            pinned_sha256: pins
                .iter()
                .map(|der| HashAlg::Sha256.digest(der).try_into().unwrap())
                .collect(),
            verify_names: names.iter().map(|&name| name.into()).collect(),
        }
    }

    fn accepts(settings: &TlsSettings, trusted: &'static str, chain: &[&[u8]]) -> bool {
        let chain: Vec<Vec<u8>> = chain.iter().map(|der| der.to_vec()).collect();
        verifier(settings, Arc::new(Knows(trusted)))
            .verify(&VerifyContext {
                server_name: &settings.server_name,
                chain: &chain,
                ocsp: None,
                client_hello: &[],
                x25519_private: None,
                unix_time: UNIX_EPOCH.elapsed().unwrap(),
            })
            .is_ok()
    }

    #[test]
    fn without_pins_the_system_decides_under_the_right_name() {
        let chain = [&b"leaf"[..]];
        assert!(accepts(&settings(&[], &[], false), "sni.test", &chain));
        assert!(!accepts(&settings(&[], &[], false), "b.test", &chain));
        let named = settings(&[], &["a.test", "b.test"], false);
        assert!(accepts(&named, "b.test", &chain));
        assert!(!accepts(&named, "sni.test", &chain));
    }

    #[test]
    fn allow_insecure_does_not_lift_pins_or_names() {
        let chain = [&b"leaf"[..]];
        assert!(accepts(&settings(&[], &[], true), "-", &chain));
        assert!(!accepts(&settings(&[], &["a.test"], true), "-", &chain));
        assert!(!accepts(&settings(&[b"other"], &[], true), "-", &chain));
    }

    #[test]
    fn a_pinned_leaf_needs_nothing_else_and_a_foreign_one_gets_nothing() {
        let pinned = settings(&[b"other", b"leaf"], &["a.test"], false);
        assert!(accepts(&pinned, "-", &[b"leaf", b"ca"]));
        // The system would trust it, the pin does not.
        assert!(!accepts(&pinned, "a.test", &[b"stranger"]));
        // In the middle of the chain only a CA counts.
        assert!(!accepts(&pinned, "a.test", &[b"stranger", b"leaf"]));
        assert!(!accepts(&pinned, "a.test", &[]));
    }

    /// Wraps basic constraints (or nothing) into the outline of a certificate.
    fn outline(constraints: &[u8]) -> Vec<u8> {
        fn wrap(tag: u8, contents: &[u8]) -> Vec<u8> {
            let mut out = vec![tag, 0x81, contents.len() as u8];
            out.extend_from_slice(contents);
            out
        }
        let mut other = wrap(tag::OBJECT_ID, &[0x55, 0x1d, 0x0f]);
        other.extend(wrap(tag::OCTET_STRING, &[3, 2, 1, 6]));
        let mut basic = wrap(tag::OBJECT_ID, &BASIC_CONSTRAINTS);
        basic.extend(wrap(tag::BOOLEAN, &[0xff]));
        basic.extend(wrap(tag::OCTET_STRING, constraints));
        let mut list = wrap(tag::SEQUENCE, &other);
        list.extend(wrap(tag::SEQUENCE, &basic));
        let mut body = wrap(0x02, &[1]);
        body.extend(wrap(tag::EXTENSIONS, &wrap(tag::SEQUENCE, &list)));
        wrap(tag::SEQUENCE, &wrap(tag::SEQUENCE, &body))
    }

    #[test]
    fn a_ca_is_known_by_its_basic_constraints() {
        // The extension is critical in all of them; that flag is not the CA flag.
        assert!(is_ca(&outline(&[0x30, 3, 1, 1, 0xff])));
        assert!(is_ca(&outline(&[0x30, 6, 1, 1, 0xff, 2, 1, 0])));
        assert!(!is_ca(&outline(&[0x30, 0])));
        assert!(!is_ca(&outline(&[0x30, 3, 1, 1, 0])));
        assert!(!is_ca(&outline(&[])));
    }

    #[test]
    fn dates_are_read_in_both_forms() {
        let read = |tag, text: &[u8]| {
            let mut der = vec![tag, text.len() as u8];
            der.extend_from_slice(text);
            moment(&mut &der[..])
        };
        let (utc, general) = (tag::UTC_TIME, tag::GENERALIZED_TIME);
        assert_eq!(read(utc, b"700101000000Z"), Some(0));
        assert_eq!(read(utc, b"000229120000Z"), Some(951_825_600));
        assert_eq!(read(utc, b"491231235959Z"), Some(2_524_607_999));
        assert_eq!(read(utc, b"500101000000Z"), Some(0));
        assert_eq!(read(general, b"20500101000000Z"), Some(2_524_608_000));
        assert_eq!(read(general, b"20240301000000Z"), Some(1_709_251_200));
        for bad in [
            &b""[..],
            b"Z",
            b"700101000000",
            b"701301000000Z",
            b"70010100000Z",
            b"7001010000Z",
            b"70-101000000Z",
        ] {
            assert_eq!(read(utc, bad), None, "{bad:?}");
        }
        assert_eq!(read(0x0c, b"700101000000Z"), None);
    }

    #[test]
    fn cut_certificates_are_not_cas() {
        let whole = outline(&[0x30, 3, 1, 1, 0xff]);
        for length in 0..whole.len() {
            assert!(!is_ca(&whole[..length]), "{length}");
        }
    }

    /// What Xray 26.11.9 decided when a server showed it these chains (made with openssl for this
    /// test). The system trusts none of them.
    #[test]
    fn chains_are_judged_as_xray_judges_them() {
        #[derive(serde::Deserialize)]
        struct Case {
            title: String,
            chain: Vec<String>,
            pins: Vec<String>,
            names: Vec<String>,
            sni: String,
            accepted: bool,
        }
        let table = include_str!("../../tests/fixtures/pins/table.json");
        let cases: Vec<Case> = serde_json::from_str(table).unwrap();
        assert_eq!(cases.len(), 16);
        for case in cases {
            let mut settings = settings(&[], &[], false);
            settings.server_name = case.sni;
            settings.verify_names = case.names;
            settings.pinned_sha256 = case
                .pins
                .iter()
                .map(|pin| hex::decode(pin).unwrap().try_into().unwrap())
                .collect();
            let chain: Vec<Vec<u8>> = case
                .chain
                .iter()
                .map(|der| hex::decode(der).unwrap())
                .collect();
            let chain: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
            assert_eq!(
                accepts(&settings, "nobody", &chain),
                case.accepted,
                "{}",
                case.title
            );
        }
    }
}
