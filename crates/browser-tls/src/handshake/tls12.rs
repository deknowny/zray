//! The handshake with a server that has nothing newer than TLS 1.2 (RFC 5246), as browsers still do
//! it: ECDHE with AES-GCM or ChaCha20-Poly1305 only, extended master secret (RFC 7627) when the
//! server takes it, no resumption, no renegotiation. The CBC and RSA key exchange suites are in the
//! hello because browsers list them; a server that picks one is refused.

use super::{CertificateBody, Handshake, Moment, Parts, Step, chosen_alpn, out_of_order};
use crate::Error;
use crate::codec::{Reader, extensions, handshake_message, push_block8};
use crate::crypto::{CipherSuite, DirectionKeys, HashAlg, SecretBytes};
use crate::error::Alert;
use crate::hello::offsets;
use crate::keyshare::Share;
use crate::profile::{Extension, ext, group};
use crate::record::{self, HandshakeBuffer, Header};
use crate::rng::Source;
use crate::sigalgs::for_server_key_exchange;
use crate::verify::{ServerKey, VerifyContext};

use rustls_pki_types::CertificateDer;

const NEW_SESSION_TICKET: u8 = 4;
const CERTIFICATE: u8 = 11;
const SERVER_KEY_EXCHANGE: u8 = 12;
const CERTIFICATE_REQUEST: u8 = 13;
const SERVER_HELLO_DONE: u8 = 14;
const CLIENT_KEY_EXCHANGE: u8 = 16;
const FINISHED: u8 = 20;
const CERTIFICATE_STATUS: u8 = 22;

const VERSION: u16 = 0x0303;
/// Length of verify_data.
const VERIFY_LEN: usize = 12;
const MASTER_LEN: usize = 48;

/// A server that could do TLS 1.3 ends its random with this (or with a zero for TLS 1.1) when it
/// settles for less; having been offered 1.3, it means somebody rewrote our hello (RFC 8446
/// §4.1.3).
const DOWNGRADE: &[u8] = b"DOWNGRD";

fn illegal(reason: &'static str) -> Error {
    Error::protocol(Alert::IllegalParameter, reason)
}

/// What the server sends next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Certificate,
    /// ServerKeyExchange, perhaps after CertificateStatus.
    KeyExchange,
    /// ServerHelloDone, perhaps after CertificateRequest.
    HelloDone,
    /// ChangeCipherSpec, perhaps after NewSessionTicket.
    ChangeCipherSpec,
    Finished,
}

/// A TLS 1.2 handshake after its ServerHello.
pub(super) struct State {
    suite: Suite,
    server_random: [u8; 32],
    extended_master_secret: bool,
    alpn: Option<String>,
    record_limit: usize,
    messages: HandshakeBuffer,
    expect: Expect,
    certificate: Option<CertificateBody>,
    /// Neither comes twice. Nothing is proven yet when they come, and all of it is kept.
    has_status: bool,
    has_ticket: bool,
    /// Our key exchange value and the shared secret.
    exchange: Option<(Vec<u8>, SecretBytes)>,
    certificate_requested: bool,
    master: SecretBytes,
    server_keys: Option<DirectionKeys>,
}

/// A TLS 1.2 suite: the AEAD and hash under the name of the TLS 1.3 suite that has the same.
#[derive(Clone, Copy)]
struct Suite {
    aead: CipherSuite,
    ecdsa: bool,
}

impl Suite {
    fn from_id(id: u16) -> Option<Self> {
        let (aead, ecdsa) = match id {
            0xc02b => (CipherSuite::Aes128GcmSha256, true),
            0xc02f => (CipherSuite::Aes128GcmSha256, false),
            0xc02c => (CipherSuite::Aes256GcmSha384, true),
            0xc030 => (CipherSuite::Aes256GcmSha384, false),
            0xcca9 => (CipherSuite::Chacha20Poly1305Sha256, true),
            0xcca8 => (CipherSuite::Chacha20Poly1305Sha256, false),
            _ => return None,
        };
        Some(Self { aead, ecdsa })
    }

    const fn hash(self) -> HashAlg {
        self.aead.hash()
    }

    const fn iv_len(self) -> usize {
        match self.aead {
            CipherSuite::Chacha20Poly1305Sha256 => 12,
            _ => 4,
        }
    }
}

struct ServerHello<'a> {
    version: u16,
    random: [u8; 32],
    session_id: &'a [u8],
    suite: u16,
    compression: u8,
    extensions: Vec<(u16, &'a [u8])>,
}

fn parse(message: &[u8]) -> Result<ServerHello<'_>, Error> {
    let mut reader = Reader::new(&message[4..]);
    let version = reader.u16()?;
    let mut random = [0; 32];
    random.copy_from_slice(reader.take(32)?);
    let session_id = reader.block8()?;
    let suite = reader.u16()?;
    let compression = reader.u8()?;
    let list = if reader.is_empty() {
        &[][..]
    } else {
        reader.block16()?
    };
    reader.finish()?;
    Ok(ServerHello {
        version,
        random,
        session_id,
        suite,
        compression,
        extensions: extensions(list)?,
    })
}

/// Whether a ServerHello is one of TLS 1.2 or older: TLS 1.3 names its version in an extension.
pub(super) fn is_server_hello(message: &[u8]) -> Result<bool, Error> {
    let hello = parse(message)?;
    Ok(hello
        .extensions
        .iter()
        .all(|(kind, _)| *kind != ext::SUPPORTED_VERSIONS))
}

impl Handshake {
    pub(super) fn start_tls12(
        &mut self,
        message: &[u8],
        retried: bool,
        at: Moment,
        random: &mut dyn Source,
    ) -> Result<(), Error> {
        let hello = parse(message)?;
        if retried || hello.version != VERSION || hello.random == super::HRR_RANDOM[..] {
            return Err(Error::protocol(
                Alert::ProtocolVersion,
                "the server speaks neither TLS 1.3 nor TLS 1.2",
            ));
        }
        if hello.random[24..].starts_with(DOWNGRADE) && hello.random[31] <= 1 {
            return Err(illegal("the server was made to use an older TLS"));
        }
        // Ours is random: an echo would resume a session that never was.
        if hello.session_id == &self.first_hello[offsets::SESSION_ID..offsets::SESSION_ID + 32] {
            return Err(illegal("the server resumes an unknown session"));
        }
        let template = self.config.profile.template();
        if hello.compression != 0 || !template.cipher_suites.contains(&hello.suite) {
            return Err(illegal("suite or compression not offered"));
        }
        let suite = Suite::from_id(hello.suite).ok_or(Error::protocol(
            Alert::HandshakeFailure,
            "the server wants an obsolete TLS 1.2 suite",
        ))?;
        let mut state = State {
            suite,
            server_random: hello.random,
            extended_master_secret: false,
            alpn: None,
            record_limit: record::MAX_PLAINTEXT,
            messages: std::mem::take(&mut self.plain),
            expect: Expect::Certificate,
            certificate: None,
            has_status: false,
            has_ticket: false,
            exchange: None,
            certificate_requested: false,
            master: SecretBytes::default(),
            server_keys: None,
        };
        let limits_records = template
            .extensions
            .iter()
            .any(|extension| matches!(extension, Extension::RecordSizeLimit(_)));
        for (kind, data) in hello.extensions {
            match kind {
                ext::EXTENDED_MASTER_SECRET if data.is_empty() => {
                    state.extended_master_secret = true;
                }
                ext::RENEGOTIATION_INFO if data == [0] => {}
                ext::EXTENDED_MASTER_SECRET | ext::RENEGOTIATION_INFO => {
                    return Err(illegal("bad ServerHello extension"));
                }
                ext::ALPN => state.alpn = Some(chosen_alpn(data, &self.hello.alpn())?),
                ext::RECORD_SIZE_LIMIT if limits_records => {
                    let mut reader = Reader::new(data);
                    let limit = usize::from(reader.u16()?);
                    reader.finish()?;
                    if limit < 64 {
                        return Err(illegal("record size limit below 64"));
                    }
                    state.record_limit = limit.min(record::MAX_PLAINTEXT);
                }
                ext::SERVER_NAME
                | ext::STATUS_REQUEST
                | ext::EC_POINT_FORMATS
                | ext::SCT
                | ext::SESSION_TICKET => {}
                _ => {
                    return Err(Error::protocol(
                        Alert::UnsupportedExtension,
                        "unexpected ServerHello extension",
                    ));
                }
            }
        }
        self.transcript.extend_from_slice(message);
        self.step = Step::Tls12(Box::new(state));
        self.tls12_messages(at, random)
    }

    pub(super) fn tls12_record(
        &mut self,
        header: &Header,
        body: Vec<u8>,
        at: Moment,
        random: &mut dyn Source,
    ) -> Result<(), Error> {
        let Step::Tls12(state) = &mut self.step else {
            return Ok(());
        };
        if header.content_type == record::CHANGE_CIPHER_SPEC {
            // Keys change only between messages.
            if state.expect != Expect::ChangeCipherSpec || body != [1] || !state.messages.is_empty()
            {
                return Err(out_of_order());
            }
            state.expect = Expect::Finished;
            return Ok(());
        }
        let content = match &mut state.server_keys {
            Some(keys) if state.expect == Expect::Finished => {
                record::split_inner(keys.open_record(&header.raw, body)?)?.0
            }
            _ if body.len() > record::MAX_PLAINTEXT => {
                return Err(Error::protocol(Alert::RecordOverflow, "record too long"));
            }
            _ => body,
        };
        match header.content_type {
            record::HANDSHAKE => state.messages.push(&content),
            record::ALERT => {
                if record::alert_ends(&content, false)? {
                    return Err(Error::PeerAlert(Alert::CloseNotify as u8));
                }
            }
            _ => return Err(out_of_order()),
        }
        self.tls12_messages(at, random)
    }

    fn tls12_messages(&mut self, at: Moment, random: &mut dyn Source) -> Result<(), Error> {
        while let Step::Tls12(state) = &mut self.step {
            let Some(message) = state.messages.next_message()? else {
                break;
            };
            self.tls12_message(&message, at, random)?;
        }
        Ok(())
    }

    fn tls12_message(
        &mut self,
        message: &[u8],
        at: Moment,
        random: &mut dyn Source,
    ) -> Result<(), Error> {
        let Step::Tls12(state) = &mut self.step else {
            return Ok(());
        };
        match (state.expect, message[0]) {
            (Expect::Certificate, CERTIFICATE) => {
                state.certificate = Some(parse_certificate(&message[4..])?);
                state.expect = Expect::KeyExchange;
            }
            (Expect::KeyExchange, CERTIFICATE_STATUS) if !state.has_status => {
                state.has_status = true;
                let mut reader = Reader::new(&message[4..]);
                if let (1, Some(certificate)) = (reader.u8()?, &mut state.certificate) {
                    certificate.ocsp = Some(reader.block24()?.to_vec());
                    reader.finish()?;
                }
            }
            (Expect::KeyExchange, SERVER_KEY_EXCHANGE) => {
                self.server_key_exchange(&message[4..], at, random)?;
            }
            (Expect::HelloDone, CERTIFICATE_REQUEST) if !state.certificate_requested => {
                state.certificate_requested = true;
            }
            (Expect::HelloDone, SERVER_HELLO_DONE) if message.len() == 4 => {
                self.transcript.extend_from_slice(message);
                return self.tls12_client_flight();
            }
            // We do not resume TLS 1.2.
            (Expect::ChangeCipherSpec, NEW_SESSION_TICKET) if !state.has_ticket => {
                state.has_ticket = true;
            }
            (Expect::Finished, FINISHED) => return self.tls12_finished(message),
            _ => return Err(out_of_order()),
        }
        self.transcript.extend_from_slice(message);
        Ok(())
    }

    /// The server's certificate and the signature over its key exchange value.
    fn server_key_exchange(
        &mut self,
        body: &[u8],
        at: Moment,
        random: &mut dyn Source,
    ) -> Result<(), Error> {
        const NAMED_CURVE: u8 = 3;
        let profile = self.config.profile;
        let Step::Tls12(state) = &mut self.step else {
            return Ok(());
        };
        let mut reader = Reader::new(body);
        if reader.u8()? != NAMED_CURVE {
            return Err(illegal("the key exchange names no curve"));
        }
        let group_id = reader.u16()?;
        let public = reader.block8()?;
        let params = &body[..body.len() - reader.rest().len()];
        let scheme = reader.u16()?;
        let signature = reader.block16()?;
        reader.finish()?;
        if group_id == group::X25519_MLKEM768 || !profile.groups().contains(&group_id) {
            return Err(illegal("key exchange on a curve we did not offer"));
        }
        // ECDSA schemes end in 3; RSA suites need an RSA one.
        if !profile.signature_schemes().contains(&scheme)
            || (scheme & 0xff == 3) != state.suite.ecdsa
        {
            return Err(illegal(
                "key exchange signed with a scheme that does not fit",
            ));
        }

        let certificate = state.certificate.take().ok_or_else(out_of_order)?;
        let key = self.config.verifier.verify(&VerifyContext {
            server_name: &self.server_name,
            chain: &certificate.chain,
            ocsp: certificate.ocsp.as_deref(),
            client_hello: &self.first_hello,
            server_hello: &[],
            x25519_private: self.x25519_private.as_deref().map(|key| &**key),
            unix_time: at.unix_time,
        })?;
        let ServerKey::Certificate(leaf) = key else {
            return Err(Error::protocol(
                Alert::ProtocolVersion,
                "this kind of server key needs TLS 1.3",
            ));
        };
        let leaf = CertificateDer::from(leaf);
        let leaf = webpki::EndEntityCert::try_from(&leaf)
            .map_err(|error| Error::Certificate(format!("leaf: {error}")))?;
        let mut signed = self.first_hello[offsets::RANDOM..offsets::RANDOM + 32].to_vec();
        signed.extend_from_slice(&state.server_random);
        signed.extend_from_slice(params);
        let verified = for_server_key_exchange(scheme).iter().any(|algorithm| {
            leaf.verify_signature(*algorithm, &signed, signature)
                .is_ok()
        });
        if !verified {
            return Err(Error::protocol(
                Alert::DecryptError,
                "ServerKeyExchange does not verify",
            ));
        }
        let share = Share::generate_with(group_id, random)?;
        let secret = share.agree(public)?;
        state.exchange = Some((share.public, secret));
        state.expect = Expect::HelloDone;
        Ok(())
    }

    /// [Certificate] ClientKeyExchange, ChangeCipherSpec, Finished.
    fn tls12_client_flight(&mut self) -> Result<(), Error> {
        let Step::Tls12(state) = &mut self.step else {
            return Ok(());
        };
        let (public, premaster) = state.exchange.take().ok_or_else(out_of_order)?;
        let suite = state.suite;
        let hash = suite.hash();
        let client_random = &self.first_hello[offsets::RANDOM..offsets::RANDOM + 32];

        if state.certificate_requested {
            // An empty certificate list.
            let message = handshake_message(CERTIFICATE, &[0, 0, 0]);
            self.output
                .extend_from_slice(&record::plain_record(record::HANDSHAKE, &message));
            self.transcript.extend_from_slice(&message);
        }
        let mut body = Vec::new();
        push_block8(&mut body, &public);
        let message = handshake_message(CLIENT_KEY_EXCHANGE, &body);
        self.output
            .extend_from_slice(&record::plain_record(record::HANDSHAKE, &message));
        self.transcript.extend_from_slice(&message);

        state.master = if state.extended_master_secret {
            let session = hash.digest(&self.transcript);
            hash.prf(
                &premaster,
                b"extended master secret",
                &[&session],
                MASTER_LEN,
            )
        } else {
            let seed = [client_random, &state.server_random[..]];
            hash.prf(&premaster, b"master secret", &seed, MASTER_LEN)
        };
        let (key_len, iv_len) = (suite.aead.key_len(), suite.iv_len());
        let block = hash.prf(
            &state.master,
            b"key expansion",
            &[&state.server_random, client_random],
            2 * (key_len + iv_len),
        );
        let (client_key, rest) = block.split_at(key_len);
        let (server_key, rest) = rest.split_at(key_len);
        let (client_iv, server_iv) = rest.split_at(iv_len);
        state.server_keys = Some(DirectionKeys::tls12(suite.aead, server_key, server_iv));
        let mut keys = DirectionKeys::tls12(suite.aead, client_key, client_iv);

        let mut finished = verify_data(state, b"client finished", &self.transcript);
        self.transcript.extend_from_slice(&finished);
        finished.push(record::HANDSHAKE);
        self.output.extend_from_slice(&record::CCS_RECORD);
        self.output.extend_from_slice(&keys.seal_record(finished));
        self.client_keys = Some(keys);
        state.expect = Expect::ChangeCipherSpec;
        Ok(())
    }

    fn tls12_finished(&mut self, message: &[u8]) -> Result<(), Error> {
        let Step::Tls12(state) = std::mem::replace(&mut self.step, Step::Over) else {
            return Err(out_of_order());
        };
        let expected = verify_data(&state, b"server finished", &self.transcript);
        if !rock::constant_time_eq(&expected, message) {
            return Err(Error::protocol(
                Alert::DecryptError,
                "server Finished does not verify",
            ));
        }
        if !state.messages.is_empty() {
            return Err(out_of_order());
        }
        let (Some(write), Some(read)) = (self.client_keys.take(), state.server_keys) else {
            return Err(out_of_order());
        };
        self.step = Step::Done(Box::new(Parts {
            write,
            read,
            alpn: state.alpn,
            resumed: false,
            session: None,
            shaping: self.config.shaping,
            record_limit: state.record_limit,
        }));
        Ok(())
    }
}

/// A Finished message.
fn verify_data(state: &State, label: &[u8], transcript: &[u8]) -> Vec<u8> {
    let hash = state.suite.hash();
    let data = hash.prf(
        &state.master,
        label,
        &[&hash.digest(transcript)],
        VERIFY_LEN,
    );
    handshake_message(FINISHED, &data)
}

fn parse_certificate(body: &[u8]) -> Result<CertificateBody, Error> {
    let mut reader = Reader::new(body);
    let mut list = Reader::new(reader.block24()?);
    reader.finish()?;
    let mut chain = Vec::new();
    while !list.is_empty() {
        chain.push(list.block24()?.to_vec());
    }
    if chain.iter().any(Vec::is_empty) || chain.is_empty() {
        return Err(Error::decode("empty certificate"));
    }
    Ok(CertificateBody {
        chain,
        ocsp: None,
        delegated: None,
    })
}
