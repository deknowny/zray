//! The TLS 1.3 client handshake inside QUIC (RFC 9001) as quinn's `crypto::Session`: messages
//! come and go in CRYPTO frames, there are no records. Primitives, parsers and certificate
//! verification are zray-browser-tls'.

use std::any::Any;
use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use quinn_proto::ConnectError;
use quinn_proto::crypto::{self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectionId, Side, TransportError, TransportErrorCode};
use zray_browser_tls::Error;
use zray_browser_tls::codec::{
    Reader, extensions, handshake_message, push_block8, push_block16, push_u16, push_u24,
};
use zray_browser_tls::crypto::{CipherSuite, Schedule, SecretBytes};
use zray_browser_tls::error::Alert;
use zray_browser_tls::handshake::{
    ServerHello, decompress_certificate, message_hash, parse_certificate, parse_server_hello,
};
use zray_browser_tls::keyshare::Share;
use zray_browser_tls::profile::ext;
use zray_browser_tls::verify::{
    ServerCertVerifier, ServerKey, VerifyContext, check_certificate_verify,
};

use crate::arrivals::Arrivals;
use crate::keys;

#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;

/// quic_transport_parameters (RFC 9001 §8.2).
const TRANSPORT_PARAMETERS: u16 = 0x0039;

/// The ClientHello of one connection: what it offers and how it looks. It is asked twice after
/// a HelloRetryRequest and must then differ only in the shares and the cookie.
pub trait Hello: Send + Sync {
    fn suites(&self) -> &[u16];
    fn groups(&self) -> &[u16];
    /// The groups the first hello carries shares for.
    fn share_groups(&self) -> &[u16];
    fn schemes(&self) -> &[u16];
    fn certificate_compression(&self) -> &[u16];
    fn alpn(&self) -> &[String];
    /// The whole handshake message. `transport_parameters` is quinn's encoding; a hello may
    /// reorder it or add to it, but must not promise more than the transport settings give.
    fn encode(
        &self,
        shares: &[Share],
        cookie: Option<&[u8]>,
        transport_parameters: &[u8],
    ) -> Vec<u8>;
}

const SERVER_HELLO: u8 = 2;
const NEW_SESSION_TICKET: u8 = 4;
const ENCRYPTED_EXTENSIONS: u8 = 8;
const CERTIFICATE: u8 = 11;
const CERTIFICATE_REQUEST: u8 = 13;
const CERTIFICATE_VERIFY: u8 = 15;
const FINISHED: u8 = 20;
const COMPRESSED_CERTIFICATE: u8 = 25;
/// Largest handshake message accepted.
const MAX_MESSAGE: usize = 1 << 18;

const fn protocol(alert: Alert, reason: &'static str) -> Error {
    Error::Protocol { alert, reason }
}

/// TLS settings of one connection attempt.
pub(crate) struct ClientConfig {
    /// The name (or address) the certificate is checked for.
    pub verify_name: String,
    pub verifier: Arc<dyn ServerCertVerifier>,
    /// When the connection began, for validity periods.
    pub unix_time: Duration,
    /// Taken by the one session this configuration starts.
    pub hello: Mutex<Option<Box<dyn Hello>>>,
    /// Why the handshake failed, for a typed error: quinn only carries text.
    pub failure: Arc<OnceLock<Error>>,
    /// How long the server waits in silence before it gives the connection up, if it said so.
    pub patience: Arc<OnceLock<Duration>>,
    /// What the packets of the established connection bring.
    pub arrivals: Arrivals,
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientConfig")
            .field("verify_name", &self.verify_name)
            .finish_non_exhaustive()
    }
}

impl crypto::ClientConfig for ClientConfig {
    fn start_session(
        self: Arc<Self>,
        _version: u32,
        _server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        match Session::new(self.clone(), encoded) {
            Ok(session) => Ok(Box::new(session)),
            Err(error) => {
                let _ = self.failure.set(error);
                Err(ConnectError::InvalidServerName(self.verify_name.clone()))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Expect {
    ServerHello,
    EncryptedExtensions,
    Certificate,
    CertificateVerify,
    Finished,
    /// Established: only tickets, which we do not use.
    Nothing,
}

struct Session {
    config: Arc<ClientConfig>,
    hello: Box<dyn Hello>,
    transport_parameters: Vec<u8>,
    first_hello: Vec<u8>,
    shares: Vec<Share>,
    expect: Expect,
    /// Unparsed CRYPTO data of the current encryption level.
    incoming: Vec<u8>,
    transcript: Vec<u8>,
    retry_suite: Option<CipherSuite>,
    /// Bytes to send and the keys that follow them.
    outgoing: VecDeque<(Vec<u8>, Option<Keys>)>,
    handshake: Option<Handshake>,
    peer_parameters: Option<TransportParameters>,
    alpn: Option<String>,
    alps: bool,
    certificate_request: Option<Vec<u8>>,
    server_key: Option<ServerKey>,
    exporter: Option<SecretBytes>,
    /// Traffic secrets of the current key phase: client, server.
    application: Option<(SecretBytes, SecretBytes)>,
}

struct Handshake {
    suite: CipherSuite,
    schedule: Schedule,
    client: SecretBytes,
    server: SecretBytes,
}

impl Session {
    fn new(config: Arc<ClientConfig>, transport_parameters: Vec<u8>) -> Result<Self, Error> {
        let hello = config
            .hello
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or(Error::InvalidInput("a hello serves one connection"))?;
        let groups = hello.share_groups();
        // Room for all of them at once: a vector that grows leaves private keys in its old place.
        let mut shares = Vec::with_capacity(groups.len());
        for group in groups {
            shares.push(Share::generate(*group)?);
        }
        let first_hello = hello.encode(&shares, None, &transport_parameters);
        Ok(Self {
            config,
            hello,
            transport_parameters,
            transcript: first_hello.clone(),
            outgoing: VecDeque::from([(first_hello.clone(), None)]),
            first_hello,
            shares,
            expect: Expect::ServerHello,
            incoming: Vec::new(),
            retry_suite: None,
            handshake: None,
            peer_parameters: None,
            alpn: None,
            alps: false,
            certificate_request: None,
            server_key: None,
            exporter: None,
            application: None,
        })
    }

    /// The next whole message.
    fn next_message(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let Some(header) = self.incoming.first_chunk::<4>() else {
            return Ok(None);
        };
        let len = 4 + u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
        if len > MAX_MESSAGE {
            return Err(protocol(Alert::DecodeError, "handshake message too long"));
        }
        if self.incoming.len() < len {
            return Ok(None);
        }
        let rest = self.incoming.split_off(len);
        Ok(Some(std::mem::replace(&mut self.incoming, rest)))
    }

    /// Keys change only between messages (RFC 8446 §5.1).
    fn check_level_end(&self) -> Result<(), Error> {
        if self.incoming.is_empty() {
            Ok(())
        } else {
            Err(protocol(
                Alert::UnexpectedMessage,
                "handshake data across a key change",
            ))
        }
    }

    fn message(&mut self, message: &[u8]) -> Result<(), Error> {
        match (self.expect, message[0]) {
            (Expect::ServerHello, SERVER_HELLO) => self.server_hello(message),
            (Expect::EncryptedExtensions, ENCRYPTED_EXTENSIONS) => {
                self.encrypted_extensions(message)?;
                self.transcript.extend_from_slice(message);
                self.expect = Expect::Certificate;
                Ok(())
            }
            (Expect::Certificate, CERTIFICATE_REQUEST) if self.certificate_request.is_none() => {
                let mut reader = Reader::new(&message[4..]);
                self.certificate_request = Some(reader.block8()?.to_vec());
                reader.block16()?;
                reader.finish()?;
                self.transcript.extend_from_slice(message);
                Ok(())
            }
            (Expect::Certificate, CERTIFICATE | COMPRESSED_CERTIFICATE) => {
                self.certificate(message)?;
                self.transcript.extend_from_slice(message);
                self.expect = Expect::CertificateVerify;
                Ok(())
            }
            (Expect::CertificateVerify, CERTIFICATE_VERIFY) => {
                self.certificate_verify(message)?;
                self.transcript.extend_from_slice(message);
                self.expect = Expect::Finished;
                Ok(())
            }
            (Expect::Finished, FINISHED) => self.finished(message),
            (Expect::Nothing, NEW_SESSION_TICKET) => Ok(()),
            _ => Err(protocol(
                Alert::UnexpectedMessage,
                "handshake message out of order",
            )),
        }
    }

    fn server_hello(&mut self, message: &[u8]) -> Result<(), Error> {
        let illegal = |reason| protocol(Alert::IllegalParameter, reason);
        self.check_level_end()?;
        let answer = parse_server_hello(message)?;
        if !answer.session_id.is_empty() {
            return Err(illegal("a session ID we did not send"));
        }
        if !self.hello.suites().contains(&answer.suite.id()) {
            return Err(illegal("a cipher suite we did not offer"));
        }
        if self.retry_suite.is_some_and(|suite| suite != answer.suite) {
            return Err(illegal("the suite changed after HelloRetryRequest"));
        }
        if answer.retry {
            return self.hello_retry(message, &answer);
        }
        if answer.psk_selected.is_some() {
            return Err(illegal("a PSK we did not offer"));
        }
        let (group, public) = answer
            .key_share
            .ok_or_else(|| protocol(Alert::MissingExtension, "ServerHello without key_share"))?;
        let share = self
            .shares
            .iter()
            .find(|share| share.group == group)
            .ok_or_else(|| illegal("key share for a group we did not send"))?;
        let shared = share.agree(&public)?;
        self.shares.clear();
        let suite = answer.suite;
        self.transcript.extend_from_slice(message);
        let mut schedule = Schedule::new(suite.hash(), None);
        let (client, server) = schedule.handshake(&shared, &suite.hash().digest(&self.transcript));
        self.outgoing
            .push_back((Vec::new(), Some(keys::keys(suite, &client, &server, None))));
        self.handshake = Some(Handshake {
            suite,
            schedule,
            client,
            server,
        });
        self.expect = Expect::EncryptedExtensions;
        Ok(())
    }

    fn hello_retry(&mut self, message: &[u8], answer: &ServerHello) -> Result<(), Error> {
        let illegal = |reason| protocol(Alert::IllegalParameter, reason);
        if self.retry_suite.is_some() {
            return Err(protocol(
                Alert::UnexpectedMessage,
                "second HelloRetryRequest",
            ));
        }
        let group = answer
            .selected_group
            .filter(|group| {
                self.hello.groups().contains(group) && !self.hello.share_groups().contains(group)
            })
            .ok_or_else(|| {
                illegal("HelloRetryRequest for a group we cannot or already did offer")
            })?;
        self.shares = vec![Share::generate(group)?];
        let second = self.hello.encode(
            &self.shares,
            answer.cookie.as_deref(),
            &self.transport_parameters,
        );
        self.transcript = message_hash(answer.suite.hash(), &self.first_hello);
        self.transcript.extend_from_slice(message);
        self.transcript.extend_from_slice(&second);
        self.retry_suite = Some(answer.suite);
        self.outgoing.push_back((second, None));
        Ok(())
    }

    fn encrypted_extensions(&mut self, message: &[u8]) -> Result<(), Error> {
        let mut reader = Reader::new(&message[4..]);
        let list = reader.block16()?;
        reader.finish()?;
        for (kind, data) in extensions(list)? {
            match kind {
                ext::ALPN => {
                    let mut reader = Reader::new(data);
                    let mut names = Reader::new(reader.block16()?);
                    reader.finish()?;
                    let name = names.block8()?;
                    names.finish()?;
                    let name = self
                        .hello
                        .alpn()
                        .iter()
                        .find(|offered| offered.as_bytes() == name)
                        .ok_or_else(|| {
                            protocol(Alert::IllegalParameter, "ALPN we did not offer")
                        })?;
                    self.alpn = Some(name.clone());
                }
                ext::APPLICATION_SETTINGS => self.alps = true,
                TRANSPORT_PARAMETERS => {
                    let read = |data: &[u8]| {
                        TransportParameters::read(Side::Client, &mut &data[..]).map_err(|_| {
                            protocol(Alert::IllegalParameter, "bad transport parameters")
                        })
                    };
                    read(data)?;
                    let (changed, patience) = with_time_for_a_probe(data);
                    if let Some(patience) = patience {
                        let _ = self.config.patience.set(patience);
                    }
                    let parameters = read(&changed)?;
                    self.peer_parameters = Some(parameters);
                }
                _ => {}
            }
        }
        if self.peer_parameters.is_none() {
            return Err(protocol(
                Alert::MissingExtension,
                "no transport parameters from the server",
            ));
        }
        // QUIC requires ALPN (RFC 9001 §8.1).
        if self.alpn.is_none() {
            return Err(protocol(
                Alert::NoApplicationProtocol,
                "the server chose no ALPN protocol",
            ));
        }
        Ok(())
    }

    fn certificate(&mut self, message: &[u8]) -> Result<(), Error> {
        let decompressed;
        let body = if message[0] == COMPRESSED_CERTIFICATE {
            decompressed =
                decompress_certificate(&message[4..], self.hello.certificate_compression())?;
            &decompressed[..]
        } else {
            &message[4..]
        };
        let certificate = parse_certificate(body)?;
        self.server_key = Some(self.config.verifier.verify(&VerifyContext {
            server_name: &self.config.verify_name,
            chain: &certificate.chain,
            ocsp: certificate.ocsp.as_deref(),
            client_hello: &self.first_hello,
            server_hello: &[],
            x25519_private: None,
            unix_time: self.config.unix_time,
        })?);
        Ok(())
    }

    fn certificate_verify(&self, message: &[u8]) -> Result<(), Error> {
        let internal = || protocol(Alert::InternalError, "CertificateVerify before Certificate");
        let handshake = self.handshake.as_ref().ok_or_else(internal)?;
        let key = self.server_key.as_ref().ok_or_else(internal)?;
        let mut reader = Reader::new(&message[4..]);
        let scheme = reader.u16()?;
        let signature = reader.block16()?;
        reader.finish()?;
        check_certificate_verify(
            key,
            scheme,
            self.hello.schemes(),
            signature,
            &handshake.suite.hash().digest(&self.transcript),
        )
    }

    fn finished(&mut self, message: &[u8]) -> Result<(), Error> {
        self.check_level_end()?;
        let mut handshake = self
            .handshake
            .take()
            .ok_or_else(|| protocol(Alert::InternalError, "Finished before ServerHello"))?;
        let suite = handshake.suite;
        let hash = suite.hash();
        let expected = hash.finished(&handshake.server, &hash.digest(&self.transcript));
        if !rock::constant_time_eq(&expected, &message[4..]) {
            return Err(protocol(
                Alert::DecryptError,
                "server Finished does not verify",
            ));
        }
        self.transcript.extend_from_slice(message);
        let digest = hash.digest(&self.transcript);
        let (client, server) = handshake.schedule.application(&digest);

        let mut flight = Vec::new();
        if self.alps {
            // Chrome's EncryptedExtensions: application_settings with empty settings.
            let mut list = Vec::new();
            push_u16(&mut list, ext::APPLICATION_SETTINGS);
            push_block16(&mut list, &[]);
            let mut body = Vec::new();
            push_block16(&mut body, &list);
            flight.extend(handshake_message(ENCRYPTED_EXTENSIONS, &body));
        }
        if let Some(context) = &self.certificate_request {
            // No client certificate.
            let mut body = Vec::new();
            push_block8(&mut body, context);
            push_u24(&mut body, 0);
            flight.extend(handshake_message(CERTIFICATE, &body));
        }
        self.transcript.extend_from_slice(&flight);
        let verify = hash.finished(&handshake.client, &hash.digest(&self.transcript));
        flight.extend(handshake_message(FINISHED, &verify));
        let keys = keys::keys(suite, &client, &server, Some(&self.config.arrivals));
        self.outgoing.push_back((flight, Some(keys)));
        self.exporter = Some(handshake.schedule.exporter_master(&digest));
        self.application = Some((client, server));
        self.retry_suite = Some(suite);
        self.transcript = Vec::new();
        self.expect = Expect::Nothing;
        Ok(())
    }

    /// The negotiated suite once established.
    fn suite(&self) -> Option<CipherSuite> {
        self.application.as_ref().and(self.retry_suite)
    }
}

impl crypto::Session for Session {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        keys::initial(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        let alpn = self.alpn.clone()?;
        Some(Box::new(alpn))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        Some(false)
    }

    fn is_handshaking(&self) -> bool {
        self.expect != Expect::Nothing
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let had_data = self.alpn.is_some();
        self.incoming.extend_from_slice(buf);
        let mut run = || {
            while let Some(message) = self.next_message()? {
                self.message(&message)?;
            }
            Ok(())
        };
        match run() {
            Ok(()) => Ok(!had_data && self.alpn.is_some()),
            Err(error) => {
                let error: Error = error;
                let alert = error.alert().unwrap_or(Alert::InternalError);
                let reason = error.to_string();
                let _ = self.config.failure.set(error);
                Err(TransportError {
                    code: TransportErrorCode::crypto(alert as u8),
                    frame: None,
                    reason,
                })
            }
        }
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(self.peer_parameters)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let (bytes, keys) = self.outgoing.pop_front()?;
        buf.extend_from_slice(&bytes);
        keys
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let suite = self.suite()?;
        let (client, server) = self.application.as_mut()?;
        *client = keys::next_secret(suite.hash(), client);
        *server = keys::next_secret(suite.hash(), server);
        let arrivals = Some(&self.config.arrivals);
        Some(keys::packet_keys(suite, client, server, arrivals))
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        keys::retry_is_valid(orig_dst_cid, header, payload)
    }

    /// RFC 8446 §7.5 (TUIC's authentication token).
    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let exporter = self.exporter.as_ref().ok_or(ExportKeyingMaterialError)?;
        let hash = self.suite().ok_or(ExportKeyingMaterialError)?.hash();
        if output.len() > 255 * hash.len() || label.len() > 249 {
            return Err(ExportKeyingMaterialError);
        }
        let secret = hash.derive_secret(exporter, label, &hash.digest(b""));
        output.copy_from_slice(&hash.expand_label(
            &secret,
            b"exporter",
            &hash.digest(context),
            output.len(),
        ));
        Ok(())
    }
}

/// The server's transport parameters with twice its idle timeout, and the timeout itself. quinn ends a
/// connection after the shorter of ours and the server's (RFC 9000, section 10.1). But a server that
/// waits 10 s may have heard us after a pause of the network and still be silent: with a full window it
/// says nothing before its own next probe. That one comes within its idle timeout, which began anew when
/// it heard us, or never. New streams go elsewhere once the server's time is over.
fn with_time_for_a_probe(data: &[u8]) -> (Vec<u8>, Option<Duration>) {
    const MAX_IDLE_TIMEOUT: u64 = 1;
    let (mut changed, mut patience) = (Vec::with_capacity(data.len() + 8), None);
    let mut rest = data;
    while let Some((id, after)) = variable(rest)
        && let Some((len, after)) = variable(after)
        && let Ok(len) = usize::try_from(len)
        && len <= after.len()
    {
        let next = &after[len..];
        let time = variable(&after[..len]).filter(|(time, left)| *time > 0 && left.is_empty());
        if id == MAX_IDLE_TIMEOUT
            && let Some((time, _)) = time
        {
            patience = Some(Duration::from_millis(time));
            // The shortest form: quinn takes no other.
            let twice = (time * 2).min(u64::MAX >> 2);
            let shift = [6, 14, 30]
                .iter()
                .take_while(|bits| twice >> **bits > 0)
                .count();
            let bytes = 1_u8 << shift;
            let form = twice | (shift as u64) << (8 * u32::from(bytes) - 2);
            changed.extend_from_slice(&[1, bytes]);
            changed.extend_from_slice(&form.to_be_bytes()[8 - usize::from(bytes)..]);
        } else {
            changed.extend_from_slice(&rest[..rest.len() - next.len()]);
        }
        rest = next;
    }
    (changed, patience)
}

/// An integer of variable length (RFC 9000, section 16) and what follows it.
fn variable(data: &[u8]) -> Option<(u64, &[u8])> {
    let first = *data.first()?;
    let (bytes, rest) = data.split_at_checked(1 << (first >> 6))?;
    let value = bytes[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |value, byte| {
            value << 8 | u64::from(*byte)
        });
    Some((value, rest))
}

#[cfg(test)]
mod parameter_tests {
    use std::time::Duration;

    use quinn_proto::Side;
    use quinn_proto::transport_parameters::TransportParameters;

    use super::with_time_for_a_probe;

    #[test]
    fn only_the_idle_timeout_is_changed() {
        // Stream data 1 MB with a length of 4 bytes, the timeout of 10 s, an unknown one, an empty one.
        let before = [0x04, 0x04, 0x80, 0x10, 0x00, 0x00];
        let timeout = [0x01, 0x02, 0x67, 0x10];
        let after = [0x40, 0x99, 0x01, 0x07, 0x0c, 0x00];
        let all = [&before[..], &timeout, &after].concat();
        let twice = [0x01, 0x04, 0x80, 0, 0x4e, 0x20];
        let changed = [&before[..], &twice, &after].concat();
        let patience = Some(Duration::from_secs(10));
        assert_eq!(with_time_for_a_probe(&all), (changed, patience));
        // Zero is none.
        assert_eq!(with_time_for_a_probe(&[1, 1, 0]), (vec![1, 1, 0], None));
        assert_eq!(with_time_for_a_probe(&[]), (Vec::new(), None));
        // quinn reads what comes out, in every length.
        for (timeout, twice) in [
            (&[1, 1, 31][..], &[1, 1, 62][..]),
            (&[1, 1, 32], &[1, 2, 0x40, 64]),
            (&[1, 2, 0x5f, 0xff], &[1, 2, 0x7f, 0xfe]),
            (&[1, 2, 0x60, 0], &[1, 4, 0x80, 0, 0x40, 0]),
            (
                &[1, 4, 0xa0, 0, 0, 0],
                &[1, 8, 0xc0, 0, 0, 0, 0x40, 0, 0, 0],
            ),
            (
                &[1, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                &[1, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ),
        ] {
            let (changed, _) = with_time_for_a_probe(timeout);
            assert_eq!(changed, twice);
            assert!(
                TransportParameters::read(Side::Client, &mut &changed[..]).is_ok(),
                "{twice:?}"
            );
        }
    }
}
