//! The TLS 1.3 client handshake on the browser hello (RFC 8446), as a machine: bytes in, bytes
//! out, no socket.
//!
//! Flow as the browser's: ClientHello (one record), ServerHello (HelloRetryRequest: a
//! ChangeCipherSpec and the second hello), encrypted handshake (EncryptedExtensions,
//! [CertificateRequest], Certificate or CompressedCertificate, CertificateVerify, Finished),
//! then the client's flight in one write: ChangeCipherSpec, and in one record [EncryptedExtensions
//! with ALPS] [empty Certificate] Finished, exactly as Chrome sends it.

mod tls12;

use std::net::IpAddr;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::Error;
use crate::codec::{
    Reader, extensions, handshake_message, push_block8, push_block16, push_u16, push_u24,
};
use crate::config::ClientConfig;
use crate::crypto::{CipherSuite, DirectionKeys, HashAlg, Schedule, SecretBytes};
use crate::delegated::DelegatedCredential;
use crate::error::Alert;
use crate::hello::{HelloOptions, HelloState, PskOffer, offsets};
use crate::keyshare::Share;
use crate::profile::{Extension, GREASE, compression, ext};
use crate::record::{self, HandshakeBuffer, Header};
use crate::rng::Source;
use crate::session::Ticket;
use crate::shaping::Shaping;
use crate::verify::{ServerKey, VerifyContext, check_certificate_verify};

const SERVER_HELLO: u8 = 2;
const ENCRYPTED_EXTENSIONS: u8 = 8;
const CERTIFICATE: u8 = 11;
const CERTIFICATE_REQUEST: u8 = 13;
const CERTIFICATE_VERIFY: u8 = 15;
const FINISHED: u8 = 20;
const COMPRESSED_CERTIFICATE: u8 = 25;
const MESSAGE_HASH: u8 = 254;

/// The ServerHello random that marks a HelloRetryRequest (RFC 8446 §4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Largest decompressed certificate message we accept.
const MAX_CERTIFICATE_LEN: usize = 1 << 20;
/// Largest window of a zstd certificate: what every decoder has to support (RFC 8878
/// §3.1.1.1.2).
const MAX_ZSTD_WINDOW: u64 = 8 << 20;

/// A parsed ServerHello or HelloRetryRequest.
pub struct ServerHello {
    pub retry: bool,
    pub session_id: Vec<u8>,
    pub suite: CipherSuite,
    pub key_share: Option<(u16, Vec<u8>)>,
    /// HRR: the group the server wants.
    pub selected_group: Option<u16>,
    pub cookie: Option<Vec<u8>>,
    pub psk_selected: Option<u16>,
}

pub fn parse_server_hello(message: &[u8]) -> Result<ServerHello, Error> {
    let mut reader = Reader::new(&message[4..]);
    let _legacy_version = reader.u16()?;
    let random = reader.take(32)?;
    let retry = random == HRR_RANDOM;
    let session_id = reader.block8()?.to_vec();
    let suite = CipherSuite::from_id(reader.u16()?)?;
    if reader.u8()? != 0 {
        return Err(Error::protocol(
            Alert::IllegalParameter,
            "server compression",
        ));
    }
    let extensions_data = reader.block16()?;
    reader.finish()?;
    let mut hello = ServerHello {
        retry,
        session_id,
        suite,
        key_share: None,
        selected_group: None,
        cookie: None,
        psk_selected: None,
    };
    let mut tls13 = false;
    for (kind, data) in extensions(extensions_data)? {
        let mut data = Reader::new(data);
        match kind {
            ext::SUPPORTED_VERSIONS => {
                tls13 = data.u16()? == 0x0304;
                data.finish()?;
            }
            ext::KEY_SHARE if retry => {
                hello.selected_group = Some(data.u16()?);
                data.finish()?;
            }
            ext::KEY_SHARE => {
                let group = data.u16()?;
                let share = data.block16()?.to_vec();
                data.finish()?;
                hello.key_share = Some((group, share));
            }
            ext::COOKIE if retry => {
                hello.cookie = Some(data.block16()?.to_vec());
                data.finish()?;
            }
            ext::PRE_SHARED_KEY if !retry => {
                hello.psk_selected = Some(data.u16()?);
                data.finish()?;
            }
            _ => {
                return Err(Error::protocol(
                    Alert::UnsupportedExtension,
                    "unexpected ServerHello extension",
                ));
            }
        }
    }
    if !tls13 {
        return Err(Error::protocol(
            Alert::ProtocolVersion,
            "server did not negotiate TLS 1.3",
        ));
    }
    Ok(hello)
}

/// `message_hash` replacing ClientHello1 in the transcript after HRR (RFC 8446 §4.4.1).
pub fn message_hash(hash: HashAlg, client_hello: &[u8]) -> Vec<u8> {
    let digest = hash.digest(client_hello);
    let mut out = vec![MESSAGE_HASH, 0, 0, digest.len() as u8];
    out.extend_from_slice(&digest);
    out
}

/// The binder for `ticket` over `transcript_prefix || truncated hello`.
fn psk_binder(ticket: &Ticket, transcript_prefix: &[u8], truncated_hello: &[u8]) -> Vec<u8> {
    let hash = ticket.hash();
    let schedule = Schedule::new(hash, Some(&ticket.psk));
    let binder_key = schedule.resumption_binder_key();
    let mut transcript = transcript_prefix.to_vec();
    transcript.extend_from_slice(truncated_hello);
    hash.finished(&binder_key, &hash.digest(&transcript))
}

pub fn decompress_certificate(body: &[u8], offered: &[u16]) -> Result<Vec<u8>, Error> {
    let mut reader = Reader::new(body);
    let algorithm = reader.u16()?;
    let length = reader.u24()?;
    let compressed = reader.block24()?;
    reader.finish()?;
    if !offered.contains(&algorithm) {
        return Err(Error::protocol(
            Alert::IllegalParameter,
            "certificate compressed with an algorithm we did not offer",
        ));
    }
    if length == 0 || length > MAX_CERTIFICATE_LEN {
        return Err(Error::protocol(
            Alert::BadCertificate,
            "bad decompressed length",
        ));
    }
    let out = match algorithm {
        compression::BROTLI => {
            use std::io::Read;
            // The window size that RFC 7932 §9.1 reserves.
            if compressed.first().is_some_and(|first| first & 0x7f == 0x11) {
                return Err(Error::protocol(
                    Alert::BadCertificate,
                    "brotli certificate with a reserved window",
                ));
            }
            let mut out = Vec::with_capacity(length);
            brotli_decompressor::Decompressor::new(compressed, 4096)
                .take(length as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|_| Error::protocol(Alert::BadCertificate, "brotli certificate"))?;
            out
        }
        compression::ZLIB => {
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(compressed, length + 1)
                .map_err(|_| Error::protocol(Alert::BadCertificate, "zlib certificate"))?
        }
        compression::ZSTD => {
            use std::io::Read;
            let bad = || Error::protocol(Alert::BadCertificate, "zstd certificate");
            if zstd_window(compressed).is_none_or(|window| window > MAX_ZSTD_WINDOW) {
                return Err(bad());
            }
            let decoder = ruzstd::decoding::StreamingDecoder::new(compressed).map_err(|_| bad())?;
            let mut out = Vec::with_capacity(length);
            decoder
                .take(length as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|_| bad())?;
            out
        }
        _ => {
            return Err(Error::protocol(
                Alert::BadCertificate,
                "unknown compression",
            ));
        }
    };
    if out.len() != length {
        return Err(Error::protocol(
            Alert::BadCertificate,
            "decompressed length mismatch",
        ));
    }
    Ok(out)
}

/// The window of a zstd frame (RFC 8878 §3.1.1.1); `None`: not a frame.
fn zstd_window(frame: &[u8]) -> Option<u64> {
    let rest = frame.strip_prefix(&[0x28, 0xb5, 0x2f, 0xfd])?;
    let (&descriptor, rest) = rest.split_first()?;
    if descriptor & 0x20 == 0 {
        let window = *rest.first()?;
        let base = 1_u64 << (10 + (window >> 3));
        return Some(base + base / 8 * u64::from(window & 7));
    }
    // A single segment: the window is the content, whose size follows the dictionary's ID.
    let id = [0, 1, 2, 4][usize::from(descriptor & 3)];
    let size = 1_usize << (descriptor >> 6);
    let mut bytes = [0; 8];
    bytes[..size].copy_from_slice(rest.get(id..id + size)?);
    let size_of_two = if size == 2 { 256 } else { 0 };
    u64::from_le_bytes(bytes).checked_add(size_of_two)
}

/// A Certificate message.
pub struct CertificateBody {
    /// Leaf first.
    pub chain: Vec<Vec<u8>>,
    /// The OCSP response stapled to the leaf.
    pub ocsp: Option<Vec<u8>>,
    /// The leaf's delegated credential.
    pub delegated: Option<Vec<u8>>,
}

pub fn parse_certificate(body: &[u8]) -> Result<CertificateBody, Error> {
    let mut reader = Reader::new(body);
    let context = reader.block8()?;
    if !context.is_empty() {
        return Err(Error::protocol(
            Alert::IllegalParameter,
            "certificate request context",
        ));
    }
    let list = reader.block24()?;
    reader.finish()?;
    let mut list = Reader::new(list);
    let mut chain = Vec::new();
    let mut ocsp = None;
    let mut delegated = None;
    while !list.is_empty() {
        let certificate = list.block24()?;
        if certificate.is_empty() {
            return Err(Error::decode("empty certificate"));
        }
        let extensions_data = list.block16()?;
        if chain.is_empty() {
            for (kind, data) in extensions(extensions_data)? {
                if kind == ext::STATUS_REQUEST {
                    let mut data = Reader::new(data);
                    if data.u8()? == 1 {
                        ocsp = Some(data.block24()?.to_vec());
                    }
                } else if kind == ext::DELEGATED_CREDENTIALS {
                    delegated = Some(data.to_vec());
                }
            }
        }
        chain.push(certificate.to_vec());
    }
    if chain.is_empty() {
        return Err(Error::protocol(
            Alert::CertificateUnknown,
            "empty certificate chain",
        ));
    }
    Ok(CertificateBody {
        chain,
        ocsp,
        delegated,
    })
}

/// What EncryptedExtensions settled.
#[derive(Default)]
struct Negotiated {
    alpn: Option<String>,
    /// The ALPS codepoint the server answered on.
    alps: Option<u16>,
    /// The largest plaintext the server takes in a record.
    record_limit: Option<usize>,
}

/// The protocol in the server's ALPN extension.
fn chosen_alpn(data: &[u8], offered: &[String]) -> Result<String, Error> {
    let mut reader = Reader::new(data);
    let mut list = Reader::new(reader.block16()?);
    reader.finish()?;
    let protocol = list.block8()?;
    list.finish()?;
    offered
        .iter()
        .find(|offered| offered.as_bytes() == protocol)
        .cloned()
        .ok_or(Error::protocol(
            Alert::IllegalParameter,
            "server chose an ALPN protocol we did not offer",
        ))
}

fn parse_encrypted_extensions(
    message: &[u8],
    offered_alpn: &[String],
    offered_alps: Option<u16>,
    offered_record_limit: bool,
) -> Result<Negotiated, Error> {
    let mut reader = Reader::new(&message[4..]);
    let data = reader.block16()?;
    reader.finish()?;
    let mut negotiated = Negotiated::default();
    for (kind, data) in extensions(data)? {
        match kind {
            ext::ALPN => {
                negotiated.alpn = Some(chosen_alpn(data, offered_alpn)?);
            }
            ext::APPLICATION_SETTINGS | ext::APPLICATION_SETTINGS_OLD => {
                if offered_alps != Some(kind) {
                    return Err(Error::protocol(
                        Alert::UnsupportedExtension,
                        "ALPS we did not offer",
                    ));
                }
                negotiated.alps = Some(kind);
            }
            ext::RECORD_SIZE_LIMIT if offered_record_limit => {
                let mut reader = Reader::new(data);
                let limit = usize::from(reader.u16()?);
                reader.finish()?;
                if limit < 64 {
                    return Err(Error::protocol(
                        Alert::IllegalParameter,
                        "record size limit below 64",
                    ));
                }
                // The limit counts the content type byte (RFC 8449 §4).
                negotiated.record_limit = Some((limit - 1).min(record::MAX_PLAINTEXT));
            }
            // server_name ack, supported_groups, early_data and the like
            // carry nothing this client acts on.
            _ => {}
        }
    }
    if negotiated.alps.is_some() && negotiated.alpn.as_deref() != Some("h2") {
        return Err(Error::protocol(
            Alert::IllegalParameter,
            "ALPS without its ALPN protocol",
        ));
    }
    Ok(negotiated)
}

/// Where tickets from a connection go.
pub(crate) struct SessionInfo {
    pub store: std::sync::Arc<dyn crate::session::SessionStore>,
    pub key: String,
    pub suite: CipherSuite,
    pub resumption_master: SecretBytes,
    pub alpn: Option<String>,
}

/// What the handshake hands over.
pub(crate) struct Parts {
    pub write: DirectionKeys,
    pub read: DirectionKeys,
    pub alpn: Option<String>,
    pub resumed: bool,
    pub session: Option<SessionInfo>,
    pub shaping: Shaping,
    /// The largest plaintext the server takes in a record, whatever the shaping says.
    pub record_limit: usize,
}

fn offer(ticket: &Ticket, now: Instant) -> PskOffer {
    PskOffer {
        identity: ticket.ticket.clone(),
        obfuscated_ticket_age: ticket.obfuscated_age(now),
        binder_len: ticket.hash().len(),
    }
}

/// The encrypted part of the handshake, after ServerHello.
struct Encrypted {
    suite: CipherSuite,
    schedule: Schedule,
    server_keys: DirectionKeys,
    server_hs: SecretBytes,
    client_hs: SecretBytes,
    messages: HandshakeBuffer,
    resumed: bool,
    negotiated: Option<Negotiated>,
    certificate_requested: Option<Vec<u8>>,
    server_key: Option<ServerKey>,
    delegated: Option<DelegatedCredential>,
    certificate_verified: bool,
}

enum Step {
    /// Waiting for a ServerHello; after a HelloRetryRequest with the suite it chose.
    ServerHello {
        retried: Option<CipherSuite>,
    },
    Encrypted(Box<Encrypted>),
    /// The server speaks TLS 1.2.
    Tls12(Box<tls12::State>),
    Done(Box<Parts>),
    /// Failed, or its result was taken.
    Over,
}

/// The time of one step.
#[derive(Clone, Copy, Debug)]
pub struct Moment {
    /// For ticket ages.
    pub now: Instant,
    /// Wall-clock time since the Unix epoch, for certificates.
    pub unix_time: Duration,
}

impl Moment {
    /// The system's clocks.
    #[must_use]
    pub fn system() -> Self {
        Self {
            now: Instant::now(),
            unix_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default(),
        }
    }
}

/// One client handshake. Bytes from the server go into [`Handshake::receive`]; bytes for the
/// server come out of [`Handshake::take_output`], also after an error (the fatal alert). Each
/// output belongs in one write, as the browser sends it.
pub struct Handshake {
    config: ClientConfig,
    server_name: String,
    hello: HelloState,
    shares: Vec<Share>,
    /// On the heap: the handshake is moved, and a move leaves a copy.
    x25519_private: Option<Box<Zeroizing<[u8; 32]>>>,
    ticket: Option<Ticket>,
    first_hello: Vec<u8>,
    /// The ServerHello message, once it is here.
    server_hello: Vec<u8>,
    transcript: Vec<u8>,
    /// Bytes from the server that are not a whole record yet.
    incoming: Vec<u8>,
    plain: HandshakeBuffer,
    client_keys: Option<DirectionKeys>,
    step: Step,
    output: Vec<u8>,
}

impl std::fmt::Debug for Handshake {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Handshake")
            .field("profile", &self.config.profile)
            .field("done", &self.is_done())
            .finish_non_exhaustive()
    }
}

impl Handshake {
    /// Starts a handshake to `server_name` (a DNS name, or an IP address: then no SNI is sent
    /// and the verifier sees the address). The ClientHello is the first output.
    pub fn start(
        server_name: &str,
        config: &ClientConfig,
        at: Moment,
        random: &mut dyn Source,
    ) -> Result<Self, Error> {
        let is_ip = server_name.parse::<IpAddr>().is_ok();
        let mut options = HelloOptions::new(if is_ip { None } else { Some(server_name) });
        options.alpn = config.alpn.clone();
        options.post_quantum = config.post_quantum;
        let state = HelloState::new_with(config.profile, options, random)?;
        let shares = state.generate_shares_with(random)?;
        let x25519_private = shares.iter().find_map(Share::x25519_private).map(|key| {
            let mut private = Box::new(Zeroizing::new([0u8; 32]));
            private.copy_from_slice(key);
            private
        });
        let offered_suites = config.profile.tls13_suites();
        let ticket = config
            .sessions
            .as_ref()
            .and_then(|store| store.take(&server_name.to_ascii_lowercase()))
            .filter(|ticket| {
                ticket.is_fresh(at.now) && offered_suites.contains(&ticket.suite.id())
            });

        let refs: Vec<&Share> = shares.iter().collect();
        let mut hello = state.encode(
            &refs,
            state.key_share_groups().contains(&GREASE),
            None,
            ticket.as_ref().map(|ticket| offer(ticket, at.now)).as_ref(),
        )?;
        if let Some(mutator) = &config.hello_mutator {
            let private = x25519_private
                .as_deref()
                .map(|key| &**key)
                .ok_or(Error::InvalidInput("the hello has no X25519 share"))?;
            mutator.mutate(&mut hello.message, private)?;
        }
        if let (Some(ticket), Some(offset)) = (&ticket, hello.binders_offset) {
            let binder = psk_binder(ticket, &[], &hello.message[..offset]);
            hello.set_binder(&binder);
        }
        let output = hello.record();
        Ok(Self {
            config: config.clone(),
            server_name: server_name.to_owned(),
            hello: state,
            shares,
            x25519_private,
            ticket,
            transcript: hello.message.clone(),
            first_hello: hello.message,
            server_hello: Vec::new(),
            incoming: Vec::new(),
            plain: HandshakeBuffer::default(),
            client_keys: None,
            step: Step::ServerHello { retried: None },
            output,
        })
    }

    /// Bytes to send now.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    #[must_use]
    pub const fn is_done(&self) -> bool {
        matches!(self.step, Step::Done(_))
    }

    /// The result, once: what is left of the server's bytes, and the connection.
    pub(crate) fn finish(&mut self) -> Option<(Vec<u8>, Parts)> {
        if !self.is_done() {
            return None;
        }
        match std::mem::replace(&mut self.step, Step::Over) {
            Step::Done(parts) => Some((std::mem::take(&mut self.incoming), *parts)),
            _ => None,
        }
    }

    /// Takes bytes from the server and goes as far as they allow. After an error the handshake
    /// is over; the output then holds the alert to send, if the error has one.
    pub fn receive(
        &mut self,
        data: &[u8],
        at: Moment,
        random: &mut dyn Source,
    ) -> Result<(), Error> {
        self.incoming.extend_from_slice(data);
        let result = self.process(at, random);
        if let Err(error) = &result {
            self.step = Step::Over;
            if let Some(alert) = error.alert() {
                self.push_alert(alert);
            }
        }
        result
    }

    fn push_alert(&mut self, alert: Alert) {
        let payload = [2u8, alert as u8];
        let record = match &mut self.client_keys {
            Some(keys) => keys.seal_record(vec![payload[0], payload[1], record::ALERT]),
            None => record::plain_record(record::ALERT, &payload),
        };
        self.output.extend_from_slice(&record);
    }

    fn process(&mut self, at: Moment, random: &mut dyn Source) -> Result<(), Error> {
        while !matches!(self.step, Step::Done(_) | Step::Over) {
            let Some((header, body)) = self.next_record()? else {
                return Ok(());
            };
            match self.step {
                Step::ServerHello { .. } => self.plain_record(&header, &body, at, random)?,
                Step::Tls12(_) => self.tls12_record(&header, body, at, random)?,
                _ => self.encrypted_record(&header, body, at)?,
            }
        }
        Ok(())
    }

    fn next_record(&mut self) -> Result<Option<(Header, Vec<u8>)>, Error> {
        let Some(raw) = self.incoming.first_chunk::<5>() else {
            return Ok(None);
        };
        let header = Header::parse(*raw)?;
        if self.incoming.len() < 5 + header.length {
            return Ok(None);
        }
        let body = self.incoming[5..5 + header.length].to_vec();
        self.incoming.drain(..5 + header.length);
        Ok(Some((header, body)))
    }

    /// A record before the keys: ServerHello or HelloRetryRequest, or the compatibility
    /// ChangeCipherSpec.
    fn plain_record(
        &mut self,
        header: &Header,
        body: &[u8],
        at: Moment,
        random: &mut dyn Source,
    ) -> Result<(), Error> {
        match header.content_type {
            record::HANDSHAKE => self.plain.push(body),
            record::CHANGE_CIPHER_SPEC => {}
            // A warning: TLS 1.2 servers send unrecognized_name before their ServerHello.
            record::ALERT if matches!(body, [1, 1..=255]) => return Ok(()),
            record::ALERT => return Err(Error::PeerAlert(body.get(1).copied().unwrap_or(0))),
            _ => {
                return Err(Error::protocol(
                    Alert::UnexpectedMessage,
                    "expected ServerHello",
                ));
            }
        }
        while let Step::ServerHello { retried } = self.step {
            let Some(message) = self.plain.next_message()? else {
                return Ok(());
            };
            if message[0] != SERVER_HELLO {
                return Err(Error::protocol(
                    Alert::UnexpectedMessage,
                    "expected ServerHello",
                ));
            }
            if tls12::is_server_hello(&message)? {
                return self.start_tls12(&message, retried.is_some(), at, random);
            }
            let server_hello = parse_server_hello(&message)?;
            let session_id = &self.first_hello[offsets::SESSION_ID..offsets::SESSION_ID + 32];
            if server_hello.session_id != session_id {
                return Err(Error::protocol(
                    Alert::IllegalParameter,
                    "session ID not echoed",
                ));
            }
            if !self
                .config
                .profile
                .tls13_suites()
                .contains(&server_hello.suite.id())
            {
                return Err(Error::protocol(
                    Alert::IllegalParameter,
                    "suite not offered",
                ));
            }
            if retried.is_some_and(|suite| server_hello.retry || suite != server_hello.suite) {
                return Err(Error::protocol(
                    Alert::IllegalParameter,
                    "second HelloRetryRequest",
                ));
            }
            if server_hello.retry {
                self.retry(&server_hello, &message, at, random)?;
            } else {
                self.server_hello(&server_hello, &message)?;
                self.server_hello = message;
            }
        }
        if !self.plain.is_empty() {
            return Err(Error::protocol(
                Alert::UnexpectedMessage,
                "data after ServerHello",
            ));
        }
        Ok(())
    }

    /// The second hello: the first one with the share the server asked for.
    fn retry(
        &mut self,
        server_hello: &ServerHello,
        message: &[u8],
        at: Moment,
        random: &mut dyn Source,
    ) -> Result<(), Error> {
        let group = server_hello.selected_group.ok_or(Error::protocol(
            Alert::IllegalParameter,
            "HelloRetryRequest without a group",
        ))?;
        let offered = self.config.profile.groups();
        let offered = offered.contains(&group)
            && (self.config.post_quantum || group != crate::profile::group::X25519_MLKEM768);
        if !offered || self.shares.iter().any(|share| share.group == group) {
            return Err(Error::protocol(
                Alert::IllegalParameter,
                "HelloRetryRequest for a group we cannot or already did offer",
            ));
        }
        let hash = server_hello.suite.hash();
        self.transcript = message_hash(hash, &self.first_hello);
        self.transcript.extend_from_slice(message);
        let share = Share::generate_with(group, random)?;
        if self
            .ticket
            .as_ref()
            .is_some_and(|ticket| ticket.hash() != hash)
        {
            self.ticket = None;
        }
        let mut second = self.hello.encode(
            &[&share],
            false,
            server_hello.cookie.as_deref(),
            self.ticket
                .as_ref()
                .map(|ticket| offer(ticket, at.now))
                .as_ref(),
        )?;
        if let (Some(ticket), Some(offset)) = (&self.ticket, second.binders_offset) {
            let binder = psk_binder(ticket, &self.transcript, &second.message[..offset]);
            second.set_binder(&binder);
        }
        self.output.extend_from_slice(&record::CCS_RECORD);
        self.output.extend_from_slice(&second.retry_record());
        self.transcript.extend_from_slice(&second.message);
        self.shares = vec![share];
        self.step = Step::ServerHello {
            retried: Some(server_hello.suite),
        };
        Ok(())
    }

    fn server_hello(&mut self, server_hello: &ServerHello, message: &[u8]) -> Result<(), Error> {
        let suite = server_hello.suite;
        let hash = suite.hash();
        let (group, server_share) = server_hello.key_share.as_ref().ok_or(Error::protocol(
            Alert::MissingExtension,
            "ServerHello without key_share",
        ))?;
        let share = self
            .shares
            .iter()
            .find(|share| share.group == *group)
            .ok_or(Error::protocol(
                Alert::IllegalParameter,
                "key share for a group we did not send",
            ))?;
        let shared = share.agree(server_share)?;
        let psk = match (server_hello.psk_selected, &self.ticket) {
            (None, _) => None,
            (Some(0), Some(ticket)) if ticket.hash() == hash => Some(ticket.psk.as_slice()),
            _ => {
                return Err(Error::protocol(
                    Alert::IllegalParameter,
                    "bad PSK selection",
                ));
            }
        };
        let mut schedule = Schedule::new(hash, psk);
        self.transcript.extend_from_slice(message);
        let (client_hs, server_hs) = schedule.handshake(&shared, &hash.digest(&self.transcript));
        self.client_keys = Some(DirectionKeys::new(suite, &client_hs));
        self.step = Step::Encrypted(Box::new(Encrypted {
            suite,
            schedule,
            server_keys: DirectionKeys::new(suite, &server_hs),
            server_hs,
            client_hs,
            messages: HandshakeBuffer::default(),
            resumed: psk.is_some(),
            negotiated: None,
            certificate_requested: None,
            server_key: None,
            delegated: None,
            certificate_verified: false,
        }));
        Ok(())
    }

    fn encrypted_record(
        &mut self,
        header: &Header,
        body: Vec<u8>,
        at: Moment,
    ) -> Result<(), Error> {
        let Step::Encrypted(encrypted) = &mut self.step else {
            return Ok(());
        };
        match header.content_type {
            record::CHANGE_CIPHER_SPEC if body == [1] => return Ok(()),
            record::CHANGE_CIPHER_SPEC => {
                return Err(Error::protocol(
                    Alert::UnexpectedMessage,
                    "bad ChangeCipherSpec",
                ));
            }
            record::APPLICATION_DATA => {}
            record::ALERT => return Err(Error::PeerAlert(body.get(1).copied().unwrap_or(0))),
            _ => {
                return Err(Error::protocol(
                    Alert::UnexpectedMessage,
                    "plaintext handshake after ServerHello",
                ));
            }
        }
        let inner = encrypted.server_keys.open_record(&header.raw, body)?;
        let (content, content_type) = record::split_inner(inner)?;
        match content_type {
            record::HANDSHAKE => encrypted.messages.push(&content),
            record::ALERT => {
                return Err(Error::PeerAlert(content.get(1).copied().unwrap_or(0)));
            }
            _ => {
                return Err(Error::protocol(
                    Alert::UnexpectedMessage,
                    "application data during the handshake",
                ));
            }
        }
        while let Step::Encrypted(encrypted) = &mut self.step {
            let Some(message) = encrypted.messages.next_message()? else {
                return Ok(());
            };
            self.encrypted_message(&message, at)?;
        }
        Ok(())
    }

    fn encrypted_message(&mut self, message: &[u8], at: Moment) -> Result<(), Error> {
        let Step::Encrypted(encrypted) = &mut self.step else {
            return Ok(());
        };
        let hash = encrypted.suite.hash();
        let certificate_expected =
            encrypted.negotiated.is_some() && !encrypted.resumed && encrypted.server_key.is_none();
        match message[0] {
            ENCRYPTED_EXTENSIONS if encrypted.negotiated.is_none() => {
                let alpn = self.hello.alpn();
                let extensions = self.config.profile.template().extensions;
                let alps = extensions
                    .iter()
                    .find_map(|extension| match extension {
                        Extension::ApplicationSettings(codepoint) => Some(*codepoint),
                        _ => None,
                    })
                    .filter(|_| alpn.iter().any(|protocol| protocol == "h2"));
                encrypted.negotiated = Some(parse_encrypted_extensions(
                    message,
                    &alpn,
                    alps,
                    extensions
                        .iter()
                        .any(|extension| matches!(extension, Extension::RecordSizeLimit(_))),
                )?);
            }
            CERTIFICATE_REQUEST
                if certificate_expected && encrypted.certificate_requested.is_none() =>
            {
                let mut reader = Reader::new(&message[4..]);
                let context = reader.block8()?.to_vec();
                let _extensions = reader.block16()?;
                reader.finish()?;
                encrypted.certificate_requested = Some(context);
            }
            CERTIFICATE | COMPRESSED_CERTIFICATE if certificate_expected => {
                let body = if message[0] == COMPRESSED_CERTIFICATE {
                    decompress_certificate(
                        &message[4..],
                        self.config.profile.certificate_compression(),
                    )?
                } else {
                    message[4..].to_vec()
                };
                let CertificateBody {
                    chain,
                    ocsp,
                    delegated,
                } = parse_certificate(&body)?;
                let server_key = self.config.verifier.verify(&VerifyContext {
                    server_name: &self.server_name,
                    chain: &chain,
                    ocsp: ocsp.as_deref(),
                    client_hello: &self.first_hello,
                    server_hello: &self.server_hello,
                    x25519_private: self.x25519_private.as_deref().map(|key| &**key),
                    unix_time: at.unix_time,
                })?;
                if let (Some(credential), ServerKey::Certificate(leaf)) = (delegated, &server_key) {
                    encrypted.delegated = Some(DelegatedCredential::check(
                        &credential,
                        leaf,
                        self.config.profile.delegated_schemes(),
                        &self.config.profile.signature_schemes(),
                        at.unix_time,
                    )?);
                }
                encrypted.server_key = Some(server_key);
            }
            CERTIFICATE_VERIFY if !encrypted.certificate_verified => {
                let Some(server_key) = &encrypted.server_key else {
                    return Err(out_of_order());
                };
                let mut reader = Reader::new(&message[4..]);
                let scheme = reader.u16()?;
                let signature = reader.block16()?;
                reader.finish()?;
                let transcript = hash.digest(&self.transcript);
                match &encrypted.delegated {
                    Some(credential) => {
                        credential.check_certificate_verify(scheme, signature, &transcript)?;
                    }
                    None => check_certificate_verify(
                        server_key,
                        scheme,
                        &self.config.profile.signature_schemes(),
                        signature,
                        &transcript,
                    )?,
                }
                encrypted.certificate_verified = true;
            }
            FINISHED
                if encrypted.negotiated.is_some()
                    && (encrypted.resumed || encrypted.certificate_verified) =>
            {
                let expected = hash.finished(&encrypted.server_hs, &hash.digest(&self.transcript));
                if !rock::constant_time_eq(&expected, &message[4..]) {
                    return Err(Error::protocol(
                        Alert::DecryptError,
                        "server Finished does not verify",
                    ));
                }
                if !encrypted.messages.is_empty() {
                    return Err(Error::protocol(
                        Alert::UnexpectedMessage,
                        "data after server Finished",
                    ));
                }
                self.transcript.extend_from_slice(message);
                return self.client_flight();
            }
            _ => return Err(out_of_order()),
        }
        self.transcript.extend_from_slice(message);
        Ok(())
    }

    /// The client's flight: CCS, then one record with [EE(ALPS)] [Certificate] Finished.
    fn client_flight(&mut self) -> Result<(), Error> {
        let retried = self.transcript[0] == MESSAGE_HASH;
        let Step::Encrypted(encrypted) = std::mem::replace(&mut self.step, Step::Over) else {
            return Err(out_of_order());
        };
        let mut encrypted = *encrypted;
        let (Some(negotiated), Some(client_keys)) =
            (encrypted.negotiated.take(), self.client_keys.as_mut())
        else {
            return Err(out_of_order());
        };
        let suite = encrypted.suite;
        let hash = suite.hash();
        let (client_app, server_app) = encrypted
            .schedule
            .application(&hash.digest(&self.transcript));

        let mut flight = Vec::new();
        if let Some(codepoint) = negotiated.alps {
            // Chrome's EncryptedExtensions: application_settings with empty settings.
            let mut extensions_data = Vec::new();
            push_u16(&mut extensions_data, codepoint);
            push_block16(&mut extensions_data, &[]);
            let mut body = Vec::new();
            push_block16(&mut body, &extensions_data);
            flight.extend_from_slice(&handshake_message(ENCRYPTED_EXTENSIONS, &body));
        }
        if let Some(context) = &encrypted.certificate_requested {
            let mut body = Vec::new();
            push_block8(&mut body, context);
            push_u24(&mut body, 0);
            flight.extend_from_slice(&handshake_message(CERTIFICATE, &body));
        }
        self.transcript.extend_from_slice(&flight);
        let verify_data = hash.finished(&encrypted.client_hs, &hash.digest(&self.transcript));
        let finished = handshake_message(FINISHED, &verify_data);
        self.transcript.extend_from_slice(&finished);
        flight.extend_from_slice(&finished);
        flight.push(record::HANDSHAKE);
        if !retried {
            self.output.extend_from_slice(&record::CCS_RECORD);
        }
        self.output
            .extend_from_slice(&client_keys.seal_record(flight));

        let resumption_master = encrypted
            .schedule
            .resumption_master(&hash.digest(&self.transcript));
        let session = self.config.sessions.as_ref().map(|store| SessionInfo {
            store: store.clone(),
            key: self.server_name.to_ascii_lowercase(),
            suite,
            resumption_master,
            alpn: negotiated.alpn.clone(),
        });
        self.step = Step::Done(Box::new(Parts {
            write: DirectionKeys::new(suite, &client_app),
            read: DirectionKeys::new(suite, &server_app),
            alpn: negotiated.alpn,
            resumed: encrypted.resumed,
            session,
            shaping: self.config.shaping,
            record_limit: negotiated.record_limit.unwrap_or(record::MAX_PLAINTEXT),
        }));
        Ok(())
    }
}

fn out_of_order() -> Error {
    Error::protocol(Alert::UnexpectedMessage, "handshake message out of order")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zstd_certificate_is_unpacked_up_to_its_length() {
        let certificate: Vec<u8> = (0..5000u32).map(|index| (index / 7) as u8).collect();
        let packed = ruzstd::encoding::compress_to_vec(
            &certificate[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let message = |length: usize| {
            let mut body = compression::ZSTD.to_be_bytes().to_vec();
            push_u24(&mut body, length);
            crate::codec::push_block24(&mut body, &packed);
            body
        };
        let all = [compression::ZLIB, compression::BROTLI, compression::ZSTD];
        assert_eq!(
            decompress_certificate(&message(5000), &all).unwrap(),
            certificate
        );
        assert!(decompress_certificate(&message(4999), &all).is_err());
        assert!(decompress_certificate(&message(5001), &all).is_err());
        assert!(decompress_certificate(&message(5000), &all[..2]).is_err());
    }

    #[test]
    fn the_window_of_a_zstd_frame_is_read_from_its_header() {
        let window = |header: &[u8]| zstd_window(&[&[0x28, 0xb5, 0x2f, 0xfd], header].concat());
        assert_eq!(window(&[0, 0]), Some(1024));
        assert_eq!(window(&[0, 13 << 3]), Some(MAX_ZSTD_WINDOW));
        assert_eq!(window(&[0, 13 << 3 | 1]), Some(9 << 20));
        assert_eq!(window(&[0, 0xff]), Some(15 << 38));
        // Single segments: the size of the content in 1, 2, 4 and 8 bytes, behind an ID.
        assert_eq!(window(&[0x20, 7]), Some(7));
        assert_eq!(window(&[0x61, 9, 1, 1]), Some(256 + 257));
        assert_eq!(window(&[0xa2, 9, 9, 0, 0, 0, 1]), Some(1 << 24));
        assert_eq!(window(&[0xe0, 0, 0, 0, 0, 0, 0, 0, 1]), Some(1 << 56));
        assert_eq!(window(&[0xe0, 0, 0]), None);
        assert_eq!(window(&[]), None);
        assert_eq!(zstd_window(b"anything else"), None);
    }

    #[test]
    fn the_servers_record_size_limit_counts_the_content_type() {
        let limit = |value: u16, offered| {
            let mut extension = ext::RECORD_SIZE_LIMIT.to_be_bytes().to_vec();
            push_block16(&mut extension, &value.to_be_bytes());
            let mut body = Vec::new();
            push_block16(&mut body, &extension);
            let message = handshake_message(ENCRYPTED_EXTENSIONS, &body);
            parse_encrypted_extensions(&message, &[], None, offered).map(|all| all.record_limit)
        };
        assert_eq!(limit(1025, true).unwrap(), Some(1024));
        assert_eq!(limit(0xffff, true).unwrap(), Some(record::MAX_PLAINTEXT));
        assert!(limit(63, true).is_err());
        assert_eq!(limit(1025, false).unwrap(), None);
    }
}
