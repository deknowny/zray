// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! The TLS 1.3 client on the browser hello (RFC 8446), on rock.
//!
//! Flow as the browser's: ClientHello (one record), ServerHello (HelloRetryRequest: a
//! ChangeCipherSpec and the second hello), encrypted handshake (EncryptedExtensions,
//! [CertificateRequest], Certificate or CompressedCertificate, CertificateVerify, Finished),
//! then the client's flight in one write: ChangeCipherSpec, and in one record [EncryptedExtensions
//! with ALPS] [empty Certificate] Finished, exactly as Chrome sends it.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::Error;
use crate::codec::{
    Reader, extensions, handshake_message, push_block8, push_block16, push_u16, push_u24,
};
use crate::crypto::{CipherSuite, DirectionKeys, HashAlg, Schedule};
use crate::error::Alert;
use crate::hello::{HelloOptions, HelloState, PskOffer, offsets};
use crate::keyshare::Share;
use crate::profile::{GREASE, Profile, compression, ext};
use crate::record::{self, HandshakeBuffer, Header};
use crate::session::{SessionStore, Ticket};
use crate::shaping::Shaping;
use crate::stream::{SessionInfo, TlsStream};
use crate::verify::{ServerCertVerifier, ServerKey, VerifyContext, check_certificate_verify};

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

/// Rewrites the first ClientHello before it is sent (same length): REALITY seals its
/// metadata into the session ID with a key derived from the standalone X25519 share.
pub trait HelloMutator: Send + Sync {
    fn mutate(&self, client_hello: &mut [u8], x25519_private: &[u8; 32]) -> Result<(), Error>;
}

/// What a connection is set up with.
#[derive(Clone)]
pub struct ClientConfig {
    pub profile: Profile,
    /// ALPN; `None` for the profile's default (`h2`, `http/1.1`).
    pub alpn: Option<Vec<String>>,
    pub post_quantum: bool,
    pub verifier: Arc<dyn ServerCertVerifier>,
    /// Tickets for resumption; `None` disables it (REALITY).
    pub sessions: Option<Arc<dyn SessionStore>>,
    pub shaping: Shaping,
    pub hello_mutator: Option<Arc<dyn HelloMutator>>,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClientConfig")
            .field("profile", &self.profile)
            .field("alpn", &self.alpn)
            .field("post_quantum", &self.post_quantum)
            .field("verifier", &self.verifier)
            .field("resumption", &self.sessions.is_some())
            .field("shaping", &self.shaping)
            .finish_non_exhaustive()
    }
}

impl ClientConfig {
    /// The profile's defaults with `verifier`, an in-memory ticket store and exact browser
    /// shaping.
    #[must_use]
    pub fn new(profile: Profile, verifier: Arc<dyn ServerCertVerifier>) -> Self {
        Self {
            profile,
            alpn: None,
            post_quantum: true,
            verifier,
            sessions: Some(Arc::new(crate::session::MemoryStore::default())),
            shaping: Shaping::browser_exact(),
            hello_mutator: None,
        }
    }
}

/// Buffered record reading during the handshake; what is left goes to the stream.
pub(crate) struct Incoming {
    pub buffer: Vec<u8>,
}

impl Incoming {
    async fn record<S: AsyncRead + Unpin>(
        &mut self,
        io: &mut S,
    ) -> Result<(Header, Vec<u8>), Error> {
        loop {
            if self.buffer.len() >= 5 {
                let mut raw = [0u8; 5];
                raw.copy_from_slice(&self.buffer[..5]);
                let header = Header::parse(raw)?;
                if self.buffer.len() >= 5 + header.length {
                    let body = self.buffer[5..5 + header.length].to_vec();
                    self.buffer.drain(..5 + header.length);
                    return Ok((header, body));
                }
            }
            let mut chunk = [0u8; 16 * 1024];
            let read = io.read(&mut chunk).await?;
            if read == 0 {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the server closed during the TLS handshake",
                )));
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

/// A parsed ServerHello or HelloRetryRequest.
struct ServerHello {
    retry: bool,
    session_id: Vec<u8>,
    suite: CipherSuite,
    key_share: Option<(u16, Vec<u8>)>,
    /// HRR: the group the server wants.
    selected_group: Option<u16>,
    cookie: Option<Vec<u8>>,
    psk_selected: Option<u16>,
}

fn parse_server_hello(message: &[u8]) -> Result<ServerHello, Error> {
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
fn message_hash(hash: HashAlg, client_hello: &[u8]) -> Vec<u8> {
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

fn decompress_certificate(body: &[u8], offered: &[u16]) -> Result<Vec<u8>, Error> {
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

/// The certificates of a chain, leaf first, and the OCSP response stapled to the leaf.
type CertificateBody = (Vec<Vec<u8>>, Option<Vec<u8>>);

fn parse_certificate(body: &[u8]) -> Result<CertificateBody, Error> {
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
    Ok((chain, ocsp))
}

/// What EncryptedExtensions settled.
#[derive(Default)]
struct Negotiated {
    alpn: Option<String>,
    /// The ALPS codepoint the server answered on.
    alps: Option<u16>,
}

fn parse_encrypted_extensions(
    message: &[u8],
    offered_alpn: &[String],
    offered_alps: Option<u16>,
) -> Result<Negotiated, Error> {
    let mut reader = Reader::new(&message[4..]);
    let data = reader.block16()?;
    reader.finish()?;
    let mut negotiated = Negotiated::default();
    for (kind, data) in extensions(data)? {
        match kind {
            ext::ALPN => {
                let mut reader = Reader::new(data);
                let mut list = Reader::new(reader.block16()?);
                reader.finish()?;
                let protocol = list.block8()?;
                list.finish()?;
                let protocol = String::from_utf8(protocol.to_vec())
                    .map_err(|_| Error::decode("ALPN protocol"))?;
                if !offered_alpn.contains(&protocol) {
                    return Err(Error::protocol(
                        Alert::IllegalParameter,
                        "server chose an ALPN protocol we did not offer",
                    ));
                }
                negotiated.alpn = Some(protocol);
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
            // server_name ack, supported_groups, record_size_limit, early_data and the like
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

/// The next plaintext handshake message (ServerHello or HelloRetryRequest), skipping the
/// compatibility ChangeCipherSpec.
async fn read_plain<S: AsyncRead + Unpin>(
    io: &mut S,
    incoming: &mut Incoming,
    plain: &mut HandshakeBuffer,
) -> Result<Vec<u8>, Error> {
    loop {
        if let Some(message) = plain.next_message()? {
            return Ok(message);
        }
        let (header, body) = incoming.record(&mut *io).await?;
        match header.content_type {
            record::HANDSHAKE => plain.push(&body),
            record::CHANGE_CIPHER_SPEC => {}
            record::ALERT => {
                return Err(Error::PeerAlert(body.get(1).copied().unwrap_or(0)));
            }
            _ => {
                return Err(Error::protocol(
                    Alert::UnexpectedMessage,
                    "expected ServerHello",
                ));
            }
        }
    }
}

/// Sends a fatal alert (best effort) before failing.
async fn send_alert<S: AsyncWrite + Unpin>(
    io: &mut S,
    keys: Option<&mut DirectionKeys>,
    alert: Alert,
) {
    let payload = [2u8, alert as u8];
    let record = match keys {
        Some(keys) => {
            let mut inner = payload.to_vec();
            inner.push(record::ALERT);
            keys.seal_record(inner)
        }
        None => record::plain_record(record::ALERT, &payload),
    };
    let _ = io.write_all(&record).await;
    let _ = io.flush().await;
}

/// Runs the handshake over `io` to `server_name` (a DNS name, or an IP address: then no SNI
/// is sent and the verifier sees the address).
pub async fn connect<S>(
    mut io: S,
    server_name: &str,
    config: &ClientConfig,
) -> Result<TlsStream<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut client_keys: Option<DirectionKeys> = None;
    match handshake(&mut io, server_name, config, &mut client_keys).await {
        Ok((incoming, parts)) => Ok(TlsStream::new(io, incoming, parts)),
        Err(error) => {
            if let Some(alert) = error.alert() {
                send_alert(&mut io, client_keys.as_mut(), alert).await;
            }
            Err(error)
        }
    }
}

async fn handshake<S>(
    io: &mut S,
    server_name: &str,
    config: &ClientConfig,
    client_keys_out: &mut Option<DirectionKeys>,
) -> Result<(Vec<u8>, crate::stream::Parts), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let is_ip = server_name.parse::<IpAddr>().is_ok();
    let mut options = HelloOptions::new(if is_ip { None } else { Some(server_name) });
    options.alpn = config.alpn.clone();
    options.post_quantum = config.post_quantum;
    let state = HelloState::new(config.profile, options)?;
    let offered_alpn = state.alpn();
    let offered_alps = config
        .profile
        .template()
        .extensions
        .iter()
        .find_map(|extension| match extension {
            crate::profile::Extension::ApplicationSettings(codepoint) => Some(*codepoint),
            _ => None,
        })
        .filter(|_| offered_alpn.iter().any(|protocol| protocol == "h2"));
    let offered_schemes = config.profile.signature_schemes();
    let offered_suites = config.profile.tls13_suites();
    let compression_offered = config.profile.certificate_compression();

    let shares = state.generate_shares()?;
    let grease_share = state.key_share_groups().contains(&GREASE);
    let x25519_private = shares.iter().find_map(Share::x25519_private);

    let session_key = server_name.to_ascii_lowercase();
    let mut ticket = config
        .sessions
        .as_ref()
        .and_then(|store| store.take(&session_key))
        .filter(|ticket| offered_suites.contains(&ticket.suite.id()));
    let offer = |ticket: &Ticket| PskOffer {
        identity: ticket.ticket.clone(),
        obfuscated_ticket_age: ticket.obfuscated_age(Instant::now()),
        binder_len: ticket.hash().len(),
    };

    let refs: Vec<&Share> = shares.iter().collect();
    let mut hello = state.encode(
        &refs,
        grease_share,
        None,
        ticket.as_ref().map(offer).as_ref(),
    )?;
    if let Some(mutator) = &config.hello_mutator {
        let private = x25519_private.ok_or(Error::InvalidInput("the hello has no X25519 share"))?;
        mutator.mutate(&mut hello.message, &private)?;
    }
    if let (Some(ticket), Some(offset)) = (&ticket, hello.binders_offset) {
        let binder = psk_binder(ticket, &[], &hello.message[..offset]);
        hello.set_binder(&binder);
    }
    let first_hello = hello.message.clone();
    let session_id_sent = first_hello[offsets::SESSION_ID..offsets::SESSION_ID + 32].to_vec();
    io.write_all(&hello.record()).await?;
    io.flush().await?;

    let mut incoming = Incoming { buffer: Vec::new() };
    let mut plain = HandshakeBuffer::default();
    let mut transcript = first_hello.clone();
    let mut message = read_plain(&mut *io, &mut incoming, &mut plain).await?;
    if message[0] != SERVER_HELLO {
        return Err(Error::protocol(
            Alert::UnexpectedMessage,
            "expected ServerHello",
        ));
    }
    let mut server_hello = parse_server_hello(&message)?;
    let mut active_shares = shares;
    let mut ccs_sent = false;

    if server_hello.retry {
        if server_hello.session_id != session_id_sent
            || !offered_suites.contains(&server_hello.suite.id())
        {
            return Err(Error::protocol(
                Alert::IllegalParameter,
                "bad HelloRetryRequest",
            ));
        }
        let group = server_hello.selected_group.ok_or(Error::protocol(
            Alert::IllegalParameter,
            "HelloRetryRequest without a group",
        ))?;
        if !config.profile.groups().contains(&group)
            || active_shares.iter().any(|share| share.group == group)
        {
            return Err(Error::protocol(
                Alert::IllegalParameter,
                "HelloRetryRequest for a group we cannot or already did offer",
            ));
        }
        let hash = server_hello.suite.hash();
        transcript = message_hash(hash, &first_hello);
        transcript.extend_from_slice(&message);
        let share = Share::generate(group)?;
        if ticket.as_ref().is_some_and(|ticket| ticket.hash() != hash) {
            ticket = None;
        }
        let mut second = state.encode(
            &[&share],
            false,
            server_hello.cookie.as_deref(),
            ticket.as_ref().map(offer).as_ref(),
        )?;
        if let (Some(ticket), Some(offset)) = (&ticket, second.binders_offset) {
            let binder = psk_binder(ticket, &transcript, &second.message[..offset]);
            second.set_binder(&binder);
        }
        let mut flight = record::CCS_RECORD.to_vec();
        flight.extend_from_slice(&second.record());
        io.write_all(&flight).await?;
        io.flush().await?;
        ccs_sent = true;
        transcript.extend_from_slice(&second.message);
        active_shares = vec![share];
        let retry_suite = server_hello.suite;

        message = read_plain(&mut *io, &mut incoming, &mut plain).await?;
        if message[0] != SERVER_HELLO {
            return Err(Error::protocol(
                Alert::UnexpectedMessage,
                "expected ServerHello",
            ));
        }
        server_hello = parse_server_hello(&message)?;
        if server_hello.retry || server_hello.suite != retry_suite {
            return Err(Error::protocol(
                Alert::IllegalParameter,
                "second HelloRetryRequest",
            ));
        }
    }
    if !plain.is_empty() {
        return Err(Error::protocol(
            Alert::UnexpectedMessage,
            "data after ServerHello",
        ));
    }
    if server_hello.session_id != session_id_sent {
        return Err(Error::protocol(
            Alert::IllegalParameter,
            "session ID not echoed",
        ));
    }
    let suite = server_hello.suite;
    if !offered_suites.contains(&suite.id()) {
        return Err(Error::protocol(
            Alert::IllegalParameter,
            "suite not offered",
        ));
    }
    let hash = suite.hash();
    let (group, server_share) = server_hello.key_share.clone().ok_or(Error::protocol(
        Alert::MissingExtension,
        "ServerHello without key_share",
    ))?;
    let share = active_shares
        .iter()
        .find(|share| share.group == group)
        .ok_or(Error::protocol(
            Alert::IllegalParameter,
            "key share for a group we did not send",
        ))?;
    let shared = share.agree(&server_share)?;

    let psk = match (server_hello.psk_selected, &ticket) {
        (None, _) => None,
        (Some(0), Some(ticket)) if ticket.hash() == hash => Some(ticket.psk.clone()),
        _ => {
            return Err(Error::protocol(
                Alert::IllegalParameter,
                "bad PSK selection",
            ));
        }
    };
    let resumed = psk.is_some();
    let mut schedule = Schedule::new(hash, psk.as_deref());
    transcript.extend_from_slice(&message);
    let (client_hs, server_hs) = schedule.handshake(&shared, &hash.digest(&transcript));
    let mut server_keys = DirectionKeys::new(suite, &server_hs);
    *client_keys_out = Some(DirectionKeys::new(suite, &client_hs));

    // The encrypted handshake.
    let mut encrypted = HandshakeBuffer::default();
    let mut negotiated: Option<Negotiated> = None;
    let mut certificate_requested: Option<Vec<u8>> = None;
    let mut server_key: Option<ServerKey> = None;
    let mut certificate_verified = false;
    loop {
        let message = loop {
            if let Some(message) = encrypted.next_message()? {
                break message;
            }
            let (header, body) = incoming.record(&mut *io).await?;
            match header.content_type {
                record::CHANGE_CIPHER_SPEC => {
                    if body != [1] {
                        return Err(Error::protocol(
                            Alert::UnexpectedMessage,
                            "bad ChangeCipherSpec",
                        ));
                    }
                }
                record::APPLICATION_DATA => {
                    let inner = server_keys.open_record(&header.raw, body)?;
                    let (content, content_type) = record::split_inner(inner)?;
                    match content_type {
                        record::HANDSHAKE => encrypted.push(&content),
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
                }
                record::ALERT => return Err(Error::PeerAlert(body.get(1).copied().unwrap_or(0))),
                _ => {
                    return Err(Error::protocol(
                        Alert::UnexpectedMessage,
                        "plaintext handshake after ServerHello",
                    ));
                }
            }
        };
        match message[0] {
            ENCRYPTED_EXTENSIONS if negotiated.is_none() => {
                negotiated = Some(parse_encrypted_extensions(
                    &message,
                    &offered_alpn,
                    offered_alps,
                )?);
                transcript.extend_from_slice(&message);
            }
            CERTIFICATE_REQUEST if negotiated.is_some() && !resumed && server_key.is_none() => {
                let mut reader = Reader::new(&message[4..]);
                let context = reader.block8()?.to_vec();
                let _extensions = reader.block16()?;
                reader.finish()?;
                certificate_requested = Some(context);
                transcript.extend_from_slice(&message);
            }
            CERTIFICATE | COMPRESSED_CERTIFICATE
                if negotiated.is_some() && !resumed && server_key.is_none() =>
            {
                let body = if message[0] == COMPRESSED_CERTIFICATE {
                    decompress_certificate(&message[4..], compression_offered)?
                } else {
                    message[4..].to_vec()
                };
                let (chain, ocsp) = parse_certificate(&body)?;
                let key = config.verifier.verify(&VerifyContext {
                    server_name,
                    chain: &chain,
                    ocsp: ocsp.as_deref(),
                    client_hello: &first_hello,
                    x25519_private,
                })?;
                server_key = Some(key);
                transcript.extend_from_slice(&message);
            }
            CERTIFICATE_VERIFY if server_key.is_some() && !certificate_verified => {
                let mut reader = Reader::new(&message[4..]);
                let scheme = reader.u16()?;
                let signature = reader.block16()?;
                reader.finish()?;
                check_certificate_verify(
                    server_key.as_ref().expect("checked above"),
                    scheme,
                    &offered_schemes,
                    signature,
                    &hash.digest(&transcript),
                )?;
                certificate_verified = true;
                transcript.extend_from_slice(&message);
            }
            FINISHED if negotiated.is_some() && (resumed || certificate_verified) => {
                let expected = hash.finished(&server_hs, &hash.digest(&transcript));
                if !rock::constant_time_eq(&expected, &message[4..]) {
                    return Err(Error::protocol(
                        Alert::DecryptError,
                        "server Finished does not verify",
                    ));
                }
                transcript.extend_from_slice(&message);
                break;
            }
            _ => {
                return Err(Error::protocol(
                    Alert::UnexpectedMessage,
                    "handshake message out of order",
                ));
            }
        }
    }
    if !encrypted.is_empty() {
        return Err(Error::protocol(
            Alert::UnexpectedMessage,
            "data after server Finished",
        ));
    }
    let negotiated = negotiated.expect("EncryptedExtensions came first");
    let (client_app, server_app) = schedule.application(&hash.digest(&transcript));

    // The client's flight: CCS, then one record with [EE(ALPS)] [Certificate] Finished.
    let client_keys = client_keys_out.as_mut().expect("set above");
    let mut flight_messages = Vec::new();
    if let Some(codepoint) = negotiated.alps {
        // Chrome's EncryptedExtensions: application_settings with empty settings.
        let mut extensions_data = Vec::new();
        push_u16(&mut extensions_data, codepoint);
        push_block16(&mut extensions_data, &[]);
        let mut body = Vec::new();
        push_block16(&mut body, &extensions_data);
        let message = handshake_message(ENCRYPTED_EXTENSIONS, &body);
        transcript.extend_from_slice(&message);
        flight_messages.extend_from_slice(&message);
    }
    if let Some(context) = &certificate_requested {
        let mut body = Vec::new();
        push_block8(&mut body, context);
        push_u24(&mut body, 0);
        let message = handshake_message(CERTIFICATE, &body);
        transcript.extend_from_slice(&message);
        flight_messages.extend_from_slice(&message);
    }
    let verify_data = hash.finished(&client_hs, &hash.digest(&transcript));
    let finished = handshake_message(FINISHED, &verify_data);
    transcript.extend_from_slice(&finished);
    flight_messages.extend_from_slice(&finished);
    let mut flight = Vec::new();
    if !ccs_sent {
        flight.extend_from_slice(&record::CCS_RECORD);
    }
    let mut inner = flight_messages;
    inner.push(record::HANDSHAKE);
    flight.extend_from_slice(&client_keys.seal_record(inner));
    io.write_all(&flight).await?;
    io.flush().await?;

    let resumption_master = schedule.resumption_master(&hash.digest(&transcript));
    let session = config.sessions.as_ref().map(|store| SessionInfo {
        store: store.clone(),
        key: session_key,
        suite,
        resumption_master,
        alpn: negotiated.alpn.clone(),
    });
    let parts = crate::stream::Parts {
        write: DirectionKeys::new(suite, &client_app),
        read: DirectionKeys::new(suite, &server_app),
        alpn: negotiated.alpn,
        resumed,
        session,
        shaping: config.shaping,
    };
    Ok((std::mem::take(&mut incoming.buffer), parts))
}

impl ClientConfig {
    /// ALPN this config offers.
    #[must_use]
    pub fn offered_alpn(&self) -> Vec<String> {
        self.alpn.clone().unwrap_or_else(|| {
            self.profile
                .template()
                .alpn
                .iter()
                .map(|protocol| (*protocol).to_owned())
                .collect()
        })
    }
}
