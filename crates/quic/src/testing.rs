//! A QUIC server and a network for tests, both without IO: the same seed gives the same losses,
//! delays and reordering.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use quinn_proto::congestion::{ControllerFactory, CubicConfig};
use quinn_proto::crypto::{
    self, AeadKey, CryptoError, ExportKeyingMaterialError, HandshakeTokenKey, HeaderKey, KeyPair,
    Keys, PacketKey, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    Connection, ConnectionHandle, ConnectionId, DatagramEvent, Dir, Endpoint, EndpointConfig,
    Event as ProtoEvent, ReadError, ServerConfig, Side, StreamEvent, StreamId, TransportConfig,
    TransportError, VarInt,
};
use zray_browser_tls::Error;
use zray_browser_tls::codec::{
    Reader, extensions, handshake_message, push_block8, push_block16, push_block24, push_u16,
};
use zray_browser_tls::crypto::{CipherSuite, Schedule, SecretBytes};
use zray_browser_tls::handshake::message_hash;
use zray_browser_tls::keyshare::Share;
use zray_browser_tls::profile::{ext, group, scheme, suite};
use zray_browser_tls::verify::{ServerCertVerifier, ServerKey, VerifyContext};
use zray_machine::{Env, PortRange, Random, SeededRandom};

use self::hello::{PlainHello, encode_extensions};
use crate::keys::{self, ResetKey};
use crate::recovery::Recovering;
use crate::{Config, Event, Hello, PacketMask, Quic, Read, Write};

#[path = "../tests/support/hello.rs"]
mod hello;

const ALPN: &str = "test";
const TRANSPORT_PARAMETERS: u16 = 0x39;
/// Signs CertificateVerify; the certificate itself is a placeholder.
const SEED: [u8; 32] = [7; 32];

/// Trusts exactly the test server's key.
#[derive(Debug)]
pub(crate) struct TestVerifier {
    pub accept: bool,
}

impl ServerCertVerifier for TestVerifier {
    fn verify(&self, _: &VerifyContext<'_>) -> Result<ServerKey, Error> {
        if !self.accept {
            return Err(Error::Certificate("not trusted".into()));
        }
        let public = rock::ed25519::SigningKey::from_seed(&SEED).public_key();
        Ok(ServerKey::Ed25519(
            public.as_bytes()[..].try_into().unwrap(),
        ))
    }
}

struct ServerTls {
    /// Answers the first hello with a HelloRetryRequest for P-256.
    retry: bool,
}

struct ServerSession {
    retry: bool,
    parameters: Vec<u8>,
    peer: Option<TransportParameters>,
    transcript: Vec<u8>,
    outgoing: std::collections::VecDeque<(Vec<u8>, Option<Keys>)>,
    client_finished: Option<Vec<u8>>,
    application: Option<(SecretBytes, SecretBytes)>,
    done: bool,
}

const SUITE: CipherSuite = CipherSuite::Aes128GcmSha256;
/// SHA-256 of "HelloRetryRequest" (RFC 8446 §4.1.3).
const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn server_hello(random: &[u8], all: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(random);
    push_block8(&mut body, &[]);
    push_u16(&mut body, SUITE.id());
    body.push(0);
    push_block16(&mut body, &encode_extensions(all));
    handshake_message(2, &body)
}

impl ServerSession {
    fn client_hello(&mut self, message: &[u8]) {
        let mut reader = Reader::new(&message[4..]);
        reader.take(34).unwrap();
        assert!(reader.block8().unwrap().is_empty());
        reader.block16().unwrap();
        reader.block8().unwrap();
        let list = extensions(reader.block16().unwrap()).unwrap();
        let find = |kind| {
            list.iter()
                .find(|entry| entry.0 == kind)
                .map(|entry| entry.1)
        };
        if self.retry {
            self.retry = false;
            let answer = server_hello(
                &RETRY_RANDOM,
                &[
                    (ext::SUPPORTED_VERSIONS, vec![3, 4]),
                    (ext::KEY_SHARE, group::SECP256R1.to_be_bytes().to_vec()),
                    (ext::COOKIE, vec![0, 3, 1, 2, 3]),
                ],
            );
            self.transcript = message_hash(SUITE.hash(), message);
            self.transcript.extend_from_slice(&answer);
            self.outgoing.push_back((answer, None));
            return;
        }
        self.peer = Some(
            TransportParameters::read(Side::Server, &mut find(TRANSPORT_PARAMETERS).unwrap())
                .unwrap(),
        );
        self.transcript.extend_from_slice(message);
        let mut shares = Reader::new(find(ext::KEY_SHARE).unwrap());
        let mut shares = Reader::new(shares.block16().unwrap());
        // The server's side of a hybrid is another operation, so it takes the curve alone.
        let (group, theirs) = loop {
            let (group, share) = (shares.u16().unwrap(), shares.block16().unwrap());
            if group != group::X25519_MLKEM768 {
                break (group, share);
            }
        };
        let share = Share::generate(group).unwrap();
        let shared = share.agree(theirs).unwrap();
        let mut key_share = share.group.to_be_bytes().to_vec();
        push_block16(&mut key_share, &share.public);
        let hello = server_hello(
            &[5; 32],
            &[
                (ext::SUPPORTED_VERSIONS, vec![3, 4]),
                (ext::KEY_SHARE, key_share),
            ],
        );
        self.transcript.extend_from_slice(&hello);
        let hash = SUITE.hash();
        let mut schedule = Schedule::new(hash, None);
        let (client, server) = schedule.handshake(&shared, &hash.digest(&self.transcript));
        self.outgoing
            .push_back((hello, Some(keys::keys(SUITE, &server, &client))));

        let mut name = Vec::new();
        push_block8(&mut name, ALPN.as_bytes());
        let mut alpn = Vec::new();
        push_block16(&mut alpn, &name);
        let mut body = Vec::new();
        push_block16(
            &mut body,
            &encode_extensions(&[
                (ext::ALPN, alpn),
                (TRANSPORT_PARAMETERS, self.parameters.clone()),
            ]),
        );
        let mut flight = handshake_message(8, &body);
        let mut entry = Vec::new();
        push_block24(&mut entry, b"certificate");
        push_block16(&mut entry, &[]);
        let mut body = vec![0];
        push_block24(&mut body, &entry);
        flight.extend(handshake_message(11, &body));
        self.transcript.extend_from_slice(&flight);
        let mut signed = vec![b' '; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        signed.extend(hash.digest(&self.transcript));
        let signature = rock::ed25519::SigningKey::from_seed(&SEED).sign(&signed);
        let mut body = scheme::ED25519.to_be_bytes().to_vec();
        push_block16(&mut body, signature.as_bytes());
        let verify = handshake_message(15, &body);
        self.transcript.extend_from_slice(&verify);
        flight.extend(verify);
        let finished = hash.finished(&server, &hash.digest(&self.transcript));
        let finished = handshake_message(20, &finished);
        self.transcript.extend_from_slice(&finished);
        flight.extend(finished);
        let digest = hash.digest(&self.transcript);
        self.client_finished = Some(hash.finished(&client, &digest));
        let (client, server) = schedule.application(&digest);
        self.outgoing
            .push_back((flight, Some(keys::keys(SUITE, &server, &client))));
        self.application = Some((client, server));
    }
}

impl crypto::Session for ServerSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        keys::initial(dst_cid, side)
    }
    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        None
    }
    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        None
    }
    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }
    fn early_data_accepted(&self) -> Option<bool> {
        None
    }
    fn is_handshaking(&self) -> bool {
        !self.done
    }
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        // The incoming bytes wait at the end of the transcript's own buffer: messages of these
        // tests arrive in pieces only for the first flight.
        self.pending(buf);
        Ok(false)
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        Ok(self.peer)
    }
    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let (bytes, keys) = self.outgoing.pop_front()?;
        buf.extend_from_slice(&bytes);
        keys
    }
    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let (client, server) = self.application.as_mut()?;
        *client = keys::next_secret(SUITE.hash(), client);
        *server = keys::next_secret(SUITE.hash(), server);
        Some(keys::packet_keys(SUITE, server, client))
    }
    fn is_valid_retry(&self, _: &ConnectionId, _: &[u8], _: &[u8]) -> bool {
        false
    }
    fn export_keying_material(
        &self,
        _: &mut [u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        Err(ExportKeyingMaterialError)
    }
}

thread_local! {
    /// Partial handshake messages by session (tests run one server per thread).
    static PARTIAL: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl ServerSession {
    fn pending(&mut self, buf: &[u8]) {
        let mut all = PARTIAL.with_borrow_mut(std::mem::take);
        all.extend_from_slice(buf);
        while all.len() >= 4 {
            let len = 4 + u32::from_be_bytes([0, all[1], all[2], all[3]]) as usize;
            if all.len() < len {
                break;
            }
            let rest = all.split_off(len);
            let message = std::mem::replace(&mut all, rest);
            match message[0] {
                1 => self.client_hello(&message),
                20 => {
                    assert_eq!(message[4..], self.client_finished.take().unwrap());
                    self.done = true;
                }
                other => panic!("message {other} from the client"),
            }
        }
        PARTIAL.set(all);
    }
}

impl crypto::ServerConfig for ServerTls {
    fn initial_keys(&self, _: u32, dst_cid: &ConnectionId) -> Result<Keys, UnsupportedVersion> {
        Ok(keys::initial(dst_cid, Side::Server))
    }
    fn retry_tag(&self, _: u32, _: &ConnectionId, _: &[u8]) -> [u8; 16] {
        [0; 16]
    }
    fn start_session(
        self: Arc<Self>,
        _: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        PARTIAL.set(Vec::new());
        let mut parameters = Vec::new();
        params.write(&mut parameters);
        Box::new(ServerSession {
            retry: self.retry,
            parameters,
            peer: None,
            transcript: Vec::new(),
            outgoing: std::collections::VecDeque::new(),
            client_finished: None,
            application: None,
            done: false,
        })
    }
}

/// Address validation tokens are of no interest here.
struct NoTokens;

impl HandshakeTokenKey for NoTokens {
    fn aead_from_hkdf(&self, _: &[u8]) -> Box<dyn AeadKey> {
        Box::new(Self)
    }
}

impl AeadKey for NoTokens {
    fn seal(&self, _: &mut Vec<u8>, _: &[u8]) -> Result<(), CryptoError> {
        Ok(())
    }
    fn open<'a>(&self, _: &'a mut [u8], _: &[u8]) -> Result<&'a mut [u8], CryptoError> {
        Err(CryptoError)
    }
}

/// The whole answer of a server that wants no more.
pub(crate) const REFUSAL: &[u8] = b"enough";

/// Echoes streams and datagrams.
struct EchoServer {
    endpoint: Endpoint,
    connection: Option<(ConnectionHandle, Connection)>,
    /// Data to write back, and whether the client finished.
    streams: BTreeMap<StreamId, (Vec<u8>, bool)>,
    /// Client addresses seen.
    pub peers: Vec<SocketAddr>,
    /// Reads and answers nothing.
    mute: bool,
    /// Answers every stream with [`REFUSAL`] at its first bytes, and wants no more of it.
    refuses: bool,
    /// What every stream gets at once instead of its echo; nothing of it is read.
    answer: Option<Vec<u8>>,
    /// Streams whose echo the client has confirmed to the last byte.
    delivered: usize,
    /// Reads without answering, and closes the connection if a stream is given up before so many of its
    /// bytes were read.
    strict: Option<usize>,
    heard: BTreeMap<StreamId, Heard>,
}

/// What a strict server has read of a stream.
#[derive(Clone, Copy, Debug, Default)]
pub struct Heard {
    pub bytes: usize,
    /// The client said that this was all.
    pub is_ended: bool,
    /// The client gave it up.
    pub is_given_up: bool,
}

/// The echoing server for other crates; the caller carries the datagrams.
pub struct Server(EchoServer);

impl Default for Server {
    fn default() -> Self {
        Self(EchoServer::with(false, SEED, transport()))
    }
}

impl Server {
    /// One that answers every stream with `answer` before it has read anything, and reads nothing:
    /// `window` bytes of a stream get through, and nobody says so.
    #[must_use]
    pub fn answering(answer: Vec<u8>, window: u32) -> Self {
        let mut transport = transport();
        transport.stream_receive_window(VarInt::from_u32(window));
        let mut server = EchoServer::with(false, SEED, transport);
        server.answer = Some(answer);
        Self(server)
    }

    /// Our model of a server that wants a command first on every stream: it closes the connection if a
    /// stream is given up before `command` bytes of it were read. It answers nothing and allows so many
    /// `streams` at once.
    #[must_use]
    pub fn strict(command: usize, streams: u32) -> Self {
        let mut transport = transport();
        transport.max_concurrent_bidi_streams(VarInt::from_u32(streams));
        let mut server = EchoServer::with(false, SEED, transport);
        server.strict = Some(command);
        Self(server)
    }

    /// What a strict server has read, in the order of the streams.
    pub fn heard(&self) -> impl Iterator<Item = Heard> {
        self.0.heard.values().copied()
    }

    /// When to call [`Server::run`] although nothing came.
    pub fn wake_at(&mut self) -> Option<Instant> {
        self.0.connection.as_mut()?.1.poll_timeout()
    }

    /// Trusts it, for a client of the caller's own. It speaks only [`Server::ALPN`].
    #[must_use]
    pub fn verifier() -> Arc<dyn ServerCertVerifier> {
        Arc::new(TestVerifier { accept: true })
    }

    pub const ALPN: &str = ALPN;

    /// A client that trusts it.
    pub fn client(env: &mut Env<'_>) -> Quic {
        Self::made_client(Setup::default(), env)
    }

    /// The same with [`Config::insists`].
    pub fn insisting_client(env: &mut Env<'_>) -> Quic {
        let setup = Setup {
            insists: true,
            ..Setup::default()
        };
        Self::made_client(setup, env)
    }

    /// One that takes so much on the whole connection, and on a stream, before it has read it.
    pub fn client_holding(windows: [u32; 2], env: &mut Env<'_>) -> Quic {
        let setup = Setup {
            holds: Some(windows),
            ..Setup::default()
        };
        Self::made_client(setup, env)
    }

    fn made_client(setup: Setup, env: &mut Env<'_>) -> Quic {
        // As our clients have it: without that nobody knows when nothing waits to leave.
        let setup = Setup {
            congestion: Some(Arc::new(Recovering(Arc::new(CubicConfig::default())))),
            ..setup
        };
        Quic::new(config(&setup, env.now), env).unwrap()
    }

    /// The same for a server on that port.
    pub fn client_at(env: &mut Env<'_>, port: u16) -> Quic {
        let ports = PortRange {
            first: port,
            last: port,
        };
        let setup = Setup {
            ports,
            ..Setup::default()
        };
        Quic::new(config(&setup, env.now), env).unwrap()
    }

    pub fn receive(&mut self, now: Instant, datagram: BytesMut) {
        let from = SocketAddr::from((Ipv4Addr::LOCALHOST, 1000));
        self.0.receive(now, from, datagram);
    }

    /// The datagrams to send now.
    pub fn run(&mut self, now: Instant) -> Vec<BytesMut> {
        let sent = self.0.run(now);
        sent.into_iter().map(|(_, datagram)| datagram).collect()
    }

    /// Gives up every answer that is not over.
    pub fn break_off(&mut self) {
        self.0.break_off();
    }

    /// How many streams the client has whole, their ends included.
    pub const fn delivered(&self) -> usize {
        self.0.delivered
    }

    /// How many bytes it has sent, in whole datagrams.
    pub fn sent(&self) -> u64 {
        let connection = self.0.connection.as_ref();
        connection.map_or(0, |(_, connection)| connection.stats().udp_tx.bytes)
    }

    /// Ends the connection; [`Server::run`] gives the last words.
    pub fn close(&mut self, now: Instant) {
        let (_, connection) = self.0.connection.as_mut().unwrap();
        connection.close(now, VarInt::from_u32(0), Bytes::new());
    }
}

fn transport() -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport
        .max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()))
        .max_concurrent_bidi_streams(VarInt::from_u32(1000))
        .initial_rtt(Duration::from_millis(100));
    transport
}

impl EchoServer {
    fn new(
        retry: bool,
        seed: [u8; 32],
        patience: Duration,
        [takes, takes_each]: [Option<u32>; 2],
    ) -> Self {
        let mut transport = transport();
        transport.max_idle_timeout(Some(patience.try_into().unwrap()));
        if let Some(takes) = takes {
            transport.receive_window(VarInt::from_u32(takes));
        }
        if let Some(takes) = takes_each {
            transport.stream_receive_window(VarInt::from_u32(takes));
        }
        Self::with(retry, seed, transport)
    }

    fn with(retry: bool, seed: [u8; 32], transport: TransportConfig) -> Self {
        let mut config = ServerConfig::new(Arc::new(ServerTls { retry }), Arc::new(NoTokens));
        config.transport_config(Arc::new(transport));
        let mut endpoint = EndpointConfig::new(Arc::new(ResetKey([1; 32])));
        endpoint.rng_seed(Some(seed));
        Self {
            endpoint: Endpoint::new(Arc::new(endpoint), Some(Arc::new(config)), true, None),
            connection: None,
            streams: BTreeMap::new(),
            peers: Vec::new(),
            mute: false,
            refuses: false,
            answer: None,
            delivered: 0,
            strict: None,
            heard: BTreeMap::new(),
        }
    }

    fn receive(&mut self, now: Instant, from: SocketAddr, datagram: BytesMut) {
        if self.peers.last() != Some(&from) {
            self.peers.push(from);
        }
        let mut reply = Vec::new();
        match self
            .endpoint
            .handle(now, from, None, None, datagram, &mut reply)
        {
            Some(DatagramEvent::NewConnection(incoming)) => {
                let accepted = self.endpoint.accept(incoming, now, &mut reply, None);
                self.connection = accepted.ok();
                assert!(self.connection.is_some());
            }
            Some(DatagramEvent::ConnectionEvent(_, event)) => {
                self.connection.as_mut().unwrap().1.handle_event(event);
            }
            _ => {}
        }
    }

    fn break_off(&mut self) {
        let Some((_, connection)) = &mut self.connection else {
            return;
        };
        for id in std::mem::take(&mut self.streams).into_keys() {
            let _ = connection.send_stream(id).reset(VarInt::from_u32(0));
        }
    }

    fn run(&mut self, now: Instant) -> Vec<(SocketAddr, BytesMut)> {
        let mut out = Vec::new();
        let Some((handle, connection)) = &mut self.connection else {
            return out;
        };
        while connection.poll_timeout().is_some_and(|at| at <= now) {
            connection.handle_timeout(now);
        }
        loop {
            while let Some(event) = connection.poll_endpoint_events() {
                if let Some(event) = self.endpoint.handle_event(*handle, event) {
                    connection.handle_event(event);
                }
            }
            while let Some(event) = connection.poll() {
                if let ProtoEvent::Stream(StreamEvent::Finished { .. }) = event {
                    self.delivered += 1;
                }
                if let ProtoEvent::Stream(StreamEvent::Opened { dir: Dir::Bi }) = event {
                    while let Some(id) = connection.streams().accept(Dir::Bi) {
                        // As if it had read to the end.
                        let answer = self.answer.clone().map(|answer| (answer, true));
                        self.streams.insert(id, answer.unwrap_or_default());
                    }
                }
            }
            while let Some(data) = connection.datagrams().recv() {
                let _ = connection.datagrams().send(data, true);
            }
            let mut is_offended = false;
            self.streams.retain(|id, (data, ended)| {
                if let Some(command) = self.strict {
                    let heard = self.heard.entry(*id).or_default();
                    let mut stream = connection.recv_stream(*id);
                    let Ok(mut chunks) = stream.read(true) else {
                        return false;
                    };
                    loop {
                        match chunks.next(64 * 1024) {
                            Ok(Some(chunk)) => heard.bytes += chunk.bytes.len(),
                            Ok(None) => heard.is_ended = true,
                            Err(ReadError::Reset(_)) => heard.is_given_up = true,
                            Err(ReadError::Blocked) => break,
                        }
                        if heard.is_ended || heard.is_given_up {
                            break;
                        }
                    }
                    let _ = chunks.finalize();
                    // Or the stream would count as open for ever.
                    if heard.is_ended {
                        let _ = connection.send_stream(*id).finish();
                    } else if heard.is_given_up {
                        let _ = connection.send_stream(*id).reset(VarInt::from_u32(0));
                    }
                    is_offended |= heard.is_given_up && heard.bytes < command;
                    return !heard.is_ended && !heard.is_given_up;
                }
                if self.refuses {
                    let mut stream = connection.send_stream(*id);
                    let _ = stream.write(REFUSAL);
                    let _ = stream.finish();
                    let _ = connection.recv_stream(*id).stop(VarInt::from_u32(7));
                    return false;
                }
                // Backpressure: read on only when the echo has left.
                while !*ended && data.len() < 256 * 1024 {
                    let mut stream = connection.recv_stream(*id);
                    let Ok(mut chunks) = stream.read(true) else {
                        return false;
                    };
                    let next = chunks.next(64 * 1024);
                    let _ = chunks.finalize();
                    match next {
                        Ok(Some(chunk)) => data.extend_from_slice(&chunk.bytes),
                        Ok(None) => *ended = true,
                        // Given up by the client: as a real server, it ends its own side too.
                        Err(ReadError::Reset(code)) => {
                            let _ = connection.send_stream(*id).reset(code);
                            return false;
                        }
                        Err(ReadError::Blocked) => break,
                    }
                }
                if self.mute {
                    data.clear();
                }
                while !data.is_empty() {
                    match connection.send_stream(*id).write(data) {
                        Ok(count) => drop(data.drain(..count)),
                        Err(_) => break,
                    }
                }
                if *ended && data.is_empty() {
                    let _ = connection.send_stream(*id).finish();
                    return false;
                }
                true
            });
            if is_offended {
                connection.close(now, VarInt::from_u32(1), Bytes::new());
            }
            let mut packet = Vec::new();
            let Some(transmit) = connection.poll_transmit(now, 1, &mut packet) else {
                return out;
            };
            out.push((transmit.destination, BytesMut::from(&packet[..])));
        }
    }
}

/// What the network does to datagrams.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Conditions {
    /// Of 1000 datagrams, in each direction.
    pub loss: u32,
    /// Of 1000 datagrams, in each direction: one bit of the last packet's tag arrives changed.
    pub damage: u32,
    pub delay: Duration,
    /// Extra random delay, which also reorders.
    pub jitter: Duration,
    pub blocked: bool,
    /// Bytes per second, in each direction, and the longest wait in the queue before it: a
    /// datagram that would wait longer is dropped.
    pub narrow: Option<(u64, Duration)>,
    /// Jitter delays datagrams but does not let them overtake each other.
    pub ordered: bool,
}

impl Default for Conditions {
    fn default() -> Self {
        Self {
            loss: 0,
            damage: 0,
            delay: Duration::from_millis(30),
            jitter: Duration::ZERO,
            blocked: false,
            narrow: None,
            ordered: false,
        }
    }
}

/// The port of the client's socket 0.
const FIRST_PORT: u16 = 10_000;

enum Flight {
    ToServer(SocketAddr, BytesMut),
    /// To the socket with this number.
    ToClient(u64, BytesMut),
}

/// A client, a server and the network between them in virtual time.
pub(crate) struct World {
    pub client: Quic,
    pub now: Instant,
    pub start: Instant,
    pub conditions: Conditions,
    pub events: Vec<Event>,
    /// Datagrams and bytes the client sent.
    pub sent: (u64, u64),
    /// When each left, since the start, and its size.
    pub trace: Vec<(Duration, usize)>,
    /// The server's ports it sent to.
    pub ports: BTreeSet<u16>,
    pub random: SeededRandom,
    server: EchoServer,
    flights: BTreeMap<(Instant, u64), Flight>,
    count: u64,
    /// Datagrams the server sends at one moment arrive last first.
    pub reversed: bool,
    /// When the narrow place is free again, to the server and back.
    free_at: [Instant; 2],
    /// When the last datagram arrives, to the server and back.
    last_at: [Instant; 2],
    /// The client's datagrams dropped by its queue.
    pub overflowed: u64,
    /// The network loses every datagram to the server of so many bytes and more.
    pub loses_from: Option<usize>,
    /// When the first datagram of the client reached the server, since this was last set to `None`, and
    /// from which address.
    pub reached: Option<(Instant, SocketAddr)>,
    /// When the last one did.
    pub reached_last: Option<Instant>,
}

pub(crate) struct Setup {
    pub seed: u64,
    pub conditions: Conditions,
    pub retry: bool,
    pub trusted: bool,
    pub ports: PortRange,
    pub alpn: &'static str,
    pub pace: u64,
    /// Instead of `pace`, for a controller that changes it.
    pub paced_by: Option<Arc<AtomicU64>>,
    pub keep_alive: bool,
    /// As [`Config::insists`].
    pub insists: bool,
    /// The silence after which the server gives the client up.
    pub patience: Duration,
    /// How much the server takes on the whole connection before it has read it. None: quinn's own
    /// choice.
    pub takes: Option<u32>,
    /// The same of every stream.
    pub takes_each: Option<u32>,
    /// How much the client takes on the whole connection, and on a stream.
    pub holds: Option<[u32; 2]>,
    /// From the start.
    pub deadline: Option<Duration>,
    /// A hello of two packets and a mask that lets the first go only with the second.
    pub held: bool,
    /// None: quinn's own choice.
    pub congestion: Option<Arc<dyn ControllerFactory + Send + Sync>>,
}

/// Holds the first packet back until the second.
#[derive(Default)]
struct Holding {
    first: Option<BytesMut>,
    done: bool,
}

impl PacketMask for Holding {
    fn wrap(&mut self, _env: &mut Env<'_>, packet: &[u8], out: &mut Vec<BytesMut>) {
        let packet = BytesMut::from(packet);
        if self.done {
            out.push(packet);
        } else if let Some(first) = self.first.take() {
            self.done = true;
            out.extend([first, packet]);
        } else {
            self.first = Some(packet);
        }
    }

    fn unwrap(&mut self, _env: &mut Env<'_>, datagram: BytesMut) -> Option<BytesMut> {
        Some(datagram)
    }
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            seed: 1,
            conditions: Conditions::default(),
            retry: false,
            trusted: true,
            ports: PortRange {
                first: 443,
                last: 443,
            },
            alpn: ALPN,
            pace: 0,
            paced_by: None,
            keep_alive: true,
            insists: false,
            patience: Duration::from_secs(30),
            takes: None,
            takes_each: None,
            holds: None,
            deadline: None,
            held: false,
            congestion: None,
        }
    }
}

fn config(setup: &Setup, now: Instant) -> Config {
    let mut transport = transport();
    if setup.keep_alive {
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
    }
    if let Some(congestion) = &setup.congestion {
        transport.congestion_controller_factory(congestion.clone());
    }
    if let Some([connection, stream]) = setup.holds {
        transport
            .receive_window(VarInt::from_u32(connection))
            .stream_receive_window(VarInt::from_u32(stream));
    }
    Config {
        verify_name: "server".into(),
        verifier: Arc::new(TestVerifier {
            accept: setup.trusted,
        }),
        hello: Box::new(PlainHello {
            alpn: vec![setup.alpn.into()],
            suites: vec![suite::AES_128_GCM_SHA256],
            groups: if setup.held {
                vec![group::X25519_MLKEM768, group::X25519]
            } else {
                vec![group::X25519, group::SECP256R1]
            },
            share: if setup.held {
                vec![group::X25519_MLKEM768, group::X25519]
            } else {
                vec![group::X25519]
            },
            schemes: vec![scheme::ED25519],
        }),
        transport: Arc::new(transport),
        first_id_len: 8,
        mask: setup
            .held
            .then(|| Box::<Holding>::default() as Box<dyn PacketMask>),
        ports: vec![setup.ports],
        hop_interval: Duration::from_secs(30),
        insists: setup.insists,
        deadline: setup.deadline.map(|time| now + time),
        pace: (setup.paced_by.clone()).unwrap_or_else(|| Arc::new(AtomicU64::new(setup.pace))),
    }
}

#[cfg(test)]
impl World {
    pub(crate) fn new(setup: Setup) -> Self {
        let now = Instant::now();
        let mut random = SeededRandom(setup.seed);
        let mut seed = [0; 32];
        random.fill(&mut seed);
        let mut env = Env {
            now,
            unix_time: Duration::ZERO,
            random: &mut random,
        };
        let client = Quic::new(config(&setup, now), &mut env).unwrap();
        Self {
            client,
            now,
            start: now,
            conditions: setup.conditions,
            events: Vec::new(),
            sent: (0, 0),
            trace: Vec::new(),
            ports: BTreeSet::new(),
            random,
            server: EchoServer::new(
                setup.retry,
                seed,
                setup.patience,
                [setup.takes, setup.takes_each],
            ),
            flights: BTreeMap::new(),
            count: 0,
            reversed: false,
            free_at: [now; 2],
            last_at: [now; 2],
            overflowed: 0,
            loses_from: None,
            reached: None,
            reached_last: None,
        }
    }

    /// The server offers to take datagrams of up to `limit` bytes; `None`: it says nothing of them.
    pub(crate) fn taking_datagrams(limit: Option<usize>) -> Self {
        let mut transport = transport();
        transport.datagram_receive_buffer_size(limit);
        let mut world = Self::new(Setup::default());
        world.server = EchoServer::with(false, SEED, transport);
        world
    }

    pub(crate) fn elapsed(&self) -> Duration {
        self.now - self.start
    }

    /// The server has given the connection up.
    pub(crate) fn is_forgotten(&self) -> bool {
        let connection = self.server.connection.as_ref();
        connection.is_some_and(|(_, connection)| connection.is_closed())
    }

    pub(crate) fn peers(&self) -> &[SocketAddr] {
        &self.server.peers
    }

    /// Calls the client with the current time and randomness.
    pub(crate) fn with_env<T>(&mut self, act: impl FnOnce(&mut Quic, &mut Env<'_>) -> T) -> T {
        let mut env = Env {
            now: self.now,
            unix_time: Duration::ZERO,
            random: &mut self.random,
        };
        act(&mut self.client, &mut env)
    }

    fn launch(&mut self, mut flight: Flight) {
        if let (Flight::ToServer(_, datagram), Some(len)) = (&flight, self.loses_from)
            && datagram.len() >= len
        {
            return;
        }
        let mut env = Env {
            now: self.now,
            unix_time: Duration::ZERO,
            random: &mut self.random,
        };
        if self.conditions.blocked || env.range(0, 999) < self.conditions.loss {
            return;
        }
        // Without damage no randomness is taken: the other tests see the networks they had.
        if self.conditions.damage > 0 && env.range(0, 999) < self.conditions.damage {
            let (Flight::ToServer(_, datagram) | Flight::ToClient(_, datagram)) = &mut flight;
            let at = datagram.len() - 1 - env.range(0, 15) as usize;
            datagram[at] ^= 1;
        }
        let jitter = self.conditions.jitter.as_micros() as u32;
        let extra = Duration::from_micros(u64::from(env.range(0, jitter)));
        let mut leaves = self.now;
        let (way, len) = match &flight {
            Flight::ToServer(_, datagram) => (0, datagram.len()),
            Flight::ToClient(_, datagram) => (1, datagram.len()),
        };
        if let Some((rate, queue)) = self.conditions.narrow {
            leaves = leaves.max(self.free_at[way]);
            if leaves - self.now > queue {
                self.overflowed += u64::from(way == 0);
                return;
            }
            leaves += Duration::from_secs_f64(len as f64 / rate as f64);
            self.free_at[way] = leaves;
        }
        self.count += 1;
        let mut at = leaves + self.conditions.delay + extra;
        if self.conditions.ordered {
            at = at.max(self.last_at[way]);
            self.last_at[way] = at;
        }
        let order = if self.reversed {
            u64::MAX - self.count
        } else {
            self.count
        };
        self.flights.insert((at, order), flight);
    }

    /// Lets both sides do what they can now.
    pub(crate) fn settle(&mut self) {
        self.with_env(|client, env| client.advance(env));
        while let Some(transmit) = self.with_env(|client, env| client.transmit(env)) {
            self.sent.0 += 1;
            self.trace
                .push((self.now - self.start, transmit.datagram.len()));
            self.sent.1 += transmit.datagram.len() as u64;
            self.ports.insert(transmit.path.port);
            // Every new socket has a port of its own.
            let port = FIRST_PORT + transmit.path.socket as u16;
            let from = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);
            self.launch(Flight::ToServer(from, transmit.datagram));
        }
        while let Some(event) = self.client.poll_event() {
            self.events.push(event);
        }
        for (to, datagram) in self.server.run(self.now) {
            self.launch(Flight::ToClient(
                u64::from(to.port() - FIRST_PORT),
                datagram,
            ));
        }
    }

    /// One step: what is due now, then to the next moment (not past `limit`). False when
    /// nothing is left to happen before `limit`.
    pub(crate) fn step(&mut self, limit: Instant) -> bool {
        self.settle();
        let server = self
            .server
            .connection
            .as_mut()
            .and_then(|connection| connection.1.poll_timeout());
        let next = [
            self.client.wake_at(),
            server,
            self.flights.keys().next().map(|key| key.0),
        ]
        .into_iter()
        .flatten()
        .min();
        let Some(next) = next.filter(|next| *next <= limit) else {
            self.now = limit;
            return false;
        };
        self.now = next.max(self.now);
        while let Some(entry) = self.flights.first_entry()
            && entry.key().0 <= self.now
        {
            match entry.remove() {
                Flight::ToServer(from, datagram) => {
                    self.reached.get_or_insert((self.now, from));
                    self.reached_last = Some(self.now);
                    self.server.receive(self.now, from, datagram);
                }
                Flight::ToClient(socket, datagram) => {
                    self.with_env(|client, env| client.receive_on(env, socket, datagram));
                }
            }
        }
        true
    }

    pub(crate) fn run_for(&mut self, time: Duration) {
        let limit = self.now + time;
        while self.step(limit) {}
        self.settle();
    }

    /// The phone sleeps: the server goes on, its datagrams wait in the socket and are read
    /// first thing after waking.
    pub(crate) fn sleep(&mut self, time: Duration) {
        let limit = self.now + time;
        let mut waiting = Vec::new();
        loop {
            for (to, datagram) in self.server.run(self.now) {
                self.launch(Flight::ToClient(
                    u64::from(to.port() - FIRST_PORT),
                    datagram,
                ));
            }
            let server = self.server.connection.as_mut();
            let timeout = server.and_then(|connection| connection.1.poll_timeout());
            let flight = self.flights.keys().next().map(|key| key.0);
            let next = timeout.into_iter().chain(flight).min();
            let Some(next) = next.filter(|next| *next <= limit) else {
                break;
            };
            self.now = next.max(self.now);
            while let Some(entry) = self.flights.first_entry()
                && entry.key().0 <= self.now
            {
                match entry.remove() {
                    Flight::ToServer(from, datagram) => {
                        self.server.receive(self.now, from, datagram);
                    }
                    Flight::ToClient(socket, datagram) => waiting.push((socket, datagram)),
                }
            }
        }
        self.now = limit;
        self.with_env(|client, env| {
            client.advance(env);
            for (socket, datagram) in waiting {
                client.receive_on(env, socket, datagram);
            }
        });
    }

    pub(crate) fn run_until(&mut self, limit: Duration, done: impl Fn(&Self) -> bool) -> bool {
        let limit = self.now + limit;
        loop {
            // Before the step, which moves the time on.
            self.settle();
            if done(self) {
                return true;
            }
            if !self.step(limit) {
                self.settle();
                return done(self);
            }
        }
    }

    pub(crate) fn is_connected(&self) -> bool {
        self.events
            .iter()
            .any(|event| matches!(event, Event::Connected))
    }

    pub(crate) fn connect(&mut self) {
        let connected = |world: &Self| {
            world
                .events
                .iter()
                .any(|event| matches!(event, Event::Connected))
        };
        assert!(
            self.run_until(Duration::from_secs(10), connected),
            "{:?}",
            self.events
        );
    }

    /// Every new stream gets `answer` at once.
    pub(crate) fn answer(&mut self, answer: Vec<u8>) {
        self.server.answer = Some(answer);
    }

    /// The server goes on reading but answers no more.
    pub(crate) fn mute(&mut self) {
        self.server.mute = true;
    }

    /// The server gives up every answer that is not over.
    pub(crate) fn break_off(&mut self) {
        self.server.break_off();
    }

    /// From now on the server answers every new stream with [`REFUSAL`] and stops it.
    pub(crate) fn refuse(&mut self) {
        self.server.refuses = true;
    }

    /// Streams whose end by a reset the server has seen.
    pub(crate) fn resets_seen(&self) -> u64 {
        let connection = self.server.connection.as_ref();
        connection.map_or(0, |(_, connection)| {
            connection.stats().frame_rx.reset_stream
        })
    }

    /// Sends a small request on a new stream; how long the echo took, if it came.
    pub(crate) fn ask(&mut self, limit: Duration) -> Option<Duration> {
        let stream = self.client.open_bi().unwrap();
        self.ask_on(stream, limit)
    }

    pub(crate) fn ask_on(&mut self, stream: StreamId, limit: Duration) -> Option<Duration> {
        let start = self.now;
        assert_eq!(self.client.write(stream, b"request"), Write::Accepted(7));
        loop {
            match self.client.read(stream, 64) {
                Read::Data(_) => return Some(self.now - start),
                Read::Blocked => {}
                Read::End | Read::Reset => return None,
            }
            if !self.step(start + limit) {
                return None;
            }
        }
    }

    /// Sends `data` on a new stream, calls `during` at every step, and returns the echo.
    pub(crate) fn echo(
        &mut self,
        data: &[u8],
        limit: Duration,
        mut during: impl FnMut(&mut Self, usize),
    ) -> Vec<u8> {
        let limit = self.now + limit;
        let stream = self.client.open_bi().unwrap();
        let mut sent = 0;
        let mut finished = false;
        let mut echo = Vec::new();
        loop {
            while sent < data.len()
                && let Write::Accepted(count) = self.client.write(stream, &data[sent..])
            {
                sent += count;
            }
            if sent == data.len() && !finished {
                self.client.finish(stream);
                finished = true;
            }
            loop {
                match self.client.read(stream, 64 * 1024) {
                    Read::Data(bytes) => echo.extend_from_slice(&bytes),
                    Read::Blocked => break,
                    Read::End => return echo,
                    Read::Reset => panic!("reset; events {:?}", self.events),
                }
            }
            during(self, echo.len());
            assert!(
                self.step(limit),
                "{} of {} bytes back; events {:?}",
                echo.len(),
                data.len(),
                self.events
            );
        }
    }

    pub(crate) fn state(&mut self) -> String {
        let now = self.now;
        let after = |at: Option<Instant>| at.map(|at| at.saturating_duration_since(now));
        let server = self.server.connection.as_mut().map(|(_, connection)| {
            let timer = after(connection.poll_timeout());
            format!("{}, timer {timer:?}", crate::machine::state(connection, 0))
        });
        format!(
            "client: {}, timer {:?}; server: {server:?}, {} peers",
            self.client.state(),
            after(self.client.wake_at()),
            self.server.peers.len()
        )
    }

    pub(crate) fn failure(&self) -> Option<&zray_machine::DialError> {
        self.events.iter().find_map(|event| match event {
            Event::Closed(error) => Some(error),
            _ => None,
        })
    }
}

pub(crate) fn pattern(len: usize) -> Vec<u8> {
    let mut data = vec![0; len];
    SeededRandom(99).fill(&mut data);
    data
}

pub(crate) fn numbered(number: u32, len: usize) -> Bytes {
    let mut data = vec![0; len];
    data[..4].copy_from_slice(&number.to_be_bytes());
    data.into()
}
