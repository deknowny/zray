//! VLESS encryption (`mlkem768x25519plus`): a layer between the transport and VLESS.
//!
//! ```text
//! first up:    iv (16) chain sealed(1232) sealed(our ML-KEM and X25519 keys) padding
//! first down:  sealed(ML-KEM ciphertext | X25519 key) sealed(ticket) padding
//! later up:    iv (16) chain sealed(32) sealed(ticket) record*
//! later down:  random (16) record*
//! chain:       exchange [hash of the next key, exchange]*
//! padding:     sealed(length) sealed(zeros)
//! record:      23 3 3 length (2) sealed(data)
//! ```
//!
//! The chain proves the server: each exchange is made with a key from the settings, the last
//! one's secret seals the handshake. The keys for the data come from that secret and from a
//! second exchange with new keys on both sides. A ticket brings the second exchange's secret
//! back, so later connections send their data at once.
//!
//! The settings choose the look: `native` as above, `xorpub` with the chain's keys masked,
//! `random` with the records' headers masked too.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::BytesMut;
use rock::aead::{aes_gcm, chacha20poly1305};
use rock::aes::Aes256;
use rock::aes::modes::Ctr;
use rock::{blake3, mlkem, x25519};
use zeroize::Zeroizing;
use zray_machine::{DialError, Duplex, Env, Layer, Pipe, Reason, Stage};

use super::sealed::{Aead, Collector, Forged, NONCE_LEN, TAG_LEN, within};

const NAME: &str = "mlkem768x25519plus";

const KEM_CIPHERTEXT: usize = mlkem::CIPHERTEXT_LEN;
const IV: usize = 16;
const TICKET: usize = 16;
const HASH: usize = 32;

/// A sealed length.
const LENGTH: usize = 2 + TAG_LEN;

/// The context of every masking key.
const MASK_CONTEXT: &[u8] = b"VLESS";

/// The nonce of the server's keys: they are sealed with the client's key, outside its count.
const ANSWER_NONCE: [u8; NONCE_LEN] = [0xff; NONCE_LEN];

const HEADER: usize = 5;

/// What a record's length may be, its tag included.
const RECORD: std::ops::RangeInclusive<usize> = TAG_LEN + 1..=16_640;

/// The data we put into one record: as much as TLS 1.3 does.
const MAX_DATA: usize = 16 * 1024;

/// Settings of this length and longer are keys, shorter ones padding.
const SHORTEST_KEY: usize = 20;

/// The least padding: a sealed length and one sealed byte.
const LEAST_PADDING: u32 = 35;
const MOST_PADDING: u32 = 65_553;

/// Our padding where the settings name none: length, pause, length.
const PADDING: [Rule; 3] = [
    Rule::new(100, 140, 1_020),
    Rule::new(60, 5, 60),
    Rule::new(45, 90, 2_200),
];

/// A ticket is not used in its last moments: it has to reach the server alive.
const TICKET_MARGIN: Duration = Duration::from_secs(5);

/// One server's settings and the session that its connections share.
pub(super) struct Encryption {
    settings: Arc<Settings>,
    session: Arc<Mutex<Option<Session>>>,
}

struct Settings {
    look: Look,
    /// Later connections use a ticket.
    resumes: bool,
    /// Lengths and pauses in turn.
    padding: Vec<Rule>,
    keys: Vec<ServerKey>,
    cipher: Cipher,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Look {
    Native,
    MaskedKeys,
    Random,
}

/// The server finds out by trying which one the client took.
#[derive(Clone, Copy, Debug)]
enum Cipher {
    Aes256Gcm,
    #[cfg_attr(any(target_arch = "aarch64", target_arch = "x86_64"), allow(dead_code))]
    Chacha20Poly1305,
}

impl Cipher {
    /// AES where processors have instructions for it.
    const fn ours() -> Self {
        #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
        return Self::Aes256Gcm;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        return Self::Chacha20Poly1305;
    }
}

/// `chance` in percent for a value between `low` and `high`; else it is zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rule {
    chance: u32,
    low: u32,
    high: u32,
}

impl Rule {
    const fn new(chance: u32, low: u32, high: u32) -> Self {
        Self { chance, low, high }
    }

    fn parse(text: &str) -> Option<Self> {
        let mut numbers = text.split('-').map(|number| number.parse().ok());
        let rule = Self::new(numbers.next()??, numbers.next()??, numbers.next()??);
        (numbers.next().is_none() && rule.low <= rule.high).then_some(rule)
    }

    fn roll(self, env: &mut Env<'_>) -> u32 {
        if env.range(1, 100) <= self.chance {
            env.range(self.low, self.high)
        } else {
            0
        }
    }
}

enum ServerKey {
    X25519(x25519::PublicKey),
    MlKem(Box<mlkem::EncapsulationKey>),
}

impl ServerKey {
    fn parse(text: &str) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
        if bytes.len() == x25519::KEY_LEN {
            let key = x25519::PublicKey::from_slice(&bytes).ok()?;
            return Some(Self::X25519(key));
        }
        let key = mlkem::EncapsulationKey::from_bytes(&bytes).ok()?;
        Some(Self::MlKem(Box::new(key)))
    }

    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::X25519(key) => key.as_bytes(),
            Self::MlKem(key) => key.as_bytes(),
        }
    }

    /// What the server gets, and the secret it makes of it.
    fn exchange(&self, env: &mut Env<'_>) -> Result<(Vec<u8>, Secret), DialError> {
        match self {
            Self::X25519(key) => {
                let ours = x25519::PrivateKey::from_bytes(env.bytes());
                let secret = agree(&ours, key)?;
                Ok((ours.public_key().as_bytes().to_vec(), secret))
            }
            Self::MlKem(key) => {
                let (ciphertext, secret) = key.encapsulate(&Zeroizing::new(env.bytes()));
                Ok((ciphertext.to_vec(), Zeroizing::new(*secret.as_bytes())))
            }
        }
    }
}

type Secret = Zeroizing<[u8; 32]>;

/// The new exchange's two secrets and the chain's last one.
type United = Zeroizing<[u8; 96]>;

fn agree(ours: &x25519::PrivateKey, theirs: &x25519::PublicKey) -> Result<Secret, DialError> {
    match ours.agree(theirs) {
        Ok(secret) => Ok(Zeroizing::new(*secret.as_bytes())),
        Err(_) => Err(broken("an X25519 key that gives no secret")),
    }
}

/// What a later connection needs.
#[derive(Clone)]
struct Session {
    ticket: [u8; TICKET],
    secrets: Zeroizing<[u8; 64]>,
    until: Instant,
}

fn broken(detail: &str) -> DialError {
    DialError::new(Stage::Proxy, Reason::Protocol, detail)
}

fn derive(context: &[u8], key: &[u8]) -> Secret {
    let mut out = Zeroizing::new([0; 32]);
    blake3::derive_key(context, key, &mut *out);
    out
}

fn mask(key: &[u8], iv: &[u8; IV]) -> Ctr<Aes256> {
    Ctr::new(Aes256::new(&derive(MASK_CONTEXT, key)), iv)
}

impl Encryption {
    /// The `encryption` setting; the errors name no key.
    pub(super) fn parse(text: &str) -> Result<Self, DialError> {
        let refused = |what: &str| {
            let detail = format!("encryption: {what}");
            DialError::new(Stage::Proxy, Reason::Unsupported, detail)
        };
        let mut fields = text.split('.');
        if fields.next() != Some(NAME) {
            return Err(refused("an unknown method"));
        }
        let look = match fields.next() {
            Some("native") => Look::Native,
            Some("xorpub") => Look::MaskedKeys,
            Some("random") => Look::Random,
            _ => return Err(refused("the look is native, xorpub or random")),
        };
        let resumes = match fields.next() {
            Some("0rtt") => true,
            Some("1rtt") => false,
            _ => return Err(refused("the handshake is 0rtt or 1rtt")),
        };
        let (mut padding, mut keys) = (Vec::new(), Vec::new());
        for field in fields {
            if field.len() >= SHORTEST_KEY {
                let key = ServerKey::parse(field);
                keys.push(key.ok_or_else(|| refused("a key of neither X25519 nor ML-KEM-768"))?);
            } else if keys.is_empty() {
                let rule = Rule::parse(field);
                padding.push(rule.ok_or_else(|| refused("padding is chance-from-to"))?);
            } else {
                return Err(refused("padding stands before the keys"));
            }
        }
        if keys.is_empty() {
            return Err(refused("no key"));
        }
        if let Some(first) = padding.first() {
            if first.chance < 100 || first.low < LEAST_PADDING {
                return Err(refused(
                    "the first padding is always there, 35 bytes or more",
                ));
            }
            let most = padding.iter().step_by(2).map(|rule| u64::from(rule.high));
            if most.sum::<u64>() > MOST_PADDING.into() {
                return Err(refused("too much padding"));
            }
        } else {
            padding = PADDING.to_vec();
        }
        Ok(Self {
            settings: Arc::new(Settings {
                look,
                resumes,
                padding,
                keys,
                cipher: Cipher::ours(),
            }),
            session: Arc::default(),
        })
    }

    /// The layer of one connection.
    pub(super) fn layer(&self) -> Encrypted {
        Encrypted {
            settings: self.settings.clone(),
            session: self.session.clone(),
            step: Step::Start,
            resumed: None,
            is_open: false,
            pieces: VecDeque::new(),
            next_piece: None,
            sealer: None,
            opener: None,
            collector: Collector::default(),
        }
    }
}

impl Settings {
    fn aead(&self, context: &[u8], key: &[u8]) -> Numbered {
        let key = derive(context, key);
        Numbered {
            key: match self.cipher {
                Cipher::Aes256Gcm => Aead::Aes256Gcm(aes_gcm::Aes256Gcm::new(&key)),
                Cipher::Chacha20Poly1305 => {
                    Aead::Chacha20Poly1305(chacha20poly1305::Key::new(*key))
                }
            },
            units: 0,
        }
    }

    /// The headers' mask, where the look asks for one.
    fn headers(&self, united: &United, iv: &[u8; IV]) -> Option<Headers> {
        (self.look == Look::Random).then(|| Headers {
            stream: mask(&**united, iv),
            header: [0; HEADER],
            have: 0,
            body: 0,
        })
    }

    /// Writes the iv and the chain; returns the iv and the last secret.
    fn chain(
        &self,
        env: &mut Env<'_>,
        out: &mut BytesMut,
    ) -> Result<([u8; IV], Secret), DialError> {
        let iv: [u8; IV] = env.bytes();
        out.extend_from_slice(&iv);
        let mut last: Option<(Secret, Ctr<Aes256>)> = None;
        for key in &self.keys {
            let (mut exchange, secret) = key.exchange(env)?;
            if self.look != Look::Native {
                mask(key.as_bytes(), &iv).apply_keystream(&mut exchange);
            }
            // The secret before ties this key to its place.
            if let Some((_, tie)) = &mut last {
                let mut hash = blake3::hash(key.as_bytes());
                tie.apply_keystream(&mut hash);
                out.extend_from_slice(&hash);
                tie.apply_keystream(&mut exchange[..HASH]);
            }
            out.extend_from_slice(&exchange);
            let tie = mask(&*secret, &iv);
            last = Some((secret, tie));
        }
        match last {
            Some((secret, _)) => Ok((iv, secret)),
            None => Err(broken("no key")),
        }
    }
}

/// An AEAD whose nonce is the number of the unit, from one, big-endian.
struct Numbered {
    key: Aead,
    units: u64,
}

impl Numbered {
    fn next(&mut self) -> [u8; NONCE_LEN] {
        self.units += 1;
        let mut nonce = [0; NONCE_LEN];
        nonce[4..].copy_from_slice(&self.units.to_be_bytes());
        nonce
    }

    fn seal_onto(&mut self, plain: &[u8], aad: &[u8], out: &mut BytesMut) {
        let nonce = self.next();
        let start = out.len();
        out.extend_from_slice(plain);
        self.key.seal(&nonce, aad, out, start);
    }

    fn open(&mut self, aad: &[u8], data: &mut BytesMut) -> Result<(), Forged> {
        let nonce = self.next();
        self.key.open(&nonce, aad, data)
    }
}

/// The mask over one direction's record headers.
struct Headers {
    stream: Ctr<Aes256>,
    /// For records that pass through: the plain header so far, and what is left of the body.
    header: [u8; HEADER],
    have: usize,
    body: usize,
}

impl Headers {
    /// Masks the headers in a piece of a stream of records, wherever the piece begins.
    /// `is_plain`: `data` is not masked yet.
    fn pass(&mut self, data: &mut [u8], is_plain: bool) {
        let mut rest = data;
        while !rest.is_empty() {
            let body = self.body.min(rest.len());
            self.body -= body;
            rest = &mut rest[body..];
            let Some(byte) = rest.first_mut() else {
                break;
            };
            let before = *byte;
            self.stream.apply_keystream(std::slice::from_mut(byte));
            self.header[self.have] = if is_plain { before } else { *byte };
            self.have += 1;
            if self.have == HEADER {
                self.have = 0;
                self.body = u16::from_be_bytes([self.header[3], self.header[4]]).into();
            }
            rest = &mut rest[1..];
        }
    }
}

struct Sealer {
    key: Numbered,
    headers: Option<Headers>,
}

impl Sealer {
    /// Appends `data`, up to [`MAX_DATA`], as a record.
    fn record(&mut self, data: &[u8], out: &mut BytesMut) {
        let [high, low] = ((data.len() + TAG_LEN) as u16).to_be_bytes();
        let header = [23, 3, 3, high, low];
        let start = out.len();
        out.reserve(HEADER + data.len() + TAG_LEN);
        out.extend_from_slice(&header);
        self.key.seal_onto(data, &header, out);
        if let Some(headers) = &mut self.headers {
            headers.stream.apply_keystream(&mut out[start..][..HEADER]);
        }
    }

    /// Everything there is room for, and the end.
    fn advance(&mut self, app: &mut Pipe, wire: &mut Pipe) {
        while wire.room() > 0 {
            if app.is_direct() {
                let Some(mut data) = app.pop() else {
                    break;
                };
                if let Some(headers) = &mut self.headers {
                    headers.pass(&mut data, true);
                }
                wire.push(data);
            } else {
                let Some(data) = app.pop_up_to(MAX_DATA) else {
                    break;
                };
                let mut out = BytesMut::new();
                self.record(&data, &mut out);
                wire.push(out);
            }
        }
        if app.is_finished() {
            wire.finish();
        }
    }
}

struct Opener {
    key: Numbered,
    headers: Option<Headers>,
    /// The length of the peer's padding that still stands before the records.
    padding: usize,
    /// The header of the record being read.
    header: Option<[u8; HEADER]>,
    /// Records opened.
    any: bool,
}

impl Opener {
    const fn new(key: Numbered, headers: Option<Headers>) -> Self {
        Self {
            key,
            headers,
            padding: 0,
            header: None,
            any: false,
        }
    }

    fn advance(
        &mut self,
        collector: &mut Collector,
        wire: &mut Pipe,
        app: &mut Pipe,
    ) -> Result<(), DialError> {
        while app.room() > 0 {
            if self.padding > 0 {
                let Some(mut padding) = collector.take(wire, self.padding) else {
                    return cut_off(wire);
                };
                let opened = self.key.open(&[], &mut padding);
                opened.map_err(|_| broken("damaged padding"))?;
                self.padding = 0;
            }
            if app.is_direct() && self.header.is_none() {
                let Some(mut data) = wire.pop() else {
                    if wire.is_finished() {
                        app.finish();
                    }
                    break;
                };
                if let Some(headers) = &mut self.headers {
                    headers.pass(&mut data, false);
                }
                app.push(data);
                continue;
            }
            let Some(header) = self.header else {
                if wire.is_finished() {
                    app.finish();
                    break;
                }
                let Some(bytes) = wire.take(HEADER) else {
                    return cut_off(wire);
                };
                self.header = Some(self.unmask(&bytes)?);
                continue;
            };
            let length = u16::from_be_bytes([header[3], header[4]]).into();
            let Some(mut data) = collector.take(wire, length) else {
                return cut_off(wire);
            };
            let opened = self.key.open(&header, &mut data);
            opened.map_err(|_| broken("a damaged record"))?;
            self.header = None;
            self.any = true;
            app.push(data);
        }
        Ok(())
    }

    fn unmask(&mut self, bytes: &[u8]) -> Result<[u8; HEADER], DialError> {
        let mut header = [0; HEADER];
        header.copy_from_slice(bytes);
        if let Some(headers) = &mut self.headers {
            headers.stream.apply_keystream(&mut header);
        }
        let length = u16::from_be_bytes([header[3], header[4]]).into();
        if header[..3] == [23, 3, 3] && RECORD.contains(&length) {
            Ok(header)
        } else {
            Err(broken("not a record's header"))
        }
    }
}

/// More bytes are needed: fine, unless there are none to come.
fn cut_off(wire: &Pipe) -> Result<(), DialError> {
    if wire.is_ended() {
        let detail = "cut off inside a record";
        Err(DialError::new(Stage::Proxy, Reason::Closed, detail))
    } else {
        Ok(())
    }
}

/// Our side of the new exchange, until the server answers.
struct Asked {
    key: Numbered,
    iv: [u8; IV],
    /// The chain's last secret.
    secret: Secret,
    kem: mlkem::DecapsulationKey,
    x25519: x25519::PrivateKey,
    /// Both public keys as they were sent.
    keys: Vec<u8>,
}

enum Step {
    Start,
    /// The server's keys are to come.
    Keys(Box<Asked>),
    /// Then the ticket, with the server's key for everything that follows.
    Ticket(Box<Numbered>, United),
    /// Then the length of its padding.
    PaddingLength(Box<Opener>),
    /// A resumed session: the server's random bytes.
    Random(United),
    Records,
}

pub(super) struct Encrypted {
    settings: Arc<Settings>,
    session: Arc<Mutex<Option<Session>>>,
    step: Step,
    /// The ticket this connection used, until the server showed that it knows it.
    resumed: Option<[u8; TICKET]>,
    is_open: bool,
    /// Our padding: pauses and what to send after each.
    pieces: VecDeque<(Duration, BytesMut)>,
    next_piece: Option<Instant>,
    sealer: Option<Sealer>,
    opener: Option<Opener>,
    collector: Collector,
}

fn lock(session: &Mutex<Option<Session>>) -> std::sync::MutexGuard<'_, Option<Session>> {
    session.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unite(first: &[u8], secret: &Secret) -> United {
    let mut united = Zeroizing::new([0; 96]);
    united[..64].copy_from_slice(first);
    united[64..].copy_from_slice(&**secret);
    united
}

impl Encrypted {
    fn start(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Pipe,
        wire: &mut Pipe,
    ) -> Result<(), DialError> {
        let session = if self.settings.resumes {
            let known = lock(&self.session).clone();
            known.filter(|session| env.now < session.until)
        } else {
            None
        };
        let Some(session) = session else {
            return self.ask(env, wire);
        };
        // The data goes with the handshake, so the application may write now.
        self.is_open = true;
        if app.is_empty() && !app.is_ended() {
            return Ok(());
        }
        self.resume(env, &session, app, wire)
    }

    /// The full handshake's first flight.
    fn ask(&mut self, env: &mut Env<'_>, wire: &mut Pipe) -> Result<(), DialError> {
        let mut out = BytesMut::new();
        let (iv, secret) = self.settings.chain(env, &mut out)?;
        let mut key = self.settings.aead(&iv, &*secret);
        let (kem, kem_key) = mlkem::generate(&Zeroizing::new(env.bytes()));
        let x25519 = x25519::PrivateKey::from_bytes(env.bytes());
        let keys = [&kem_key.as_bytes()[..], x25519.public_key().as_bytes()].concat();
        let length = (keys.len() + TAG_LEN) as u16;
        key.seal_onto(&length.to_be_bytes(), &[], &mut out);
        key.seal_onto(&keys, &[], &mut out);

        // The padding is one text, sent in pieces.
        let mut pieces = Vec::new();
        let mut pause = Duration::ZERO;
        for (place, rule) in self.settings.padding.iter().enumerate() {
            let value = rule.roll(env);
            if place % 2 == 1 {
                pause += Duration::from_millis(value.into());
            } else if value > 0 {
                pieces.push((std::mem::take(&mut pause), value as usize));
            }
        }
        let total: usize = pieces.iter().map(|(_, length)| length).sum();
        let mut padding = BytesMut::new();
        let body = total - LENGTH;
        key.seal_onto(&(body as u16).to_be_bytes(), &[], &mut padding);
        key.seal_onto(&vec![0; body - TAG_LEN], &[], &mut padding);
        for (pause, length) in pieces {
            self.pieces.push_back((pause, padding.split_to(length)));
        }
        if let Some((_, first)) = self.pieces.pop_front() {
            out.extend_from_slice(&first);
        }
        self.next_piece = self.pieces.front().map(|(pause, _)| env.now + *pause);
        wire.push(out);
        self.step = Step::Keys(Box::new(Asked {
            key,
            iv,
            secret,
            kem,
            x25519,
            keys,
        }));
        Ok(())
    }

    /// The short handshake and the first data, in one piece.
    fn resume(
        &mut self,
        env: &mut Env<'_>,
        session: &Session,
        app: &mut Pipe,
        wire: &mut Pipe,
    ) -> Result<(), DialError> {
        let mut out = BytesMut::new();
        let (iv, secret) = self.settings.chain(env, &mut out)?;
        let mut key = self.settings.aead(&iv, &*secret);
        let length = (TICKET + TAG_LEN) as u16;
        key.seal_onto(&length.to_be_bytes(), &[], &mut out);
        let start = out.len();
        key.seal_onto(&session.ticket, &[], &mut out);
        let united = unite(&*session.secrets, &secret);
        let mut sealer = Sealer {
            key: self.settings.aead(&out[start..], &*united),
            headers: self.settings.headers(&united, &iv),
        };
        if !app.is_direct()
            && let Some(data) = app.pop_up_to(MAX_DATA)
        {
            sealer.record(&data, &mut out);
        }
        wire.push(out);
        self.sealer = Some(sealer);
        self.resumed = Some(session.ticket);
        self.step = Step::Random(united);
        Ok(())
    }

    fn padding(&mut self, now: Instant, wire: &mut Pipe) {
        while let Some(at) = self.next_piece
            && at <= now
        {
            if let Some((_, piece)) = self.pieces.pop_front() {
                wire.push(piece);
            }
            self.next_piece = self.pieces.front().map(|(pause, _)| now + *pause);
        }
    }

    /// One step of the server's part of the handshake; `false`: it needs more bytes.
    fn answer(&mut self, env: &Env<'_>, wire: &mut Pipe) -> Result<bool, DialError> {
        let count = match &self.step {
            Step::Start | Step::Records => return Ok(false),
            Step::Keys(_) => KEM_CIPHERTEXT + x25519::KEY_LEN + TAG_LEN,
            Step::Ticket(..) => TICKET + TAG_LEN,
            Step::PaddingLength(..) => LENGTH,
            Step::Random(_) => IV,
        };
        let Some(mut data) = self.collector.take(wire, count) else {
            if !wire.is_ended() {
                return Ok(false);
            }
            let detail =
                "closed during the encryption's handshake: wrong key, or a server without it";
            return Err(DialError::new(Stage::Proxy, Reason::Closed, detail));
        };
        self.step = match std::mem::replace(&mut self.step, Step::Records) {
            Step::Keys(asked) => self.keys(*asked, &mut data)?,
            Step::Ticket(mut key, united) => {
                key.open(&[], &mut data)
                    .map_err(|_| broken("a damaged ticket"))?;
                let mut ticket = [0; TICKET];
                ticket.copy_from_slice(&data);
                let headers = self.settings.headers(&united, &ticket);
                let lives = Duration::from_secs(u16::from_be_bytes([ticket[0], ticket[1]]).into());
                if self.settings.resumes && lives > TICKET_MARGIN {
                    let mut secrets = Zeroizing::new([0; 64]);
                    secrets.copy_from_slice(&united[..64]);
                    *lock(&self.session) = Some(Session {
                        ticket,
                        secrets,
                        until: env.now + lives - TICKET_MARGIN,
                    });
                }
                Step::PaddingLength(Box::new(Opener::new(*key, headers)))
            }
            Step::PaddingLength(mut opener) => {
                let key = &mut opener.key;
                key.open(&[], &mut data)
                    .map_err(|_| broken("a damaged padding length"))?;
                opener.padding = u16::from_be_bytes([data[0], data[1]]).into();
                if opener.padding <= TAG_LEN {
                    return Err(broken("padding without a tag"));
                }
                self.opener = Some(*opener);
                self.is_open = true;
                Step::Records
            }
            Step::Random(united) => {
                let mut iv = [0; IV];
                iv.copy_from_slice(&data);
                self.opener = Some(Opener::new(
                    self.settings.aead(&iv, &*united),
                    self.settings.headers(&united, &iv),
                ));
                Step::Records
            }
            step @ (Step::Start | Step::Records) => step,
        };
        Ok(true)
    }

    /// The server's keys: from here on both sides have the data's keys.
    fn keys(&mut self, asked: Asked, data: &mut BytesMut) -> Result<Step, DialError> {
        let forged = |_| {
            let detail = "the server's keys are sealed with another key";
            DialError::new(Stage::Proxy, Reason::Auth, detail)
        };
        asked
            .key
            .key
            .open(&ANSWER_NONCE, &[], data)
            .map_err(forged)?;
        let (ciphertext, theirs) = data.split_at(KEM_CIPHERTEXT);
        let kem = asked.kem.decapsulate(ciphertext);
        let kem = kem.map_err(|_| broken("a damaged ML-KEM ciphertext"))?;
        let theirs = x25519::PublicKey::from_slice(theirs);
        let theirs = theirs.map_err(|_| broken("a damaged X25519 key"))?;
        let x25519 = agree(&asked.x25519, &theirs)?;
        let mut both = Zeroizing::new([0; 64]);
        both[..32].copy_from_slice(kem.as_bytes());
        both[32..].copy_from_slice(&*x25519);
        let united = unite(&*both, &asked.secret);
        self.sealer = Some(Sealer {
            key: self.settings.aead(&asked.keys, &*united),
            headers: self.settings.headers(&united, &asked.iv),
        });
        let key = Box::new(self.settings.aead(data, &*united));
        Ok(Step::Ticket(key, united))
    }

    fn receive(&mut self, env: &Env<'_>, app: &mut Pipe, wire: &mut Pipe) -> Result<(), DialError> {
        while self.answer(env, wire)? {}
        let Some(opener) = &mut self.opener else {
            return Ok(());
        };
        opener.advance(&mut self.collector, wire, app)?;
        if opener.any {
            self.resumed = None;
        } else if self.resumed.is_some() && wire.is_finished() {
            let detail = "closed without an answer to the ticket";
            return Err(DialError::new(Stage::Proxy, Reason::Closed, detail));
        }
        Ok(())
    }

    /// Drops the session if the server has not shown that it knows its ticket; `true` if so.
    fn forget(&mut self) -> bool {
        let Some(ticket) = self.resumed.take() else {
            return false;
        };
        let mut session = lock(&self.session);
        if session.as_ref().is_some_and(|known| known.ticket == ticket) {
            *session = None;
        }
        true
    }

    /// A server that does not know the ticket answers with noise or not at all.
    fn failed(&mut self, error: DialError) -> DialError {
        if !self.forget() {
            return error;
        }
        DialError::new(
            Stage::Proxy,
            Reason::Closed,
            "the server forgot the session, a new connection makes another",
        )
    }
}

/// A server that forgot the ticket may reset the connection before its noise is read. Forgetting
/// a good ticket costs the next connection a round trip, keeping a bad one costs the connection.
impl Drop for Encrypted {
    fn drop(&mut self) {
        self.forget();
    }
}

impl Layer for Encrypted {
    fn max_piece(&self, below: usize) -> usize {
        within(below, HEADER + TAG_LEN)
    }

    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        if let Step::Start = self.step {
            self.start(env, &mut app.up, &mut wire.up)?;
        }
        self.padding(env.now, &mut wire.up);
        let received = self.receive(env, &mut app.down, &mut wire.down);
        received.map_err(|error| self.failed(error))?;
        // Data must not overtake the padding, nor the end of the handshake.
        if self.is_open
            && self.pieces.is_empty()
            && let Some(sealer) = &mut self.sealer
        {
            sealer.advance(&mut app.up, &mut wire.up);
        }
        Ok(())
    }

    fn wake_at(&self) -> Option<Instant> {
        self.next_piece
    }

    fn is_open(&self) -> bool {
        self.is_open
    }
}

#[cfg(test)]
mod tests;
