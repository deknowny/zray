//! Shadowsocks with AEAD ciphers, the client side (SIP004 and SIP007 of shadowsocks.org).
//!
//! The password gives a key, the key and a random salt give a subkey for one direction of one
//! connection. A direction is `salt chunk*`, a chunk is `sealed(length(2)) sealed(payload)`,
//! at most 16383 bytes of payload, every sealed piece with its own tag and the next nonce. The
//! first bytes of the plaintext upwards are the target's address.
//!
//! UDP goes to the server as datagrams of its own, past the transport:
//! `salt sealed(address payload)` both ways, with the nonce zero.
//!
//! The 2022 methods (SIP022, SIP023) take random keys instead of passwords and add, for replays:
//!
//! ```text
//! up:    salt identity* sealed(0 | time (8) | length (2)) sealed(address | n | padding (n) | data) chunk*
//! down:  salt sealed(1 | time (8) | the request's salt | length (2)) sealed(data) chunk*
//! ```
//!
//! `length` is the length of the piece behind. With several keys joined by `:` the last one is
//! the user's, the ones before belong to servers on the way: each finds the hash of the next
//! key in an identity block. UDP of the 2022 methods is in [`udp_2022`].
//!
//! The server never says no: it does not answer a client whose key it does not know.

use std::time::Instant;

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use bytes::{Buf, Bytes, BytesMut};
use rock::aead::{aes_gcm, chacha20poly1305, xchacha20poly1305};
use rock::aes::{Aes128, Aes256};
use rock::md5::md5;
use rock::sha1::Sha1;
use rock::{blake3, hkdf};
use zeroize::Zeroizing;
use zray_machine::{
    DatagramCodec, DialError, Duplex, Env, Layer, Packet, Pipe, Reason, Stage, Target,
};

use super::late_end::LateEnd;
use super::sealed::{Aead, Collector, Counting, NONCE_LEN, TAG_LEN, within};
use super::{ProxyProtocol, Udp, address};
use crate::client::head::Head;
use crate::client::settings::{ShadowsocksMethod, ShadowsocksSettings};

mod udp_2022;

/// The largest payload of a chunk; the 2022 methods allow more, but only receiving it.
const MAX_CHUNK: usize = 0x3fff;

/// What sealing adds to a chunk: its length, and a tag for each of both.
const CHUNK_ADDS: usize = 2 + 2 * TAG_LEN;

const SUBKEY_INFO: &[u8] = b"ss-subkey";
const SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const IDENTITY_CONTEXT: &str = "shadowsocks 2022 identity subkey";

/// The 2022 methods refuse a peer whose clock is further away than this, in seconds.
const CLOCK_TOLERANCE: u64 = 30;

/// The most padding of a 2022 request.
const MAX_PADDING: u32 = 900;

/// The type byte of a 2022 header.
const FROM_CLIENT: u8 = 0;
const FROM_SERVER: u8 = 1;

pub(super) fn protocol(
    settings: &ShadowsocksSettings,
) -> Result<Box<dyn ProxyProtocol>, DialError> {
    let (cipher, is_2022) = match settings.method {
        ShadowsocksMethod::None => return Ok(Box::new(Shadowsocks { master: None })),
        ShadowsocksMethod::Xchacha20IetfPoly1305 => (Cipher::Xchacha20Poly1305, false),
        ShadowsocksMethod::Aes128Gcm => (Cipher::Aes128Gcm, false),
        ShadowsocksMethod::Aes256Gcm => (Cipher::Aes256Gcm, false),
        ShadowsocksMethod::Chacha20IetfPoly1305 => (Cipher::Chacha20Poly1305, false),
        ShadowsocksMethod::Blake3Aes128Gcm2022 => (Cipher::Aes128Gcm, true),
        ShadowsocksMethod::Blake3Aes256Gcm2022 => (Cipher::Aes256Gcm, true),
        ShadowsocksMethod::Blake3Chacha20Poly1305_2022 => (Cipher::Chacha20Poly1305, true),
    };
    let master = if is_2022 {
        Master::from_keys(cipher, &settings.password)?
    } else {
        Master::new(cipher, &settings.password)
    };
    Ok(Box::new(Shadowsocks {
        master: Some(master),
    }))
}

#[derive(Clone, Copy, Debug)]
enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
    Xchacha20Poly1305,
}

impl Cipher {
    /// The length of the key, and of the salt too.
    const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::Chacha20Poly1305 | Self::Xchacha20Poly1305 => 32,
        }
    }

    /// The cipher with the front of `key`.
    fn with(self, key: &[u8; 32]) -> Aead {
        match self {
            Self::Aes128Gcm => {
                let mut half = Zeroizing::new([0; 16]);
                half.copy_from_slice(&key[..16]);
                Aead::Aes128Gcm(aes_gcm::Aes128Gcm::new(&half))
            }
            Self::Aes256Gcm => Aead::Aes256Gcm(aes_gcm::Aes256Gcm::new(key)),
            Self::Chacha20Poly1305 => Aead::Chacha20Poly1305(chacha20poly1305::Key::new(*key)),
            Self::Xchacha20Poly1305 => Aead::Xchacha20Poly1305(xchacha20poly1305::Key::new(*key)),
        }
    }
}

/// One block of AES with a key of 16 or 32 bytes.
fn encrypt_block(key: &[u8], block: &mut [u8; 16]) {
    if let Ok(key) = &Aes128::from_slice(key) {
        key.encrypt_block(block);
    } else if let Ok(key) = &Aes256::from_slice(key) {
        key.encrypt_block(block);
    }
}

fn short_hash(key: &[u8]) -> [u8; 16] {
    let mut out = [0; 16];
    out.copy_from_slice(&blake3::hash(key)[..16]);
    out
}

/// A peer's time in a 2022 header.
fn check_time(env: &Env<'_>, time: &[u8]) -> Result<(), DialError> {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(time);
    if u64::from_be_bytes(bytes).abs_diff(env.unix_time.as_secs()) <= CLOCK_TOLERANCE {
        Ok(())
    } else {
        Err(broken("the server's clock and ours differ too much"))
    }
}

fn broken(detail: &str) -> DialError {
    DialError::new(Stage::Proxy, Reason::Protocol, detail)
}

/// On the heap: a move leaves no copy behind.
type Key = Zeroizing<Vec<u8>>;

/// The key everything is derived from.
#[derive(Clone)]
struct Master {
    cipher: Cipher,
    key: Key,
    /// `None`: the methods before 2022. Else the keys of the servers in front, outermost first.
    outer: Option<Vec<Key>>,
}

impl Master {
    /// Every 16 bytes of the key are the MD5 of the 16 before and the password.
    fn new(cipher: Cipher, password: &str) -> Self {
        // Never grows: that would leave the old buffer behind.
        let mut key = Key::new(Vec::with_capacity(cipher.key_len()));
        while key.len() < cipher.key_len() {
            let last = &key[key.len().saturating_sub(16)..];
            let next = Zeroizing::new(md5(&Key::new([last, password.as_bytes()].concat())));
            key.extend_from_slice(&next[..]);
        }
        Self {
            cipher,
            key,
            outer: None,
        }
    }

    /// The 2022 methods' keys: base64, joined by `:`.
    fn from_keys(cipher: Cipher, text: &str) -> Result<Self, DialError> {
        const LENIENT: GeneralPurpose = GeneralPurpose::new(
            &alphabet::STANDARD,
            GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
        );
        let refused = |detail: String| DialError::new(Stage::Proxy, Reason::Unsupported, detail);
        let mut keys = Vec::new();
        for part in text.split(':') {
            let key = LENIENT
                .decode(part)
                .map(Key::new)
                .ok()
                .filter(|key| key.len() == cipher.key_len())
                .ok_or_else(|| {
                    refused(format!(
                        "password: this method needs base64 of {} bytes",
                        cipher.key_len()
                    ))
                })?;
            keys.push(key);
        }
        if keys.len() > 1 && matches!(cipher, Cipher::Chacha20Poly1305) {
            return Err(refused("password: this method has no user keys".to_owned()));
        }
        // `split` gives at least one part.
        let key = keys.pop().unwrap_or_default();
        Ok(Self {
            cipher,
            key,
            outer: Some(keys),
        })
    }

    /// The key for one salt: BLAKE3, or HKDF-SHA1 (RFC 5869) before 2022.
    fn subkey(&self, salt: &[u8]) -> Aead {
        let mut key = Zeroizing::new([0; 32]);
        if self.outer.is_some() {
            let length = self.cipher.key_len();
            blake3::derive_key(
                SUBKEY_CONTEXT,
                &Key::new([&self.key[..], salt].concat()),
                &mut key[..length],
            );
            return self.cipher.with(&key);
        }
        // The only error is an output far longer than this.
        let _ = hkdf::extract::<Sha1>(salt, &self.key).expand(&[SUBKEY_INFO], &mut key[..]);
        self.cipher.with(&key)
    }

    /// The identity blocks of a 2022 request: the hash of each next key, for the holder of the
    /// key before it.
    fn identities(&self, salt: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for (key, next) in self.steps() {
            let mut subkey = Key::new(vec![0; key.len()]);
            let material = Key::new([key, salt].concat());
            blake3::derive_key(IDENTITY_CONTEXT, &material, &mut subkey);
            let mut block = short_hash(next);
            encrypt_block(&subkey, &mut block);
            out.extend_from_slice(&block);
        }
        out
    }

    /// Every outer key with the one behind it.
    fn steps(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        let outer = self.outer.as_deref().unwrap_or_default();
        let inner = outer.iter().skip(1).chain([&self.key]);
        outer
            .iter()
            .map(|key| key.as_slice())
            .zip(inner.map(|key| key.as_slice()))
    }

    /// A new salt.
    fn salt(&self, env: &mut Env<'_>) -> BytesMut {
        let mut salt = BytesMut::zeroed(self.cipher.key_len());
        env.random.fill(&mut salt);
        salt
    }
}

struct Shadowsocks {
    /// `None`: the method `none`, addresses without encryption.
    master: Option<Master>,
}

impl std::fmt::Debug for Shadowsocks {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Shadowsocks")
            .field("cipher", &self.master.as_ref().map(|master| master.cipher))
            .finish_non_exhaustive()
    }
}

impl ProxyProtocol for Shadowsocks {
    fn tcp(&self, target: &Target) -> Result<Box<dyn Layer>, DialError> {
        let mut destination = Vec::new();
        address::put(&mut destination, target)?;
        Ok(match &self.master {
            None => Box::new(Open {
                head: Head::new(destination),
                end: LateEnd::default(),
            }),
            Some(master) => Box::new(Sealed {
                up: Up {
                    destination,
                    head: Head::new(Vec::new()),
                    first: Pipe::default(),
                    salt: BytesMut::new(),
                    key: None,
                },
                down: Down::new(),
                master: master.clone(),
                end: LateEnd::default(),
            }),
        })
    }

    fn udp(&self, _first: &Target, _resume: [u8; 8]) -> Result<Udp, DialError> {
        Ok(Udp::Datagrams(match &self.master {
            Some(master) if master.outer.is_some() => {
                Box::new(udp_2022::Datagrams::new(master.clone()))
            }
            master => Box::new(Datagrams {
                master: master.clone(),
            }),
        }))
    }
}

/// The method `none`.
struct Open {
    head: Head,
    end: LateEnd,
}

impl Layer for Open {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        if self.head.send(env, &mut app.up, &mut wire.up) {
            while wire.up.room() > 0
                && let Some(data) = app.up.pop()
            {
                wire.up.push(data);
            }
        }
        wire.down.forward(&mut app.down);
        self.end.advance(env, app, wire);
        Ok(())
    }

    fn wake_at(&self) -> Option<Instant> {
        self.head.wake_at().or(self.end.wake_at())
    }
}

/// An encrypted connection.
struct Sealed {
    master: Master,
    up: Up,
    down: Down,
    end: LateEnd,
}

struct Up {
    destination: Vec<u8>,
    /// Empty: the destination is sealed together with the first payload.
    head: Head,
    first: Pipe,
    salt: BytesMut,
    /// `None` until the request is sent.
    key: Option<Counting>,
}

struct Down {
    next: Next,
    key: Option<Counting>,
    collector: Collector,
    /// The server proved that it has our key.
    is_known: bool,
}

/// What the wire holds next.
#[derive(Clone, Copy, Debug)]
enum Next {
    Salt,
    /// The header of a 2022 answer.
    Header,
    Length,
    Payload(usize),
}

/// Appends `data` as chunks.
fn seal_chunks(key: &mut Counting, data: &[u8], out: &mut BytesMut) {
    out.reserve(data.len() + data.len().div_ceil(MAX_CHUNK) * CHUNK_ADDS);
    for chunk in data.chunks(MAX_CHUNK) {
        key.seal_onto(&(chunk.len() as u16).to_be_bytes(), out);
        key.seal_onto(chunk, out);
    }
}

impl Up {
    /// The request with the first payload, in one piece: 2022 servers insist.
    fn request(&mut self, master: &Master, env: &mut Env<'_>, payload: &[u8]) -> BytesMut {
        self.salt = master.salt(env);
        let mut key = Counting::new(master.subkey(&self.salt));
        let mut out = self.salt.clone();
        let mut plain = self.destination.clone();
        if master.outer.is_some() {
            // Without a payload padding is a must: the length would tell the header.
            let padding = if payload.is_empty() {
                env.range(1, MAX_PADDING)
            } else {
                0
            };
            plain.extend_from_slice(&(padding as u16).to_be_bytes());
            plain.resize(plain.len() + padding as usize, 0);
            plain.extend_from_slice(payload);
            out.extend_from_slice(&master.identities(&self.salt));
            let mut header = vec![FROM_CLIENT];
            header.extend_from_slice(&env.unix_time.as_secs().to_be_bytes());
            header.extend_from_slice(&(plain.len() as u16).to_be_bytes());
            key.seal_onto(&header, &mut out);
            key.seal_onto(&plain, &mut out);
        } else {
            plain.extend_from_slice(payload);
            seal_chunks(&mut key, &plain, &mut out);
        }
        self.key = Some(key);
        out
    }

    fn advance(&mut self, master: &Master, env: &mut Env<'_>, app: &mut Pipe, wire: &mut Pipe) {
        if self.key.is_none() {
            if !self.head.send(env, app, &mut self.first) {
                return;
            }
            let payload = self.first.pop().unwrap_or_default();
            wire.push(self.request(master, env, &payload));
        }
        let Some(key) = &mut self.key else {
            return;
        };
        while wire.room() > 0
            && let Some(data) = app.pop()
        {
            let mut out = BytesMut::new();
            seal_chunks(key, &data, &mut out);
            wire.push(out);
        }
    }
}

impl Down {
    fn new() -> Self {
        Self {
            next: Next::Salt,
            key: None,
            collector: Collector::default(),
            is_known: false,
        }
    }

    /// `asked` is the request's salt.
    fn advance(
        &mut self,
        master: &Master,
        asked: &[u8],
        env: &Env<'_>,
        app: &mut Pipe,
        wire: &mut Pipe,
    ) -> Result<(), DialError> {
        while app.room() > 0 {
            let count = match self.next {
                Next::Salt => master.cipher.key_len(),
                Next::Header => 1 + 8 + master.cipher.key_len() + 2 + TAG_LEN,
                Next::Length => 2 + TAG_LEN,
                Next::Payload(length) => length + TAG_LEN,
            };
            let Some(mut unit) = self.collector.take(wire, count) else {
                if wire.is_ended() {
                    return self.ended(app);
                }
                break;
            };
            let Some(key) = &mut self.key else {
                self.key = Some(Counting::new(master.subkey(&unit)));
                self.next = if master.outer.is_some() {
                    Next::Header
                } else {
                    Next::Length
                };
                continue;
            };
            if key.open(&mut unit).is_err() {
                return Err(if self.is_known {
                    broken("a damaged chunk")
                } else {
                    DialError::new(
                        Stage::Proxy,
                        Reason::Auth,
                        "the answer has another key: wrong password or method",
                    )
                });
            }
            self.is_known = true;
            if let Next::Payload(_) = self.next {
                app.push(unit);
                self.next = Next::Length;
                continue;
            }
            if let Next::Header = self.next {
                let (time, rest) = unit[1..].split_at(8);
                if unit[0] != FROM_SERVER || rest[..asked.len()] != *asked {
                    return Err(broken("the answer belongs to another request"));
                }
                check_time(env, time)?;
            }
            let length = unit.len() - 2;
            let length = usize::from(u16::from_be_bytes([unit[length], unit[length + 1]]));
            if length > MAX_CHUNK && master.outer.is_none() {
                return Err(broken("a chunk above the limit"));
            }
            self.next = Next::Payload(length);
        }
        Ok(())
    }

    /// The server's end: in order only between two chunks.
    fn ended(&self, app: &mut Pipe) -> Result<(), DialError> {
        let detail = match self.next {
            Next::Length if self.is_known && self.collector.is_empty() => {
                app.finish();
                return Ok(());
            }
            _ if self.is_known => "cut off inside a chunk",
            // It does not know the key, or could not reach the target. It does not say.
            _ => {
                "closed without an answer: wrong password or method, unreachable target, or a target that said nothing"
            }
        };
        Err(DialError::new(Stage::Proxy, Reason::Closed, detail))
    }
}

impl Layer for Sealed {
    fn max_piece(&self, below: usize) -> usize {
        within(below, CHUNK_ADDS)
    }

    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        self.up
            .advance(&self.master, env, &mut app.up, &mut wire.up);
        // An answer of 2022 names the request it is for: before the request there is none.
        let is_early = self.master.outer.is_some() && self.up.key.is_none();
        if !app.down.is_ended() && !is_early {
            let asked = &self.up.salt;
            self.down
                .advance(&self.master, asked, env, &mut app.down, &mut wire.down)?;
        }
        self.end.advance(env, app, wire);
        Ok(())
    }

    fn wake_at(&self) -> Option<Instant> {
        self.up.head.wake_at().or(self.end.wake_at())
    }
}

/// UDP: every datagram on its own.
struct Datagrams {
    master: Option<Master>,
}

impl DatagramCodec for Datagrams {
    fn seal(
        &mut self,
        env: &mut Env<'_>,
        payload: &[u8],
        target: &Target,
    ) -> Result<Vec<u8>, DialError> {
        let mut head = Vec::new();
        address::put(&mut head, target)?;
        let mut out = BytesMut::with_capacity(32 + head.len() + payload.len() + TAG_LEN);
        if let Some(master) = &self.master {
            out.extend_from_slice(&master.salt(env));
        }
        let salt_len = out.len();
        out.extend_from_slice(&head);
        out.extend_from_slice(payload);
        if let Some(master) = &self.master {
            let key = master.subkey(&out[..salt_len]);
            key.seal(&[0; NONCE_LEN], &[], &mut out, salt_len);
        }
        Ok(out.into())
    }

    fn open(&mut self, _env: &mut Env<'_>, datagram: &[u8]) -> Result<Packet, DialError> {
        let malformed = |detail| DialError::new(Stage::Proxy, Reason::Protocol, detail);
        let mut plain = match &self.master {
            None => BytesMut::from(datagram),
            Some(master) => {
                let (salt, sealed) = datagram
                    .split_at_checked(master.cipher.key_len())
                    .ok_or_else(|| malformed("a short datagram"))?;
                let mut plain = BytesMut::from(sealed);
                master
                    .subkey(salt)
                    .open(&[0; NONCE_LEN], &[], &mut plain)
                    .map_err(|_| {
                        DialError::new(Stage::Proxy, Reason::Auth, "a datagram with another key")
                    })?;
                plain
            }
        };
        let (peer, length) =
            address::read(&plain).ok_or_else(|| malformed("a datagram without a source"))?;
        plain.advance(length);
        Ok(Packet {
            payload: Bytes::from(plain),
            peer,
        })
    }
}

#[cfg(test)]
mod tests;
