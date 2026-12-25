//! UDP of the 2022 methods. A session is a random number, its packets are counted.
//!
//! ```text
//! AES:       block(session (8) | packet (8)) identity* sealed(body)
//! ChaCha20:  nonce (24) sealed(session (8) | packet (8) | body)
//! body:      type | time (8) | [the client's session (8)] | n (2) | padding (n) | address | data
//! ```
//!
//! With AES the block is encrypted with the outermost key, the session's subkey seals the body,
//! and the nonce is the block's last 12 bytes. ChaCha20 seals with the long nonce and the key
//! itself. The client's session stands in answers only.

use bytes::{Buf, Bytes, BytesMut};
use rock::aead::xchacha20poly1305;
use rock::aes::{Aes128, Aes256};
use zeroize::Zeroizing;
use zray_machine::{DatagramCodec, DialError, Env, Packet, Reason, Stage, Target};

use super::super::address;
use super::super::sealed::{LONG_NONCE_LEN, NONCE_LEN, TAG_LEN, open_long, seal_long};
use super::{
    Cipher, FROM_CLIENT, FROM_SERVER, MAX_PADDING, Master, broken, check_time, encrypt_block,
    short_hash,
};

const DNS: u16 = 53;

pub(super) struct Datagrams {
    master: Master,
    /// Our session; `None` until the first packet.
    session: Option<[u8; 8]>,
    sent: u64,
    /// The server's sessions, the newest first: it gets a new one when it restarts.
    seen: [Option<Window>; 2],
}

/// Which packets of a session already came.
#[derive(Clone, Copy, Debug)]
struct Window {
    session: [u8; 8],
    newest: u64,
    /// Bit `n`: the packet `newest - n` came.
    came: u128,
}

impl Window {
    /// `false`: a repeated packet, or one too old to know.
    fn admit(&mut self, packet: u64) -> bool {
        if packet > self.newest {
            let ahead = u32::try_from(packet - self.newest).unwrap_or(u32::MAX);
            self.came = self.came.checked_shl(ahead).unwrap_or(0) | 1;
            self.newest = packet;
            return true;
        }
        let bit = u32::try_from(self.newest - packet)
            .ok()
            .and_then(|behind| 1_u128.checked_shl(behind))
            .unwrap_or(0);
        let is_new = bit != 0 && self.came & bit == 0;
        self.came |= bit;
        is_new
    }
}

fn decrypt_block(key: &[u8], block: &mut [u8; 16]) {
    if let Ok(key) = &Aes128::from_slice(key) {
        key.decrypt_block(block);
    } else if let Ok(key) = &Aes256::from_slice(key) {
        key.decrypt_block(block);
    }
}

fn block_nonce(block: &[u8; 16]) -> [u8; NONCE_LEN] {
    let mut nonce = [0; NONCE_LEN];
    nonce.copy_from_slice(&block[4..]);
    nonce
}

impl Datagrams {
    pub(super) const fn new(master: Master) -> Self {
        Self {
            master,
            session: None,
            sent: 0,
            seen: [None; 2],
        }
    }

    /// The master key of the ChaCha20 method.
    fn long_key(&self) -> xchacha20poly1305::Key {
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&self.master.key);
        xchacha20poly1305::Key::new(*key)
    }

    /// Decrypts a datagram: session and packet, then the body.
    fn unseal(&self, datagram: &[u8]) -> Result<([u8; 16], BytesMut), DialError> {
        const SHORT: &str = "a short datagram";
        let another = |_| DialError::new(Stage::Proxy, Reason::Auth, "a datagram with another key");
        if let Cipher::Chacha20Poly1305 = self.master.cipher {
            let (nonce, sealed) = datagram
                .split_first_chunk::<LONG_NONCE_LEN>()
                .ok_or_else(|| broken(SHORT))?;
            let mut body = BytesMut::from(sealed);
            open_long(&self.long_key(), nonce, &[], &mut body).map_err(another)?;
            let ids = *body.first_chunk::<16>().ok_or_else(|| broken(SHORT))?;
            body.advance(16);
            return Ok((ids, body));
        }
        let (block, sealed) = datagram
            .split_first_chunk::<16>()
            .ok_or_else(|| broken(SHORT))?;
        let mut ids = *block;
        // Answers are for the user: no outer keys, no identities.
        decrypt_block(&self.master.key, &mut ids);
        let mut body = BytesMut::from(sealed);
        self.master
            .subkey(&ids[..8])
            .open(&block_nonce(&ids), &[], &mut body)
            .map_err(another)?;
        Ok((ids, body))
    }

    fn is_new(&mut self, ids: &[u8; 16]) -> bool {
        let (mut session, mut packet) = ([0; 8], [0; 8]);
        session.copy_from_slice(&ids[..8]);
        packet.copy_from_slice(&ids[8..]);
        let packet = u64::from_be_bytes(packet);
        for window in self.seen.iter_mut().flatten() {
            if window.session == session {
                return window.admit(packet);
            }
        }
        self.seen[1] = self.seen[0];
        self.seen[0] = Some(Window {
            session,
            newest: packet,
            came: 1,
        });
        true
    }
}

impl DatagramCodec for Datagrams {
    fn seal(
        &mut self,
        env: &mut Env<'_>,
        payload: &[u8],
        target: &Target,
    ) -> Result<Vec<u8>, DialError> {
        let mut destination = Vec::new();
        address::put(&mut destination, target)?;
        let session = *self.session.get_or_insert_with(|| env.bytes());
        let mut ids = [0; 16];
        ids[..8].copy_from_slice(&session);
        ids[8..].copy_from_slice(&self.sent.to_be_bytes());
        self.sent += 1;

        // Questions to DNS have telling lengths.
        let padding = if target.port == DNS {
            env.range(1, MAX_PADDING)
        } else {
            0
        };
        let mut body = Vec::with_capacity(32 + destination.len() + payload.len());
        body.push(FROM_CLIENT);
        body.extend_from_slice(&env.unix_time.as_secs().to_be_bytes());
        body.extend_from_slice(&(padding as u16).to_be_bytes());
        body.resize(body.len() + padding as usize, 0);
        body.extend_from_slice(&destination);
        body.extend_from_slice(payload);

        let mut out = BytesMut::with_capacity(64 + body.len() + TAG_LEN);
        if let Cipher::Chacha20Poly1305 = self.master.cipher {
            let nonce: [u8; LONG_NONCE_LEN] = env.bytes();
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ids);
            out.extend_from_slice(&body);
            seal_long(&self.long_key(), &nonce, &[], &mut out, LONG_NONCE_LEN);
            return Ok(out.into());
        }
        let mut block = ids;
        let outermost = self.master.steps().next();
        encrypt_block(
            outermost.map_or(&self.master.key, |(key, _)| key),
            &mut block,
        );
        out.extend_from_slice(&block);
        for (key, next) in self.master.steps() {
            let mut identity = short_hash(next);
            for (byte, id) in identity.iter_mut().zip(ids) {
                *byte ^= id;
            }
            encrypt_block(key, &mut identity);
            out.extend_from_slice(&identity);
        }
        let start = out.len();
        out.extend_from_slice(&body);
        self.master
            .subkey(&session)
            .seal(&block_nonce(&ids), &[], &mut out, start);
        Ok(out.into())
    }

    fn open(&mut self, env: &mut Env<'_>, datagram: &[u8]) -> Result<Packet, DialError> {
        let (ids, mut body) = self.unseal(datagram)?;
        // type, time, our session, the padding's length
        const FIXED: usize = 1 + 8 + 8 + 2;
        let Some(fixed) = body.first_chunk::<FIXED>() else {
            return Err(broken("a short datagram"));
        };
        if fixed[0] != FROM_SERVER || Some(&fixed[9..17]) != self.session.as_ref().map(|id| &id[..])
        {
            return Err(broken("a datagram for another session"));
        }
        check_time(env, &fixed[1..9])?;
        let start = FIXED + usize::from(u16::from_be_bytes([fixed[17], fixed[18]]));
        let (peer, length) = body
            .get(start..)
            .and_then(address::read)
            .ok_or_else(|| broken("a datagram without a source"))?;
        // Last: a damaged packet must not use up its number.
        if !self.is_new(&ids) {
            return Err(broken("a repeated datagram"));
        }
        body.advance(start + length);
        Ok(Packet {
            payload: Bytes::from(body),
            peer,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_pass_once_in_any_order() {
        let mut window = Window {
            session: [0; 8],
            newest: 10,
            came: 1,
        };
        for (packet, is_new) in [
            (10, false),
            (12, true),
            (11, true),
            (11, false),
            (300, true),
            (12, false),
            (299, true),
            (173, true),
            (172, false),
            (300, false),
            (u64::MAX, true),
            (0, false),
        ] {
            assert_eq!(window.admit(packet), is_new, "{packet}");
        }
    }
}
