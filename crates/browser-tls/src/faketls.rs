// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! MTProxy FakeTLS (`ee` secrets) on the browser hello: the ClientHello is the profile's,
//! byte for byte, with the proxy's signature only in the random (an HMAC-SHA256 of the record
//! under the secret, the Unix time folded into its last four bytes) and a browser-random
//! 32-byte session ID, which the proxy echoes. After the proxy's reply the stream travels in
//! application records shaped like the browser's first flight ([`RecordWriter`]).

use crate::hello::{HelloOptions, build};
use crate::profile::Profile;
use crate::shaping::FirstFlight;
use crate::{Error, record};

/// Offset of the 32-byte random in a ClientHello/ServerHello record.
pub const RANDOM_POS: usize = 11;
/// Length of the random.
pub const RANDOM_LEN: usize = 32;

/// A signed ClientHello record and the random the ServerHello is checked against.
#[derive(Clone, Debug)]
pub struct SignedHello {
    pub record: Vec<u8>,
    pub client_random: [u8; RANDOM_LEN],
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let digest = crate::crypto::HashAlg::Sha256.hmac(key, parts);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Writes MTProxy's signature into the random of a complete ClientHello record.
pub fn sign(
    record: &mut [u8],
    secret: &[u8; 16],
    unix_time: u32,
) -> Result<[u8; RANDOM_LEN], Error> {
    if record.len() < RANDOM_POS + RANDOM_LEN {
        return Err(Error::InvalidInput("record shorter than its random"));
    }
    record[RANDOM_POS..RANDOM_POS + RANDOM_LEN].fill(0);
    let mut random = hmac_sha256(secret, &[record]);
    let time = u32::from_le_bytes(random[28..].try_into().expect("4 bytes")) ^ unix_time;
    random[28..].copy_from_slice(&time.to_le_bytes());
    record[RANDOM_POS..RANDOM_POS + RANDOM_LEN].copy_from_slice(&random);
    Ok(random)
}

/// The FakeTLS ClientHello for `domain`: the profile's hello (real key shares, the profile's
/// GREASE, order, ECH GREASE) signed for `secret` at `unix_time`. `post_quantum: false` is the
/// one-segment variant without the X25519MLKEM768 share.
pub fn client_hello(
    profile: Profile,
    domain: &str,
    secret: &[u8; 16],
    unix_time: u32,
    post_quantum: bool,
) -> Result<SignedHello, Error> {
    if domain.is_empty() || domain.len() > 253 {
        return Err(Error::InvalidInput("bad FakeTLS domain"));
    }
    let mut options = HelloOptions::new(Some(domain));
    options.post_quantum = post_quantum;
    // The proxy never completes TLS: the private keys are dropped with the shares.
    let (_state, _shares, encoded) = build(profile, options)?;
    let mut record = encoded.record();
    let client_random = sign(&mut record, secret, unix_time)?;
    Ok(SignedHello {
        record,
        client_random,
    })
}

/// Checks the proxy's reply (ServerHello, ChangeCipherSpec, first application record) against
/// the client random.
#[must_use]
pub fn verify_server_hello(
    client_random: &[u8; RANDOM_LEN],
    response: &[u8],
    secret: &[u8; 16],
) -> bool {
    if response.len() < RANDOM_POS + RANDOM_LEN {
        return false;
    }
    let mut zeroed = response.to_vec();
    zeroed[RANDOM_POS..RANDOM_POS + RANDOM_LEN].fill(0);
    let expected = hmac_sha256(secret, &[client_random, &zeroed]);
    rock::constant_time_eq(&expected, &response[RANDOM_POS..RANDOM_POS + RANDOM_LEN])
}

/// How long the proxy's reply to the hello is, once it is all there: the ServerHello
/// record, then ChangeCipherSpec and one application record.
pub fn server_hello_len(data: &[u8]) -> Result<Option<usize>, &'static str> {
    let mut offset = 0;
    for prefix in [
        &b"\x16\x03\x03"[..],
        &b"\x14\x03\x03\x00\x01\x01\x17\x03\x03"[..],
    ] {
        if data.len() < offset + prefix.len() + 2 {
            return Ok(None);
        }
        if &data[offset..offset + prefix.len()] != prefix {
            return Err("not a fake-TLS server hello");
        }
        offset += prefix.len();
        let length = usize::from(u16::from_be_bytes([data[offset], data[offset + 1]]));
        offset += 2 + length;
        if data.len() < offset {
            return Ok(None);
        }
    }
    Ok(Some(offset))
}

/// The client's records after the hello: ChangeCipherSpec before the first, then
/// application records; the first application bytes are cut like the browser's first flight,
/// later writes go one record per write (as a browser's TLS writes), at most 16 KiB each.
#[derive(Debug)]
pub struct RecordWriter {
    started: bool,
    flight: FirstFlight,
}

impl RecordWriter {
    #[must_use]
    pub fn new(profile: Profile) -> Self {
        Self {
            started: false,
            flight: FirstFlight::new(profile),
        }
    }

    /// Appends `data` as records to `out`.
    pub fn wrap(&mut self, data: &[u8], out: &mut Vec<u8>) {
        if !self.started {
            out.extend_from_slice(&record::CCS_RECORD);
            self.started = true;
        }
        for chunk in self.flight.split(data, record::MAX_PLAINTEXT) {
            out.extend_from_slice(&[0x17, 0x03, 0x03]);
            crate::codec::push_block16(out, chunk);
        }
    }

    /// Whether the first flight's cuts are still ahead (the caller should then send its
    /// first bytes together rather than piecemeal).
    #[must_use]
    pub fn in_first_flight(&self) -> bool {
        self.flight.is_active()
    }
}

/// Takes the payload out of the proxy's application records in `raw` into `out`, leaving a
/// partial record in `raw`.
pub fn unwrap_records(raw: &mut Vec<u8>, out: &mut Vec<u8>) -> Result<(), &'static str> {
    let mut offset = 0;
    while raw.len() >= offset + 5 {
        if raw[offset..offset + 3] != [0x17, 0x03, 0x03] {
            return Err("not a TLS application record");
        }
        let length = usize::from(u16::from_be_bytes([raw[offset + 3], raw[offset + 4]]));
        if raw.len() < offset + 5 + length {
            break;
        }
        out.extend_from_slice(&raw[offset + 5..offset + 5 + length]);
        offset += 5 + length;
    }
    raw.drain(..offset);
    Ok(())
}
