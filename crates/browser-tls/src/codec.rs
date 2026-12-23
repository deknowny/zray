// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! TLS presentation-language encoding helpers (big-endian, length-prefixed vectors).

use crate::Error;

pub fn push_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

pub fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub fn push_u24(out: &mut Vec<u8>, value: usize) {
    debug_assert!(value < 1 << 24);
    out.extend_from_slice(&(value as u32).to_be_bytes()[1..]);
}

pub fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// `data` with a one-byte length prefix.
pub fn push_block8(out: &mut Vec<u8>, data: &[u8]) {
    debug_assert!(data.len() <= u8::MAX as usize);
    out.push(data.len() as u8);
    out.extend_from_slice(data);
}

/// `data` with a two-byte length prefix.
pub fn push_block16(out: &mut Vec<u8>, data: &[u8]) {
    debug_assert!(data.len() <= u16::MAX as usize);
    push_u16(out, data.len() as u16);
    out.extend_from_slice(data);
}

/// `data` with a three-byte length prefix.
pub fn push_block24(out: &mut Vec<u8>, data: &[u8]) {
    push_u24(out, data.len());
    out.extend_from_slice(data);
}

/// A handshake message: type, 24-bit length, body.
pub fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(kind);
    push_block24(&mut out, body);
    out
}

/// A cursor over untrusted input; every read checks bounds.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.offset == self.input.len()
    }

    #[must_use]
    pub fn rest(&self) -> &'a [u8] {
        &self.input[self.offset..]
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self
            .offset
            .checked_add(len)
            .filter(|end| *end <= self.input.len())
            .ok_or(Error::decode("truncated field"))?;
        let out = &self.input[self.offset..end];
        self.offset = end;
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, Error> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub fn u24(&mut self) -> Result<usize, Error> {
        let bytes = self.take(3)?;
        Ok((usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]))
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn block8(&mut self) -> Result<&'a [u8], Error> {
        let len = usize::from(self.u8()?);
        self.take(len)
    }

    pub fn block16(&mut self) -> Result<&'a [u8], Error> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    pub fn block24(&mut self) -> Result<&'a [u8], Error> {
        let len = self.u24()?;
        self.take(len)
    }

    /// Fails unless every byte was read.
    pub fn finish(&self) -> Result<(), Error> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(Error::decode("trailing bytes"))
        }
    }
}

/// The extensions of a hello or EncryptedExtensions: `(type, data)` pairs.
pub fn extensions(input: &[u8]) -> Result<Vec<(u16, &[u8])>, Error> {
    let mut reader = Reader::new(input);
    let mut out = Vec::new();
    while !reader.is_empty() {
        let kind = reader.u16()?;
        let data = reader.block16()?;
        if out.iter().any(|(seen, _)| *seen == kind) {
            return Err(Error::protocol(
                crate::error::Alert::IllegalParameter,
                "duplicate extension",
            ));
        }
        out.push((kind, data));
    }
    Ok(out)
}
