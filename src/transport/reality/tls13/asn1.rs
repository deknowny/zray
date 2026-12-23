// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Minimal DER accessors for REALITY's Ed25519 certificate checks.

use tracing::warn;

use crate::error::{Result, ZrayError};
use crate::transport::reality::{
    ED25519_PUBLIC_KEY_LEN, REALITY_CERTIFICATE_SIGNATURE_LEN, RealityCertificateSignature,
};

const TAG_SEQUENCE: u8 = 0x30;
const TAG_BIT_STRING: u8 = 0x03;
const ED25519_SPKI_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Clone, Copy, Debug)]
pub struct RealityCertificateParts {
    pub public_key: [u8; ED25519_PUBLIC_KEY_LEN],
    pub signature: RealityCertificateSignature,
}

pub fn parse_reality_certificate(der: &[u8]) -> Result<RealityCertificateParts> {
    let public_key = find_ed25519_public_key(der)?;
    let signature = read_outer_signature(der)?;
    Ok(RealityCertificateParts {
        public_key,
        signature,
    })
}

fn find_ed25519_public_key(der: &[u8]) -> Result<[u8; ED25519_PUBLIC_KEY_LEN]> {
    let Some(offset) = der
        .windows(ED25519_SPKI_PREFIX.len())
        .position(|window| window == ED25519_SPKI_PREFIX)
    else {
        return find_public_key_bit_string(der);
    };
    let start = offset + ED25519_SPKI_PREFIX.len();
    let end = start + ED25519_PUBLIC_KEY_LEN;
    let Some(public_key) = der.get(start..end) else {
        warn!(
            cert_len = der.len(),
            "reality certificate public key is truncated"
        );
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "certificate public key is truncated",
        });
    };
    let mut out = [0; ED25519_PUBLIC_KEY_LEN];
    out.copy_from_slice(public_key);
    Ok(out)
}

fn find_public_key_bit_string(der: &[u8]) -> Result<[u8; ED25519_PUBLIC_KEY_LEN]> {
    let mut offset = 0;
    while offset < der.len() {
        match read_tlv(der, offset) {
            Ok((TAG_BIT_STRING, value, _next))
                if value.len() == ED25519_PUBLIC_KEY_LEN + 1 && value[0] == 0 =>
            {
                let mut out = [0; ED25519_PUBLIC_KEY_LEN];
                out.copy_from_slice(&value[1..]);
                return Ok(out);
            }
            Ok((_, value, next)) => {
                if let Ok(found) = find_public_key_bit_string(value) {
                    return Ok(found);
                }
                offset = next;
            }
            Err(_) => break,
        }
    }
    warn!(
        cert_len = der.len(),
        "reality certificate public key is missing"
    );
    Err(ZrayError::Protocol {
        protocol: "tls13",
        reason: "certificate public key is missing",
    })
}

fn read_outer_signature(der: &[u8]) -> Result<RealityCertificateSignature> {
    let (tag, outer, consumed) = read_tlv(der, 0)?;
    if tag != TAG_SEQUENCE || consumed != der.len() {
        warn!(cert_len = der.len(), "certificate sequence is invalid");
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "certificate sequence is invalid",
        });
    }
    let mut offset = 0;
    let (_, _, next) = read_tlv(outer, offset)?;
    offset = next;
    let (_, _, next) = read_tlv(outer, offset)?;
    offset = next;
    let (tag, signature, next) = read_tlv(outer, offset)?;
    if tag != TAG_BIT_STRING || next != outer.len() || signature.first() != Some(&0) {
        warn!(
            signature_len = signature.len(),
            "certificate signature is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "certificate signature is invalid",
        });
    }
    let signature = &signature[1..];
    if signature.len() != REALITY_CERTIFICATE_SIGNATURE_LEN {
        warn!(
            signature_len = signature.len(),
            "certificate signature length is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "certificate signature length is invalid",
        });
    }
    let mut out = [0; REALITY_CERTIFICATE_SIGNATURE_LEN];
    out.copy_from_slice(signature);
    Ok(RealityCertificateSignature::from_bytes(out))
}

fn read_tlv(input: &[u8], offset: usize) -> Result<(u8, &[u8], usize)> {
    let Some((&tag, rest)) = input.get(offset).zip(input.get(offset + 1..)) else {
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "der value is truncated",
        });
    };
    let (len, len_len) = read_len(rest)?;
    let start = offset + 1 + len_len;
    let end = start.checked_add(len).ok_or(ZrayError::Protocol {
        protocol: "tls13",
        reason: "der length is invalid",
    })?;
    let Some(value) = input.get(start..end) else {
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "der value is truncated",
        });
    };
    Ok((tag, value, end))
}

fn read_len(input: &[u8]) -> Result<(usize, usize)> {
    let Some(&first) = input.first() else {
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "der length is truncated",
        });
    };
    if first & 0x80 == 0 {
        return Ok((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > core::mem::size_of::<usize>() {
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "der length is invalid",
        });
    }
    let Some(bytes) = input.get(1..1 + count) else {
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "der length is truncated",
        });
    };
    let mut len = 0usize;
    for byte in bytes {
        len = (len << 8) | *byte as usize;
    }
    Ok((len, 1 + count))
}
