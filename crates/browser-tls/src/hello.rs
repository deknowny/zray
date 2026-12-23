// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! The ClientHello of a [`Profile`], byte for byte as the browser sends it: its cipher suites
//! and extensions in its order (Chrome: permuted per connection), GREASE values drawn as the
//! browser draws them, real key shares, ECH GREASE, ALPS, padding.
//!
//! [`HelloState`] keeps every per-connection choice (random, session ID, GREASE, extension
//! order, ECH GREASE bytes) so the second ClientHello after a HelloRetryRequest is the first
//! one with only the key share and cookie changed, as BoringSSL does.

use crate::codec::{push_block8, push_block16, push_u16, push_u32};
use crate::keyshare::Share;
use crate::profile::{
    ALPS_PROTOCOLS, Extension, GREASE, GreaseRole, GreaseStyle, Profile, ext, group,
};
use crate::{Error, rng};

/// Handshake type of ClientHello.
pub const CLIENT_HELLO: u8 = 1;
/// The record layer version a ClientHello record carries (TLS 1.0, as browsers send it).
pub const RECORD_VERSION_HELLO: [u8; 2] = [0x03, 0x01];

/// What the caller decides about a hello.
#[derive(Clone, Debug)]
pub struct HelloOptions {
    /// SNI; `None` for an IP address (no server_name extension, as browsers do).
    pub server_name: Option<String>,
    /// ALPN protocols; `None` for the profile's (`h2`, `http/1.1`); an empty list omits ALPN.
    pub alpn: Option<Vec<String>>,
    /// Offer X25519MLKEM768 (group and share). Off gives the one-segment variant MTProxy's
    /// `Apple` hello uses.
    pub post_quantum: bool,
}

impl HelloOptions {
    #[must_use]
    pub fn new(server_name: Option<&str>) -> Self {
        Self {
            server_name: server_name.map(str::to_owned),
            alpn: None,
            post_quantum: true,
        }
    }
}

/// A resumption offer: the ticket and what the binder needs.
#[derive(Clone, Debug)]
pub struct PskOffer {
    pub identity: Vec<u8>,
    pub obfuscated_ticket_age: u32,
    /// Binder length = the session's hash length.
    pub binder_len: usize,
}

/// GREASE values of one connection, by role.
#[derive(Clone, Copy, Debug)]
pub struct Grease([u16; 6]);

impl Grease {
    fn draw(style: GreaseStyle) -> Result<Self, Error> {
        let mut values = [0u16; 6];
        let seeds: [u8; 6] = rng::array()?;
        for (index, seed) in seeds.iter().enumerate() {
            let mut nibble = u16::from(seed & 0xf0);
            if style == GreaseStyle::Distinct {
                // Redraw until distinct from the earlier roles (16 values, 6 roles).
                let mut extra = 0u16;
                while values[..index].contains(&(((nibble | 0x0a) << 8) | nibble | 0x0a)) {
                    extra = extra.wrapping_add(0x10);
                    nibble = (u16::from(seed & 0xf0) + extra) & 0xf0;
                }
            }
            values[index] = ((nibble | 0x0a) << 8) | nibble | 0x0a;
        }
        if values[GreaseRole::Extension1 as usize] == values[GreaseRole::Extension2 as usize] {
            values[GreaseRole::Extension2 as usize] ^= 0x1010;
        }
        Ok(Self(values))
    }

    #[must_use]
    pub fn value(&self, role: GreaseRole) -> u16 {
        self.0[role as usize]
    }

    fn or(&self, value: u16, role: GreaseRole) -> u16 {
        if value == GREASE {
            self.value(role)
        } else {
            value
        }
    }
}

/// Every per-connection choice of a hello.
#[derive(Clone, Debug)]
pub struct HelloState {
    pub profile: Profile,
    pub options: HelloOptions,
    pub random: [u8; 32],
    pub session_id: [u8; 32],
    pub grease: Grease,
    /// The template's extensions in this connection's order.
    order: Vec<Extension>,
    ech_grease: Vec<u8>,
}

/// An encoded ClientHello and where its PSK binders start.
#[derive(Clone, Debug)]
pub struct EncodedHello {
    /// The handshake message (type, length, body).
    pub message: Vec<u8>,
    /// With a PSK: the length of the message up to the binders list (what binders sign);
    /// the binder bytes are zero until [`EncodedHello::set_binder`].
    pub binders_offset: Option<usize>,
}

impl EncodedHello {
    /// The ClientHello record.
    #[must_use]
    pub fn record(&self) -> Vec<u8> {
        let mut record = Vec::with_capacity(5 + self.message.len());
        record.push(0x16);
        record.extend_from_slice(&RECORD_VERSION_HELLO);
        push_block16(&mut record, &self.message);
        record
    }

    /// Writes the (single) PSK binder.
    pub fn set_binder(&mut self, binder: &[u8]) {
        let offset = self.binders_offset.expect("a hello with a PSK");
        // binders list: u16 length, u8 binder length, binder.
        let start = offset + 3;
        self.message[start..start + binder.len()].copy_from_slice(binder);
    }
}

impl HelloState {
    /// Draws a connection's random, session ID, GREASE and extension order.
    pub fn new(profile: Profile, options: HelloOptions) -> Result<Self, Error> {
        let template = profile.template();
        if let Some(name) = &options.server_name
            && (name.is_empty() || name.len() > 253 || name.contains('\0'))
        {
            return Err(Error::InvalidInput("invalid server name"));
        }
        let mut order: Vec<Extension> = template.extensions.to_vec();
        if template.permute_extensions {
            // GREASE stays first and last; everything between is shuffled.
            let last = order.len() - 1;
            rng::shuffle(&mut order[1..last])?;
        }
        let ech_grease = ech_grease()?;
        Ok(Self {
            profile,
            options,
            random: rng::array()?,
            session_id: rng::array()?,
            grease: Grease::draw(template.grease)?,
            order,
            ech_grease,
        })
    }

    /// The groups the first hello carries key shares for (GREASE first).
    #[must_use]
    pub fn key_share_groups(&self) -> Vec<u16> {
        for extension in &self.order {
            if let Extension::KeyShare(groups) = extension {
                return groups
                    .iter()
                    .copied()
                    .filter(|group_id| {
                        self.options.post_quantum || *group_id != group::X25519_MLKEM768
                    })
                    .collect();
            }
        }
        Vec::new()
    }

    /// Fresh key shares for the first hello (none for GREASE).
    pub fn generate_shares(&self) -> Result<Vec<Share>, Error> {
        self.key_share_groups()
            .into_iter()
            .filter(|group_id| *group_id != GREASE)
            .map(Share::generate)
            .collect()
    }

    /// The ALPN protocols offered.
    #[must_use]
    pub fn alpn(&self) -> Vec<String> {
        match &self.options.alpn {
            Some(alpn) => alpn.clone(),
            None => self
                .profile
                .template()
                .alpn
                .iter()
                .map(|protocol| (*protocol).to_owned())
                .collect(),
        }
    }

    /// Encodes the hello with `shares` (the first hello: all; after HRR: the one requested),
    /// with the GREASE share when `grease_share`, HRR's `cookie`, and a PSK offer.
    pub fn encode(
        &self,
        shares: &[&Share],
        grease_share: bool,
        cookie: Option<&[u8]>,
        psk: Option<&PskOffer>,
    ) -> Result<EncodedHello, Error> {
        let template = self.profile.template();
        let mut body = Vec::with_capacity(2048);
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&self.random);
        push_block8(&mut body, &self.session_id);
        let mut suites = Vec::with_capacity(template.cipher_suites.len() * 2);
        for suite in template.cipher_suites {
            push_u16(&mut suites, self.grease.or(*suite, GreaseRole::Cipher));
        }
        push_block16(&mut body, &suites);
        body.extend_from_slice(&[0x01, 0x00]);

        let alpn = self.alpn();
        let mut extensions = Vec::with_capacity(1800);
        let mut padding_at = None;
        for extension in &self.order {
            let (kind, data) = match *extension {
                Extension::Grease { last } => {
                    let role = if last {
                        GreaseRole::Extension2
                    } else {
                        GreaseRole::Extension1
                    };
                    (self.grease.value(role), if last { vec![0] } else { vec![] })
                }
                Extension::ServerName => {
                    let Some(name) = &self.options.server_name else {
                        continue;
                    };
                    let mut entry = vec![0];
                    push_block16(&mut entry, name.as_bytes());
                    let mut data = Vec::new();
                    push_block16(&mut data, &entry);
                    (ext::SERVER_NAME, data)
                }
                Extension::ExtendedMasterSecret => (ext::EXTENDED_MASTER_SECRET, vec![]),
                Extension::RenegotiationInfo => (ext::RENEGOTIATION_INFO, vec![0]),
                Extension::SessionTicket => (ext::SESSION_TICKET, vec![]),
                Extension::SupportedGroups(groups) => {
                    let mut list = Vec::new();
                    for group_id in groups {
                        if !self.options.post_quantum && *group_id == group::X25519_MLKEM768 {
                            continue;
                        }
                        push_u16(&mut list, self.grease.or(*group_id, GreaseRole::Group));
                    }
                    let mut data = Vec::new();
                    push_block16(&mut data, &list);
                    (ext::SUPPORTED_GROUPS, data)
                }
                Extension::EcPointFormats => (ext::EC_POINT_FORMATS, vec![1, 0]),
                Extension::Alpn => {
                    if alpn.is_empty() {
                        continue;
                    }
                    let mut list = Vec::new();
                    for protocol in &alpn {
                        if protocol.is_empty() || protocol.len() > 255 {
                            return Err(Error::InvalidInput("invalid ALPN protocol"));
                        }
                        push_block8(&mut list, protocol.as_bytes());
                    }
                    let mut data = Vec::new();
                    push_block16(&mut data, &list);
                    (ext::ALPN, data)
                }
                Extension::ApplicationSettings(codepoint) => {
                    let protocols: Vec<&str> = ALPS_PROTOCOLS
                        .iter()
                        .copied()
                        .filter(|protocol| alpn.iter().any(|offered| offered == protocol))
                        .collect();
                    if protocols.is_empty() {
                        continue;
                    }
                    let mut list = Vec::new();
                    for protocol in protocols {
                        push_block8(&mut list, protocol.as_bytes());
                    }
                    let mut data = Vec::new();
                    push_block16(&mut data, &list);
                    (codepoint, data)
                }
                Extension::StatusRequest => (ext::STATUS_REQUEST, vec![1, 0, 0, 0, 0]),
                Extension::SignatureAlgorithms(schemes) => {
                    let mut list = Vec::new();
                    for scheme in schemes {
                        push_u16(
                            &mut list,
                            self.grease.or(*scheme, GreaseRole::SignatureAlgorithm),
                        );
                    }
                    let mut data = Vec::new();
                    push_block16(&mut data, &list);
                    (ext::SIGNATURE_ALGORITHMS, data)
                }
                Extension::SignedCertificateTimestamp => (ext::SCT, vec![]),
                Extension::KeyShare(_) => {
                    let mut list = Vec::new();
                    if grease_share {
                        push_u16(&mut list, self.grease.value(GreaseRole::Group));
                        push_block16(&mut list, &[0]);
                    }
                    for share in shares {
                        push_u16(&mut list, share.group);
                        push_block16(&mut list, &share.public);
                    }
                    let mut data = Vec::new();
                    push_block16(&mut data, &list);
                    (ext::KEY_SHARE, data)
                }
                Extension::PskKeyExchangeModes => (ext::PSK_KEY_EXCHANGE_MODES, vec![1, 1]),
                Extension::SupportedVersions(versions) => {
                    let mut list = Vec::new();
                    for version in versions {
                        push_u16(&mut list, self.grease.or(*version, GreaseRole::Version));
                    }
                    let mut data = Vec::new();
                    push_block8(&mut data, &list);
                    (ext::SUPPORTED_VERSIONS, data)
                }
                Extension::CompressCertificate(algorithms) => {
                    let mut list = Vec::new();
                    for algorithm in algorithms {
                        push_u16(&mut list, *algorithm);
                    }
                    let mut data = Vec::new();
                    push_block8(&mut data, &list);
                    (ext::COMPRESS_CERTIFICATE, data)
                }
                // A resuming Chrome/WebView hello keeps its ECH GREASE: Chrome 133 always,
                // WebView 153 in most resumptions.
                Extension::EchGrease => (ext::ENCRYPTED_CLIENT_HELLO, self.ech_grease.clone()),
                Extension::Fixed(kind, data) => (kind, data.to_vec()),
                Extension::Padding => {
                    padding_at = Some(extensions.len());
                    continue;
                }
            };
            // The cookie goes right after key_share in BoringSSL's second hello.
            push_u16(&mut extensions, kind);
            push_block16(&mut extensions, &data);
            if kind == ext::KEY_SHARE
                && let Some(cookie) = cookie
            {
                let mut data = Vec::new();
                push_block16(&mut data, cookie);
                push_u16(&mut extensions, ext::COOKIE);
                push_block16(&mut extensions, &data);
            }
        }

        if let Some(at) = padding_at {
            // BoringSSL: header (4) + body + extensions length (2) + extensions so far (+ the
            // PSK extension, which comes after the padding).
            let psk_len = psk.map_or(0, |psk| 4 + psk_extension_len(psk));
            let unpadded = 4 + body.len() + 2 + extensions.len() + psk_len;
            if unpadded > 0xff && unpadded < 0x200 {
                let mut padding_len = 0x200 - unpadded;
                padding_len = if padding_len > 4 { padding_len - 4 } else { 1 };
                let mut padding = Vec::with_capacity(4 + padding_len);
                push_u16(&mut padding, ext::PADDING);
                push_block16(&mut padding, &vec![0u8; padding_len]);
                extensions.splice(at..at, padding);
            }
        }

        let mut binders_at_in_extensions = None;
        if let Some(psk) = psk {
            // pre_shared_key is always last (RFC 8446 §4.2.11).
            push_u16(&mut extensions, ext::PRE_SHARED_KEY);
            push_u16(&mut extensions, psk_extension_len(psk) as u16);
            let mut identities = Vec::new();
            push_block16(&mut identities, &psk.identity);
            push_u32(&mut identities, psk.obfuscated_ticket_age);
            push_block16(&mut extensions, &identities);
            binders_at_in_extensions = Some(extensions.len());
            let mut binders = Vec::new();
            push_block8(&mut binders, &vec![0u8; psk.binder_len]);
            push_block16(&mut extensions, &binders);
        }

        if extensions.len() > u16::MAX as usize {
            return Err(Error::InvalidInput("hello too long"));
        }
        let extensions_start = 4 + body.len() + 2;
        push_block16(&mut body, &extensions);
        let mut message = Vec::with_capacity(4 + body.len());
        message.push(CLIENT_HELLO);
        crate::codec::push_block24(&mut message, &body);
        Ok(EncodedHello {
            message,
            binders_offset: binders_at_in_extensions.map(|at| extensions_start + at),
        })
    }
}

/// Length of the pre_shared_key extension data with one identity and binder.
fn psk_extension_len(psk: &PskOffer) -> usize {
    2 + (2 + psk.identity.len() + 4) + 2 + (1 + psk.binder_len)
}

/// Chrome's ECH GREASE: outer ClientHello, HKDF-SHA256, AES-128-GCM, a random config ID, a
/// real X25519 public key as `enc` and a payload of 128/160/192/224 bytes plus the 16-byte tag.
fn ech_grease() -> Result<Vec<u8>, Error> {
    let mut out = vec![0x00, 0x00, 0x01, 0x00, 0x01];
    out.push(rng::array::<1>()?[0]);
    let enc = rock::x25519::PrivateKey::from_bytes(rng::array()?).public_key();
    push_block16(&mut out, enc.as_bytes());
    let payload_len = 32 * rng::range(4, 7)? as usize + 16;
    let mut payload = vec![0u8; payload_len];
    rng::fill(&mut payload)?;
    push_block16(&mut out, &payload);
    Ok(out)
}

/// Builds a complete first ClientHello for a profile (no PSK): the state, its shares and the
/// encoded message. What FakeTLS and the TLS client both start from.
pub fn build(
    profile: Profile,
    options: HelloOptions,
) -> Result<(HelloState, Vec<Share>, EncodedHello), Error> {
    let state = HelloState::new(profile, options)?;
    let shares = state.generate_shares()?;
    let refs: Vec<&Share> = shares.iter().collect();
    let grease_share = state.key_share_groups().contains(&GREASE);
    let encoded = state.encode(&refs, grease_share, None, None)?;
    Ok((state, shares, encoded))
}

/// Field offsets in a ClientHello handshake message.
pub mod offsets {
    /// The random in the handshake message (type 1 + length 3 + version 2).
    pub const RANDOM: usize = 6;
    /// The session ID length byte.
    pub const SESSION_ID_LEN: usize = RANDOM + 32;
    /// The session ID.
    pub const SESSION_ID: usize = SESSION_ID_LEN + 1;
}
