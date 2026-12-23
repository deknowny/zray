// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! TLS ClientHello accessors for REALITY session ID metadata.

use crate::error::{Result, ZrayError};
use tracing::{debug, warn};

use super::constants::{CLIENT_RANDOM_LEN, SEALED_METADATA_LEN};
use super::keys::{AuthKey, PublicKeyBytes};
use super::metadata::{ClientMetadata, open_client_metadata, seal_client_metadata};

const HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 1;
const HANDSHAKE_HEADER_LEN: usize = 4;
const LEGACY_VERSION_LEN: usize = 2;
const SESSION_ID_LEN_FIELD_LEN: usize = 1;
const RANDOM_OFFSET: usize = HANDSHAKE_HEADER_LEN + LEGACY_VERSION_LEN;
const SESSION_ID_LEN_OFFSET: usize = RANDOM_OFFSET + CLIENT_RANDOM_LEN;
const SESSION_ID_OFFSET: usize = SESSION_ID_LEN_OFFSET + SESSION_ID_LEN_FIELD_LEN;
const EXTENSION_SERVER_NAME: u16 = 0;
const EXTENSION_ALPN: u16 = 16;
const EXTENSION_SUPPORTED_VERSIONS: u16 = 43;
const EXTENSION_KEY_SHARE: u16 = 51;
const TLS13_VERSION: u16 = 0x0304;
const NAMED_GROUP_X25519: u16 = 29;
const NAMED_GROUP_X25519_MLKEM768: u16 = 4588;
const X25519_PUBLIC_KEY_LEN: usize = 32;
const MLKEM768_ENCAPSULATION_KEY_LEN: usize = 1184;

/// Read-only view over a TLS Handshake ClientHello message.
#[derive(Clone, Copy, Debug)]
pub struct ClientHello<'a> {
    raw: &'a [u8],
    session_id_len: usize,
}

impl<'a> ClientHello<'a> {
    /// Parses a TLS Handshake ClientHello message.
    ///
    /// The input is the handshake message bytes beginning with handshake type
    /// `client_hello`, not the outer TLS record header.
    pub fn parse(raw: &'a [u8]) -> Result<Self> {
        let session_id_len = validate_client_hello(raw)?;
        debug!(raw_len = raw.len(), session_id_len, "client hello parsed");
        Ok(Self {
            raw,
            session_id_len,
        })
    }

    /// Returns the complete ClientHello handshake bytes.
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// Returns the 32-byte ClientHello random.
    pub fn random(&self) -> &[u8; CLIENT_RANDOM_LEN] {
        self.raw[RANDOM_OFFSET..SESSION_ID_LEN_OFFSET]
            .try_into()
            .expect("ClientHello random length is validated during parsing")
    }

    /// Returns the ClientHello session ID bytes.
    pub fn session_id(&self) -> &'a [u8] {
        &self.raw[SESSION_ID_OFFSET..SESSION_ID_OFFSET + self.session_id_len]
    }

    /// Returns the SNI server name from the ClientHello, if present.
    pub fn server_name(&self) -> Result<Option<&'a str>> {
        let Some(extension) = self.extension(EXTENSION_SERVER_NAME)? else {
            debug!(
                session_id_len = self.session_id_len,
                "client hello has no server name"
            );
            return Ok(None);
        };
        let server_name = parse_server_name_extension(extension)?;
        debug!(
            server_name_len = server_name.map(str::len).unwrap_or_default(),
            "client hello server name parsed"
        );
        Ok(server_name)
    }

    /// Returns the X25519 peer public key used by REALITY, if present.
    ///
    /// The standalone X25519 share counts first; without it, the X25519 key at the end of the
    /// X25519MLKEM768 share does.
    pub fn peer_public_key(&self) -> Result<Option<PublicKeyBytes>> {
        let Some(extension) = self.extension(EXTENSION_KEY_SHARE)? else {
            debug!(
                session_id_len = self.session_id_len,
                "client hello has no key share"
            );
            return Ok(None);
        };
        let key = parse_reality_peer_public_key(extension)?;
        debug!(found = key.is_some(), "client hello key share parsed");
        Ok(key)
    }

    /// Returns true when the ClientHello offers TLS 1.3 in `supported_versions`.
    pub fn supports_tls13(&self) -> Result<bool> {
        let Some(extension) = self.extension(EXTENSION_SUPPORTED_VERSIONS)? else {
            debug!(
                session_id_len = self.session_id_len,
                "client hello has no supported versions"
            );
            return Ok(false);
        };
        let supported = parse_supported_versions_extension(extension)?;
        debug!(supported, "client hello supported versions parsed");
        Ok(supported)
    }

    /// Returns ALPN protocols advertised by the ClientHello.
    pub fn alpn_protocols(&self) -> Result<Vec<&'a str>> {
        let Some(extension) = self.extension(EXTENSION_ALPN)? else {
            debug!(
                session_id_len = self.session_id_len,
                "client hello has no alpn"
            );
            return Ok(Vec::new());
        };
        let protocols = parse_alpn_extension(extension)?;
        debug!(protocol_count = protocols.len(), "client hello alpn parsed");
        Ok(protocols)
    }

    /// Opens REALITY metadata from the ClientHello session ID.
    ///
    /// The associated data is reconstructed by replacing the sealed session ID
    /// with zeros, the form the client authenticated.
    pub fn open_reality_metadata(&self, auth_key: &AuthKey) -> Result<ClientMetadata> {
        debug!(
            session_id_len = self.session_id_len,
            "opening reality metadata from client hello"
        );
        let sealed = self.sealed_session_id()?;
        let aad = self.associated_data_with_session_id([0; SEALED_METADATA_LEN]);
        let metadata = open_client_metadata(auth_key, self.random(), &aad, &sealed)?;
        debug!(
            session_id_len = self.session_id_len,
            version = ?metadata.version,
            unix_time = metadata.unix_time,
            "reality metadata opened from client hello"
        );
        Ok(metadata)
    }

    /// Returns ClientHello bytes with a supplied 32-byte session ID.
    pub fn associated_data_with_session_id(
        &self,
        session_id: [u8; SEALED_METADATA_LEN],
    ) -> Vec<u8> {
        let mut aad = self.raw.to_vec();
        aad[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SEALED_METADATA_LEN]
            .copy_from_slice(&session_id);
        aad
    }

    fn sealed_session_id(&self) -> Result<[u8; SEALED_METADATA_LEN]> {
        self.session_id().try_into().map_err(|_| {
            warn!(
                session_id_len = self.session_id_len,
                "client hello session id is not 32 bytes"
            );
            ZrayError::Protocol {
                protocol: "reality",
                reason: "client hello session id is not 32 bytes",
            }
        })
    }

    fn extension(&self, extension_type: u16) -> Result<Option<&'a [u8]>> {
        find_extension(self.raw, self.session_id_len, extension_type)
    }
}

/// Mutable view over a TLS Handshake ClientHello message.
#[derive(Debug)]
pub struct ClientHelloMut<'a> {
    raw: &'a mut [u8],
    session_id_len: usize,
}

impl<'a> ClientHelloMut<'a> {
    /// Parses a mutable TLS Handshake ClientHello message.
    ///
    /// The input is the handshake message bytes beginning with handshake type
    /// `client_hello`, not the outer TLS record header.
    pub fn parse(raw: &'a mut [u8]) -> Result<Self> {
        let session_id_len = validate_client_hello(raw)?;
        debug!(raw_len = raw.len(), session_id_len, "client hello parsed");
        Ok(Self {
            raw,
            session_id_len,
        })
    }

    /// Returns the complete ClientHello handshake bytes.
    pub fn raw(&self) -> &[u8] {
        self.raw
    }

    /// Returns the 32-byte ClientHello random.
    pub fn random(&self) -> &[u8; CLIENT_RANDOM_LEN] {
        self.raw[RANDOM_OFFSET..SESSION_ID_LEN_OFFSET]
            .try_into()
            .expect("ClientHello random length is validated during parsing")
    }

    /// Returns the ClientHello session ID bytes.
    pub fn session_id(&self) -> &[u8] {
        &self.raw[SESSION_ID_OFFSET..SESSION_ID_OFFSET + self.session_id_len]
    }

    /// Seals metadata and writes the sealed 32-byte value into the session ID.
    ///
    /// The associated data is the ClientHello with a zeroed 32-byte session ID,
    /// because the server can only reconstruct that form of it.
    pub fn seal_reality_metadata(
        &mut self,
        auth_key: &AuthKey,
        metadata: ClientMetadata,
    ) -> Result<[u8; SEALED_METADATA_LEN]> {
        debug!(
            session_id_len = self.session_id_len,
            "sealing reality metadata into client hello"
        );
        if self.session_id_len != SEALED_METADATA_LEN {
            warn!(
                session_id_len = self.session_id_len,
                "client hello session id is not 32 bytes"
            );
            return Err(ZrayError::Protocol {
                protocol: "reality",
                reason: "client hello session id is not 32 bytes",
            });
        }

        let aad = self.associated_data_with_session_id([0; SEALED_METADATA_LEN]);
        let sealed = seal_client_metadata(auth_key, self.random(), &aad, metadata)?;
        self.raw[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SEALED_METADATA_LEN]
            .copy_from_slice(&sealed);
        debug!(
            session_id_len = self.session_id_len,
            sealed_len = SEALED_METADATA_LEN,
            "reality metadata sealed into client hello"
        );
        Ok(sealed)
    }

    /// Returns ClientHello bytes with a supplied 32-byte session ID.
    pub fn associated_data_with_session_id(
        &self,
        session_id: [u8; SEALED_METADATA_LEN],
    ) -> Vec<u8> {
        let mut aad = self.raw.to_vec();
        aad[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SEALED_METADATA_LEN]
            .copy_from_slice(&session_id);
        aad
    }
}

fn validate_client_hello(raw: &[u8]) -> Result<usize> {
    if raw.len() < SESSION_ID_OFFSET {
        warn!(raw_len = raw.len(), "client hello is too short");
        return Err(ZrayError::Protocol {
            protocol: "tls",
            reason: "client hello is too short",
        });
    }
    if raw[0] != HANDSHAKE_TYPE_CLIENT_HELLO {
        warn!(
            handshake_type = raw[0],
            "handshake message is not client hello"
        );
        return Err(ZrayError::Protocol {
            protocol: "tls",
            reason: "handshake message is not client hello",
        });
    }

    let declared_len = ((raw[1] as usize) << 16) | ((raw[2] as usize) << 8) | raw[3] as usize;
    if declared_len + HANDSHAKE_HEADER_LEN != raw.len() {
        warn!(
            declared_len,
            raw_len = raw.len(),
            "client hello length is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "tls",
            reason: "client hello length is invalid",
        });
    }

    let session_id_len = raw[SESSION_ID_LEN_OFFSET] as usize;
    if SESSION_ID_OFFSET + session_id_len > raw.len() {
        warn!(
            session_id_len,
            raw_len = raw.len(),
            "client hello session id length is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "tls",
            reason: "client hello session id length is invalid",
        });
    }

    Ok(session_id_len)
}

fn find_extension(raw: &[u8], session_id_len: usize, extension_type: u16) -> Result<Option<&[u8]>> {
    let mut offset = SESSION_ID_OFFSET + session_id_len;
    let cipher_suites_len = read_u16(raw, offset, "client hello cipher suites length")? as usize;
    offset = checked_advance(offset + 2, cipher_suites_len, raw.len(), "cipher suites")?;

    let compression_methods_len = *raw.get(offset).ok_or_else(|| {
        warn!(
            offset,
            raw_len = raw.len(),
            "client hello compression methods length is missing"
        );
        ZrayError::Protocol {
            protocol: "tls",
            reason: "client hello compression methods length is missing",
        }
    })? as usize;
    offset = checked_advance(
        offset + 1,
        compression_methods_len,
        raw.len(),
        "compression methods",
    )?;

    if offset == raw.len() {
        return Ok(None);
    }

    let extensions_len = read_u16(raw, offset, "client hello extensions length")? as usize;
    offset += 2;
    let extensions_end = checked_advance(offset, extensions_len, raw.len(), "extensions")?;
    if extensions_end != raw.len() {
        warn!(
            extensions_end,
            raw_len = raw.len(),
            "client hello extensions length is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "tls",
            reason: "client hello extensions length is invalid",
        });
    }

    while offset < extensions_end {
        let current_type = read_u16(raw, offset, "client hello extension type")?;
        let current_len = read_u16(raw, offset + 2, "client hello extension length")? as usize;
        offset += 4;
        let current_end = checked_advance(offset, current_len, extensions_end, "extension data")?;
        if current_type == extension_type {
            return Ok(Some(&raw[offset..current_end]));
        }
        offset = current_end;
    }

    Ok(None)
}

fn parse_server_name_extension(extension: &[u8]) -> Result<Option<&str>> {
    let list_len = read_u16(extension, 0, "server name list length")? as usize;
    if list_len == 0 || list_len + 2 != extension.len() {
        warn!(
            list_len,
            extension_len = extension.len(),
            "server name list length is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "tls",
            reason: "server name list length is invalid",
        });
    }

    let mut offset = 2;
    let end = extension.len();
    let mut server_name = None;
    while offset < end {
        let name_type = *extension.get(offset).ok_or_else(|| {
            warn!(
                offset,
                extension_len = extension.len(),
                "server name type is missing"
            );
            ZrayError::Protocol {
                protocol: "tls",
                reason: "server name type is missing",
            }
        })?;
        let name_len = read_u16(extension, offset + 1, "server name length")? as usize;
        offset += 3;
        let name_end = checked_advance(offset, name_len, end, "server name")?;

        if name_type == 0 {
            if server_name.is_some() {
                warn!(
                    name_len,
                    "server name extension contains duplicate host names"
                );
                return Err(ZrayError::Protocol {
                    protocol: "tls",
                    reason: "server name extension contains duplicate host names",
                });
            }
            if name_len == 0 {
                warn!(offset, "server name is empty");
                return Err(ZrayError::Protocol {
                    protocol: "tls",
                    reason: "server name is empty",
                });
            }
            let parsed = std::str::from_utf8(&extension[offset..name_end]).map_err(|_| {
                warn!(name_len, "server name is not valid utf-8");
                ZrayError::Protocol {
                    protocol: "tls",
                    reason: "server name is not valid utf-8",
                }
            })?;
            if parsed.ends_with('.') {
                warn!(
                    server_name_len = parsed.len(),
                    "server name has trailing dot"
                );
                return Err(ZrayError::Protocol {
                    protocol: "tls",
                    reason: "server name has trailing dot",
                });
            }
            server_name = Some(parsed);
        }

        offset = name_end;
    }

    Ok(server_name)
}

fn parse_reality_peer_public_key(extension: &[u8]) -> Result<Option<PublicKeyBytes>> {
    let shares_len = read_u16(extension, 0, "key share list length")? as usize;
    if shares_len + 2 != extension.len() {
        warn!(
            shares_len,
            extension_len = extension.len(),
            "key share list length is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "tls",
            reason: "key share list length is invalid",
        });
    }

    let mut offset = 2;
    let end = extension.len();
    let mut hybrid = None;
    while offset < end {
        let group = read_u16(extension, offset, "key share group")?;
        let data_len = read_u16(extension, offset + 2, "key share length")? as usize;
        offset += 4;
        let data_end = checked_advance(offset, data_len, end, "key share data")?;
        let data = &extension[offset..data_end];

        match group {
            NAMED_GROUP_X25519 if data.len() == X25519_PUBLIC_KEY_LEN => {
                debug!(group, data_len = data.len(), "x25519 key share selected");
                return Ok(Some(public_key_from_slice(data)));
            }
            NAMED_GROUP_X25519_MLKEM768
                if data.len() == MLKEM768_ENCAPSULATION_KEY_LEN + X25519_PUBLIC_KEY_LEN =>
            {
                debug!(
                    group,
                    data_len = data.len(),
                    "x25519mlkem768 key share found"
                );
                hybrid = Some(public_key_from_slice(
                    &data[MLKEM768_ENCAPSULATION_KEY_LEN..],
                ));
            }
            NAMED_GROUP_X25519 | NAMED_GROUP_X25519_MLKEM768 => {
                warn!(group, data_len = data.len(), "key share length is invalid");
                return Err(ZrayError::Protocol {
                    protocol: "tls",
                    reason: "key share length is invalid",
                });
            }
            _ => {}
        }

        offset = data_end;
    }

    Ok(hybrid)
}

fn parse_supported_versions_extension(extension: &[u8]) -> Result<bool> {
    let versions_len = *extension.first().ok_or_else(|| {
        warn!(
            extension_len = extension.len(),
            "supported versions length is missing"
        );
        ZrayError::Protocol {
            protocol: "tls",
            reason: "supported versions length is missing",
        }
    })? as usize;
    if versions_len == 0 || !versions_len.is_multiple_of(2) || versions_len + 1 != extension.len() {
        warn!(
            versions_len,
            extension_len = extension.len(),
            "supported versions length is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "tls",
            reason: "supported versions length is invalid",
        });
    }

    let mut offset = 1;
    while offset < extension.len() {
        let version = read_u16(extension, offset, "supported version")?;
        if version == TLS13_VERSION {
            return Ok(true);
        }
        offset += 2;
    }
    Ok(false)
}

fn parse_alpn_extension(extension: &[u8]) -> Result<Vec<&str>> {
    let list_len = read_u16(extension, 0, "alpn protocol list length")? as usize;
    if list_len == 0 || list_len + 2 != extension.len() {
        warn!(
            list_len,
            extension_len = extension.len(),
            "alpn protocol list length is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "tls",
            reason: "alpn protocol list length is invalid",
        });
    }

    let mut offset = 2;
    let mut protocols = Vec::new();
    while offset < extension.len() {
        let protocol_len = *extension.get(offset).ok_or_else(|| {
            warn!(
                offset,
                extension_len = extension.len(),
                "alpn protocol length is missing"
            );
            ZrayError::Protocol {
                protocol: "tls",
                reason: "alpn protocol length is missing",
            }
        })? as usize;
        offset += 1;
        if protocol_len == 0 {
            warn!(offset, "alpn protocol is empty");
            return Err(ZrayError::Protocol {
                protocol: "tls",
                reason: "alpn protocol is empty",
            });
        }
        let protocol_end = checked_advance(offset, protocol_len, extension.len(), "alpn protocol")?;
        let protocol = std::str::from_utf8(&extension[offset..protocol_end]).map_err(|_| {
            warn!(protocol_len, "alpn protocol is not valid utf-8");
            ZrayError::Protocol {
                protocol: "tls",
                reason: "alpn protocol is not valid utf-8",
            }
        })?;
        protocols.push(protocol);
        offset = protocol_end;
    }

    Ok(protocols)
}

fn public_key_from_slice(data: &[u8]) -> PublicKeyBytes {
    let mut key = [0; X25519_PUBLIC_KEY_LEN];
    key.copy_from_slice(data);
    PublicKeyBytes::from_bytes(key)
}

fn read_u16(input: &[u8], offset: usize, reason: &'static str) -> Result<u16> {
    let bytes = input.get(offset..offset + 2).ok_or_else(|| {
        warn!(
            field = reason,
            offset,
            input_len = input.len(),
            "client hello field is truncated"
        );
        ZrayError::Protocol {
            protocol: "tls",
            reason,
        }
    })?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn checked_advance(offset: usize, len: usize, limit: usize, field: &'static str) -> Result<usize> {
    let Some(end) = offset.checked_add(len) else {
        warn!(field, offset, len, "client hello field length overflows");
        return Err(ZrayError::Protocol {
            protocol: "tls",
            reason: field,
        });
    };
    if end > limit {
        warn!(field, offset, len, limit, "client hello field is truncated");
        return Err(ZrayError::Protocol {
            protocol: "tls",
            reason: field,
        });
    }
    Ok(end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::reality::{AuthKey, PrivateKey, PublicKeyBytes, ShortId};

    const TEST_PRIVATE_KEY: &str = "SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg";
    const TEST_PUBLIC_KEY: &str = "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ";

    #[test]
    fn parses_client_hello_random_and_session_id_at_xray_offset() {
        let raw = client_hello_with_session_id([0; SEALED_METADATA_LEN]);
        let hello = ClientHello::parse(&raw).unwrap();

        assert_eq!(hello.random(), &client_random());
        assert_eq!(hello.session_id(), &[0; SEALED_METADATA_LEN]);
    }

    #[test]
    fn seals_and_opens_reality_metadata_inside_client_hello() {
        let mut raw = client_hello_with_session_id([0; SEALED_METADATA_LEN]);
        let auth_key = auth_key(client_random());
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let metadata = ClientMetadata::new([1, 8, 24], 0x66778899, &short_id);

        let sealed = ClientHelloMut::parse(&mut raw)
            .unwrap()
            .seal_reality_metadata(&auth_key, metadata)
            .unwrap();
        assert_eq!(
            &raw[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SEALED_METADATA_LEN],
            &sealed
        );

        let opened = ClientHello::parse(&raw)
            .unwrap()
            .open_reality_metadata(&auth_key)
            .unwrap();
        assert_eq!(opened, metadata);
    }

    #[test]
    fn rejects_non_client_hello() {
        let mut raw = client_hello_with_session_id([0; SEALED_METADATA_LEN]);
        raw[0] = 2;

        assert!(ClientHello::parse(&raw).is_err());
    }

    #[test]
    fn rejects_session_id_lengths_that_cannot_hold_reality_metadata() {
        let mut raw = client_hello_with_session_id([0; SEALED_METADATA_LEN]);
        raw[SESSION_ID_LEN_OFFSET] = 31;
        let mut hello = ClientHelloMut::parse(&mut raw).unwrap();
        let auth_key = auth_key(client_random());
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let metadata = ClientMetadata::new([1, 8, 24], 0x66778899, &short_id);

        assert!(hello.seal_reality_metadata(&auth_key, metadata).is_err());
    }

    #[test]
    fn parses_server_name_extension() {
        let raw = client_hello_with_extensions(vec![server_name_extension("www.google.com")]);
        let hello = ClientHello::parse(&raw).unwrap();

        assert_eq!(hello.server_name().unwrap(), Some("www.google.com"));
    }

    #[test]
    fn rejects_server_name_with_trailing_dot() {
        let raw = client_hello_with_extensions(vec![server_name_extension("www.google.com.")]);
        let hello = ClientHello::parse(&raw).unwrap();

        assert!(hello.server_name().is_err());
    }

    #[test]
    fn parses_x25519_key_share() {
        let key = [42; X25519_PUBLIC_KEY_LEN];
        let raw = client_hello_with_extensions(vec![key_share_extension(vec![(
            NAMED_GROUP_X25519,
            key.to_vec(),
        )])]);
        let hello = ClientHello::parse(&raw).unwrap();

        assert_eq!(hello.peer_public_key().unwrap().unwrap().as_bytes(), &key);
    }

    #[test]
    fn parses_x25519_tail_from_hybrid_key_share() {
        let key = [7; X25519_PUBLIC_KEY_LEN];
        let mut hybrid = vec![3; MLKEM768_ENCAPSULATION_KEY_LEN];
        hybrid.extend_from_slice(&key);
        let raw = client_hello_with_extensions(vec![key_share_extension(vec![(
            NAMED_GROUP_X25519_MLKEM768,
            hybrid,
        )])]);
        let hello = ClientHello::parse(&raw).unwrap();

        assert_eq!(hello.peer_public_key().unwrap().unwrap().as_bytes(), &key);
    }

    #[test]
    fn prefers_direct_x25519_key_share_over_hybrid_key_share() {
        let direct = [9; X25519_PUBLIC_KEY_LEN];
        let hybrid_key = [7; X25519_PUBLIC_KEY_LEN];
        let mut hybrid = vec![3; MLKEM768_ENCAPSULATION_KEY_LEN];
        hybrid.extend_from_slice(&hybrid_key);
        let raw = client_hello_with_extensions(vec![key_share_extension(vec![
            (NAMED_GROUP_X25519_MLKEM768, hybrid),
            (NAMED_GROUP_X25519, direct.to_vec()),
        ])]);
        let hello = ClientHello::parse(&raw).unwrap();

        assert_eq!(
            hello.peer_public_key().unwrap().unwrap().as_bytes(),
            &direct
        );
    }

    #[test]
    fn parses_supported_versions_for_tls13() {
        let raw = client_hello_with_extensions(vec![supported_versions_extension(vec![
            0x0303,
            TLS13_VERSION,
        ])]);
        let hello = ClientHello::parse(&raw).unwrap();

        assert!(hello.supports_tls13().unwrap());
    }

    #[test]
    fn returns_false_when_tls13_is_not_supported() {
        let raw = client_hello_with_extensions(vec![supported_versions_extension(vec![0x0303])]);
        let hello = ClientHello::parse(&raw).unwrap();

        assert!(!hello.supports_tls13().unwrap());
    }

    #[test]
    fn parses_alpn_protocols_and_mode() {
        let raw = client_hello_with_extensions(vec![alpn_extension(vec!["h2", "http/1.1"])]);
        let hello = ClientHello::parse(&raw).unwrap();

        assert_eq!(hello.alpn_protocols().unwrap(), vec!["h2", "http/1.1"]);
    }

    #[test]
    fn maps_absent_alpn_to_xray_none_mode() {
        let raw = client_hello_with_extensions(Vec::new());
        let hello = ClientHello::parse(&raw).unwrap();

        assert_eq!(hello.alpn_protocols().unwrap(), Vec::<&str>::new());
    }

    fn client_hello_with_session_id(session_id: [u8; SEALED_METADATA_LEN]) -> Vec<u8> {
        client_hello(session_id, Vec::new())
    }

    fn client_hello_with_extensions(extensions: Vec<Vec<u8>>) -> Vec<u8> {
        client_hello([0; SEALED_METADATA_LEN], extensions)
    }

    fn client_hello(session_id: [u8; SEALED_METADATA_LEN], extensions: Vec<Vec<u8>>) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&client_random());
        body.push(SEALED_METADATA_LEN as u8);
        body.extend_from_slice(&session_id);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.push(0);
        let extensions_len: usize = extensions.iter().map(Vec::len).sum();
        body.extend_from_slice(&(extensions_len as u16).to_be_bytes());
        for extension in extensions {
            body.extend_from_slice(&extension);
        }

        let mut raw = vec![HANDSHAKE_TYPE_CLIENT_HELLO];
        let len = body.len();
        raw.extend_from_slice(&[
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]);
        raw.extend_from_slice(&body);
        raw
    }

    fn server_name_extension(name: &str) -> Vec<u8> {
        let mut name_list = Vec::new();
        name_list.push(0);
        name_list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        name_list.extend_from_slice(name.as_bytes());

        let mut data = Vec::new();
        data.extend_from_slice(&(name_list.len() as u16).to_be_bytes());
        data.extend_from_slice(&name_list);

        extension(EXTENSION_SERVER_NAME, data)
    }

    fn key_share_extension(shares: Vec<(u16, Vec<u8>)>) -> Vec<u8> {
        let mut list = Vec::new();
        for (group, data) in shares {
            list.extend_from_slice(&group.to_be_bytes());
            list.extend_from_slice(&(data.len() as u16).to_be_bytes());
            list.extend_from_slice(&data);
        }

        let mut data = Vec::new();
        data.extend_from_slice(&(list.len() as u16).to_be_bytes());
        data.extend_from_slice(&list);

        extension(EXTENSION_KEY_SHARE, data)
    }

    fn supported_versions_extension(versions: Vec<u16>) -> Vec<u8> {
        let mut data = Vec::new();
        data.push((versions.len() * 2) as u8);
        for version in versions {
            data.extend_from_slice(&version.to_be_bytes());
        }
        extension(EXTENSION_SUPPORTED_VERSIONS, data)
    }

    fn alpn_extension(protocols: Vec<&str>) -> Vec<u8> {
        let mut list = Vec::new();
        for protocol in protocols {
            list.push(protocol.len() as u8);
            list.extend_from_slice(protocol.as_bytes());
        }

        let mut data = Vec::new();
        data.extend_from_slice(&(list.len() as u16).to_be_bytes());
        data.extend_from_slice(&list);

        extension(EXTENSION_ALPN, data)
    }

    fn extension(extension_type: u16, data: Vec<u8>) -> Vec<u8> {
        let mut extension = Vec::new();
        extension.extend_from_slice(&extension_type.to_be_bytes());
        extension.extend_from_slice(&(data.len() as u16).to_be_bytes());
        extension.extend_from_slice(&data);
        extension
    }

    fn client_random() -> [u8; CLIENT_RANDOM_LEN] {
        [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ]
    }

    fn auth_key(client_random: [u8; CLIENT_RANDOM_LEN]) -> AuthKey {
        let private = PrivateKey::from_base64_url(TEST_PRIVATE_KEY).unwrap();
        let public = PublicKeyBytes::from_base64_url(TEST_PUBLIC_KEY).unwrap();
        AuthKey::derive(&private.diffie_hellman(&public), &client_random)
    }
}
