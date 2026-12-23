// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Server-side REALITY ClientHello verification.

use std::time::{SystemTime, UNIX_EPOCH};

use tracing::{debug, warn};

use crate::error::{Result, ZrayError};

use super::client_hello::ClientHello;
use super::keys::AuthKey;
use super::metadata::ClientMetadata;
use super::service::ServerSettings;

/// Verified REALITY ClientHello data accepted by server policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceptedClientHello {
    /// SNI server name accepted by `ServerSettings`.
    pub server_name: String,
    /// Client metadata opened from REALITY's encrypted session ID.
    pub metadata: ClientMetadata,
    /// Authentication key derived from the ClientHello key share.
    pub auth_key: AuthKey,
}

/// Verifies a ClientHello against server REALITY settings using system time.
pub fn accept_client_hello(
    settings: &ServerSettings,
    hello: &ClientHello<'_>,
) -> Result<AcceptedClientHello> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| {
            warn!(epoch = "unix", "system time is before unix epoch");
            ZrayError::Protocol {
                protocol: "reality",
                reason: "system time is before unix epoch",
            }
        })?
        .as_secs();
    accept_client_hello_at(settings, hello, now)
}

/// Verifies a ClientHello against server REALITY settings using supplied time.
#[tracing::instrument(
    name = "r.accept",
    skip(settings, hello),
    fields(now = now_unix, sni_count = settings.server_names.len(), sid_count = settings.short_ids.len())
)]
pub fn accept_client_hello_at(
    settings: &ServerSettings,
    hello: &ClientHello<'_>,
    now_unix: u64,
) -> Result<AcceptedClientHello> {
    if !hello.supports_tls13()? {
        warn!(
            raw_len = hello.raw().len(),
            "client hello does not support tls 1.3"
        );
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "client hello does not support tls 1.3",
        });
    }

    let Some(server_name) = hello.server_name()? else {
        warn!(
            raw_len = hello.raw().len(),
            "client hello has no server name"
        );
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "client hello has no server name",
        });
    };
    if !settings
        .server_names
        .iter()
        .any(|allowed| allowed == server_name)
    {
        warn!(
            server_name_len = server_name.len(),
            "server name is rejected"
        );
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "server name is rejected",
        });
    }

    let Some(peer_public_key) = hello.peer_public_key()? else {
        warn!(
            server_name_len = server_name.len(),
            "client hello has no reality key share"
        );
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "client hello has no reality key share",
        });
    };

    let shared_secret = settings.private_key.diffie_hellman(&peer_public_key);
    let auth_key = AuthKey::derive(&shared_secret, hello.random());
    let metadata = hello.open_reality_metadata(&auth_key)?;

    validate_client_version(settings, metadata.version)?;
    validate_client_time(settings, metadata.unix_time, now_unix)?;
    validate_short_id(settings, metadata.short_id)?;

    debug!(
        server_name_len = server_name.len(),
        version = ?metadata.version,
        unix_time = metadata.unix_time,
        "client hello accepted"
    );
    Ok(AcceptedClientHello {
        server_name: server_name.to_owned(),
        metadata,
        auth_key,
    })
}

fn validate_client_version(settings: &ServerSettings, version: [u8; 3]) -> Result<()> {
    let current = version_value(version);
    if let Some(min) = settings.min_client_version
        && current < version_value(min)
    {
        warn!(version = ?version, min = ?min, "client version is below minimum");
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "client version is below minimum",
        });
    }
    if let Some(max) = settings.max_client_version
        && current > version_value(max)
    {
        warn!(version = ?version, max = ?max, "client version is above maximum");
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "client version is above maximum",
        });
    }
    Ok(())
}

fn validate_client_time(settings: &ServerSettings, client_unix: u32, now_unix: u64) -> Result<()> {
    let Some(max_diff) = settings.max_time_diff_secs else {
        return Ok(());
    };
    let diff = now_unix.abs_diff(client_unix as u64);
    if diff > max_diff {
        warn!(diff, max_diff, "client time difference is too large");
        return Err(ZrayError::Protocol {
            protocol: "reality",
            reason: "client time difference is too large",
        });
    }
    Ok(())
}

fn validate_short_id(settings: &ServerSettings, client_short_id: [u8; 8]) -> Result<()> {
    if settings
        .short_ids
        .iter()
        .any(|short_id| short_id.padded_bytes() == client_short_id)
    {
        return Ok(());
    }

    warn!(
        accepted_short_ids = settings.short_ids.len(),
        "client short id is rejected"
    );
    Err(ZrayError::Protocol {
        protocol: "reality",
        reason: "client short id is rejected",
    })
}

fn version_value(version: [u8; 3]) -> u32 {
    ((version[0] as u32) << 16) | ((version[1] as u32) << 8) | version[2] as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::reality::{
        CLIENT_RANDOM_LEN, ClientHelloMut, PrivateKey, PublicKeyBytes, SEALED_METADATA_LEN, ShortId,
    };

    const TEST_PRIVATE_KEY: &str = "SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg";
    const TEST_PUBLIC_KEY: &str = "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ";
    const SESSION_ID_LEN_OFFSET: usize = 38;
    const EXTENSION_SERVER_NAME: u16 = 0;
    const EXTENSION_SUPPORTED_VERSIONS: u16 = 43;
    const EXTENSION_KEY_SHARE: u16 = 51;
    const NAMED_GROUP_X25519: u16 = 29;
    const TLS13_VERSION: u16 = 0x0304;

    #[test]
    fn accepts_client_hello_with_matching_policy() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let settings = server_settings(short_id.clone());
        let raw = sealed_client_hello("www.google.com", &short_id, 0x66778899, [1, 8, 24]);
        let hello = ClientHello::parse(&raw).unwrap();

        let accepted = accept_client_hello_at(&settings, &hello, 0x66778899).unwrap();

        assert_eq!(accepted.server_name, "www.google.com");
        assert_eq!(accepted.metadata.version, [1, 8, 24]);
        assert_eq!(accepted.metadata.short_id, short_id.padded_bytes());
    }

    #[test]
    fn rejects_mismatched_server_name() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let settings = server_settings(short_id.clone());
        let raw = sealed_client_hello("example.com", &short_id, 0x66778899, [1, 8, 24]);
        let hello = ClientHello::parse(&raw).unwrap();

        assert!(accept_client_hello_at(&settings, &hello, 0x66778899).is_err());
    }

    #[test]
    fn rejects_mismatched_short_id() {
        let accepted_short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let client_short_id = ShortId::from_hex("aaaaaaaaaaaaaaaa").unwrap();
        let settings = server_settings(accepted_short_id);
        let raw = sealed_client_hello("www.google.com", &client_short_id, 0x66778899, [1, 8, 24]);
        let hello = ClientHello::parse(&raw).unwrap();

        assert!(accept_client_hello_at(&settings, &hello, 0x66778899).is_err());
    }

    #[test]
    fn rejects_client_time_outside_policy() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let settings = server_settings(short_id.clone());
        let raw = sealed_client_hello("www.google.com", &short_id, 100, [1, 8, 24]);
        let hello = ClientHello::parse(&raw).unwrap();

        assert!(accept_client_hello_at(&settings, &hello, 200).is_err());
    }

    #[test]
    fn rejects_client_version_outside_policy() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let settings = server_settings(short_id.clone());
        let raw = sealed_client_hello("www.google.com", &short_id, 0x66778899, [1, 7, 99]);
        let hello = ClientHello::parse(&raw).unwrap();

        assert!(accept_client_hello_at(&settings, &hello, 0x66778899).is_err());
    }

    #[test]
    fn rejects_client_hello_without_tls13_support() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let settings = server_settings(short_id.clone());
        let mut raw = client_hello_with_extensions(vec![
            server_name_extension("www.google.com"),
            key_share_extension(PublicKeyBytes::from_base64_url(TEST_PUBLIC_KEY).unwrap()),
        ]);
        let private = PrivateKey::from_base64_url(TEST_PRIVATE_KEY).unwrap();
        let public = PublicKeyBytes::from_base64_url(TEST_PUBLIC_KEY).unwrap();
        let auth_key = AuthKey::derive(&private.diffie_hellman(&public), &client_random());
        let metadata = ClientMetadata::new([1, 8, 24], 0x66778899, &short_id);
        ClientHelloMut::parse(&mut raw)
            .unwrap()
            .seal_reality_metadata(&auth_key, metadata)
            .unwrap();
        let hello = ClientHello::parse(&raw).unwrap();

        assert!(accept_client_hello_at(&settings, &hello, 0x66778899).is_err());
    }

    fn server_settings(short_id: ShortId) -> ServerSettings {
        ServerSettings {
            private_key: PrivateKey::from_base64_url(TEST_PRIVATE_KEY).unwrap(),
            server_names: vec!["www.google.com".to_owned()],
            short_ids: vec![short_id],
            min_client_version: Some([1, 8, 0]),
            max_client_version: Some([1, 9, 0]),
            max_time_diff_secs: Some(30),
            destination: "www.google.com:443".to_owned(),
            xver: 0,
        }
    }

    fn sealed_client_hello(
        server_name: &str,
        short_id: &ShortId,
        unix_time: u32,
        version: [u8; 3],
    ) -> Vec<u8> {
        let mut raw = client_hello_with_extensions(vec![
            server_name_extension(server_name),
            supported_versions_extension(vec![TLS13_VERSION]),
            key_share_extension(PublicKeyBytes::from_base64_url(TEST_PUBLIC_KEY).unwrap()),
        ]);
        let private = PrivateKey::from_base64_url(TEST_PRIVATE_KEY).unwrap();
        let public = PublicKeyBytes::from_base64_url(TEST_PUBLIC_KEY).unwrap();
        let auth_key = AuthKey::derive(&private.diffie_hellman(&public), &client_random());
        let metadata = ClientMetadata::new(version, unix_time, short_id);

        ClientHelloMut::parse(&mut raw)
            .unwrap()
            .seal_reality_metadata(&auth_key, metadata)
            .unwrap();
        raw
    }

    fn client_hello_with_extensions(extensions: Vec<Vec<u8>>) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&client_random());
        body.push(SEALED_METADATA_LEN as u8);
        body.extend_from_slice(&[0; SEALED_METADATA_LEN]);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.push(0);
        let extensions_len: usize = extensions.iter().map(Vec::len).sum();
        body.extend_from_slice(&(extensions_len as u16).to_be_bytes());
        for extension in extensions {
            body.extend_from_slice(&extension);
        }

        let mut raw = vec![1];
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

    fn key_share_extension(public_key: PublicKeyBytes) -> Vec<u8> {
        let mut list = Vec::new();
        list.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());
        list.extend_from_slice(&(public_key.as_bytes().len() as u16).to_be_bytes());
        list.extend_from_slice(public_key.as_bytes());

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

    #[test]
    fn sealed_client_hello_helper_keeps_session_id_length() {
        let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap();
        let raw = sealed_client_hello("www.google.com", &short_id, 0x66778899, [1, 8, 24]);

        assert_eq!(raw[SESSION_ID_LEN_OFFSET], SEALED_METADATA_LEN as u8);
    }
}
