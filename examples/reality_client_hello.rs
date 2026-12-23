// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

use std::time::{SystemTime, UNIX_EPOCH};

use zray::Result;
use zray::transport::reality::{
    AuthKey, CLIENT_RANDOM_LEN, ClientHello, ClientHelloMut, ClientMetadata, PrivateKey,
    PublicKeyBytes, SEALED_METADATA_LEN, Server, ServerSettings, ShortId,
};

fn main() -> Result<()> {
    let private = PrivateKey::from_base64_url("SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg")?;
    let public = PublicKeyBytes::from_base64_url("7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ")?;
    let client_random = client_random();
    let auth_key = AuthKey::derive(&private.diffie_hellman(&public), &client_random);
    let short_id = ShortId::from_hex("5eed0f1a2b3c4d6e")?;
    let metadata = ClientMetadata::new([1, 8, 24], unix_now(), &short_id);

    let mut client_hello = client_hello_with_empty_session_id("www.example.com", public);
    let sealed =
        ClientHelloMut::parse(&mut client_hello)?.seal_reality_metadata(&auth_key, metadata)?;
    let parsed = ClientHello::parse(&client_hello)?;
    let opened = parsed.open_reality_metadata(&auth_key)?;

    let server = Server::new(ServerSettings {
        private_key: private,
        server_names: vec!["www.example.com".to_owned()],
        short_ids: vec![short_id],
        min_client_version: Some([1, 8, 0]),
        max_client_version: Some([1, 9, 0]),
        max_time_diff_secs: Some(30),
        destination: "www.example.com:443".to_owned(),
        xver: 0,
    });
    let accepted = server.accept_client_hello(&parsed)?;

    println!("sealed session id: {}", hex_string(&sealed));
    println!("opened metadata:   {:?}", opened);
    println!("accepted sni:      {}", accepted.server_name);

    Ok(())
}

fn client_random() -> [u8; CLIENT_RANDOM_LEN] {
    [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ]
}

fn unix_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time must be after unix epoch")
        .as_secs() as u32
}

fn client_hello_with_empty_session_id(server_name: &str, public_key: PublicKeyBytes) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&client_random());
    body.push(SEALED_METADATA_LEN as u8);
    body.extend_from_slice(&[0; SEALED_METADATA_LEN]);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.push(0);
    let extensions = extensions(server_name, public_key);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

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

fn extensions(server_name: &str, public_key: PublicKeyBytes) -> Vec<u8> {
    let mut extensions = Vec::new();
    push_extension(&mut extensions, 0, &server_name_extension(server_name));
    push_extension(&mut extensions, 43, &[2, 0x03, 0x04]);
    push_extension(&mut extensions, 16, &alpn_extension(&["h2", "http/1.1"]));
    push_extension(&mut extensions, 51, &key_share_extension(public_key));
    extensions
}

fn push_extension(extensions: &mut Vec<u8>, extension_type: u16, data: &[u8]) {
    extensions.extend_from_slice(&extension_type.to_be_bytes());
    extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
    extensions.extend_from_slice(data);
}

fn server_name_extension(server_name: &str) -> Vec<u8> {
    let name = server_name.as_bytes();
    let list_len = 1 + 2 + name.len();
    let mut extension = Vec::with_capacity(2 + list_len);
    extension.extend_from_slice(&(list_len as u16).to_be_bytes());
    extension.push(0);
    extension.extend_from_slice(&(name.len() as u16).to_be_bytes());
    extension.extend_from_slice(name);
    extension
}

fn alpn_extension(protocols: &[&str]) -> Vec<u8> {
    let protocols_len: usize = protocols.iter().map(|protocol| 1 + protocol.len()).sum();
    let mut extension = Vec::with_capacity(2 + protocols_len);
    extension.extend_from_slice(&(protocols_len as u16).to_be_bytes());
    for protocol in protocols {
        extension.push(protocol.len() as u8);
        extension.extend_from_slice(protocol.as_bytes());
    }
    extension
}

fn key_share_extension(public_key: PublicKeyBytes) -> Vec<u8> {
    let mut share = Vec::new();
    share.extend_from_slice(&29_u16.to_be_bytes());
    share.extend_from_slice(&(public_key.as_bytes().len() as u16).to_be_bytes());
    share.extend_from_slice(public_key.as_bytes());

    let mut extension = Vec::with_capacity(2 + share.len());
    extension.extend_from_slice(&(share.len() as u16).to_be_bytes());
    extension.extend_from_slice(&share);
    extension
}

fn hex_string(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}
