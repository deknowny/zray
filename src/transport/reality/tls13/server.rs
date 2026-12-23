// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! TLS 1.3 server handshake driver for REALITY inbound connections.

use bytes::BytesMut;
use ed25519_dalek::{Signer, SigningKey};
use rand::TryRng;
use rand::rngs::SysRng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, warn};

use crate::error::{Result, ZrayError};
use crate::transport::reality::{
    AuthKey, ClientHello, ED25519_PUBLIC_KEY_LEN, PrivateKey, PublicKeyBytes, Server,
    sign_certificate_public_key,
};

use super::crypto::{KeySchedule, TrafficKeys, Transcript, finished_verify_data, verify_finished};
use super::record::{CONTENT_ALERT, CONTENT_HANDSHAKE, RecordCipher};

const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const HANDSHAKE_ENCRYPTED_EXTENSIONS: u8 = 8;
const HANDSHAKE_CERTIFICATE: u8 = 11;
const HANDSHAKE_CERTIFICATE_VERIFY: u8 = 15;
const HANDSHAKE_FINISHED: u8 = 20;
const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS_VERSION_12: [u8; 2] = [0x03, 0x03];
const TLS_VERSION_13: u16 = 0x0304;
const GROUP_X25519: u16 = 29;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
const EXT_KEY_SHARE: u16 = 51;
const SIG_ED25519: u16 = 0x0807;
const SERVER_SIGNATURE_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify";
const ED25519_ALGORITHM_IDENTIFIER: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

#[derive(Debug)]
pub struct ServerHandshakeOutput {
    pub cipher: RecordCipher,
}

pub async fn accept<S>(stream: &mut S, server: &Server) -> Result<ServerHandshakeOutput>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let client_hello_raw = read_client_hello(stream).await?;
    let client_hello = ClientHello::parse(&client_hello_raw)?;
    let accepted = server.accept_client_hello(&client_hello)?;
    let peer_public_key = client_hello.peer_public_key()?.ok_or(ZrayError::Protocol {
        protocol: "tls13",
        reason: "client key share is missing",
    })?;
    let shared_secret = server
        .settings()
        .private_key
        .diffie_hellman(&peer_public_key);
    let auth_key = AuthKey::derive(&shared_secret, client_hello.random());

    let mut server_private = [0; 32];
    fill_random(&mut server_private)?;
    let server_private = PrivateKey::from_bytes(server_private);
    let server_public = server_private.public_key();
    let server_hello = build_server_hello(client_hello.session_id(), &server_public)?;

    stream
        .write_all(&server_hello.record)
        .await
        .map_err(|source| {
            warn!(
                record_len = server_hello.record.len(),
                "tls13 server hello write failed"
            );
            ZrayError::io("tls13 server hello write", source)
        })?;
    stream.flush().await.map_err(|source| {
        warn!(operation = "flush", "tls13 server hello write failed");
        ZrayError::io("tls13 server hello flush", source)
    })?;

    let handshake_secret = server_private.diffie_hellman(&peer_public_key);
    let mut transcript = Transcript::new();
    transcript.append(client_hello.raw());
    transcript.append(&server_hello.handshake);
    let schedule = KeySchedule::new(handshake_secret.as_bytes())?;
    let (client_hs, server_hs, master_secret) =
        schedule.handshake_traffic_secrets(&transcript.hash())?;
    let mut handshake_cipher = RecordCipher::new(
        TrafficKeys::from_secret(&client_hs)?,
        TrafficKeys::from_secret(&server_hs)?,
    );

    let signing_key = signing_key_from_auth_key(&auth_key)?;
    send_encrypted_extensions(&mut handshake_cipher, stream, &mut transcript).await?;
    send_certificate(
        &mut handshake_cipher,
        stream,
        &mut transcript,
        &auth_key,
        &signing_key,
    )
    .await?;
    send_certificate_verify(&mut handshake_cipher, stream, &mut transcript, &signing_key).await?;
    send_server_finished(&mut handshake_cipher, stream, &mut transcript, &server_hs).await?;

    let app_hash = transcript.hash();
    let (client_app, server_app) = master_secret.application_traffic_secrets(&app_hash)?;
    read_client_finished(&mut handshake_cipher, stream, &mut transcript, &client_hs).await?;

    debug!(
        server_name_len = accepted.server_name.len(),
        "tls13 reality server handshake completed"
    );
    Ok(ServerHandshakeOutput {
        cipher: RecordCipher::new(
            TrafficKeys::from_secret(&client_app)?,
            TrafficKeys::from_secret(&server_app)?,
        ),
    })
}

async fn read_client_hello<S>(stream: &mut S) -> Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0; 5];
    stream.read_exact(&mut header).await.map_err(|source| {
        warn!(field = "record_header", "tls13 client hello read failed");
        ZrayError::io("tls13 client hello read", source)
    })?;
    if header[0] != CONTENT_HANDSHAKE || header[1] != 0x03 {
        warn!(
            record_type = header[0],
            major = header[1],
            "tls13 client hello record is invalid"
        );
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "client hello record is invalid",
        });
    }
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut handshake = vec![0; len];
    stream.read_exact(&mut handshake).await.map_err(|source| {
        warn!(payload_len = len, "tls13 client hello payload read failed");
        ZrayError::io("tls13 client hello read", source)
    })?;
    if handshake.first() != Some(&HANDSHAKE_CLIENT_HELLO) {
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "client hello message type is invalid",
        });
    }
    Ok(handshake)
}

struct BuiltServerHello {
    record: Vec<u8>,
    handshake: Vec<u8>,
}

fn build_server_hello(session_id: &[u8], public_key: &PublicKeyBytes) -> Result<BuiltServerHello> {
    if session_id.len() > u8::MAX as usize {
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "session id length is invalid",
        });
    }
    let mut random = [0; 32];
    fill_random(&mut random)?;

    let mut body = BytesMut::new();
    body.extend_from_slice(&TLS_VERSION_12);
    body.extend_from_slice(&random);
    body.extend_from_slice(&[session_id.len() as u8]);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
    body.extend_from_slice(&[0]);

    let mut extensions = BytesMut::new();
    push_supported_versions(&mut extensions);
    push_key_share(&mut extensions, public_key.as_bytes());
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = BytesMut::new();
    handshake.extend_from_slice(&[HANDSHAKE_SERVER_HELLO]);
    push_u24_bytes(&mut handshake, body.len())?;
    handshake.extend_from_slice(&body);

    let record = plain_record(CONTENT_HANDSHAKE, &handshake)?;
    debug!(handshake_len = handshake.len(), "tls13 server hello built");
    Ok(BuiltServerHello {
        record,
        handshake: handshake.to_vec(),
    })
}

async fn send_encrypted_extensions<S>(
    cipher: &mut RecordCipher,
    stream: &mut S,
    transcript: &mut Transcript,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let message = handshake_message(HANDSHAKE_ENCRYPTED_EXTENSIONS, &[0, 0])?;
    cipher
        .write_encrypted(stream, CONTENT_HANDSHAKE, &message)
        .await?;
    transcript.append(&message);
    debug!(
        message_len = message.len(),
        "tls13 encrypted extensions written"
    );
    Ok(())
}

async fn send_certificate<S>(
    cipher: &mut RecordCipher,
    stream: &mut S,
    transcript: &mut Transcript,
    auth_key: &AuthKey,
    signing_key: &SigningKey,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let certificate = build_certificate(auth_key, signing_key)?;
    let cert_entry_len = 3 + certificate.len() + 2;
    let mut body = BytesMut::new();
    body.extend_from_slice(&[0]);
    push_u24_bytes(&mut body, cert_entry_len)?;
    push_u24_bytes(&mut body, certificate.len())?;
    body.extend_from_slice(&certificate);
    body.extend_from_slice(&[0, 0]);
    let message = handshake_message(HANDSHAKE_CERTIFICATE, &body)?;
    cipher
        .write_encrypted(stream, CONTENT_HANDSHAKE, &message)
        .await?;
    transcript.append(&message);
    debug!(
        cert_len = certificate.len(),
        "tls13 reality certificate written"
    );
    Ok(())
}

async fn send_certificate_verify<S>(
    cipher: &mut RecordCipher,
    stream: &mut S,
    transcript: &mut Transcript,
    signing_key: &SigningKey,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let signature = certificate_verify_signature(signing_key, &transcript.hash());
    let mut body = BytesMut::new();
    body.extend_from_slice(&SIG_ED25519.to_be_bytes());
    body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    body.extend_from_slice(&signature);
    let message = handshake_message(HANDSHAKE_CERTIFICATE_VERIFY, &body)?;
    cipher
        .write_encrypted(stream, CONTENT_HANDSHAKE, &message)
        .await?;
    transcript.append(&message);
    debug!(
        signature_len = signature.len(),
        "tls13 certificate verify written"
    );
    Ok(())
}

async fn send_server_finished<S>(
    cipher: &mut RecordCipher,
    stream: &mut S,
    transcript: &mut Transcript,
    server_hs_secret: &[u8],
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let verify = finished_verify_data(server_hs_secret, &transcript.hash())?;
    let message = handshake_message(HANDSHAKE_FINISHED, &verify)?;
    cipher
        .write_encrypted(stream, CONTENT_HANDSHAKE, &message)
        .await?;
    transcript.append(&message);
    debug!(verify_len = verify.len(), "tls13 server finished written");
    Ok(())
}

async fn read_client_finished<S>(
    cipher: &mut RecordCipher,
    stream: &mut S,
    transcript: &mut Transcript,
    client_hs_secret: &[u8],
) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    let record = cipher.read_encrypted(stream).await?;
    match record.content_type {
        CONTENT_HANDSHAKE if record.payload.first() == Some(&HANDSHAKE_FINISHED) => {
            let body = handshake_body(&record.payload, HANDSHAKE_FINISHED)?;
            verify_finished(client_hs_secret, &transcript.hash(), body)?;
            transcript.append(&record.payload);
            Ok(())
        }
        CONTENT_ALERT => {
            warn!(payload_len = record.payload.len(), "tls13 alert received");
            Err(ZrayError::Protocol {
                protocol: "tls13",
                reason: "alert record received",
            })
        }
        _ => {
            warn!(
                content_type = record.content_type,
                payload_len = record.payload.len(),
                "tls13 client finished record is invalid"
            );
            Err(ZrayError::Protocol {
                protocol: "tls13",
                reason: "client finished record is invalid",
            })
        }
    }
}

fn build_certificate(auth_key: &AuthKey, signing_key: &SigningKey) -> Result<Vec<u8>> {
    let public_key = signing_key.verifying_key().to_bytes();
    let signature = sign_certificate_public_key(auth_key, &public_key)?;
    let spki = der_sequence(&[
        ED25519_ALGORITHM_IDENTIFIER.to_vec(),
        der_bit_string(&public_key),
    ]);
    let validity = der_sequence(&[
        der_utc_time(b"240101000000Z"),
        der_utc_time(b"491231235959Z"),
    ]);
    let tbs = der_sequence(&[
        der_explicit(0, &der_integer(&[2])),
        der_integer(&[1]),
        ED25519_ALGORITHM_IDENTIFIER.to_vec(),
        der_sequence(&[]),
        validity,
        der_sequence(&[]),
        spki,
    ]);
    Ok(der_sequence(&[
        tbs,
        ED25519_ALGORITHM_IDENTIFIER.to_vec(),
        der_bit_string(signature.as_bytes()),
    ]))
}

fn signing_key_from_auth_key(auth_key: &AuthKey) -> Result<SigningKey> {
    let mut seed = [0; ED25519_PUBLIC_KEY_LEN];
    seed.copy_from_slice(&auth_key.as_bytes()[..ED25519_PUBLIC_KEY_LEN]);
    Ok(SigningKey::from_bytes(&seed))
}

fn certificate_verify_signature(signing_key: &SigningKey, transcript_hash: &[u8; 32]) -> Vec<u8> {
    let mut signed =
        Vec::with_capacity(64 + SERVER_SIGNATURE_CONTEXT.len() + 1 + transcript_hash.len());
    signed.extend_from_slice(&[0x20; 64]);
    signed.extend_from_slice(SERVER_SIGNATURE_CONTEXT);
    signed.push(0);
    signed.extend_from_slice(transcript_hash);
    signing_key.sign(&signed).to_bytes().to_vec()
}

fn handshake_message(message_type: u8, body: &[u8]) -> Result<Vec<u8>> {
    let mut out = BytesMut::new();
    out.extend_from_slice(&[message_type]);
    push_u24_bytes(&mut out, body.len())?;
    out.extend_from_slice(body);
    Ok(out.to_vec())
}

fn handshake_body(raw: &[u8], expected_type: u8) -> Result<&[u8]> {
    if raw.len() < 4 || raw[0] != expected_type {
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "handshake message type is invalid",
        });
    }
    let len = ((raw[1] as usize) << 16) | ((raw[2] as usize) << 8) | raw[3] as usize;
    if raw.len() != 4 + len {
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "handshake message length is invalid",
        });
    }
    Ok(&raw[4..])
}

fn push_supported_versions(out: &mut BytesMut) {
    push_extension_header(out, EXT_SUPPORTED_VERSIONS, 2)
        .expect("supported versions length is fixed");
    out.extend_from_slice(&TLS_VERSION_13.to_be_bytes());
}

fn push_key_share(out: &mut BytesMut, public_key: &[u8; 32]) {
    push_extension_header(out, EXT_KEY_SHARE, 2 + 2 + public_key.len())
        .expect("key share length is fixed");
    out.extend_from_slice(&GROUP_X25519.to_be_bytes());
    out.extend_from_slice(&(public_key.len() as u16).to_be_bytes());
    out.extend_from_slice(public_key);
}

fn push_extension_header(out: &mut BytesMut, extension_type: u16, len: usize) -> Result<()> {
    if len > u16::MAX as usize {
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "extension length is invalid",
        });
    }
    out.extend_from_slice(&extension_type.to_be_bytes());
    out.extend_from_slice(&(len as u16).to_be_bytes());
    Ok(())
}

fn plain_record(content_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "record length is invalid",
        });
    }
    let mut out = Vec::with_capacity(5 + payload.len());
    out.extend_from_slice(&[
        content_type,
        TLS_VERSION_12[0],
        TLS_VERSION_12[1],
        ((payload.len() >> 8) & 0xff) as u8,
        (payload.len() & 0xff) as u8,
    ]);
    out.extend_from_slice(payload);
    Ok(out)
}

fn push_u24_bytes(out: &mut BytesMut, len: usize) -> Result<()> {
    if len > 0x00ff_ffff {
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "length is invalid",
        });
    }
    out.extend_from_slice(&[
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
    ]);
    Ok(())
}

fn der_sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let len = parts.iter().map(Vec::len).sum();
    let mut out = Vec::new();
    out.push(0x30);
    der_len(&mut out, len);
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn der_explicit(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0xa0 | tag);
    der_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

fn der_integer(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x02);
    der_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

fn der_utc_time(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x17);
    der_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

fn der_bit_string(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x03);
    der_len(&mut out, value.len() + 1);
    out.push(0);
    out.extend_from_slice(value);
    out
}

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
        return;
    }
    let bytes = len.to_be_bytes();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    let len_bytes = &bytes[first..];
    out.push(0x80 | len_bytes.len() as u8);
    out.extend_from_slice(len_bytes);
}

fn fill_random(out: &mut [u8]) -> Result<()> {
    SysRng.try_fill_bytes(out).map_err(|_| ZrayError::Protocol {
        protocol: "tls13",
        reason: "random generation failed",
    })
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::transport::reality::{
        Client, ClientSettings, PrivateKey, PublicKeyBytes, Server, ServerSettings, ShortId,
    };
    use crate::transport::{ClientTransport, ServerTransport};

    const PRIVATE_KEY: &str = "SbvWdnJV9bNifY4nzUce6v5n47H-6vpDxrgTDtWDXqg";
    const PUBLIC_KEY: &str = "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ";

    #[tokio::test]
    async fn accepts_zray_reality_client_and_exchanges_application_data() {
        let client = Client::new(ClientSettings {
            server_name: "www.google.com".to_owned(),
            public_key: PublicKeyBytes::from_base64_url(PUBLIC_KEY).unwrap(),
            short_id: Some(ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap()),
            fingerprint: Some("chrome".to_owned()),
            spider_x: Some("/".to_owned()),
        });
        let server = Server::new(ServerSettings {
            private_key: PrivateKey::from_base64_url(PRIVATE_KEY).unwrap(),
            server_names: vec!["www.google.com".to_owned()],
            short_ids: vec![ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap()],
            min_client_version: None,
            max_client_version: None,
            max_time_diff_secs: Some(5),
            destination: "www.google.com:443".to_owned(),
            xver: 0,
        });
        let (client_io, server_io) = tokio::io::duplex(4096);

        let client_task =
            tokio::spawn(async move { client.wrap_client(client_io, "www.google.com").await });
        let server_task = tokio::spawn(async move { server.wrap_server(server_io).await });
        let (client_stream, server_stream) = tokio::join!(client_task, server_task);
        let mut client_stream = client_stream.unwrap().unwrap();
        let mut server_stream = server_stream.unwrap().unwrap();

        client_stream.write_all(b"client data").await.unwrap();
        client_stream.flush().await.unwrap();
        let mut received = [0; 11];
        server_stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"client data");

        server_stream.write_all(b"server data").await.unwrap();
        server_stream.flush().await.unwrap();
        let mut received = [0; 11];
        client_stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"server data");
    }
}
