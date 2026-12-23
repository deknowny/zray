// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! TLS record encoding and decoding for the REALITY TLS 1.3 layer.

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, warn};

use crate::error::{Result, ZrayError};

use super::crypto::TrafficKeys;

pub const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const CONTENT_ALERT: u8 = 21;
pub const CONTENT_HANDSHAKE: u8 = 22;
pub const CONTENT_APPLICATION_DATA: u8 = 23;
const LEGACY_RECORD_VERSION: [u8; 2] = [0x03, 0x03];
const MAX_PLAINTEXT_LEN: usize = 16 * 1024;
const TAG_LEN: usize = 16;

#[derive(Clone, Debug)]
pub struct PlainRecord {
    pub content_type: u8,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct RecordCipher {
    read_keys: TrafficKeys,
    write_keys: TrafficKeys,
    read_sequence: u64,
    write_sequence: u64,
}

impl RecordCipher {
    pub const fn new(read_keys: TrafficKeys, write_keys: TrafficKeys) -> Self {
        Self {
            read_keys,
            write_keys,
            read_sequence: 0,
            write_sequence: 0,
        }
    }

    pub async fn read_encrypted<R>(&mut self, reader: &mut R) -> Result<PlainRecord>
    where
        R: AsyncRead + Unpin,
    {
        loop {
            let (outer_type, mut payload, header) = read_raw_record(reader).await?;
            if outer_type == CONTENT_CHANGE_CIPHER_SPEC {
                debug!(
                    payload_len = payload.len(),
                    "tls13 change cipher spec ignored"
                );
                continue;
            }
            if outer_type != CONTENT_APPLICATION_DATA {
                if outer_type == CONTENT_ALERT {
                    warn!(payload_len = payload.len(), "tls13 alert record received");
                    return Err(ZrayError::Protocol {
                        protocol: "tls13",
                        reason: "alert record received",
                    });
                }
                warn!(
                    content_type = outer_type,
                    "tls13 encrypted record type is invalid"
                );
                return Err(ZrayError::Protocol {
                    protocol: "tls13",
                    reason: "encrypted record type is invalid",
                });
            }
            self.read_keys
                .open(self.read_sequence, &header, &mut payload)?;
            self.read_sequence = self.read_sequence.wrapping_add(1);
            let Some((content_type, plain)) = split_inner_plaintext(payload) else {
                debug!(record_kind = "padding", "tls13 encrypted record skipped");
                continue;
            };
            debug!(
                content_type,
                payload_len = plain.len(),
                "tls13 encrypted record read"
            );
            return Ok(PlainRecord {
                content_type,
                payload: plain,
            });
        }
    }

    pub fn open_encrypted_payload(
        &mut self,
        outer_type: u8,
        header: &[u8; 5],
        mut payload: Vec<u8>,
    ) -> Result<Option<PlainRecord>> {
        if outer_type != CONTENT_APPLICATION_DATA {
            if outer_type == CONTENT_ALERT {
                warn!(payload_len = payload.len(), "tls13 alert record received");
                return Err(ZrayError::Protocol {
                    protocol: "tls13",
                    reason: "alert record received",
                });
            }
            warn!(
                content_type = outer_type,
                "tls13 encrypted record type is invalid"
            );
            return Err(ZrayError::Protocol {
                protocol: "tls13",
                reason: "encrypted record type is invalid",
            });
        }
        self.read_keys
            .open(self.read_sequence, header, &mut payload)?;
        self.read_sequence = self.read_sequence.wrapping_add(1);
        let Some((content_type, plain)) = split_inner_plaintext(payload) else {
            return Ok(None);
        };
        Ok(Some(PlainRecord {
            content_type,
            payload: plain,
        }))
    }

    pub fn open_encrypted_payload_in_place(
        &mut self,
        outer_type: u8,
        header: &[u8; 5],
        payload: &mut Vec<u8>,
    ) -> Result<Option<(u8, usize)>> {
        if outer_type != CONTENT_APPLICATION_DATA {
            if outer_type == CONTENT_ALERT {
                warn!(payload_len = payload.len(), "tls13 alert record received");
                return Err(ZrayError::Protocol {
                    protocol: "tls13",
                    reason: "alert record received",
                });
            }
            warn!(
                content_type = outer_type,
                "tls13 encrypted record type is invalid"
            );
            return Err(ZrayError::Protocol {
                protocol: "tls13",
                reason: "encrypted record type is invalid",
            });
        }
        self.read_keys.open(self.read_sequence, header, payload)?;
        self.read_sequence = self.read_sequence.wrapping_add(1);
        Ok(split_inner_plaintext_in_place(payload))
    }

    pub fn encode_encrypted(&mut self, content_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
        let mut inner = Vec::with_capacity(payload.len() + 1 + TAG_LEN + 5);
        inner.extend_from_slice(payload);
        inner.push(content_type);
        let encrypted_len = inner.len() + TAG_LEN;
        let header = encrypted_header(encrypted_len)?;
        self.write_keys
            .seal(self.write_sequence, &header, &mut inner)?;
        self.write_sequence = self.write_sequence.wrapping_add(1);
        let mut out = Vec::with_capacity(5 + inner.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&inner);
        Ok(out)
    }

    pub fn encode_encrypted_into(
        &mut self,
        content_type: u8,
        payload: &[u8],
        scratch: &mut Vec<u8>,
        output: &mut BytesMut,
    ) -> Result<()> {
        scratch.clear();
        scratch.extend_from_slice(payload);
        scratch.push(content_type);
        let encrypted_len = scratch.len() + TAG_LEN;
        let header = encrypted_header(encrypted_len)?;
        self.write_keys
            .seal(self.write_sequence, &header, scratch)?;
        self.write_sequence = self.write_sequence.wrapping_add(1);
        output.clear();
        output.extend_from_slice(&header);
        output.extend_from_slice(scratch);
        Ok(())
    }

    pub async fn write_encrypted<W>(
        &mut self,
        writer: &mut W,
        content_type: u8,
        payload: &[u8],
    ) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let mut inner = Vec::with_capacity(payload.len() + 1 + TAG_LEN);
        inner.extend_from_slice(payload);
        inner.push(content_type);
        let encrypted_len = inner.len() + TAG_LEN;
        let header = encrypted_header(encrypted_len)?;
        self.write_keys
            .seal(self.write_sequence, &header, &mut inner)?;
        self.write_sequence = self.write_sequence.wrapping_add(1);
        writer.write_all(&header).await.map_err(|source| {
            warn!(
                record_len = encrypted_len,
                "tls13 record header write failed"
            );
            ZrayError::io("tls13 record header write", source)
        })?;
        writer.write_all(&inner).await.map_err(|source| {
            warn!(
                record_len = encrypted_len,
                "tls13 record payload write failed"
            );
            ZrayError::io("tls13 record payload write", source)
        })?;
        writer.flush().await.map_err(|source| {
            warn!(operation = "flush", "tls13 record write failed");
            ZrayError::io("tls13 record flush", source)
        })?;
        debug!(
            content_type,
            payload_len = payload.len(),
            "tls13 encrypted record written"
        );
        Ok(())
    }
}

async fn read_raw_record<R>(reader: &mut R) -> Result<(u8, Vec<u8>, [u8; 5])>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0; 5];
    reader.read_exact(&mut header).await.map_err(|source| {
        warn!(field = "record_header", "tls13 record read failed");
        ZrayError::io("tls13 record header read", source)
    })?;
    if header[1..3] != LEGACY_RECORD_VERSION {
        warn!(version = ?&header[1..3], "tls13 record version is invalid");
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "record version is invalid",
        });
    }
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if len > MAX_PLAINTEXT_LEN + 256 {
        warn!(record_len = len, "tls13 record length is invalid");
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "record length is invalid",
        });
    }
    let mut payload = vec![0; len];
    reader.read_exact(&mut payload).await.map_err(|source| {
        warn!(record_len = len, "tls13 record payload read failed");
        ZrayError::io("tls13 record payload read", source)
    })?;
    debug!(
        content_type = header[0],
        payload_len = len,
        "tls13 raw record read"
    );
    Ok((header[0], payload, header))
}

fn split_inner_plaintext(mut payload: Vec<u8>) -> Option<(u8, Vec<u8>)> {
    while let Some(last) = payload.pop() {
        if last != 0 {
            return Some((last, payload));
        }
    }
    None
}

fn split_inner_plaintext_in_place(payload: &mut Vec<u8>) -> Option<(u8, usize)> {
    while let Some(last) = payload.pop() {
        if last != 0 {
            let plain_len = payload.len();
            return Some((last, plain_len));
        }
    }
    None
}

fn plain_header(content_type: u8, len: usize) -> Result<[u8; 5]> {
    if len > MAX_PLAINTEXT_LEN {
        warn!(record_len = len, "tls13 plain record length is invalid");
        return Err(ZrayError::Protocol {
            protocol: "tls13",
            reason: "record length is invalid",
        });
    }
    let mut header = [0; 5];
    header[0] = content_type;
    header[1..3].copy_from_slice(&LEGACY_RECORD_VERSION);
    header[3..5].copy_from_slice(&(len as u16).to_be_bytes());
    Ok(header)
}

fn encrypted_header(len: usize) -> Result<[u8; 5]> {
    plain_header(CONTENT_APPLICATION_DATA, len)
}
