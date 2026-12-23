// SPDX-License-Identifier: MPL-2.0 AND BSD-3-Clause
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of REALITY (https://github.com/XTLS/REALITY, a fork of Go's
// crypto/tls) and of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! Async stream wrapper over REALITY TLS 1.3 application records.

use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use pin_project_lite::pin_project;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::{debug, warn};

use crate::error::{Result, ZrayError};
use crate::io::{StreamIo, poll_drain};
use crate::transport::reality::Server;

use super::record::{CONTENT_ALERT, CONTENT_APPLICATION_DATA, CONTENT_HANDSHAKE, RecordCipher};
use super::server;

pin_project! {
    /// Stream encrypted with REALITY's TLS 1.3 record layer.
    #[derive(Debug)]
    pub struct RealityTlsStream<S> {
        #[pin]
        inner: S,
        cipher: RecordCipher,
        read_buffer: BytesMut,
        write_buffer: BytesMut,
        read_payload: Vec<u8>,
        write_plaintext: Vec<u8>,
        read_state: ReadState,
    }
}

#[derive(Clone, Debug)]
enum ReadState {
    Header {
        filled: usize,
        header: [u8; 5],
    },
    Payload {
        header: [u8; 5],
        filled: usize,
        len: usize,
    },
}

impl Default for ReadState {
    fn default() -> Self {
        Self::Header {
            filled: 0,
            header: [0; 5],
        }
    }
}

impl<S> RealityTlsStream<S>
where
    S: StreamIo + 'static,
{
    pub fn new(inner: S, cipher: RecordCipher) -> Self {
        Self {
            inner,
            cipher,
            read_buffer: BytesMut::new(),
            write_buffer: BytesMut::new(),
            read_payload: Vec::with_capacity(16 * 1024 + 256),
            write_plaintext: Vec::with_capacity(16 * 1024 + 1 + 16),
            read_state: ReadState::Header {
                filled: 0,
                header: [0; 5],
            },
        }
    }
}

pub async fn accept<S>(mut inner: S, server: &Server) -> Result<RealityTlsStream<S>>
where
    S: StreamIo + 'static,
{
    let output = server::accept(&mut inner, server).await?;
    Ok(RealityTlsStream::new(inner, output.cipher))
}

impl<S> AsyncRead for RealityTlsStream<S>
where
    S: AsyncRead,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut this = self.project();
        loop {
            if !this.read_buffer.is_empty() {
                let copy_len = output.remaining().min(this.read_buffer.len());
                output.put_slice(&this.read_buffer[..copy_len]);
                this.read_buffer.advance(copy_len);
                return Poll::Ready(Ok(()));
            }

            match this.read_state {
                ReadState::Header { filled, header } => {
                    while *filled < header.len() {
                        let mut read = ReadBuf::new(&mut header[*filled..]);
                        match this.inner.as_mut().poll_read(cx, &mut read) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) if read.filled().is_empty() => {
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Ok(())) => {
                                *filled += read.filled().len();
                            }
                        }
                    }
                    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
                    this.read_payload.resize(len, 0);
                    *this.read_state = ReadState::Payload {
                        header: *header,
                        filled: 0,
                        len,
                    };
                }
                ReadState::Payload {
                    header,
                    filled,
                    len,
                } => {
                    while *filled < *len {
                        let mut read = ReadBuf::new(&mut this.read_payload[*filled..*len]);
                        match this.inner.as_mut().poll_read(cx, &mut read) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) if read.filled().is_empty() => {
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Ok(())) => *filled += read.filled().len(),
                        }
                    }
                    let outer_type = header[0];
                    let header_copy = *header;
                    *this.read_state = ReadState::default();
                    match this.cipher.open_encrypted_payload_in_place(
                        outer_type,
                        &header_copy,
                        this.read_payload,
                    ) {
                        Ok(Some((content_type, plain_len)))
                            if content_type == CONTENT_APPLICATION_DATA =>
                        {
                            let direct_len = output.remaining().min(plain_len);
                            if direct_len > 0 {
                                output.put_slice(&this.read_payload[..direct_len]);
                            }
                            if direct_len < plain_len {
                                this.read_buffer
                                    .extend_from_slice(&this.read_payload[direct_len..plain_len]);
                            }
                            debug!(
                                payload_len = plain_len,
                                "tls13 application record decrypted"
                            );
                            this.read_payload.clear();
                            return Poll::Ready(Ok(()));
                        }
                        Ok(Some((content_type, plain_len)))
                            if content_type == CONTENT_HANDSHAKE =>
                        {
                            debug!(
                                payload_len = plain_len,
                                "tls13 post-handshake message ignored"
                            );
                            this.read_payload.clear();
                        }
                        Ok(Some((content_type, plain_len)))
                            if content_type == CONTENT_ALERT
                                && plain_len >= 2
                                && this.read_payload[1] == 0 =>
                        {
                            debug!(payload_len = plain_len, "tls13 close notify received");
                            this.read_payload.clear();
                            return Poll::Ready(Ok(()));
                        }
                        Ok(Some((content_type, _))) => {
                            warn!(content_type, "tls13 inner record type is unsupported");
                            this.read_payload.clear();
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                ZrayError::Protocol {
                                    protocol: "tls13",
                                    reason: "inner record type is unsupported",
                                },
                            )));
                        }
                        Ok(None) => {
                            this.read_payload.clear();
                        }
                        Err(error) => {
                            this.read_payload.clear();
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                error,
                            )));
                        }
                    }
                }
            }
        }
    }
}

impl<S> AsyncWrite for RealityTlsStream<S>
where
    S: AsyncWrite,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut this = self.project();
        ready!(poll_drain(this.inner.as_mut(), cx, this.write_buffer))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let accepted = input.len().min(16 * 1024);
        this.cipher
            .encode_encrypted_into(
                CONTENT_APPLICATION_DATA,
                &input[..accepted],
                this.write_plaintext,
                this.write_buffer,
            )
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        // What the transport does not take now goes before the next write.
        if let Poll::Ready(Err(error)) = poll_drain(this.inner, cx, this.write_buffer) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut this = self.project();
        ready!(poll_drain(this.inner.as_mut(), cx, this.write_buffer))?;
        this.inner.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        self.project().inner.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::super::crypto::TrafficKeys;
    use super::*;

    #[tokio::test]
    async fn loses_nothing_when_a_pending_write_grows() {
        let keys = |byte| TrafficKeys::from_secret(&[byte; 32]).unwrap();
        let (near, far) = tokio::io::duplex(50);
        crate::io::growing_write::check(
            RealityTlsStream::new(near, RecordCipher::new(keys(1), keys(2))),
            RealityTlsStream::new(far, RecordCipher::new(keys(2), keys(1))),
            b"",
        )
        .await;
    }
}
