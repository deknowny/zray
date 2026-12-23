// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Written beside a Rust port of Xray-core (https://github.com/XTLS/Xray-core) and not yet compared
// with it file by file. See NOTICE.

//! The application data stream after the handshake.
//!
//! Writes: one record per application write (at most 16 KiB), as BoringSSL's `SSL_write` in a
//! browser; [`Shaping`] may pad small records. Reads: records are opened as they arrive; NewSessionTicket goes to the session
//! store, KeyUpdate is followed (and answered when asked), close_notify ends the stream.
//! Closing does not send close_notify (Chrome closes idle sockets without it).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::Error;
use crate::codec::Reader;
use crate::crypto::{CipherSuite, DirectionKeys, ticket_psk};
use crate::error::Alert;
use crate::record::{self, Header};
use crate::session::{SessionStore, Ticket};
use crate::shaping::{Padding, Shaping, browser_padded_len};

const NEW_SESSION_TICKET: u8 = 4;
const KEY_UPDATE: u8 = 24;
/// Longest ticket lifetime honoured (RFC 8446 §4.6.1: 7 days).
const MAX_TICKET_LIFETIME: u32 = 7 * 24 * 3600;

/// Where tickets from this connection go.
pub(crate) struct SessionInfo {
    pub store: Arc<dyn SessionStore>,
    pub key: String,
    pub suite: CipherSuite,
    pub resumption_master: Vec<u8>,
    pub alpn: Option<String>,
}

/// What the handshake hands over.
pub(crate) struct Parts {
    pub write: DirectionKeys,
    pub read: DirectionKeys,
    pub alpn: Option<String>,
    pub resumed: bool,
    pub session: Option<SessionInfo>,
    pub shaping: Shaping,
}

/// A TLS 1.3 client stream.
pub struct TlsStream<S> {
    io: S,
    write_keys: DirectionKeys,
    read_keys: DirectionKeys,
    alpn: Option<String>,
    resumed: bool,
    session: Option<SessionInfo>,
    shaping: Shaping,
    /// Raw bytes from the peer not yet a whole record.
    incoming: Vec<u8>,
    /// Decrypted application data not yet read.
    plaintext: Vec<u8>,
    plaintext_read: usize,
    /// Application bytes of the record being sealed.
    pending: Vec<u8>,
    /// Sealed records not yet written.
    outgoing: Vec<u8>,
    outgoing_written: usize,
    /// Post-handshake handshake messages split across records.
    post_handshake: record::HandshakeBuffer,
    read_closed: bool,
    write_closed: bool,
    failed: Option<String>,
    /// Application records sealed so far.
    records_sealed: usize,
}

impl<S> std::fmt::Debug for TlsStream<S> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TlsStream")
            .field("alpn", &self.alpn)
            .field("resumed", &self.resumed)
            .finish_non_exhaustive()
    }
}

impl<S> TlsStream<S> {
    pub(crate) fn new(io: S, incoming: Vec<u8>, parts: Parts) -> Self {
        Self {
            io,
            write_keys: parts.write,
            read_keys: parts.read,
            alpn: parts.alpn,
            resumed: parts.resumed,
            session: parts.session,
            shaping: parts.shaping,
            incoming,
            plaintext: Vec::new(),
            plaintext_read: 0,
            pending: Vec::new(),
            outgoing: Vec::new(),
            outgoing_written: 0,
            post_handshake: record::HandshakeBuffer::default(),
            read_closed: false,
            write_closed: false,
            failed: None,
            records_sealed: 0,
        }
    }

    /// The ALPN protocol agreed on (`None`: none).
    #[must_use]
    pub fn alpn(&self) -> Option<&str> {
        self.alpn.as_deref()
    }

    /// Whether the session was resumed from a ticket.
    #[must_use]
    pub fn is_resumed(&self) -> bool {
        self.resumed
    }

    /// The transport.
    pub fn get_ref(&self) -> &S {
        &self.io
    }

    /// Changes write shaping (e.g. MTProto padding once the carrier is set up).
    pub fn set_shaping(&mut self, shaping: Shaping) {
        self.shaping = shaping;
    }

    /// Seals `pending` into one record (with the shaping's padding).
    fn seal_pending(&mut self) -> Result<(), Error> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let content = std::mem::take(&mut self.pending);
        let exact = self.records_sealed < self.shaping.exact_first_records;
        self.records_sealed += 1;
        let padded = match self.shaping.padding {
            Padding::Browser if !exact => browser_padded_len(content.len())?,
            _ => content.len(),
        };
        let mut inner = content;
        inner.push(record::APPLICATION_DATA);
        // Zero padding after the content type (RFC 8446 §5.4), within the plaintext limit.
        let padding = padded
            .saturating_sub(inner.len() - 1)
            .min(record::MAX_PLAINTEXT + 1 - inner.len());
        inner.resize(inner.len() + padding, 0);
        let sealed = self.write_keys.seal_record(inner);
        self.outgoing.extend_from_slice(&sealed);
        Ok(())
    }

    /// Handles a post-handshake handshake message.
    fn post_handshake_message(&mut self, message: &[u8]) -> Result<(), Error> {
        match message[0] {
            NEW_SESSION_TICKET => {
                let mut reader = Reader::new(&message[4..]);
                let lifetime = reader.u32()?;
                let age_add = reader.u32()?;
                let nonce = reader.block8()?;
                let ticket = reader.block16()?;
                let _extensions = reader.block16()?;
                reader.finish()?;
                if ticket.is_empty() {
                    return Err(Error::decode("empty ticket"));
                }
                if let Some(session) = &self.session
                    && lifetime > 0
                {
                    let hash = session.suite.hash();
                    session.store.put(
                        &session.key,
                        Ticket {
                            ticket: ticket.to_vec(),
                            psk: ticket_psk(hash, &session.resumption_master, nonce),
                            suite: session.suite,
                            age_add,
                            received: Instant::now(),
                            lifetime: Duration::from_secs(u64::from(
                                lifetime.min(MAX_TICKET_LIFETIME),
                            )),
                            alpn: session.alpn.clone(),
                        },
                    );
                }
                Ok(())
            }
            KEY_UPDATE => {
                let mut reader = Reader::new(&message[4..]);
                let request = reader.u8()?;
                reader.finish()?;
                self.read_keys = self.read_keys.updated();
                match request {
                    0 => Ok(()),
                    1 => {
                        // Answer with our own update (not requesting one), then switch.
                        self.seal_pending()?;
                        let mut inner = vec![KEY_UPDATE, 0, 0, 1, 0];
                        inner.push(record::HANDSHAKE);
                        let sealed = self.write_keys.seal_record(inner);
                        self.outgoing.extend_from_slice(&sealed);
                        self.write_keys = self.write_keys.updated();
                        Ok(())
                    }
                    _ => Err(Error::protocol(Alert::IllegalParameter, "bad KeyUpdate")),
                }
            }
            _ => Err(Error::protocol(
                Alert::UnexpectedMessage,
                "unexpected post-handshake message",
            )),
        }
    }

    /// Opens every whole record in `incoming`; stops at application data or the end.
    fn process_records(&mut self) -> Result<(), Error> {
        while self.plaintext_read == self.plaintext.len() && !self.read_closed {
            if self.incoming.len() < 5 {
                return Ok(());
            }
            let mut raw = [0u8; 5];
            raw.copy_from_slice(&self.incoming[..5]);
            let header = Header::parse(raw)?;
            if self.incoming.len() < 5 + header.length {
                return Ok(());
            }
            let body = self.incoming[5..5 + header.length].to_vec();
            self.incoming.drain(..5 + header.length);
            match header.content_type {
                record::APPLICATION_DATA => {}
                record::CHANGE_CIPHER_SPEC => continue,
                _ => {
                    return Err(Error::protocol(
                        Alert::UnexpectedMessage,
                        "plaintext record after the handshake",
                    ));
                }
            }
            let inner = self.read_keys.open_record(&header.raw, body)?;
            let (content, content_type) = record::split_inner(inner)?;
            match content_type {
                record::APPLICATION_DATA => {
                    self.plaintext = content;
                    self.plaintext_read = 0;
                }
                record::HANDSHAKE => {
                    self.post_handshake.push(&content);
                    while let Some(message) = self.post_handshake.next_message()? {
                        self.post_handshake_message(&message)?;
                    }
                }
                record::ALERT => {
                    if content.len() != 2 {
                        return Err(Error::decode("alert"));
                    }
                    if content[1] == Alert::CloseNotify as u8 {
                        self.read_closed = true;
                    } else {
                        return Err(Error::PeerAlert(content[1]));
                    }
                }
                _ => {
                    return Err(Error::protocol(
                        Alert::UnexpectedMessage,
                        "unknown content type",
                    ));
                }
            }
        }
        Ok(())
    }

    fn fail(&mut self, error: Error) -> io::Error {
        self.failed = Some(error.to_string());
        error.into()
    }
}

impl<S: AsyncWrite + Unpin> TlsStream<S> {
    /// Writes out sealed records.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.outgoing_written < self.outgoing.len() {
            let written = ready!(
                Pin::new(&mut self.io).poll_write(cx, &self.outgoing[self.outgoing_written..])
            )?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.outgoing_written += written;
        }
        self.outgoing.clear();
        self.outgoing_written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if let Some(failed) = &this.failed {
                return Poll::Ready(Err(io::Error::other(failed.clone())));
            }
            if this.plaintext_read < this.plaintext.len() {
                let available = &this.plaintext[this.plaintext_read..];
                let count = available.len().min(buf.remaining());
                buf.put_slice(&available[..count]);
                this.plaintext_read += count;
                if this.plaintext_read == this.plaintext.len() {
                    this.plaintext.clear();
                    this.plaintext_read = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_closed {
                return Poll::Ready(Ok(()));
            }
            if let Err(error) = this.process_records() {
                return Poll::Ready(Err(this.fail(error)));
            }
            // A KeyUpdate answer or similar may be waiting to go out.
            if !this.outgoing.is_empty() {
                let _ = this.poll_drain(cx);
            }
            if this.plaintext_read < this.plaintext.len() || this.read_closed {
                continue;
            }
            let mut chunk = [0u8; 16 * 1024 + 512];
            let mut read_buf = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.io).poll_read(cx, &mut read_buf))?;
            let filled = read_buf.filled();
            if filled.is_empty() {
                if this.incoming.is_empty() {
                    // EOF without close_notify: browsers treat it as the end too.
                    this.read_closed = true;
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TLS stream ended inside a record",
                )));
            }
            this.incoming.extend_from_slice(filled);
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        // Earlier records first: backpressure from the transport.
        if !this.outgoing.is_empty() {
            ready!(this.poll_drain(cx))?;
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // One record per write, as BoringSSL's SSL_write (callers that buffer, like HTTP/2,
        // write whole frame batches at once).
        let count = this
            .shaping
            .max_record
            .min(record::MAX_PLAINTEXT)
            .min(data.len());
        this.pending.extend_from_slice(&data[..count]);
        if let Err(error) = this.seal_pending() {
            return Poll::Ready(Err(this.fail(error)));
        }
        // Start writing; what the transport does not take now goes before the next write.
        if let Poll::Ready(Err(error)) = this.poll_drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.seal_pending() {
            return Poll::Ready(Err(this.fail(error)));
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.seal_pending() {
            return Poll::Ready(Err(this.fail(error)));
        }
        ready!(this.poll_drain(cx))?;
        this.write_closed = true;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}
