//! The application data stream after the handshake.
//!
//! Writes: one record per application write (at most 16 KiB), as BoringSSL's `SSL_write` in a
//! browser; [`Shaping`] may pad small records. Reads: records are opened as they arrive; NewSessionTicket goes to the session
//! store, KeyUpdate is followed (and answered when asked), close_notify ends the stream.
//! Closing does not send close_notify (Chrome closes idle sockets without it).

use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::Error;
use crate::codec::Reader;
use crate::crypto::{DirectionKeys, ticket_psk};
use crate::error::Alert;
use crate::handshake::{Parts, SessionInfo};
use crate::record::{self, Header};
use crate::session::Ticket;
use crate::shaping::{Padding, Shaping, browser_padded_len};

const HELLO_REQUEST: u8 = 0;
const NEW_SESSION_TICKET: u8 = 4;
const KEY_UPDATE: u8 = 24;
/// Longest ticket lifetime honoured (RFC 8446 §4.6.1: 7 days).
const MAX_TICKET_LIFETIME: u32 = 7 * 24 * 3600;

/// What one read asks the transport for: a record. More made long downloads slower: a read that
/// brings less than it asked for ends the turn, and four small turns cost more than a long one.
const READ_SIZE: usize = 16 * 1024 + 512;
/// What it asks for at the start of a connection. With small reads the kernel may leave the receive
/// window small for seconds.
const FIRST_READ_SIZE: usize = 64 * 1024;
/// How many bytes are the start: enough for the window to grow.
const FIRST_BYTES: usize = 32 * 1024 * 1024;

/// A TLS 1.3 client stream.
pub struct TlsStream<S> {
    io: S,
    write_keys: DirectionKeys,
    read_keys: DirectionKeys,
    alpn: Option<String>,
    resumed: bool,
    session: Option<SessionInfo>,
    shaping: Shaping,
    record_limit: usize,
    /// Raw bytes from the peer not yet a whole record.
    incoming: BytesMut,
    /// What is left of [`FIRST_BYTES`].
    first_left: usize,
    /// Decrypted application data not yet read.
    plaintext: Vec<u8>,
    plaintext_read: usize,
    /// Sealed records not yet written.
    outgoing: Vec<u8>,
    outgoing_written: usize,
    /// Post-handshake handshake messages split across records.
    post_handshake: record::HandshakeBuffer,
    /// A KeyUpdate asked for ours.
    key_update_due: bool,
    read_closed: bool,
    write_closed: bool,
    failed: Option<String>,
    /// Application records sealed so far.
    records_sealed: usize,
    /// Reads continue below TLS (see [`TlsStream::read_raw`]).
    raw_read: bool,
    /// Writes continue below TLS (see [`TlsStream::write_raw`]).
    raw_write: bool,
    /// Send close_notify before closing the write side (see
    /// [`TlsStream::set_close_notify`]).
    close_notify: bool,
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
            record_limit: parts.record_limit,
            incoming: BytesMut::from(&incoming[..]),
            first_left: FIRST_BYTES,
            plaintext: Vec::new(),
            plaintext_read: 0,
            outgoing: Vec::new(),
            outgoing_written: 0,
            post_handshake: record::HandshakeBuffer::default(),
            key_update_due: false,
            read_closed: false,
            write_closed: false,
            failed: None,
            records_sealed: 0,
            raw_read: false,
            raw_write: false,
            close_notify: false,
        }
    }

    /// From now on reads return the transport's bytes as they are: first what is already
    /// decrypted, then every byte after the last opened record. XTLS Vision does this once the
    /// peer announced that the rest is TLS of its own.
    pub fn read_raw(&mut self) {
        self.raw_read = true;
    }

    /// Gives back the read buffers that are empty. Reads keep them, for a stream that flows needs
    /// them again at once; so this is for one that has been silent for a while.
    pub fn release(&mut self) {
        if self.incoming.is_empty() {
            self.incoming = BytesMut::new();
        }
        if self.plaintext.is_empty() {
            self.plaintext = Vec::new();
        }
    }

    /// From now on writes go to the transport as they are, after the records already sealed.
    /// Irreversible; no close_notify is sent afterwards.
    pub fn write_raw(&mut self) {
        self.raw_write = true;
    }

    /// Whether closing the write side sends close_notify first. Browsers do not, so it is off
    /// by default; proxies turn it on to pass a half-close to servers that treat a bare FIN as
    /// truncation.
    pub fn set_close_notify(&mut self, enabled: bool) {
        self.close_notify = enabled;
    }

    fn seal_close_notify(&mut self) {
        if self.close_notify && !self.raw_write && !self.write_closed {
            let inner = vec![1, Alert::CloseNotify as u8, record::ALERT];
            let sealed = self.write_keys.seal_record(inner);
            self.outgoing.extend_from_slice(&sealed);
        }
    }

    /// The ALPN protocol agreed on (`None`: none).
    #[must_use]
    pub fn alpn(&self) -> Option<&str> {
        self.alpn.as_deref()
    }

    /// Whether the server speaks TLS 1.3 (`false`: TLS 1.2).
    #[must_use]
    pub fn is_tls13(&self) -> bool {
        self.read_keys.is_tls13()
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

    /// Seals `content` as one record at the end of `outgoing`.
    fn seal_application(&mut self, content: &[u8]) -> Result<(), Error> {
        let exact = self.records_sealed < self.shaping.exact_first_records;
        self.records_sealed += 1;
        let padded = match self.shaping.padding {
            Padding::Browser if !exact => browser_padded_len(content.len())?,
            _ => content.len(),
        };
        // Zero padding after the content type (RFC 8446 §5.4), within the plaintext limit.
        let padding = padded
            .saturating_sub(content.len())
            .min(self.record_limit.saturating_sub(content.len()));
        self.write_keys.seal_into(
            content,
            record::APPLICATION_DATA,
            padding,
            &mut self.outgoing,
        );
        Ok(())
    }

    /// Handles a post-handshake handshake message.
    fn post_handshake_message(&mut self, message: &[u8]) -> Result<(), Error> {
        if !self.read_keys.is_tls13() {
            // TLS 1.2 has only the invitation to renegotiate, which a client may ignore.
            return if message == [HELLO_REQUEST, 0, 0, 0] {
                Ok(())
            } else {
                Err(Error::protocol(
                    Alert::UnexpectedMessage,
                    "unexpected post-handshake message",
                ))
            };
        }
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
                // Keys change only between records (RFC 8446 §5.1).
                if !self.post_handshake.is_empty() {
                    return Err(Error::protocol(
                        Alert::UnexpectedMessage,
                        "handshake data across a key change",
                    ));
                }
                self.read_keys = self.read_keys.updated();
                match request {
                    0 => Ok(()),
                    // Several requests need one answer.
                    1 => {
                        self.key_update_due = true;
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

    /// Answers a KeyUpdate that asked for it with our own (not requesting one), then switches.
    /// Goes out when everything before it is written.
    fn answer_key_update(&mut self) {
        // Below TLS a record of ours would land in the middle of raw bytes.
        if !self.outgoing.is_empty() || self.raw_write || self.write_closed {
            return;
        }
        if std::mem::take(&mut self.key_update_due) {
            let inner = vec![KEY_UPDATE, 0, 0, 1, 0, record::HANDSHAKE];
            let sealed = self.write_keys.seal_record(inner);
            self.outgoing.extend_from_slice(&sealed);
            self.write_keys = self.write_keys.updated();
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
            self.incoming.advance(5 + header.length);
            if !self.read_keys.expects(header.content_type)? {
                continue;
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
                    self.read_closed = record::alert_ends(&content, self.read_keys.is_tls13())?;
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
            if this.raw_read {
                if !this.incoming.is_empty() {
                    let count = this.incoming.len().min(buf.remaining());
                    buf.put_slice(&this.incoming[..count]);
                    this.incoming.advance(count);
                    return Poll::Ready(Ok(()));
                }
                // It is never needed again.
                this.incoming = BytesMut::new();
                return Pin::new(&mut this.io).poll_read(cx, buf);
            }
            if this.read_closed {
                return Poll::Ready(Ok(()));
            }
            if let Err(error) = this.process_records() {
                return Poll::Ready(Err(this.fail(error)));
            }
            // An answer may be waiting to go out, a KeyUpdate's behind it.
            if !this.outgoing.is_empty() {
                let _ = this.poll_drain(cx);
            }
            this.answer_key_update();
            if !this.outgoing.is_empty() {
                let _ = this.poll_drain(cx);
            }
            if this.plaintext_read < this.plaintext.len() || this.read_closed {
                continue;
            }
            let reading = if this.first_left > 0 {
                let missing = FIRST_READ_SIZE.saturating_sub(this.incoming.len());
                this.incoming.reserve(missing);
                pin!(this.io.read_buf(&mut this.incoming)).poll(cx)
            } else {
                let mut chunk = [0; READ_SIZE];
                let mut read_buf = ReadBuf::new(&mut chunk);
                let reading = Pin::new(&mut this.io).poll_read(cx, &mut read_buf);
                this.incoming.extend_from_slice(read_buf.filled());
                reading.map_ok(|()| read_buf.filled().len())
            };
            let count = ready!(reading)?;
            this.first_left = this.first_left.saturating_sub(count);
            if count == 0 {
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
        if this.raw_write {
            return Pin::new(&mut this.io).poll_write(cx, data);
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.answer_key_update();
        // One record per write, as BoringSSL's SSL_write (callers that buffer, like HTTP/2,
        // write whole frame batches at once).
        let count = this
            .shaping
            .max_record
            .min(this.record_limit)
            .min(data.len());
        if let Err(error) = this.seal_application(&data[..count]) {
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
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.seal_close_notify();
        this.write_closed = true;
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CipherSuite;

    /// Gives what is in it; writes wait.
    struct OneWay(Vec<u8>);

    impl AsyncRead for OneWay {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.0.is_empty() {
                return Poll::Pending;
            }
            let count = self.0.len().min(buf.remaining());
            buf.put_slice(&self.0[..count]);
            self.0.drain(..count);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for OneWay {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    const SUITE: CipherSuite = CipherSuite::Aes128GcmSha256;
    const ASKING: [u8; 5] = [KEY_UPDATE, 0, 0, 1, 1];

    fn stream(records: Vec<u8>) -> TlsStream<OneWay> {
        let parts = Parts {
            write: DirectionKeys::new(SUITE, &[1; 32]),
            read: DirectionKeys::new(SUITE, &[2; 32]),
            alpn: None,
            resumed: false,
            session: None,
            shaping: Shaping::default(),
            record_limit: record::MAX_PLAINTEXT,
        };
        TlsStream::new(OneWay(records), Vec::new(), parts)
    }

    fn read(stream: &mut TlsStream<OneWay>) -> Poll<io::Result<()>> {
        let mut space = [0; 16];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        Pin::new(stream).poll_read(&mut cx, &mut ReadBuf::new(&mut space))
    }

    /// Neither when it is told to release them nor below TLS, whether something was left there or not.
    #[test]
    fn empty_buffers_are_released() {
        for rest in [&b""[..], b"below TLS"] {
            let mut inner = b"in TLS".to_vec();
            inner.push(record::APPLICATION_DATA);
            let record = DirectionKeys::new(SUITE, &[2; 32]).seal_record(inner);
            let mut stream = stream([&record[..], rest].concat());
            let mut got = Vec::new();
            let mut take = |stream: &mut TlsStream<OneWay>| {
                let mut space = [0; 16];
                let mut buffer = ReadBuf::new(&mut space);
                let mut cx = Context::from_waker(std::task::Waker::noop());
                let result = Pin::new(stream).poll_read(&mut cx, &mut buffer);
                got.extend_from_slice(buffer.filled());
                result.is_ready()
            };
            assert!(take(&mut stream));
            if rest.is_empty() {
                assert!(!take(&mut stream));
                assert!(stream.incoming.capacity() > 0);
                stream.release();
                assert_eq!(stream.incoming.capacity(), 0);
                assert_eq!(stream.plaintext.capacity(), 0);
            }
            stream.read_raw();
            while take(&mut stream) {}
            assert_eq!(stream.incoming.capacity(), 0);
            assert_eq!(got, [b"in TLS", rest].concat());
        }
    }

    #[test]
    fn key_updates_get_one_answer() {
        let mut keys = DirectionKeys::new(SUITE, &[2; 32]);
        let mut records = Vec::new();
        for _ in 0..2000 {
            let mut inner = ASKING.to_vec();
            inner.push(record::HANDSHAKE);
            records.extend(keys.seal_record(inner));
            keys = keys.updated();
        }
        let mut stream = stream(records);
        assert!(read(&mut stream).is_pending());
        assert!(stream.outgoing.len() < 100, "{}", stream.outgoing.len());
    }

    #[test]
    fn nothing_follows_a_key_update_in_its_record() {
        let mut inner = ASKING.repeat(2);
        inner.push(record::HANDSHAKE);
        let record = DirectionKeys::new(SUITE, &[2; 32]).seal_record(inner);
        assert!(matches!(read(&mut stream(record)), Poll::Ready(Err(_))));
    }

    /// Takes so many bytes at once and waits after every time.
    struct Narrow {
        most: usize,
        is_ready: bool,
        taken: Vec<u8>,
    }

    impl AsyncRead for Narrow {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Narrow {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.is_ready = !self.is_ready;
            if !self.is_ready {
                return Poll::Pending;
            }
            let count = data.len().min(self.most);
            self.taken.extend_from_slice(&data[..count]);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Every write begins a record, and only the limits cut it. The bytes outside are those of records
    /// sealed one by one, whatever the transport takes at once, up to the switch below TLS and after it.
    #[test]
    fn records_begin_and_end_where_the_writes_do() {
        const WRITES: [usize; 12] = [
            1, 53, 87, 470, 1_330, 4_096, 8_171, 16_383, 16_384, 16_385, 40_000, 5,
        ];
        let versions = [
            || DirectionKeys::new(SUITE, &[1; 32]),
            || DirectionKeys::tls12(SUITE, &[4; 16], &[5; 4]),
            || {
                let suite = CipherSuite::Chacha20Poly1305Sha256;
                DirectionKeys::tls12(suite, &[4; 32], &[5; 12])
            },
        ];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for (version, keys) in versions.into_iter().enumerate() {
            for (record_limit, max_record) in [(16_384, 16_384), (16_384, 1_300), (4_000, 16_384)] {
                for most in [1, 1_000, usize::MAX] {
                    for padding in [Padding::None, Padding::Browser] {
                        let what = format!(
                            "{version}, {record_limit}, {max_record}, {most} at once, {padding:?}"
                        );
                        let exact_first_records = 2;
                        let parts = Parts {
                            write: keys(),
                            read: keys(),
                            alpn: None,
                            resumed: false,
                            session: None,
                            shaping: Shaping {
                                max_record,
                                padding,
                                exact_first_records,
                            },
                            record_limit,
                        };
                        let io = Narrow {
                            most,
                            is_ready: false,
                            taken: Vec::new(),
                        };
                        let mut stream = TlsStream::new(io, Vec::new(), parts);
                        let mut contents = Vec::new();
                        for (number, size) in WRITES.into_iter().enumerate() {
                            let data: Vec<u8> = (number as u8..=250).cycle().take(size).collect();
                            let mut rest = &data[..];
                            while !rest.is_empty() {
                                let written = Pin::new(&mut stream).poll_write(&mut cx, rest);
                                if let Poll::Ready(count) = written {
                                    let count = count.unwrap();
                                    let most = record_limit.min(max_record).min(rest.len());
                                    assert_eq!(count, most, "{what}");
                                    contents.push(rest[..count].to_vec());
                                    rest = &rest[count..];
                                }
                            }
                        }
                        stream.write_raw();
                        while Pin::new(&mut stream)
                            .poll_write(&mut cx, b"below")
                            .is_pending()
                        {}

                        let mut alone = keys();
                        let mut taken = &stream.io.taken[..];
                        for (number, content) in contents.iter().enumerate() {
                            let length = usize::from(u16::from_be_bytes([taken[3], taken[4]]));
                            // The padding is drawn at random; everything else follows from it.
                            let zeros = if alone.is_tls13() {
                                length - content.len() - 1 - crate::crypto::TAG_LEN
                            } else {
                                0
                            };
                            let may_pad = padding == Padding::Browser
                                && number >= exact_first_records
                                && content.len() < 1_300;
                            assert!(zeros == 0 || may_pad, "{what}, {number}: {zeros}");
                            assert!(content.len() + zeros <= record_limit, "{what}, {number}");
                            let expected =
                                alone.seal_apart(content, record::APPLICATION_DATA, zeros);
                            assert!(taken.starts_with(&expected), "{what}, {number}");
                            taken = &taken[expected.len()..];
                        }
                        assert_eq!(taken, &b"below"[..most.min(5)], "{what}");
                    }
                }
            }
        }
    }
}
