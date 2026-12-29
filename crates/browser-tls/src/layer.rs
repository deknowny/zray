//! TLS as a sans-IO [`Layer`]: the application's bytes above, records below.
//!
//! Records follow the writes: one chunk of the application is one record (at most 16 KiB), as in
//! a browser. Chunks pushed before the handshake is over wait, and leave together after the
//! client's flight.
//!
//! A chunk behind [`zray_machine::Pipe::go_direct`] goes around the records, in either
//! direction (XTLS Vision).

use std::time::{Duration, Instant};

use bytes::BytesMut;
use zray_machine::{DialError, Duplex, Env, Layer, Reason, Stage};

use crate::Error;
use crate::codec::Reader;
use crate::config::ClientConfig;
use crate::crypto::{DirectionKeys, ticket_psk};
use crate::error::Alert;
use crate::handshake::{Handshake, Moment, Parts, SessionInfo};
use crate::record::{self, HandshakeBuffer, Header};
use crate::rng::FromEnv;
use crate::session::Ticket;
use crate::shaping::{Padding, Shaping, browser_padded_len_with};

const HELLO_REQUEST: u8 = 0;
const NEW_SESSION_TICKET: u8 = 4;
const KEY_UPDATE: u8 = 24;
/// Longest ticket lifetime honoured (RFC 8446 §4.6.1: 7 days).
const MAX_TICKET_LIFETIME: u32 = 7 * 24 * 3600;
/// Longest ticket kept. It goes back in the next hello, which has to fit a record (16 384 bytes).
const MAX_TICKET: usize = 8 * 1024;

/// A TLS client connection: 1.3, or 1.2 with a server that has nothing newer.
#[derive(Debug)]
pub struct Tls {
    server_name: String,
    config: ClientConfig,
    close_notify: bool,
    state: State,
}

#[derive(Debug)]
enum State {
    New,
    Handshake(Box<Handshake>),
    Open(Box<Open>),
    Over,
}

impl Tls {
    /// A connection to `server_name` (a DNS name, or an IP address: then no SNI is sent). The
    /// ClientHello leaves with the first `advance`.
    #[must_use]
    pub fn new(server_name: &str, config: ClientConfig) -> Self {
        Self {
            server_name: server_name.to_owned(),
            config,
            close_notify: false,
            state: State::New,
        }
    }

    /// Whether the end of the application's bytes sends close_notify before the FIN. Browsers
    /// do not, so it is off by default; it passes a half-close to servers that treat a bare FIN
    /// as truncation.
    pub fn set_close_notify(&mut self, enabled: bool) {
        self.close_notify = enabled;
    }

    /// The ALPN protocol agreed on (`None`: none, or the handshake is not over).
    #[must_use]
    pub fn alpn(&self) -> Option<&str> {
        match &self.state {
            State::Open(open) => open.alpn.as_deref(),
            _ => None,
        }
    }

    /// Whether the server speaks TLS 1.3 (`false`: TLS 1.2, or the handshake is not over).
    #[must_use]
    pub fn is_tls13(&self) -> bool {
        matches!(&self.state, State::Open(open) if open.read_keys.is_tls13())
    }

    /// Whether the session was resumed from a ticket.
    #[must_use]
    pub fn is_resumed(&self) -> bool {
        matches!(&self.state, State::Open(open) if open.resumed)
    }

    fn step(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), Error> {
        let at = Moment {
            now: env.now,
            unix_time: env.unix_time,
        };
        if matches!(self.state, State::New) {
            let mut handshake = Handshake::start(
                &self.server_name,
                &self.config,
                at,
                &mut FromEnv(env.random),
            )?;
            wire.up.push_slice(&handshake.take_output());
            self.state = State::Handshake(Box::new(handshake));
        }
        if let State::Handshake(handshake) = &mut self.state {
            while !handshake.is_done() {
                let Some(chunk) = wire.down.pop() else {
                    if wire.down.is_finished() {
                        return Err(closed("the server closed during the TLS handshake"));
                    }
                    return Ok(());
                };
                let result = handshake.receive(&chunk, at, &mut FromEnv(env.random));
                wire.up.push_slice(&handshake.take_output());
                result?;
            }
            if let Some((incoming, parts)) = handshake.finish() {
                self.state = State::Open(Box::new(Open::new(incoming, parts)));
            }
        }
        if let State::Open(open) = &mut self.state {
            open.read(env, app, wire)?;
            open.write(env, app, wire, self.close_notify)?;
        }
        Ok(())
    }
}

impl Layer for Tls {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        self.step(env, app, wire).map_err(|error| {
            if let (State::Open(open), Some(alert)) = (&mut self.state, error.alert()) {
                open.push_alert(alert, wire);
            }
            self.state = State::Over;
            dial_error(&error)
        })
    }

    fn is_open(&self) -> bool {
        matches!(self.state, State::Open(_))
    }
}

fn unexpected_message() -> Error {
    Error::protocol(
        Alert::UnexpectedMessage,
        "unexpected post-handshake message",
    )
}

fn closed(what: &'static str) -> Error {
    Error::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, what))
}

fn dial_error(error: &Error) -> DialError {
    let reason = match error {
        Error::Io(error) => return DialError::from_io(Stage::Security, error),
        Error::Certificate(_) => Reason::Certificate,
        Error::Random => Reason::Local,
        _ => Reason::Tls,
    };
    DialError::new(Stage::Security, reason, error.to_string())
}

/// The connection after the handshake.
struct Open {
    write_keys: DirectionKeys,
    read_keys: DirectionKeys,
    alpn: Option<String>,
    resumed: bool,
    session: Option<SessionInfo>,
    shaping: Shaping,
    record_limit: usize,
    /// What came with the server's last handshake record.
    early: BytesMut,
    post_handshake: HandshakeBuffer,
    records_sealed: usize,
    /// The server sent close_notify: nothing after it counts.
    read_closed: bool,
    raw_write: bool,
    /// A KeyUpdate asked for ours.
    key_update_due: bool,
}

impl std::fmt::Debug for Open {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Open")
            .field("alpn", &self.alpn)
            .field("resumed", &self.resumed)
            .finish_non_exhaustive()
    }
}

impl Open {
    fn new(incoming: Vec<u8>, parts: Parts) -> Self {
        Self {
            write_keys: parts.write,
            read_keys: parts.read,
            alpn: parts.alpn,
            resumed: parts.resumed,
            session: parts.session,
            shaping: parts.shaping,
            record_limit: parts.record_limit,
            early: BytesMut::from(&incoming[..]),
            post_handshake: HandshakeBuffer::default(),
            records_sealed: 0,
            read_closed: false,
            raw_write: false,
            key_update_due: false,
        }
    }

    fn read(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), Error> {
        while !self.read_closed && app.down.room() > 0 {
            if app.down.is_direct() {
                if self.early.is_empty() {
                    wire.down.forward(&mut app.down);
                    return Ok(());
                }
                app.down.push(std::mem::take(&mut self.early));
                continue;
            }
            let Some((header, body)) = self.next_record(wire)? else {
                break;
            };
            self.record(&header, body, env.now, app)?;
        }
        if self.read_closed {
            // Whatever follows close_notify is not ours to read, but must not block the wire.
            self.early.clear();
            while wire.down.pop().is_some() {}
        } else if wire.down.is_finished() && app.down.room() > 0 {
            if !self.early.is_empty() {
                return Err(closed("TLS stream ended inside a record"));
            }
            // An end without close_notify: browsers treat it as the end too.
            app.down.finish();
        }
        Ok(())
    }

    fn next_record(&mut self, wire: &mut Duplex) -> Result<Option<(Header, Vec<u8>)>, Error> {
        loop {
            let wanted = match self.early.first_chunk::<5>() {
                Some(raw) => {
                    let header = Header::parse(*raw)?;
                    if self.early.len() >= 5 + header.length {
                        let record = self.early.split_to(5 + header.length);
                        return Ok(Some((header, record[5..].to_vec())));
                    }
                    5 + header.length
                }
                None => 5,
            };
            // Exactly to the end of this record: what follows may not be a record at all.
            match wire.down.pop_up_to(wanted - self.early.len()) {
                Some(chunk) if self.early.is_empty() => self.early = chunk,
                Some(chunk) => self.early.extend_from_slice(&chunk),
                None => return Ok(None),
            }
        }
    }

    fn record(
        &mut self,
        header: &Header,
        body: Vec<u8>,
        now: Instant,
        app: &mut Duplex,
    ) -> Result<(), Error> {
        if !self.read_keys.expects(header.content_type)? {
            return Ok(());
        }
        let inner = self.read_keys.open_record(&header.raw, body)?;
        let (content, content_type) = record::split_inner(inner)?;
        match content_type {
            record::APPLICATION_DATA => app.down.push(BytesMut::from(&content[..])),
            record::HANDSHAKE => {
                self.post_handshake.push(&content);
                while let Some(message) = self.post_handshake.next_message()? {
                    self.post_handshake_message(&message, now)?;
                }
            }
            record::ALERT => {
                if record::alert_ends(&content, self.read_keys.is_tls13())? {
                    self.read_closed = true;
                    app.down.finish();
                }
            }
            _ => {
                return Err(Error::protocol(
                    Alert::UnexpectedMessage,
                    "unknown content type",
                ));
            }
        }
        Ok(())
    }

    fn post_handshake_message(&mut self, message: &[u8], now: Instant) -> Result<(), Error> {
        let mut reader = Reader::new(&message[4..]);
        match message[0] {
            // An invitation to renegotiate, which a client may ignore.
            HELLO_REQUEST if !self.read_keys.is_tls13() => reader.finish()?,
            _ if !self.read_keys.is_tls13() => return Err(unexpected_message()),
            NEW_SESSION_TICKET => {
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
                    && ticket.len() <= MAX_TICKET
                {
                    session.store.put(
                        &session.key,
                        Ticket {
                            ticket: ticket.to_vec(),
                            psk: ticket_psk(
                                session.suite.hash(),
                                &session.resumption_master,
                                nonce,
                            ),
                            suite: session.suite,
                            age_add,
                            received: now,
                            lifetime: Duration::from_secs(u64::from(
                                lifetime.min(MAX_TICKET_LIFETIME),
                            )),
                            alpn: session.alpn.clone(),
                        },
                    );
                }
            }
            KEY_UPDATE => {
                let request = reader.u8()?;
                reader.finish()?;
                // Keys change only between records (RFC 8446 §5.1).
                if !self.post_handshake.is_empty() {
                    return Err(unexpected_message());
                }
                self.read_keys = self.read_keys.updated();
                match request {
                    0 => {}
                    // Several requests need one answer.
                    1 => self.key_update_due = true,
                    _ => return Err(Error::protocol(Alert::IllegalParameter, "bad KeyUpdate")),
                }
            }
            _ => return Err(unexpected_message()),
        }
        Ok(())
    }

    fn write(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
        close_notify: bool,
    ) -> Result<(), Error> {
        // Below TLS a record of ours would land in the middle of raw bytes.
        if !self.raw_write
            && !wire.up.is_ended()
            && wire.up.room() > 0
            && std::mem::take(&mut self.key_update_due)
        {
            // Our own update, not requesting one, then the new keys.
            let inner = vec![KEY_UPDATE, 0, 0, 1, 0, record::HANDSHAKE];
            wire.up.push_slice(&self.write_keys.seal_record(inner));
            self.write_keys = self.write_keys.updated();
        }
        let limit = self.shaping.max_record.clamp(1, self.record_limit);
        while wire.up.room() > 0 {
            if app.up.is_direct() {
                self.raw_write = true;
                let Some(chunk) = app.up.pop() else {
                    break;
                };
                wire.up.push(chunk);
                continue;
            }
            let Some(chunk) = app.up.pop_up_to(limit) else {
                break;
            };
            let record = self.seal(env, &chunk)?;
            wire.up.push_slice(&record);
        }
        if app.up.is_finished() && !wire.up.is_ended() {
            if close_notify && !self.raw_write {
                self.push_close_notify(wire);
            }
            wire.up.finish();
        }
        Ok(())
    }

    fn seal(&mut self, env: &mut Env<'_>, content: &[u8]) -> Result<Vec<u8>, Error> {
        let exact = self.records_sealed < self.shaping.exact_first_records;
        self.records_sealed += 1;
        let padded = match self.shaping.padding {
            Padding::Browser if !exact => {
                browser_padded_len_with(content.len(), &mut FromEnv(env.random))?
            }
            _ => content.len(),
        };
        // Content, its type, zero padding (RFC 8446 §5.4), within the plaintext limit.
        let mut inner = Vec::with_capacity(padded + 1 + crate::crypto::TAG_LEN);
        inner.extend_from_slice(content);
        inner.push(record::APPLICATION_DATA);
        inner.resize(padded.min(self.record_limit).max(content.len()) + 1, 0);
        Ok(self.write_keys.seal_record(inner))
    }

    fn push_close_notify(&mut self, wire: &mut Duplex) {
        let inner = vec![1, Alert::CloseNotify as u8, record::ALERT];
        wire.up.push_slice(&self.write_keys.seal_record(inner));
    }

    fn push_alert(&mut self, alert: Alert, wire: &mut Duplex) {
        if !self.raw_write && !wire.up.is_ended() {
            let inner = vec![2, alert as u8, record::ALERT];
            wire.up.push_slice(&self.write_keys.seal_record(inner));
        }
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::SeededRandom;

    use super::*;
    use crate::crypto::CipherSuite;
    use crate::session::SessionStore;

    const SUITE: CipherSuite = CipherSuite::Aes128GcmSha256;
    const ASKING: [u8; 5] = [KEY_UPDATE, 0, 0, 1, 1];

    fn open() -> Open {
        let parts = Parts {
            write: DirectionKeys::new(SUITE, &[1; 32]),
            read: DirectionKeys::new(SUITE, &[2; 32]),
            alpn: None,
            resumed: false,
            session: None,
            shaping: Shaping::default(),
            record_limit: record::MAX_PLAINTEXT,
        };
        Open::new(Vec::new(), parts)
    }

    fn sealed(keys: &mut DirectionKeys, content: &[u8]) -> Vec<u8> {
        keys.seal_record([content, &[record::HANDSHAKE]].concat())
    }

    #[test]
    fn key_updates_get_one_answer_when_there_is_room() {
        let env = &mut Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        let (mut app, mut wire) = (Duplex::default(), Duplex::new(100));
        let mut keys = DirectionKeys::new(SUITE, &[2; 32]);
        let mut open = open();
        for _ in 0..200 {
            wire.down.push_slice(&sealed(&mut keys, &ASKING));
            keys = keys.updated();
            open.read(env, &mut app, &mut wire).unwrap();
            open.write(env, &mut app, &mut wire, false).unwrap();
        }
        assert!(wire.up.len() < 200, "{}", wire.up.len());
        wire.up.skip(usize::MAX);
        open.write(env, &mut app, &mut wire, false).unwrap();
        assert!(!wire.up.is_empty());
        wire.up.skip(usize::MAX);
        open.write(env, &mut app, &mut wire, false).unwrap();
        assert!(wire.up.is_empty());
    }

    /// The next hello leaves without it, and the connection goes on.
    #[test]
    fn a_ticket_too_long_for_a_hello_is_not_kept() {
        for (length, is_kept) in [(MAX_TICKET, true), (MAX_TICKET + 1, false), (65_535, false)] {
            let store = std::sync::Arc::new(crate::session::MemoryStore::default());
            let mut open = open();
            open.session = Some(SessionInfo {
                store: store.clone(),
                key: "a".to_owned(),
                suite: SUITE,
                resumption_master: vec![3; 32].into(),
                alpn: None,
            });
            let mut body = [&7_200_u32.to_be_bytes()[..], &[0; 4], &[1, 9]].concat();
            body.extend((length as u16).to_be_bytes());
            body.extend(vec![5; length]);
            body.extend([0, 0]);
            let size = (body.len() as u32).to_be_bytes();
            let message = [&[NEW_SESSION_TICKET], &size[1..], &body].concat();
            open.post_handshake_message(&message, Instant::now())
                .unwrap();
            assert_eq!(store.take("a").is_some(), is_kept, "{length}");
        }
    }

    #[test]
    fn nothing_follows_a_key_update_in_its_record() {
        let env = &mut Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let mut keys = DirectionKeys::new(SUITE, &[2; 32]);
        wire.down.push_slice(&sealed(&mut keys, &ASKING.repeat(2)));
        assert!(open().read(env, &mut app, &mut wire).is_err());
    }
}
