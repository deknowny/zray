//! Many requests on one QUIC connection (RFC 9114).
//!
//! The owner of the QUIC connection calls [`Connection::advance`] once the handshake is over and
//! after any change; the other methods in between. Requests wait here while the server allows no
//! more streams.

use std::collections::{BTreeMap, VecDeque};

use bytes::{Bytes, BytesMut};
use zray_machine::quic::{QuicStreams, Read, Stopped};
use zray_machine::{DialError, Pipe, Reason, Stage};

use crate::frames::Frames;
pub use crate::message::Field;
use crate::message::{self, FRAME_DATA, FRAME_SETTINGS, Part, Response, ResponseReader};
use crate::qpack::NeverIndex;
use zray_machine::varint;

const FRAME_GOAWAY: u64 = 0x07;
const STREAM_PUSH: u64 = 0x01;
const SETTING_MAX_FIELD_SECTION: u64 = 0x06;

/// Error codes (RFC 9114, 8.1).
const H3_NO_ERROR: u32 = 0x100;
const H3_STREAM_CREATION_ERROR: u32 = 0x103;
const H3_CLOSED_CRITICAL_STREAM: u32 = 0x104;
const H3_FRAME_UNEXPECTED: u32 = 0x105;
const H3_EXCESSIVE_LOAD: u32 = 0x107;
const H3_ID_ERROR: u32 = 0x108;
const H3_SETTINGS_ERROR: u32 = 0x109;
const H3_MISSING_SETTINGS: u32 = 0x10a;
const H3_REQUEST_CANCELLED: u32 = 0x10c;
const H3_MESSAGE_ERROR: u32 = 0x10e;

/// Largest DATA frame we send: tunnels on one connection take turns by the frame.
const MAX_DATA: usize = 16 * 1024;
/// What one read asks QUIC for.
const READ_SIZE: usize = 64 * 1024;
/// Longest frame we take on the control stream: settings are tens of bytes.
const MAX_CONTROL_FRAME: u64 = 16 * 1024;
/// Streams the server may open: it needs three.
const MAX_INCOMING: usize = 16;
/// What a field costs in a section beside its name and value (RFC 9114, 4.2.2).
const FIELD_OVERHEAD: u64 = 32;

/// A request of one connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct RequestId(pub u64);

/// What the server has said to a request.
#[derive(Debug, Default)]
pub struct Exchange {
    /// The final response's status and headers.
    pub answer: Option<Response>,
    /// Its body; the end is there only if the response was whole.
    pub body: Pipe,
    /// Nothing more will come, and the response is not whole.
    pub broken: Option<DialError>,
}

#[derive(Debug)]
struct Active<S> {
    /// `None`: the server had no stream for it yet.
    stream: Option<S>,
    /// The ID of its stream.
    number: Option<u64>,
    unsent: VecDeque<Bytes>,
    /// The request ends after `unsent`.
    is_last: bool,
    /// It is with QUIC, or the server stopped taking it.
    is_sent: bool,
    reader: ResponseReader,
    /// Nothing more is to be read.
    is_read: bool,
    exchange: Exchange,
}

/// A stream the server opened.
#[derive(Debug)]
struct Incoming<S> {
    stream: S,
    frames: Frames,
    kind: Kind,
}

#[derive(Debug)]
enum Kind {
    Unknown,
    /// The type of the present frame, and what has come of it.
    Control(Option<u64>, Vec<u8>),
    /// QPACK's streams, which have nothing to say without a dynamic table, and unknown ones.
    Ignored,
}

/// Why the whole connection is over: for the peer, and for us.
#[derive(Clone, Debug)]
struct Broken {
    code: u32,
    error: DialError,
}

impl Broken {
    fn new(code: u32, detail: impl Into<String>) -> Self {
        Self {
            code,
            error: DialError::new(Stage::Transport, Reason::Protocol, detail.into()),
        }
    }
}

/// The machine.
#[derive(Debug)]
pub struct Connection<S> {
    is_started: bool,
    incoming: Vec<Incoming<S>>,
    has_control: bool,
    has_settings: bool,
    /// Largest header section the server takes.
    max_section: u64,
    active: BTreeMap<RequestId, Active<S>>,
    next: u64,
    /// Requests that got a stream: the n-th one, counted from zero, has ID 4n (RFC 9000, 2.1).
    opened: u64,
    /// The server takes no request on a stream with this ID or a higher one.
    goaway: Option<u64>,
    broken: Option<Broken>,
}

impl<S: Copy + Ord> Default for Connection<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Copy + Ord> Connection<S> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            is_started: false,
            incoming: Vec::new(),
            has_control: false,
            has_settings: false,
            max_section: u64::MAX,
            active: BTreeMap::new(),
            next: 0,
            opened: 0,
            goaway: None,
            broken: None,
        }
    }

    /// Does whatever is possible now. An error is the whole connection's: every request is broken
    /// with it, later calls repeat it; close the QUIC connection with [`Connection::close_code`].
    pub fn advance<Q: QuicStreams<Stream = S>>(&mut self, quic: &mut Q) -> Result<(), DialError> {
        if self.broken.is_none()
            && let Err(broken) = self.start(quic).and_then(|()| self.listen(quic))
        {
            self.fail(broken.error.clone());
            self.broken = Some(broken);
        }
        if let Some(broken) = &self.broken {
            return Err(broken.error.clone());
        }
        self.open_streams(quic);
        for active in self.active.values_mut() {
            active.flush(quic);
            active.receive(quic);
        }
        Ok(())
    }

    /// The QUIC connection is gone: no request will get more than it has.
    pub fn fail(&mut self, error: DialError) {
        for active in self.active.values_mut() {
            active.fail(&error);
        }
        self.broken.get_or_insert(Broken {
            code: H3_NO_ERROR,
            error,
        });
    }

    /// The code to close the QUIC connection with.
    #[must_use]
    pub fn close_code(&self) -> u32 {
        self.broken
            .as_ref()
            .map_or(H3_NO_ERROR, |broken| broken.code)
    }

    /// Starts a request; with `is_last` it has no body.
    pub fn request<Q: QuicStreams<Stream = S>>(
        &mut self,
        fields: &[Field],
        is_last: bool,
        quic: &mut Q,
    ) -> RequestId {
        let id = RequestId(self.next);
        self.next += 1;
        let lines: Vec<_> = fields
            .iter()
            .map(|(name, value)| (&**name, value.as_bytes(), NeverIndex(false)))
            .collect();
        let size: u64 = fields
            .iter()
            .map(|(name, value)| (name.len() + value.len()) as u64 + FIELD_OVERHEAD)
            .sum();
        let mut active = Active {
            stream: None,
            number: None,
            unsent: VecDeque::from([Bytes::from(message::request(&lines))]),
            is_last,
            is_sent: false,
            reader: ResponseReader::default(),
            is_read: false,
            exchange: Exchange::default(),
        };
        if let Some(broken) = &self.broken {
            active.fail(&broken.error);
        } else if self.goaway.is_some() {
            active.fail(&leaving());
        } else if size > self.max_section {
            active.fail(&DialError::new(
                Stage::Transport,
                Reason::Protocol,
                format!(
                    "a request with {size} bytes of headers, the server takes {}",
                    self.max_section
                ),
            ));
        }
        self.active.insert(id, active);
        self.open_streams(quic);
        if let Some(active) = self.active.get_mut(&id) {
            active.flush(quic);
        }
        id
    }

    /// Sends up to one frame of the request's body, and its end. What the server no longer takes
    /// is thrown away, as after the other side of a TCP connection closed. `true`: something moved.
    pub fn send_from<Q: QuicStreams<Stream = S>>(
        &mut self,
        id: RequestId,
        from: &mut Pipe,
        quic: &mut Q,
    ) -> bool {
        let Some(active) = self
            .active
            .get_mut(&id)
            .filter(|active| !active.is_sent && !active.is_last)
        else {
            return from.skip(from.len()) > 0;
        };
        let mut moved = active.flush(quic);
        if !active.has_room() {
            return moved;
        }
        if let Some(chunk) = from.pop_up_to(MAX_DATA) {
            let mut head = Vec::with_capacity(5);
            varint::put(&mut head, FRAME_DATA);
            varint::put(&mut head, chunk.len() as u64);
            active.unsent.extend([Bytes::from(head), chunk.freeze()]);
            moved = true;
        }
        if from.is_finished() {
            active.is_last = true;
            moved = true;
        }
        active.flush(quic);
        moved
    }

    /// [`Connection::send_from`] would take something now.
    #[must_use]
    pub fn has_room(&self, id: RequestId) -> bool {
        self.active.get(&id).is_some_and(Active::has_room)
    }

    /// The whole request went out, or the server stopped taking it.
    #[must_use]
    pub fn is_sent(&self, id: RequestId) -> bool {
        self.active.get(&id).is_none_or(|active| active.is_sent)
    }

    /// What came. Taking from the body makes room: call [`Connection::advance`] afterwards.
    pub fn exchange(&mut self, id: RequestId) -> Option<&mut Exchange> {
        self.active.get_mut(&id).map(|active| &mut active.exchange)
    }

    /// Ends a request, whatever state it is in.
    pub fn forget<Q: QuicStreams<Stream = S>>(&mut self, id: RequestId, quic: &mut Q) {
        if let Some(mut active) = self.active.remove(&id) {
            active.give_up(quic, H3_REQUEST_CANCELLED);
        }
    }

    /// The server takes one more request at once, as far as we know.
    #[must_use]
    pub fn has_place(&self) -> bool {
        !self.is_leaving() && self.active.values().all(|active| active.stream.is_some())
    }

    /// New requests need another connection.
    #[must_use]
    pub const fn is_leaving(&self) -> bool {
        self.goaway.is_some() || self.broken.is_some()
    }

    /// No request is in progress.
    #[must_use]
    pub fn is_unused(&self) -> bool {
        self.active.is_empty()
    }

    /// Our control stream comes first: a server may wait for it.
    fn start<Q: QuicStreams<Stream = S>>(&mut self, quic: &mut Q) -> Result<(), Broken> {
        if self.is_started {
            return Ok(());
        }
        self.is_started = true;
        let settings = message::control_stream();
        // A few bytes on a fresh connection: the window has room for them.
        match quic.open_uni().map(|stream| quic.write(stream, &settings)) {
            Some(Ok(count)) if count == settings.len() => Ok(()),
            _ => Err(Broken::new(
                H3_CLOSED_CRITICAL_STREAM,
                "the server takes no control stream",
            )),
        }
    }

    /// Reads the streams the server opened.
    fn listen<Q: QuicStreams<Stream = S>>(&mut self, quic: &mut Q) -> Result<(), Broken> {
        while let Some(stream) = quic.accept_uni() {
            if self.incoming.len() >= MAX_INCOMING {
                return Err(Broken::new(
                    H3_EXCESSIVE_LOAD,
                    "the server opens too many streams",
                ));
            }
            self.incoming.push(Incoming {
                stream,
                frames: Frames::default(),
                kind: Kind::Unknown,
            });
        }
        let mut incoming = std::mem::take(&mut self.incoming);
        let mut result = Ok(());
        incoming.retain_mut(|one| {
            while result.is_ok() {
                match quic.read(one.stream, READ_SIZE) {
                    Read::Data(_) if matches!(one.kind, Kind::Ignored) => {}
                    Read::Data(data) => {
                        one.frames.push(data);
                        result = self.hear(one);
                    }
                    Read::Blocked => return true,
                    Read::End | Read::Reset => {
                        if matches!(one.kind, Kind::Control(..)) {
                            result = Err(Broken::new(
                                H3_CLOSED_CRITICAL_STREAM,
                                "the server closed its control stream",
                            ));
                        }
                        return false;
                    }
                }
            }
            true
        });
        self.incoming = incoming;
        result
    }

    fn hear(&mut self, one: &mut Incoming<S>) -> Result<(), Broken> {
        if matches!(one.kind, Kind::Unknown) {
            let Some(kind) = one.frames.integer() else {
                return Ok(());
            };
            one.kind = match kind {
                message::STREAM_CONTROL if self.has_control => {
                    return Err(Broken::new(
                        H3_STREAM_CREATION_ERROR,
                        "the server opened a second control stream",
                    ));
                }
                message::STREAM_CONTROL => {
                    self.has_control = true;
                    Kind::Control(None, Vec::new())
                }
                // We never allowed any.
                STREAM_PUSH => return Err(Broken::new(H3_ID_ERROR, "the server pushes")),
                _ => Kind::Ignored,
            };
        }
        let Kind::Control(present, body) = &mut one.kind else {
            one.frames = Frames::default();
            return Ok(());
        };
        loop {
            let kind = match *present {
                Some(kind) => kind,
                None => {
                    let Some((kind, length)) = one.frames.header() else {
                        return Ok(());
                    };
                    self.expect(kind, length)?;
                    *present.insert(kind)
                }
            };
            let is_wanted = matches!(kind, FRAME_SETTINGS | FRAME_GOAWAY);
            while let Some(piece) = one.frames.payload() {
                if is_wanted {
                    body.extend_from_slice(&piece);
                }
            }
            if !one.frames.is_taken() {
                return Ok(());
            }
            *present = None;
            let body = std::mem::take(body);
            match kind {
                FRAME_SETTINGS => self.settings(&body)?,
                FRAME_GOAWAY => self.goaway(&body)?,
                _ => {}
            }
        }
    }

    /// May this frame come now on the control stream?
    fn expect(&self, kind: u64, length: u64) -> Result<(), Broken> {
        if !self.has_settings && kind != FRAME_SETTINGS {
            return Err(Broken::new(
                H3_MISSING_SETTINGS,
                "the server did not begin with its settings",
            ));
        }
        // CANCEL_PUSH may only name a push we allowed: none.
        let is_wrong = match kind {
            FRAME_SETTINGS => self.has_settings,
            FRAME_GOAWAY => false,
            _ => message::is_known(kind),
        };
        if is_wrong {
            return Err(Broken::new(
                H3_FRAME_UNEXPECTED,
                format!("frame {kind:#x} on the server's control stream"),
            ));
        }
        if length > MAX_CONTROL_FRAME && message::is_known(kind) {
            return Err(Broken::new(
                H3_EXCESSIVE_LOAD,
                format!("a control frame of {length} bytes"),
            ));
        }
        Ok(())
    }

    fn settings(&mut self, mut body: &[u8]) -> Result<(), Broken> {
        self.has_settings = true;
        let wrong = || Broken::new(H3_SETTINGS_ERROR, "the server's settings make no sense");
        let mut seen = Vec::new();
        while !body.is_empty() {
            let (Some(name), Some(value)) = (varint::take(&mut body), varint::take(&mut body))
            else {
                return Err(wrong());
            };
            // HTTP/2's settings are forbidden, and so is saying a thing twice.
            if matches!(name, 0x02..=0x05) || seen.contains(&name) {
                return Err(wrong());
            }
            seen.push(name);
            if name == SETTING_MAX_FIELD_SECTION {
                self.max_section = value;
            }
        }
        Ok(())
    }

    fn goaway(&mut self, mut body: &[u8]) -> Result<(), Broken> {
        let first = varint::take(&mut body).filter(|_| body.is_empty());
        // Always a request's stream, and never a higher one than before.
        let first = first
            .filter(|id| id % 4 == 0 && self.goaway.is_none_or(|before| *id <= before))
            .ok_or_else(|| Broken::new(H3_ID_ERROR, "the server's GOAWAY makes no sense"))?;
        self.goaway = Some(first);
        for active in self.active.values_mut() {
            if active.number.is_none_or(|number| number >= first) {
                active.fail(&leaving());
            }
        }
        Ok(())
    }

    /// Gives streams to the requests that wait, in their order.
    fn open_streams<Q: QuicStreams<Stream = S>>(&mut self, quic: &mut Q) {
        if !self.is_started || self.is_leaving() {
            return;
        }
        for active in self.active.values_mut() {
            if active.stream.is_none() && active.exchange.broken.is_none() {
                let Some(stream) = quic.open_bi() else {
                    return;
                };
                active.stream = Some(stream);
                active.number = Some(self.opened * 4);
                self.opened += 1;
            }
        }
    }
}

/// Another connection may take the request: the server has not touched it.
fn leaving() -> DialError {
    DialError::new(
        Stage::Transport,
        Reason::Closed,
        "the server is closing the connection and did not take the request",
    )
}

impl<S: Copy> Active<S> {
    fn has_room(&self) -> bool {
        self.stream.is_some() && self.unsent.is_empty() && !self.is_last && !self.is_sent
    }

    /// `true`: something moved.
    fn flush<Q: QuicStreams<Stream = S>>(&mut self, quic: &mut Q) -> bool {
        let Some(stream) = self.stream.filter(|_| !self.is_sent) else {
            return false;
        };
        let mut moved = false;
        while let Some(chunk) = self.unsent.front_mut() {
            match quic.write(stream, chunk) {
                Ok(count) if count < chunk.len() => {
                    let _ = chunk.split_to(count);
                    return moved || count > 0;
                }
                Ok(_) => {
                    self.unsent.pop_front();
                    moved = true;
                }
                // It may answer all the same.
                Err(Stopped) => {
                    self.unsent.clear();
                    self.is_sent = true;
                    return true;
                }
            }
        }
        if self.is_last {
            quic.finish(stream);
            self.is_sent = true;
            moved = true;
        }
        moved
    }

    fn receive<Q: QuicStreams<Stream = S>>(&mut self, quic: &mut Q) {
        let Some(stream) = self.stream.filter(|_| !self.is_read) else {
            return;
        };
        while self.exchange.body.room() > 0 {
            let error = match self.reader.next_part() {
                Ok(Some(Part::Head(head))) => {
                    self.exchange.answer = Some(head);
                    continue;
                }
                Ok(Some(Part::Body(data))) => {
                    self.exchange.body.push(BytesMut::from(data));
                    continue;
                }
                Ok(None) => match quic.read(stream, READ_SIZE) {
                    Read::Data(data) => {
                        self.reader.push(data);
                        continue;
                    }
                    Read::Blocked => return,
                    Read::End => match self.reader.finish() {
                        Ok(()) => {
                            self.exchange.body.finish();
                            self.is_read = true;
                            return;
                        }
                        Err(error) => malformed(&error),
                    },
                    Read::Reset => DialError::new(
                        Stage::Transport,
                        Reason::Closed,
                        "the server broke off the response",
                    ),
                },
                // One bad response, or something in between: the others may be fine, so the
                // connection stays.
                Err(error) => malformed(&error),
            };
            self.give_up(quic, H3_MESSAGE_ERROR);
            self.fail(&error);
            return;
        }
    }

    fn fail(&mut self, error: &DialError) {
        self.unsent.clear();
        self.is_sent = true;
        if !self.is_read {
            self.is_read = true;
            self.exchange.broken = Some(error.clone());
        }
    }

    /// Tells QUIC what no longer matters.
    fn give_up<Q: QuicStreams<Stream = S>>(&mut self, quic: &mut Q, code: u32) {
        let Some(stream) = self.stream.take() else {
            return;
        };
        if !self.is_sent {
            quic.reset(stream, code);
        }
        if !self.is_read {
            quic.stop(stream, code);
        }
    }
}

fn malformed(error: &message::Http3Error) -> DialError {
    DialError::new(Stage::Transport, Reason::Protocol, error.to_string())
}
