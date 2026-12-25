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
use crate::message::{
    self, FRAME_DATA, FRAME_SETTINGS, Http3Error, Part, Response, ResponseReader,
};
use crate::qpack::{Decoder, Encoder, NeverIndex, QpackError};
use zray_machine::varint;

const FRAME_GOAWAY: u64 = 0x07;
const STREAM_PUSH: u64 = 0x01;
const STREAM_ENCODER: u64 = 0x02;
const STREAM_DECODER: u64 = 0x03;
const SETTING_TABLE_CAPACITY: u64 = 0x01;
const SETTING_MAX_FIELD_SECTION: u64 = 0x06;
const SETTING_BLOCKED_STREAMS: u64 = 0x07;

/// A DATA frame without data: its type and its length.
const EMPTY_DATA: &[u8] = &[0, 0];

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
/// RFC 9204, 6.
const QPACK_DECOMPRESSION_FAILED: u32 = 0x200;
const QPACK_ENCODER_STREAM_ERROR: u32 = 0x201;
const QPACK_DECODER_STREAM_ERROR: u32 = 0x202;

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
    /// They are encoded when there is a stream: the table changes with every request.
    fields: Vec<Field>,
    unsent: VecDeque<Bytes>,
    /// Some of the body was taken. Before that `unsent` has only the headers, and never both.
    has_body: bool,
    /// The request ends after `unsent`.
    is_last: bool,
    /// Its fields say how long the body is.
    has_length: bool,
    /// It is with QUIC, or the server stopped taking it.
    is_sent: bool,
    /// And the server has confirmed it, or nobody will any more.
    is_confirmed: bool,
    /// The server stopped taking it or the connection ended, and some of the body was not with QUIC yet.
    is_cut: bool,
    reader: ResponseReader,
    /// Nothing more is to be read.
    is_read: bool,
    /// The body was full before everything that came was read.
    is_held: bool,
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
    /// What the server puts into its table, and what it says about ours.
    Encoder,
    Decoder,
    Ignored,
}

/// A stream of ours that lives as long as the connection.
#[derive(Debug)]
struct Outgoing<S> {
    stream: Option<S>,
    unsent: Vec<u8>,
}

impl<S: Copy> Outgoing<S> {
    const fn new() -> Self {
        Self {
            stream: None,
            unsent: Vec::new(),
        }
    }

    fn flush<Q: QuicStreams<Stream = S>>(&mut self, quic: &mut Q) -> Result<(), Broken> {
        let Some(stream) = self.stream.filter(|_| !self.unsent.is_empty()) else {
            return Ok(());
        };
        match quic.write(stream, &self.unsent) {
            Ok(count) => {
                self.unsent.drain(..count);
                Ok(())
            }
            Err(Stopped) => Err(Broken::new(
                H3_CLOSED_CRITICAL_STREAM,
                "the server stopped a stream it needs",
            )),
        }
    }
}

/// QPACK's stream begins with its type, once there is something to say.
#[derive(Debug)]
struct TableStream<S> {
    out: Outgoing<S>,
    kind: u64,
    is_begun: bool,
}

impl<S: Copy> TableStream<S> {
    const fn new(kind: u64) -> Self {
        Self {
            out: Outgoing::new(),
            kind,
            is_begun: false,
        }
    }

    fn say(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if !std::mem::replace(&mut self.is_begun, true) {
            varint::put(&mut self.out.unsent, self.kind);
        }
        self.out.unsent.extend_from_slice(bytes);
    }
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
    /// Speak as Chrome does. `None`: settings by default and no tables.
    chrome: Option<[u8; 16]>,
    /// The settings have just been written, and Chrome sends them in a packet of their own:
    /// requests wait for the next [`Connection::advance`].
    holds: bool,
    control: Outgoing<S>,
    encoder: Encoder,
    encoder_stream: TableStream<S>,
    decoder: Decoder,
    decoder_stream: TableStream<S>,
    incoming: Vec<Incoming<S>>,
    has_control: bool,
    has_encoder: bool,
    has_decoder: bool,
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
    /// A client that says no more than it must.
    #[must_use]
    pub fn new() -> Self {
        Self {
            is_started: false,
            chrome: None,
            holds: false,
            control: Outgoing::new(),
            encoder: Encoder::default(),
            encoder_stream: TableStream::new(STREAM_ENCODER),
            decoder: Decoder::new(0, usize::MAX),
            decoder_stream: TableStream::new(STREAM_DECODER),
            incoming: Vec::new(),
            has_control: false,
            has_encoder: false,
            has_decoder: false,
            has_settings: false,
            max_section: u64::MAX,
            active: BTreeMap::new(),
            next: 0,
            opened: 0,
            goaway: None,
            broken: None,
        }
    }

    /// A client whose settings, tables and priorities are Chrome's. `random` fills what Chrome
    /// fills at random.
    #[must_use]
    pub fn like_chrome(random: [u8; 16]) -> Self {
        Self {
            chrome: Some(random),
            decoder: message::chrome_decoder(),
            ..Self::new()
        }
    }

    /// Does whatever is possible now. An error is the whole connection's: every request is broken
    /// with it, later calls repeat it; close the QUIC connection with [`Connection::close_code`].
    pub fn advance<Q: QuicStreams<Stream = S>>(&mut self, quic: &mut Q) -> Result<(), DialError> {
        if self.broken.is_none()
            && let Err(broken) = self.work(quic)
        {
            for active in self.active.values_mut() {
                active.fail(&broken.error);
            }
            self.broken = Some(broken);
        }
        self.broken
            .as_ref()
            .map_or(Ok(()), |broken| Err(broken.error.clone()))
    }

    fn work<Q: QuicStreams<Stream = S>>(&mut self, quic: &mut Q) -> Result<(), Broken> {
        self.holds = self.chrome.is_some() && !self.is_started;
        self.start(quic)?;
        self.listen(quic)?;
        self.open_streams(quic)?;
        for active in self.active.values_mut() {
            active.flush(quic);
            active.confirm(quic);
            active.receive(&mut self.decoder, quic)?;
        }
        let waiting = self.active.values().filter(|one| one.is_waiting()).count();
        // RFC 9204, 2.1.2. Without a table nothing ever waits.
        if waiting as u64 > message::MAX_BLOCKED {
            return Err(Broken::new(
                QPACK_DECOMPRESSION_FAILED,
                format!("{waiting} responses wait for the table"),
            ));
        }
        self.flush(quic)
    }

    /// Our own streams, in the order Chrome writes them.
    fn flush<Q: QuicStreams<Stream = S>>(&mut self, quic: &mut Q) -> Result<(), Broken> {
        self.control.flush(quic)?;
        self.decoder_stream.say(&self.decoder.take_answers());
        self.decoder_stream.out.flush(quic)?;
        self.encoder_stream.out.flush(quic)
    }

    /// The QUIC connection is gone: no request will get more than has arrived. What there was no
    /// room for waits in QUIC, see [`Connection::drain`]. Nothing is sent any more: who writes must
    /// not wait for a reader who may come later.
    pub fn fail(&mut self, error: DialError) {
        for active in self.active.values_mut() {
            if active.is_held {
                active.stop_sending();
            } else {
                active.fail(&error);
            }
        }
        self.broken.get_or_insert(Broken {
            code: H3_NO_ERROR,
            error,
        });
    }

    /// After [`Connection::fail`]: reads on where a full body was in the way. `true`: the body has
    /// something, or its end; otherwise the response is broken now, if it was not whole.
    pub fn drain<Q: QuicStreams<Stream = S>>(&mut self, id: RequestId, quic: &mut Q) -> bool {
        let (Some(active), Some(broken)) = (self.active.get_mut(&id), &self.broken) else {
            return false;
        };
        if active.is_held {
            let result = active.receive(&mut self.decoder, quic);
            if let Err(own) = result {
                active.is_held = false;
                active.fail(&own.error);
            } else if !active.is_held {
                active.fail(&broken.error);
            }
        }
        !active.exchange.body.is_empty() || active.exchange.body.is_ended()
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
        let size: u64 = fields
            .iter()
            .map(|(name, value)| (name.len() + value.len()) as u64 + FIELD_OVERHEAD)
            .sum();
        let mut active = Active {
            stream: None,
            number: None,
            fields: fields.to_vec(),
            unsent: VecDeque::new(),
            has_body: false,
            is_last,
            has_length: fields.iter().any(|(name, _)| name == "content-length"),
            is_sent: false,
            is_confirmed: false,
            is_cut: false,
            reader: ResponseReader::default(),
            is_read: false,
            is_held: false,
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
        // What fails here fails again in the next `advance`, which can tell.
        let _ = self.open_streams(quic);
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
        self.send_body(id, from, true, quic)
    }

    /// Like [`Connection::send_from`], but the end of `from` is not told yet.
    pub fn send_data<Q: QuicStreams<Stream = S>>(
        &mut self,
        id: RequestId,
        from: &mut Pipe,
        quic: &mut Q,
    ) -> bool {
        self.send_body(id, from, false, quic)
    }

    fn send_body<Q: QuicStreams<Stream = S>>(
        &mut self,
        id: RequestId,
        from: &mut Pipe,
        tells_end: bool,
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
            active.has_body = true;
            moved = true;
        }
        if tells_end && from.is_finished() {
            active.is_last = true;
            if !active.has_length {
                // Some servers lose a body when the end of the stream comes together with it. An
                // empty frame in between prevents that.
                active.unsent.push_back(Bytes::from_static(EMPTY_DATA));
            }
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

    /// The server stopped taking the body, or the connection ended, before QUIC had all that
    /// [`Connection::send_from`] took.
    #[must_use]
    pub fn is_cut(&self, id: RequestId) -> bool {
        self.active.get(&id).is_some_and(|active| active.is_cut)
    }

    /// Something that [`Connection::send_from`] took is not with QUIC yet.
    #[must_use]
    pub fn has_unsent(&self, id: RequestId) -> bool {
        self.active
            .get(&id)
            .is_some_and(|active| !active.unsent.is_empty())
    }

    /// The whole request is with QUIC, but the server has not confirmed it.
    #[must_use]
    pub fn is_unconfirmed(&self, id: RequestId) -> bool {
        self.active
            .get(&id)
            .is_some_and(|active| active.is_sent && !active.is_confirmed)
    }

    /// What came. Taking from the body makes room: call [`Connection::advance`] afterwards.
    pub fn exchange(&mut self, id: RequestId) -> Option<&mut Exchange> {
        self.active.get_mut(&id).map(|active| &mut active.exchange)
    }

    /// Ends a request, whatever state it is in.
    pub fn forget<Q: QuicStreams<Stream = S>>(&mut self, id: RequestId, quic: &mut Q) {
        if let Some(mut active) = self.active.remove(&id) {
            active.cancel(&mut self.decoder, quic);
        }
    }

    /// A full body has room again: there may be more to read, and no packet will tell.
    #[must_use]
    pub fn has_room_again(&self) -> bool {
        self.active
            .values()
            .any(|one| one.is_held && one.exchange.body.room() > 0)
    }

    /// The requests whose body is full: more of it waits in QUIC and holds a part of the
    /// connection's window.
    pub fn held(&self) -> impl Iterator<Item = RequestId> {
        let held = self.active.iter().filter(|(_, one)| one.is_held);
        held.map(|(id, _)| *id)
    }

    /// Requests wait only for the packet before them: send it, then call [`Connection::advance`]
    /// at once.
    #[must_use]
    pub fn is_holding(&self) -> bool {
        self.holds && !self.active.is_empty()
    }

    /// The server takes one more request at once, as far as we know.
    #[must_use]
    pub fn has_place(&self) -> bool {
        let has_streams = || self.active.values().all(|active| active.stream.is_some());
        !self.is_leaving() && (self.holds || has_streams())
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
        self.control.unsent = self
            .chrome
            .map_or_else(message::control_stream, message::chrome_control_stream);
        self.control.stream = quic.open_uni();
        let mut is_whole = self.control.stream.is_some();
        if self.chrome.is_some() {
            // Always in this order, so that each has Chrome's stream ID.
            self.decoder_stream.out.stream = quic.open_uni();
            self.encoder_stream.out.stream = quic.open_uni();
            is_whole &= self.encoder_stream.out.stream.is_some();
        }
        // RFC 9114, 6.2: a server allows at least three.
        if !is_whole {
            return Err(Broken::new(
                H3_CLOSED_CRITICAL_STREAM,
                "the server takes no control stream",
            ));
        }
        self.control.flush(quic)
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
                        result = self.hear(one, quic);
                    }
                    Read::Blocked => return true,
                    Read::End | Read::Reset => {
                        if !matches!(one.kind, Kind::Unknown | Kind::Ignored) {
                            result = Err(Broken::new(
                                H3_CLOSED_CRITICAL_STREAM,
                                "the server closed a stream it needs",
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

    fn hear<Q: QuicStreams<Stream = S>>(
        &mut self,
        one: &mut Incoming<S>,
        quic: &mut Q,
    ) -> Result<(), Broken> {
        if matches!(one.kind, Kind::Unknown) {
            let Some(kind) = one.frames.integer() else {
                return Ok(());
            };
            let (is_second, new) = match kind {
                message::STREAM_CONTROL => (
                    std::mem::replace(&mut self.has_control, true),
                    Kind::Control(None, Vec::new()),
                ),
                STREAM_ENCODER => (
                    std::mem::replace(&mut self.has_encoder, true),
                    Kind::Encoder,
                ),
                STREAM_DECODER => (
                    std::mem::replace(&mut self.has_decoder, true),
                    Kind::Decoder,
                ),
                // We never allowed any.
                STREAM_PUSH => return Err(Broken::new(H3_ID_ERROR, "the server pushes")),
                _ => (false, Kind::Ignored),
            };
            if is_second {
                return Err(Broken::new(
                    H3_STREAM_CREATION_ERROR,
                    format!("the server opened a second stream of type {kind}"),
                ));
            }
            one.kind = new;
        }
        let (present, body) = match &mut one.kind {
            Kind::Control(present, body) => (present, body),
            Kind::Encoder => {
                let result = self.decoder.push(&one.frames.rest());
                return result.map_err(|error| table(QPACK_ENCODER_STREAM_ERROR, error));
            }
            Kind::Decoder => {
                let result = self.encoder.push(&one.frames.rest());
                return result.map_err(|error| table(QPACK_DECODER_STREAM_ERROR, error));
            }
            Kind::Unknown | Kind::Ignored => {
                one.frames = Frames::default();
                return Ok(());
            }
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
                FRAME_GOAWAY => self.goaway(&body, quic)?,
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
        let (mut capacity, mut blocked) = (None, 0);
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
            match name {
                SETTING_TABLE_CAPACITY => capacity = Some(value),
                SETTING_MAX_FIELD_SECTION => self.max_section = value,
                SETTING_BLOCKED_STREAMS => blocked = value,
                _ => {}
            }
        }
        // A server that does not name the table hears nothing about it.
        if let Some(capacity) = capacity.filter(|_| self.chrome.is_some()) {
            self.encoder.allow(capacity, blocked);
        }
        Ok(())
    }

    fn goaway<Q: QuicStreams<Stream = S>>(
        &mut self,
        mut body: &[u8],
        quic: &mut Q,
    ) -> Result<(), Broken> {
        let first = varint::take(&mut body).filter(|_| body.is_empty());
        // Always a request's stream, and never a higher one than before.
        let first = first
            .filter(|id| id % 4 == 0 && self.goaway.is_none_or(|before| *id <= before))
            .ok_or_else(|| Broken::new(H3_ID_ERROR, "the server's GOAWAY makes no sense"))?;
        self.goaway = Some(first);
        for active in self.active.values_mut() {
            if active.number.is_none_or(|number| number >= first) {
                // The server ignores its stream (RFC 9114, 5.2), but both sides would keep it.
                active.cancel(&mut self.decoder, quic);
                active.fail(&leaving());
            }
        }
        Ok(())
    }

    /// Gives streams to the requests that wait, in their order.
    fn open_streams<Q: QuicStreams<Stream = S>>(&mut self, quic: &mut Q) -> Result<(), Broken> {
        if !self.is_started || self.holds || self.is_leaving() {
            return Ok(());
        }
        for active in self.active.values_mut() {
            if active.stream.is_none() && active.exchange.broken.is_none() {
                let Some(stream) = quic.open_bi() else {
                    break;
                };
                let number = self.opened * 4;
                active.stream = Some(stream);
                active.number = Some(number);
                self.opened += 1;
                let fields = std::mem::take(&mut active.fields);
                let priority = fields.iter().find(|(name, _)| name == "priority");
                if let Some((_, priority)) = priority.filter(|_| self.chrome.is_some()) {
                    let update = message::priority_update(number, priority);
                    self.control.unsent.extend(update);
                }
                let lines: Vec<_> = fields
                    .iter()
                    .map(|(name, value)| (&**name, value.as_bytes(), NeverIndex(false)))
                    .collect();
                let request = message::request_with(&mut self.encoder, number, &lines);
                active.unsent.push_front(Bytes::from(request));
                self.encoder_stream.say(&self.encoder.take_instructions());
                self.control.flush(quic)?;
                self.encoder_stream.out.flush(quic)?;
            }
        }
        Ok(())
    }
}

fn table(code: u32, error: QpackError) -> Broken {
    Broken::new(code, error.to_string())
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
    /// Its headers need table entries that have not come.
    const fn is_waiting(&self) -> bool {
        !self.is_read && self.reader.is_waiting()
    }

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
                    self.stop_sending();
                    return true;
                }
            }
        }
        if self.is_last {
            quic.finish(stream);
            self.is_sent = true;
            self.confirm(quic);
            moved = true;
        }
        moved
    }

    fn confirm<Q: QuicStreams<Stream = S>>(&mut self, quic: &Q) {
        if self.is_sent && !self.is_confirmed {
            self.is_confirmed = self.stream.is_none_or(|stream| quic.is_confirmed(stream));
        }
    }

    /// An error is the whole connection's: the tables no longer agree.
    fn receive<Q: QuicStreams<Stream = S>>(
        &mut self,
        decoder: &mut Decoder,
        quic: &mut Q,
    ) -> Result<(), Broken> {
        let (Some(stream), Some(number)) = (self.stream.filter(|_| !self.is_read), self.number)
        else {
            return Ok(());
        };
        self.is_held = false;
        while self.exchange.body.room() > 0 {
            let error = match self.reader.next_part_with(decoder, number) {
                Ok(Some(Part::Head(head))) => {
                    self.exchange.answer = Some(head);
                    continue;
                }
                Ok(Some(Part::Body(data))) => {
                    self.exchange.body.push(BytesMut::from(data));
                    continue;
                }
                // The table entries it needs will come on another stream.
                Ok(None) if self.reader.is_waiting() => return Ok(()),
                Ok(None) => match quic.read(stream, READ_SIZE) {
                    Read::Data(data) => {
                        self.reader.push(data);
                        continue;
                    }
                    Read::Blocked => return Ok(()),
                    Read::End => match self.reader.finish() {
                        Ok(()) => {
                            self.exchange.body.finish();
                            self.is_read = true;
                            return Ok(());
                        }
                        Err(error) => malformed(&error),
                    },
                    Read::Reset => DialError::new(
                        Stage::Transport,
                        Reason::Closed,
                        "the server broke off the response",
                    ),
                },
                Err(Http3Error::Qpack(error)) => {
                    return Err(table(QPACK_DECOMPRESSION_FAILED, error));
                }
                // One bad response, or something in between: the others may be fine, so the
                // connection stays.
                Err(error) => malformed(&error),
            };
            decoder.cancel(number);
            self.give_up(quic, H3_MESSAGE_ERROR);
            self.fail(&error);
            return Ok(());
        }
        self.is_held = true;
        Ok(())
    }

    /// Nothing more goes out, and what has not is lost.
    fn stop_sending(&mut self) {
        let is_body = |chunk: &Bytes| chunk[..] != *EMPTY_DATA;
        self.is_cut |= self.has_body && self.unsent.iter().any(is_body);
        self.unsent.clear();
        self.is_sent = true;
        self.is_confirmed = true;
    }

    fn fail(&mut self, error: &DialError) {
        self.is_held = false;
        // A loss even without a whole answer: the one that matters may be another request's.
        self.stop_sending();
        if !self.is_read {
            self.is_read = true;
            self.exchange.broken = Some(error.clone());
        }
    }

    /// Nobody needs the request any more.
    fn cancel<Q: QuicStreams<Stream = S>>(&mut self, decoder: &mut Decoder, quic: &mut Q) {
        if let Some(number) = self.number.filter(|_| !self.is_read) {
            decoder.cancel(number);
        }
        self.give_up(quic, H3_REQUEST_CANCELLED);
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
