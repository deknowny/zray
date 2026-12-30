//! The HTTP/2 transports without sockets: over bad networks that repeat from a seed, and
//! against a server that sends nonsense.

use super::super::grpc::Contents;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::Arc;
use std::task::Context;
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use zray_machine::{
    DialError, Duplex, Env, Layer, LinkId, LinkState, Links, MAX_REPLAY, Multiplexer, Pipe,
    Progress, Reason, SeededRandom, Stack, Stage, StreamId, StreamState, Streams, Target,
    Transparent, Upload,
};
use zray_outbound::{Opening, SystemDialer};
use zray_simnet::hostile::{End, play};
use zray_simnet::{Censor, Client, ConnectionId, Host, Path, ServerId, Service, TcpState, World};

use super::super::direct::{Application, Direct, Muxed, layers, vless};
use super::super::xhttp::plan_asking_first;
use super::super::{Plan, plan};
use super::hpack::{Decoder, Encoder};
use super::tunnels::{HELD, STRAIGHT, TURNS};
use crate::client::driver::{Below, LayerStream, Recorded, Shared, Wire};
use crate::client::parting::{Parting, is_end_answered, is_reach_told};
use crate::client::protocol::vless_encryption::tests::Taker;
use crate::client::security::{Alpn, Connector};
use crate::client::settings::{
    Protocol, Security, ShadowsocksMethod, ShadowsocksSettings, StreamServer, Transport,
    TrojanSettings,
};
use crate::client::{Limits, Platform, Second, ServerSettings};
use crate::link::Link;

mod unread;

const MODES: [&str; 5] = [
    "type=xhttp&path=/p&mode=stream-one",
    "type=xhttp&path=/p&mode=stream-up",
    "type=xhttp&path=/p&mode=packet-up",
    "type=http&path=/p",
    "type=grpc&serviceName=p",
];

fn machine(transport: &str, second: Second) -> Box<dyn Multiplexer> {
    machine_with(
        transport,
        &Limits {
            second,
            ..Limits::default()
        },
    )
}

fn machine_with(transport: &str, limits: &Limits) -> Box<dyn Multiplexer> {
    match plan(&server_of(transport), limits).unwrap() {
        Plan::Multiplexer { machine, .. } => machine,
        _ => panic!("{transport} does not share connections"),
    }
}

/// XHTTP with a question before every request on a silent connection.
fn asking_first(transport: &str) -> Box<dyn Multiplexer> {
    let limits = Limits {
        second: Second::Crowded,
        ..Limits::default()
    };
    let server = server_of(transport);
    let Transport::Xhttp(settings) = &server.transport else {
        panic!("{transport} is not XHTTP");
    };
    match plan_asking_first(settings, &server, &limits).unwrap() {
        Plan::Multiplexer { machine, .. } => machine,
        _ => panic!("{transport} does not share connections"),
    }
}

fn server_of(transport: &str) -> StreamServer {
    let link = format!(
        "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@192.0.2.1:443\
         ?encryption=none&security=tls&sni=front.test&{transport}#x"
    );
    let ServerSettings::Stream(server) = Link::parse(&link).unwrap().settings else {
        panic!("not a stream server");
    };
    *server
}

fn frame(out: &mut BytesMut, kind: u8, flags: u8, id: u32, payload: &[u8]) {
    out.put_uint(payload.len() as u64, 3);
    out.put_u8(kind);
    out.put_u8(flags);
    out.put_u32(id);
    out.put_slice(payload);
}

/// An HTTP/2 server that sends every upload back as its session's download. It knows only what
/// our client uses, and its connections do not know each other's sessions.
struct Echo {
    greeted: bool,
    decoder: Decoder,
    encoder: Encoder,
    /// Every download begins with so much more.
    gives: usize,
    /// Where a request's body goes: the stream of the download.
    uploads: BTreeMap<u32, u32>,
    /// Streams of downloads by session.
    sessions: BTreeMap<String, u32>,
    /// The numbers `packet-up` gives its requests, by stream.
    numbers: BTreeMap<u32, u32>,
    posts: Posts,
    out: BytesMut,
    /// Says nothing to the first upload until this much of it came.
    holds: usize,
    /// Ends a download after this much of it, and takes the rest of its upload in silence.
    ends_after: usize,
    /// That is only for the first download on the connection.
    ends_first: bool,
    /// Then it does not want the rest of the upload either, and says so. Until then it gives no room
    /// back: what is more than its first window stays with the client.
    refuses_rest: bool,
    /// Whatever comes now is answered with the end of the answer and a refusal of the rest.
    stops: Rc<Cell<bool>>,
    /// Gives no room back: what is more than its first window stays with the client.
    stays_shut: bool,
    /// From then on it gives none, and says nothing more to any upload.
    is_shut: Rc<Cell<bool>>,
    /// Once so much has come, the answer ends, with nothing more in it.
    ends_at: usize,
    /// Then nothing moves on the line any more.
    dies: bool,
    /// So long after that it lets the rest come.
    opens_after: Option<Duration>,
    /// Then, and for which upload.
    opens_at: Option<(tokio::time::Instant, u32)>,
    /// Lets this much come at once, and says nothing about an upload before its end.
    window: usize,
    /// Never answers a `POST`.
    is_mute: bool,
    /// Answers no more of them than this.
    answers: usize,
    /// Sends nothing back.
    is_quiet: bool,
    /// After so many requests it takes no more, as web servers do.
    share: usize,
    /// It says so only when so many more have come.
    late: usize,
    /// The last request it took.
    last: u32,
    /// What happens to the request after so many, in place of an answer.
    fault: Option<(usize, Fault)>,
    /// It has said goodbye and hears nothing more.
    is_gone: bool,
    /// Requests that met the fault or came after it had said that it takes no more.
    refused: Rc<Cell<usize>>,
    /// `POST`s, over any connections.
    requests: Rc<Cell<usize>>,
    /// How much went into each download.
    echoed: BTreeMap<u32, usize>,
    /// Says nothing at all for so long.
    sleeps: Duration,
    awake_at: Option<Instant>,
    held: Vec<(u32, Vec<u8>)>,
    heard: Heard,
    /// How much of uploads came.
    taken: Rc<Cell<usize>>,
    /// How much of it was the application's: without gRPC's own bytes, if there is something to take them
    /// out.
    data: Rc<Cell<usize>>,
    contents: Option<BTreeMap<u32, Contents>>,
    /// Gives `window` back once so much of it was used, the connection's and the stream's.
    batch: Option<usize>,
    owed: BTreeMap<u32, usize>,
    /// Says nothing to a `PING`.
    ignores_pings: bool,
    /// When it next says something that means nothing, as every second from then on.
    chats_at: Option<Instant>,
    /// How many came after the answer had ended, and when the last one was answered.
    pings: Rc<Cell<(usize, Option<tokio::time::Instant>)>>,
    /// Begins the answer to a `GET` only with the first data of its session.
    answers_late: bool,
    unanswered: BTreeSet<u32>,
    /// It takes so long to begin the answer to a `GET`. A `PING` is answered at once.
    thinks: Duration,
    /// Until when, and about which.
    thoughts: Vec<(Instant, u32)>,
    asked_at: Option<Instant>,
    /// `GET`s that came less than a second after a `PING`.
    asked_before: Rc<Cell<usize>>,
    /// After so many `GET`s it answers neither them nor a `PING`.
    gets: usize,
    /// Kinds and streams of all frames that came.
    came: Came,
    /// How many requests the client has ended, how many it has reset, and how many of those were
    /// uploads without their end: only these tell a server that something is missing.
    ends: Rc<Cell<(usize, usize, usize)>>,
    /// The uploads that have ended.
    whole: BTreeSet<u32>,
    /// Takes the only upload and answers it, in place of the echo.
    behind: Option<(Box<dyn Service>, Duplex)>,
}

type Came = Rc<RefCell<Vec<(u8, u32)>>>;

/// How much of uploads came there, and all frames.
type Server = (Rc<Cell<usize>>, Came);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    /// The stream is reset with this code.
    Reset(u32),
    /// The connection ends without a word.
    End,
    /// It says that it does not take the request, and ends.
    Leave,
}

/// Bodies of `packet-up` by their numbers, for one session over any connections.
type Posts = Rc<RefCell<BTreeMap<u32, Vec<u8>>>>;

/// Instead of the number of a download: the data is taken and goes nowhere.
const ELSEWHERE: u32 = 0;

/// The last byte of every piece of an upload, over any connections.
type Heard = std::rc::Rc<std::cell::RefCell<Vec<u8>>>;

impl Echo {
    fn new() -> Self {
        Self {
            holds: 0,
            ends_after: usize::MAX,
            ends_first: false,
            refuses_rest: false,
            stops: Rc::default(),
            stays_shut: false,
            is_shut: Rc::default(),
            ends_at: usize::MAX,
            dies: false,
            opens_after: None,
            opens_at: None,
            window: 0,
            is_mute: false,
            answers: usize::MAX,
            is_quiet: false,
            share: usize::MAX,
            late: 0,
            last: 0,
            fault: None,
            is_gone: false,
            refused: Rc::default(),
            requests: Rc::default(),
            echoed: BTreeMap::new(),
            sleeps: Duration::ZERO,
            awake_at: None,
            held: Vec::new(),
            heard: Heard::default(),
            taken: Rc::default(),
            data: Rc::default(),
            contents: None,
            batch: None,
            owed: BTreeMap::new(),
            ignores_pings: false,
            chats_at: None,
            pings: Rc::default(),
            answers_late: false,
            unanswered: BTreeSet::new(),
            thinks: Duration::ZERO,
            thoughts: Vec::new(),
            asked_at: None,
            asked_before: Rc::default(),
            gets: usize::MAX,
            came: Came::default(),
            ends: Rc::default(),
            whole: BTreeSet::new(),
            behind: None,
            gives: 0,
            greeted: false,
            decoder: Decoder::new(4096),
            encoder: Encoder::new(),
            uploads: BTreeMap::new(),
            sessions: BTreeMap::new(),
            numbers: BTreeMap::new(),
            posts: Posts::default(),
            out: BytesMut::new(),
        }
    }

    fn answer(&mut self, id: u32, is_last: bool) {
        let block = self.encoder.encode(&[
            (":status".to_owned(), "200".to_owned()),
            ("x-padding".to_owned(), "X".repeat(300)),
        ]);
        frame(&mut self.out, 1, 4 | u8::from(is_last), id, &block);
    }

    /// Says that it takes no more.
    fn leave(&mut self) {
        let last = [&self.last.to_be_bytes()[..], &[0; 4]].concat();
        frame(&mut self.out, 7, 0, 0, &last);
    }

    fn has_ended(&self, download: u32) -> bool {
        let echoed = self.echoed.get(&download);
        (download == 1 || !self.ends_first)
            && echoed.is_some_and(|echoed| *echoed >= self.ends_after)
    }

    /// Sends upload data back and lets more come.
    fn echo(&mut self, id: u32, payload: &[u8]) {
        self.heard.borrow_mut().extend(payload.last());
        self.taken.set(self.taken.get() + payload.len());
        let data = match &mut self.contents {
            Some(contents) => contents.entry(id).or_default().count(payload),
            None => payload.len(),
        };
        self.data.set(self.data.get() + data);
        if self.is_shut.get() {
            return;
        }
        if let Some(batch) = self.batch {
            for id in [0, id] {
                let owed = self.owed.entry(id).or_default();
                *owed += payload.len();
                if *owed >= batch {
                    let more = (std::mem::take(owed) as u32).to_be_bytes();
                    frame(&mut self.out, 8, 0, id, &more);
                }
            }
        }
        let to = self.uploads[&id];
        if self.unanswered.remove(&to) {
            self.answer(to, false);
        }
        if let Some(number) = self.numbers.get(&id) {
            let mut posts = self.posts.borrow_mut();
            posts.entry(*number).or_default().extend(payload);
        }
        if to != ELSEWHERE && self.taken.get() >= self.ends_at {
            frame(&mut self.out, 0, 1, to, &[]);
            // Not once more.
            (self.ends_at, self.ends_after) = (usize::MAX, 0);
            self.echoed.entry(to).or_default();
            let opens_after = self.opens_after.take();
            self.opens_at = opens_after.map(|after| (tokio::time::Instant::now() + after, id));
            return;
        }
        if self.window > 0 || self.batch.is_some() {
            return;
        }
        if to != ELSEWHERE && self.stops.get() {
            frame(&mut self.out, 0, 1, to, &[]);
            frame(&mut self.out, 3, 0, id, &[0; 4]);
            self.uploads.remove(&id);
            return;
        }
        if let Some((service, wire)) = &mut self.behind {
            wire.up.push_slice(payload);
            let env = &mut Env {
                now: Instant::now(),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            service.advance(env, wire).unwrap();
            while let Some(part) = wire.down.pop_up_to(16_384) {
                frame(&mut self.out, 0, 0, to, &part);
            }
        } else if to != ELSEWHERE && !self.is_quiet && !self.has_ended(to) {
            *self.echoed.entry(to).or_default() += payload.len();
            let is_last = self.has_ended(to);
            frame(&mut self.out, 0, u8::from(is_last), to, payload);
            if is_last && self.refuses_rest {
                // `NO_ERROR`.
                frame(&mut self.out, 3, 0, id, &[0; 4]);
                self.uploads.remove(&id);
                return;
            }
        }
        if self.refuses_rest {
            return;
        }
        if self.stays_shut {
            return;
        }
        let more = (payload.len() as u32).to_be_bytes();
        frame(&mut self.out, 8, 0, 0, &more);
        frame(&mut self.out, 8, 0, id, &more);
    }

    fn request(&mut self, id: u32, block: &[u8]) {
        let fields = self.decoder.decode(block).unwrap();
        let value = |name| super::connection::value(&fields, name).unwrap();
        let path = value(":path");
        let session = path
            .strip_prefix("/p/")
            .map(|rest| rest.split('/').next().unwrap_or_default().to_owned())
            .filter(|session| session.len() == 36);
        let Some(session) = session else {
            self.uploads.insert(id, id);
            return self.answer(id, false);
        };
        if value(":method") == "GET" {
            if self.gets == 0 {
                self.ignores_pings = true;
                self.sessions.insert(session, ELSEWHERE);
                return;
            }
            self.sessions.insert(session, id);
            self.gets -= 1;
            if self.answers_late || !self.thinks.is_zero() {
                self.unanswered.insert(id);
                return;
            }
            self.answer(id, false);
            for _ in 0..self.gives / 10_000 {
                frame(&mut self.out, 0, 0, id, &[0; 10_000]);
            }
        } else {
            self.requests.set(self.requests.get() + 1);
            // The download may be on another connection, which this server does not see.
            let to = self.sessions.get(&session).copied();
            self.uploads.insert(id, to.unwrap_or(ELSEWHERE));
            let number = path.split(['/', '?']).nth(3);
            if let Some(number) = number.and_then(|number| number.parse().ok()) {
                self.numbers.insert(id, number);
            }
        }
    }
}

impl Service for Echo {
    fn wake_at(&self) -> Option<Instant> {
        let awake_at = self.awake_at.filter(|_| !self.sleeps.is_zero());
        let thoughts = self.thoughts.iter().map(|(at, _)| *at);
        let chats_at = self.chats_at.filter(|_| self.greeted);
        thoughts.chain(awake_at).chain(chats_at).min()
    }

    fn advance(&mut self, env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        if env.now < *self.awake_at.get_or_insert(env.now + self.sleeps) {
            return Ok(());
        }
        self.sleeps = Duration::ZERO;
        while let Some((_, id)) = self.thoughts.pop_if(|(at, _)| *at <= env.now) {
            if self.unanswered.remove(&id) {
                self.answer(id, false);
            }
        }
        if self.greeted && self.chats_at.is_some_and(|at| env.now >= at) {
            // A kind that nobody knows.
            frame(&mut self.out, 0xb, 0, 0, &[]);
            self.chats_at = Some(env.now + Duration::from_secs(1));
        }
        if !self.greeted {
            let Some(preface) = wire.up.take(24) else {
                return Ok(());
            };
            assert!(preface.starts_with(b"PRI * HTTP/2.0"));
            self.greeted = true;
            if self.window > 0 {
                let window = (self.window as u32).to_be_bytes();
                frame(&mut self.out, 4, 0, 0, &[&[0, 4], &window[..]].concat());
                let more = if self.batch.is_some() {
                    (self.window as u32).saturating_sub(65_535)
                } else {
                    self.window as u32
                };
                if more > 0 {
                    frame(&mut self.out, 8, 0, 0, &more.to_be_bytes());
                }
            } else {
                frame(&mut self.out, 4, 0, 0, &[]);
            }
        }
        while !self.is_gone
            && let Some(head) = wire.up.peek(9)
        {
            let length = usize::from(head[1]) << 8 | usize::from(head[2]);
            let (kind, flags) = (head[3], head[4]);
            let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
            let Some(whole) = wire.up.take(9 + length) else {
                break;
            };
            let payload = &whole[9..];
            self.came.borrow_mut().push((kind, id));
            assert!(length <= 16_384, "a frame of {length} bytes");
            match kind {
                // They were on their way when it said that it takes no more.
                0 | 1 if self.share == 0 && !self.uploads.contains_key(&id) => {
                    self.refused.set(self.refused.get() + usize::from(kind));
                    if kind == 1 && self.late > 0 {
                        self.late -= 1;
                        if self.late == 0 {
                            self.leave();
                        }
                    }
                }
                // The rest of a request that met the fault. It took room on the connection.
                0 if !self.uploads.contains_key(&id) => {
                    if self.window == 0 && !payload.is_empty() {
                        let more = (payload.len() as u32).to_be_bytes();
                        frame(&mut self.out, 8, 0, 0, &more);
                    }
                }
                0 => {
                    let to = self.uploads[&id];
                    let is_last = flags & 1 != 0;
                    assert!(!self.whole.contains(&id), "more after the end of an upload");
                    let (ends, resets, cuts) = self.ends.get();
                    self.ends.set((ends + usize::from(is_last), resets, cuts));
                    if is_last {
                        self.whole.insert(id);
                    }
                    if to == 1 && self.holds > 0 {
                        self.holds = self.holds.saturating_sub(length);
                        self.held.push((id, payload.to_vec()));
                        if self.holds == 0 {
                            for (id, payload) in std::mem::take(&mut self.held) {
                                self.echo(id, &payload);
                            }
                        }
                    } else if !payload.is_empty() {
                        self.echo(id, payload);
                    }
                    if is_last && to == id {
                        if !self.has_ended(to) {
                            frame(&mut self.out, 0, 1, to, &[]);
                        }
                    } else if is_last && !self.is_mute && !self.is_shut.get() && self.answers > 0 {
                        self.answers -= 1;
                        self.answer(id, true);
                    }
                }
                1 => {
                    assert!(flags & 4 != 0);
                    if let Some((left, fault)) = &mut self.fault {
                        if *left == 0 {
                            let fault = *fault;
                            self.fault = None;
                            self.refused.set(self.refused.get() + 1);
                            // The table of headers must see it all the same.
                            self.decoder.decode(&payload[5..]).unwrap();
                            match fault {
                                Fault::Reset(code) => {
                                    frame(&mut self.out, 3, 0, id, &code.to_be_bytes());
                                }
                                Fault::End => {
                                    let error =
                                        DialError::new(Stage::Transport, Reason::Closed, "");
                                    return Err(error);
                                }
                                Fault::Leave => {
                                    self.leave();
                                    self.is_gone = true;
                                }
                            }
                            continue;
                        }
                        *left -= 1;
                    }
                    let before = self.sessions.len();
                    self.request(id, &payload[5..]);
                    if self.sessions.len() > before {
                        let is_soon = |at: Instant| env.now < at + Duration::from_secs(1);
                        if self.asked_at.is_some_and(is_soon) {
                            self.asked_before.set(self.asked_before.get() + 1);
                        }
                        if !self.thinks.is_zero() {
                            self.thoughts.insert(0, (env.now + self.thinks, id));
                        }
                    }
                    self.share = self.share.saturating_sub(1);
                    self.last = id;
                    if self.share == 0 && self.late == 0 {
                        self.leave();
                    }
                }
                3 => {
                    self.unanswered.remove(&id);
                    let (ends, resets, cuts) = self.ends.get();
                    let is_cut = self.uploads.contains_key(&id) && !self.whole.contains(&id);
                    self.ends
                        .set((ends, resets + 1, cuts + usize::from(is_cut)));
                }
                4 if flags & 1 == 0 => frame(&mut self.out, 4, 1, 0, &[]),
                6 if flags & 1 == 0 => {
                    self.asked_at = Some(env.now);
                    if self.ends_after == 0 {
                        let now = tokio::time::Instant::now();
                        self.pings.set((self.pings.get().0 + 1, Some(now)));
                    }
                    if !self.ignores_pings {
                        frame(&mut self.out, 6, 1, 0, payload);
                    }
                }
                _ => {}
            }
        }
        while !self.out.is_empty() && wire.down.room() > 0 {
            let size = self.out.len().min(wire.down.room());
            wire.down.push(self.out.split_to(size));
        }
        if self.is_gone && self.out.is_empty() {
            wire.down.finish();
        }
        Ok(())
    }
}

/// An application that sends `size` bytes at `at` and waits for them to come back.
struct Task {
    at: Duration,
    size: usize,
    stream: Option<StreamId>,
    sent: usize,
    /// Says no more than this for now.
    pause_after: usize,
    /// Never reads what comes back.
    is_deaf: bool,
    received: usize,
    /// All of it comes back, in order.
    is_echoed: bool,
    done: Option<Duration>,
}

/// The driver with its applications, for the simulated network.
struct Phone {
    machine: Box<dyn Multiplexer>,
    streams: Streams,
    links: Links,
    connections: BTreeMap<LinkId, ConnectionId>,
    tasks: Vec<Task>,
    /// Connections somebody pays for.
    allowed: usize,
    /// How many nobody paid for.
    refused: usize,
    /// Every connection but the first takes forever to open.
    is_first_only: bool,
    /// How many connections in place of worn-out ones fail before one opens.
    failing_renewals: usize,
    /// So much longer they take to open.
    slow_renewals: Duration,
    renewals: usize,
    /// At this time the connections there are fall silent; new ones work.
    silence_at: Duration,
    silent: Vec<ConnectionId>,
    /// The application wakes up then and says so.
    revives_at: Duration,
    /// Tell the machine about the silence.
    is_told: bool,
    /// What fits into one write may reach the target twice.
    replays: bool,
    /// The system takes nothing for a silent connection.
    is_full: bool,
    /// From then on it takes nothing for any, but what comes is still read.
    takes_until: Duration,
    /// Applications write as through the real driver: pieces of this size, but no more than there is
    /// room for, and the first may reach the target twice if it is small.
    piece: Option<usize>,
    /// From these times on the last application has so much to say.
    speech: Vec<(Duration, usize)>,
    /// A failed request is only counted.
    endures: bool,
    /// Applications only say that they have sent everything, and the server does not hear it.
    lingers: bool,
    /// Every tunnel gets its turn every time, whether it has something to do or not.
    is_thorough: bool,
    /// How long TCP may take to connect, as with the real connector.
    dial_limit: Duration,
    dialed: BTreeMap<ConnectionId, Instant>,
    now: Option<Instant>,
    start: Option<Instant>,
}

impl Phone {
    fn new(transport: &str, tasks: &[(u64, usize)]) -> Self {
        Self {
            machine: machine(transport, Second::Crowded),
            streams: Streams::default(),
            links: Links::default(),
            connections: BTreeMap::new(),
            tasks: tasks
                .iter()
                .map(|(at, size)| Task {
                    at: Duration::from_millis(*at),
                    size: *size,
                    stream: None,
                    sent: 0,
                    pause_after: usize::MAX,
                    is_deaf: false,
                    received: 0,
                    is_echoed: true,
                    done: None,
                })
                .collect(),
            allowed: usize::MAX,
            refused: 0,
            is_first_only: false,
            failing_renewals: 0,
            slow_renewals: Duration::ZERO,
            renewals: 0,
            silence_at: Duration::MAX,
            revives_at: Duration::MAX,
            silent: Vec::new(),
            is_told: false,
            replays: false,
            is_full: false,
            takes_until: Duration::MAX,
            piece: None,
            speech: Vec::new(),
            endures: false,
            lingers: false,
            is_thorough: false,
            dial_limit: Duration::from_secs(8),
            dialed: BTreeMap::new(),
            now: None,
            start: None,
        }
    }

    /// Changes when the machine moves data of an application or drops a stream.
    fn versions(&self) -> Vec<u64> {
        let ids = self.tasks.iter().filter_map(|task| task.stream);
        let entries = ids.filter_map(|id| self.streams.get(id));
        entries.map(|entry| entry.pipes.version()).collect()
    }

    /// Applications read and write what they can.
    fn work(&mut self, now: Duration) {
        let said = self.speech.iter().take_while(|(at, _)| *at <= now).last();
        if let (Some((_, size)), Some(task)) = (said, self.tasks.last_mut()) {
            task.pause_after = *size;
        }
        for (number, task) in self.tasks.iter_mut().enumerate() {
            if now < task.at || (task.done.is_some() && !self.lingers) {
                continue;
            }
            let id = *task.stream.get_or_insert_with(|| self.streams.add());
            let allowed = task.size.min(task.pause_after);
            // As in the real driver, an application that does nothing is not noticed.
            let entry = self.streams.get(id).unwrap();
            if let StreamState::Failed(error) = &entry.state {
                if self.endures {
                    continue;
                }
                panic!("task {number} at {now:?}: {error}");
            }
            let may_send = entry.pipes.up.room() > 0 && task.sent < allowed;
            if !may_send && entry.pipes.down.is_empty() {
                continue;
            }
            let entry = self.streams.get_mut(id).unwrap();
            let byte = |place: usize| (place * 7 + number) as u8;
            while entry.pipes.up.room() > 0 && task.sent < allowed {
                let piece = self
                    .piece
                    .map_or(5_000, |piece| piece.min(entry.pipes.up.room()));
                let size = (allowed - task.sent).min(piece);
                let part: BytesMut = (task.sent..task.sent + size).map(byte).collect();
                let is_small_start = task.sent == 0 && size <= MAX_REPLAY;
                let is_whole = size == task.size || self.piece.is_some() && is_small_start;
                entry.replay = (self.replays && is_whole).then(|| part.clone());
                entry.pipes.up.push(part);
                task.sent += size;
            }
            if self.lingers && task.sent == task.size {
                entry.pipes.up.finish();
            }
            while !task.is_deaf
                && let Some(part) = entry.pipes.down.pop()
            {
                for got in part {
                    if task.is_echoed {
                        assert_eq!(got, byte(task.received), "task {number}");
                    }
                    task.received += 1;
                }
            }
            if task.received == task.size {
                task.done = Some(now);
                entry.abandoned = !self.lingers;
            }
        }
    }
}

impl Client for Phone {
    fn advance(&mut self, host: &mut Host<'_>) {
        self.start.get_or_insert(host.now());
        self.now = Some(host.now());
        if host.elapsed() >= self.revives_at {
            self.revives_at = Duration::MAX;
            self.machine.revive(host.now());
        }
        if host.elapsed() >= self.silence_at {
            self.silence_at = Duration::MAX;
            self.silent.extend(self.connections.values());
            if self.is_told {
                self.machine.network_changed(host.now());
            }
        }
        for round in 0.. {
            assert!(round < 10_000, "the machine turns without end");
            self.work(host.elapsed());
            let before = self.versions();
            if self.is_thorough {
                self.streams.iter_mut().for_each(drop);
                self.links.iter_mut().for_each(drop);
            }
            self.machine
                .advance(&mut host.env(), &mut self.streams, &mut self.links);
            // The applications have something to read or room to write.
            let mut moved = self.versions() != before;
            let links = &mut self.links;
            self.connections.retain(|id, connection| {
                let is_needed = links.get_mut(*id).is_some();
                if !is_needed {
                    host.close(*connection);
                }
                is_needed
            });
            let ids: Vec<_> = links.ids().collect();
            for id in ids {
                // As with the real driver, the machine hears only of connections that changed.
                links.drive(id, |entry| {
                    if matches!(entry.state, LinkState::Failed(_)) {
                        return false;
                    }
                    if !self.connections.contains_key(&id) {
                        let left = if entry.is_renewal {
                            self.renewals += 1;
                            usize::from(self.renewals > self.failing_renewals)
                        } else {
                            let left = self.allowed;
                            self.allowed = left.saturating_sub(1);
                            self.refused += usize::from(left == 0);
                            left
                        };
                        if left == 0 {
                            let error = DialError::new(Stage::Connect, Reason::BudgetSpent, "");
                            entry.state = LinkState::Failed(error);
                            moved = true;
                            return true;
                        }
                    }
                    let connection = *self
                        .connections
                        .entry(id)
                        .or_insert_with(|| host.connect(ServerId(0)));
                    let dialed = *self.dialed.entry(connection).or_insert(host.now());
                    if entry.is_renewal && host.now() < dialed + self.slow_renewals {
                        return false;
                    }
                    if entry.state == LinkState::Connecting
                        && host.now() >= dialed + self.dial_limit
                    {
                        let error = DialError::new(Stage::Connect, Reason::Timeout, "no answer");
                        entry.state = LinkState::Failed(error);
                        moved = true;
                        return true;
                    }
                    let is_first = self.dialed.keys().next() == Some(&connection);
                    if self.is_first_only && !is_first {
                        return false;
                    }
                    if self.silent.contains(&connection) {
                        // The system still takes what it has room for.
                        let has_room = self.replays && !self.is_full;
                        return has_room && entry.pipes.up.skip(usize::MAX) > 0;
                    }
                    let (before, state) = (entry.pipes.version(), entry.state.clone());
                    let is_shut = host.elapsed() >= self.takes_until;
                    let kept =
                        is_shut.then(|| std::mem::replace(&mut entry.pipes.up, Pipe::new(0)));
                    let pumped = host.pump(connection, &mut entry.pipes);
                    if let Some(kept) = kept {
                        entry.pipes.up = kept;
                    }
                    match pumped {
                        Ok(TcpState::Open) if entry.state == LinkState::Connecting => {
                            entry.state = LinkState::Open {
                                alpn: Some("h2".to_owned()),
                            };
                            moved = true;
                        }
                        Ok(_) => {}
                        Err(error) => {
                            entry.state = LinkState::Failed(error);
                            moved = true;
                        }
                    }
                    let has_changed = entry.pipes.version() != before || entry.state != state;
                    moved |= has_changed;
                    has_changed
                });
            }
            if !moved {
                break;
            }
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        let start = self.start?;
        let tasks = self.tasks.iter().filter(|task| task.stream.is_none());
        let next = tasks.map(|task| start + task.at);
        let silence = start.checked_add(self.silence_at);
        let now = self.now;
        let limits = [self.dial_limit, self.slow_renewals];
        let dials = self
            .dialed
            .values()
            .flat_map(|at| limits.map(|limit| *at + limit));
        let speech = self.speech.iter().map(|(at, _)| start + *at);
        next.chain(self.machine.wake_at())
            .chain(silence)
            .chain(start.checked_add(self.revives_at))
            .chain(
                dials
                    .chain(speech)
                    .filter(|at| now.is_some_and(|now| *at > now)),
            )
            .min()
    }
}

fn world(seed: u64, transport: &str, path: Path, tasks: &[(u64, usize)]) -> World<Phone> {
    let mut world = World::new(seed, Phone::new(transport, tasks));
    let id = world.add_server(path);
    world.listen(id, || Box::new(Echo::new()));
    world
}

#[test]
fn bad_networks_lose_nothing_and_repeat() {
    let path = Path {
        loss: 30,
        loss_run: 300,
        reorder: 20,
        jitter: Duration::from_millis(30),
        rate: Some(400_000),
        ..Path::default()
    };
    for transport in MODES {
        for seed in 0..8 {
            let run = || {
                let tasks = [(0, 150_000), (10, 1), (500, 60_000), (2_000, 300)];
                let mut world = world(seed, transport, path.clone(), &tasks);
                world.run(Duration::from_secs(120));
                for (number, task) in world.client.tasks.iter().enumerate() {
                    let received = task.received;
                    assert!(
                        task.done.is_some(),
                        "{transport}, seed {seed}, task {number}: {received}"
                    );
                }
                // A stall may look like death.
                let connections = world.usage().connections;
                assert!(connections <= 3, "{transport}, seed {seed}: {connections}");
                world.net().trace().digest()
            };
            assert_eq!(run(), run(), "{transport}, seed {seed}");
        }
    }
}

/// While the application was asleep the carrier forgot the connection. The next request must
/// not wait for TCP to notice.
#[test]
fn a_connection_dead_after_sleep_is_replaced_soon() {
    for transport in MODES {
        let path = Path {
            censor: Censor {
                nat_idle: Some(Duration::from_secs(30)),
                ..Censor::default()
            },
            ..Path::default()
        };
        let mut world = world(1, transport, path, &[(0, 1_000), (100_000, 1_000)]);
        world.run(Duration::from_secs(110));
        let done = world.client.tasks[1].done.expect(transport);
        let took = done - Duration::from_secs(100);
        assert!(took < Duration::from_millis(1_500), "{transport}: {took:?}");
        assert_eq!(world.usage().connections, 2, "{transport}");
    }
}

/// Runs `tasks` while the connections of the first second die without a word, and says how
/// long the last one took and how many connections there were.
fn after_silence(transport: &str, is_told: bool, tasks: &[(u64, usize)]) -> (Duration, u64) {
    let mut world = world(1, transport, Path::default(), tasks);
    world.client.silence_at = Duration::from_secs(1);
    world.client.is_told = is_told;
    world.run(Duration::from_secs(10));
    let last = world.client.tasks.last().unwrap();
    let done = last.done.expect(transport);
    (done - last.at, world.usage().connections)
}

#[test]
fn the_first_request_after_silence_gets_through() {
    for transport in MODES {
        let (took, connections) = after_silence(transport, false, &[(0, 1_000), (3_000, 1_000)]);
        assert!(took < Duration::from_millis(500), "{transport}: {took:?}");
        assert_eq!(connections, 2, "{transport}");
    }
}

/// Those with a `GET` that has nothing of the application's data.
const TRYING: [&str; 2] = [MODES[1], MODES[2]];

/// `HEADERS` and `PING`s of one request after a pause, as the server got them.
fn after_pause(transport: &str, pause: u64) -> Vec<u8> {
    let tasks = [(0, 1_000), (pause, 1_000)];
    let mut world = World::new(1, Phone::new(transport, &tasks));
    let id = world.add_server(Path::default());
    let came = Came::default();
    let copy = came.clone();
    world.listen(id, move || {
        let mut echo = Echo::new();
        echo.came = copy.clone();
        Box::new(echo)
    });
    world.run(Duration::from_millis(pause - 10));
    came.borrow_mut().clear();
    world.run(Duration::from_millis(pause + 900));
    assert!(world.client.tasks[1].done.is_some(), "{transport}, {pause}");
    assert_eq!(world.usage().connections, 1, "{transport}, {pause}");
    let came = came.borrow();
    came.iter()
        .map(|(kind, _)| *kind)
        .filter(|kind| matches!(kind, 1 | 6))
        .collect()
}

#[test]
fn a_request_after_a_pause_goes_before_any_ping() {
    for transport in TRYING {
        for pause in [2_000, 5_000, 9_000] {
            let came = after_pause(transport, pause);
            assert_eq!(came, [1, 1], "{transport}, {pause}");
        }
        for pause in [12_000, 60_000] {
            let came = after_pause(transport, pause);
            assert_eq!(came, [1, 6, 1], "{transport}, {pause}");
        }
    }
}

#[test]
fn a_connection_that_died_in_a_pause_costs_little_time() {
    for transport in TRYING {
        for delay in [40, 150] {
            let mut late = Vec::new();
            let mut all = Vec::new();
            for pause in [2_000, 5_000, 9_000, 12_000, 60_000] {
                for seed in 0..20 {
                    let path = Path {
                        delay: Duration::from_millis(delay),
                        jitter: Duration::from_millis(20),
                        loss: 5,
                        ..Path::default()
                    };
                    let at = 1_500 + pause;
                    let tasks = [(0, 1_000), (at, 1_000)];
                    let mut world = world(seed, transport, path, &tasks);
                    world.client.silence_at = Duration::from_millis(1_500);
                    world.run(Duration::from_millis(at + 20_000));
                    let what = format!("{transport}, {delay} ms, {pause}, seed {seed}");
                    let took = world.client.tasks[1].done.expect(&what) - world.client.tasks[1].at;
                    all.push(took);
                    if took > Duration::from_secs(2) {
                        late.push((what, took));
                    }
                }
            }
            assert!(late.len() <= 5, "{late:?}");
            all.sort_unstable();
            // Five round trips.
            assert!(
                all[50] <= Duration::from_millis(delay * 10),
                "{transport}, {delay} ms: {all:?}"
            );
        }
    }
}

/// The second is tried before a third is opened, and is dead as well.
#[test]
fn two_connections_that_died_in_a_pause_cost_little_time() {
    let extra = "%7B%22xmux%22:%7B%22maxConnections%22:2%7D%7D";
    for mode in ["stream-up", "packet-up"] {
        let transport = format!("type=xhttp&path=/p&mode={mode}&extra={extra}");
        for delay in [40, 150] {
            let path = Path {
                delay: Duration::from_millis(delay),
                ..Path::default()
            };
            let tasks = [(0, 1_000), (100, 1_000), (6_500, 1_000)];
            let mut world = world(1, &transport, path, &tasks);
            world.client.silence_at = Duration::from_millis(1_500);
            world.run(Duration::from_secs(20));
            assert_eq!(world.client.silent.len(), 2, "{mode}, {delay} ms");
            let last = &world.client.tasks[2];
            let took = last.done.expect(mode) - last.at;
            assert!(
                took < Duration::from_secs(2),
                "{mode}, {delay} ms: {took:?}"
            );
            assert_eq!(world.usage().connections, 3, "{mode}, {delay} ms");
        }
    }
}

/// The one with fewer streams has died in a pause. The other was silent as long and is alive: it gets the
/// request, and no third is opened.
#[test]
fn a_silent_connection_is_tried_before_another_is_opened() {
    let extra = "%7B%22xmux%22:%7B%22maxConnections%22:2%7D%7D";
    for mode in ["stream-up", "packet-up"] {
        let transport = format!("type=xhttp&path=/p&mode={mode}&extra={extra}");
        let mut tasks: Vec<_> = (0..4).map(|number| (number * 100, 1_000)).collect();
        tasks.extend([(1_000, 1_000), (5_000, 1_000)]);
        let mut world = world(1, &transport, Path::default(), &tasks);
        for task in &mut world.client.tasks[..4] {
            task.pause_after = 500;
        }
        world.run(Duration::from_millis(990));
        // Those of the first connection end.
        for number in [0, 2] {
            world.client.tasks[number].pause_after = usize::MAX;
        }
        world.run(Duration::from_secs(2));
        let done: Vec<_> = (world.client.tasks.iter().map(|task| task.done.is_some())).collect();
        assert_eq!(done, [true, false, true, false, true, false], "{mode}");
        let first = world.client.connections.values().next().copied();
        world.client.silent.extend(first);
        world.run(Duration::from_secs(10));
        let last = &world.client.tasks[5];
        let took = last.done.expect(mode) - last.at;
        assert!(took < Duration::from_secs(1), "{mode}: {took:?}");
        assert_eq!(world.usage().connections, 2, "{mode}");
    }
}

/// The first of the connections has answered one `GET` and answers nothing after it. What was sent there
/// later has none of the application's data, and the request there is cancelled.
#[test]
fn data_goes_only_to_the_connection_that_answers() {
    for transport in TRYING {
        let tasks = [(0, 1_000), (5_000, 3_000)];
        let mut world = World::new(1, Phone::new(transport, &tasks));
        let id = world.add_server(Path::default());
        let servers: Rc<RefCell<Vec<Server>>> = Rc::default();
        let copy = servers.clone();
        world.listen(id, move || {
            let mut echo = Echo::new();
            let mut servers = copy.borrow_mut();
            if servers.is_empty() {
                echo.gets = 1;
            }
            servers.push((echo.taken.clone(), echo.came.clone()));
            Box::new(echo)
        });
        world.run(Duration::from_secs(10));
        let servers = servers.borrow();
        let taken: Vec<_> = servers.iter().map(|(taken, _)| taken.get()).collect();
        assert_eq!(taken, [1_000, 3_000], "{transport}");
        assert!(world.client.tasks[1].done.is_some(), "{transport}");
        let came = servers[0].1.borrow();
        let last = came.iter().rfind(|(kind, _)| *kind == 1).unwrap().1;
        assert!(came.contains(&(3, last)), "{transport}: {came:?}");
        assert!(!came.contains(&(0, last)), "{transport}: {came:?}");
    }
}

/// So many requests with a pause before each, and how many connections they took.
fn with_pauses(transport: &str, path: Path, answers_late: bool) -> u64 {
    let tasks: Vec<_> = (0..100).map(|number| (number * 3_000, 1_000)).collect();
    let mut world = World::new(1, Phone::new(transport, &tasks));
    let id = world.add_server(path);
    world.listen(id, move || {
        let mut echo = Echo::new();
        echo.answers_late = answers_late;
        Box::new(echo)
    });
    world.run(Duration::from_secs(330));
    let done = world.client.tasks.iter().filter(|task| task.done.is_some());
    assert_eq!(done.count(), 100, "{transport}");
    world.usage().connections
}

#[test]
fn a_server_that_answers_with_the_target_is_not_tried_again() {
    for transport in TRYING {
        for delay in [40, 150] {
            let path = Path {
                delay: Duration::from_millis(delay),
                ..Path::default()
            };
            let connections = with_pauses(transport, path, true);
            assert!(connections <= 2, "{transport}, {delay} ms: {connections}");
        }
    }
}

/// A `GET` that was lost arrives together with the `PING` behind it, and the answer to the `PING` is first.
#[test]
fn a_ping_answered_before_the_request_is_no_proof() {
    let path = Path {
        loss: 20,
        ..Path::default()
    };
    let run =
        |transport: &str, client: Option<NewMachine>, seed, asked_before: &Rc<Cell<usize>>| {
            let tasks: Vec<_> = (0..100).map(|number| (number * 3_000, 1_000)).collect();
            let mut world = World::new(seed, Phone::new(transport, &tasks));
            if let Some(client) = client {
                world.client.machine = client(transport);
            }
            let id = world.add_server(path.clone());
            let asked_before = asked_before.clone();
            world.listen(id, move || {
                let mut echo = Echo::new();
                echo.thinks = Duration::from_millis(5);
                echo.asked_before = asked_before.clone();
                Box::new(echo)
            });
            world.run(Duration::from_secs(330));
            let done = world.client.tasks.iter().filter(|task| task.done.is_some());
            assert_eq!(done.count(), 100, "{transport}, seed {seed}");
            world.usage().connections
        };
    for transport in TRYING {
        let asked_before = Rc::default();
        let connections: u64 = (0..5)
            .map(|seed| run(transport, None, seed, &asked_before))
            .sum();
        assert_eq!(asked_before.get(), 0, "{transport}");
        let asking: u64 = (0..5)
            .map(|seed| run(transport, Some(asking_first), seed, &Rc::default()))
            .sum();
        // One more for every hundred requests.
        assert!(
            connections <= asking + 5,
            "{transport}: {connections}, asking first {asking}"
        );
    }
}

/// The application cancels three requests of four before the server says anything, and then it answers only
/// the `PING` behind them.
#[test]
fn a_cancelled_request_shows_nothing_about_the_server() {
    for transport in TRYING {
        for pause in [3_000, 12_000] {
            let tasks: Vec<_> = (0..20).map(|number| (number * pause, 1_000)).collect();
            let mut world = World::new(1, Phone::new(transport, &tasks));
            // Only wakes the phone up.
            let cancelled = (0..20).filter(|number| number % 4 > 0);
            world.client.speech = cancelled
                .map(|number| (Duration::from_millis(number * pause + 21), usize::MAX))
                .collect();
            let id = world.add_server(Path::default());
            let asked_before = Rc::new(Cell::new(0));
            let copy = asked_before.clone();
            world.listen(id, move || {
                let mut echo = Echo::new();
                echo.asked_before = copy.clone();
                echo.thinks = Duration::from_millis(30);
                Box::new(echo)
            });
            for number in 0..20 {
                let at = number * pause;
                world.run(Duration::from_millis(at + 20));
                if number % 4 > 0 {
                    let stream = world.client.tasks[number as usize].stream.unwrap();
                    world.client.streams.get_mut(stream).unwrap().abandoned = true;
                    world.client.tasks[number as usize].done = Some(Duration::ZERO);
                }
            }
            world.run(Duration::from_millis(20 * pause));
            assert!(world.client.tasks.iter().all(|task| task.done.is_some()));
            assert_eq!(asked_before.get(), 0, "{transport}, {pause}");
            assert_eq!(world.usage().connections, 1, "{transport}, {pause}");
        }
    }
}

#[test]
fn a_slow_line_is_not_taken_for_a_dead_one_after_pauses() {
    for transport in TRYING {
        let path = Path {
            rate: Some(12_000),
            queue: Duration::from_secs(3),
            ..Path::default()
        };
        let connections = with_pauses(transport, path, false);
        assert!(connections <= 2, "{transport}: {connections}");
    }
}

#[test]
fn many_requests_after_a_pause_open_few_connections() {
    let at_once: Vec<_> = (0..12).map(|number| (5_000 + number, 1_000)).collect();
    let in_a_row: Vec<_> = (0..28)
        .map(|number| (5_000 + number * 700, 1_000))
        .collect();
    for transport in TRYING {
        for delay in [40, 150] {
            for (requests, most) in [(&at_once, 3), (&in_a_row, 4)] {
                let mut tasks = vec![(0, 1_000)];
                tasks.extend(requests);
                let path = Path {
                    delay: Duration::from_millis(delay),
                    ..Path::default()
                };
                let mut world = world(1, transport, path, &tasks);
                world.client.silence_at = Duration::from_millis(1_500);
                world.run(Duration::from_secs(40));
                for task in &world.client.tasks {
                    let took = task.done.expect(transport) - task.at;
                    let what = format!("{transport}, {delay} ms, {:?}", task.at);
                    assert!(took < Duration::from_secs(2), "{what}: {took:?}");
                }
                let connections = world.usage().connections;
                assert!(
                    connections <= most,
                    "{transport}, {delay} ms: {connections}"
                );
            }
        }
    }
}

/// The request right after the silence is lost: nobody could know. The next one must not be.
#[test]
fn a_request_without_answer_warns_the_next() {
    for transport in MODES {
        let tasks = [(0, 1_000), (500, 1_000), (1_010, 1_000), (4_000, 1_000)];
        let (took, connections) = after_silence(transport, false, &tasks);
        assert!(took < Duration::from_millis(500), "{transport}: {took:?}");
        assert_eq!(connections, 2, "{transport}");
    }
}

/// The application goes on talking after the network died, and nobody can pay for another
/// connection. The upload takes the only one there is.
#[test]
fn an_upload_without_a_second_connection_does_not_spin() {
    for transport in MODES {
        let tasks = [(0, 2_000), (4_000, 1_000), (6_000, 1_000)];
        let mut world = world(1, transport, Path::default(), &tasks);
        world.client.silence_at = Duration::from_secs(1);
        world.client.allowed = 1;
        world.client.endures = true;
        world.client.tasks[0].pause_after = 1_000;
        world.run(Duration::from_millis(5_990));
        assert_eq!(world.client.tasks[0].received, 1_000, "{transport}");
        world.client.tasks[0].pause_after = usize::MAX;
        world.run(Duration::from_secs(10));
        assert_eq!(world.client.tasks[0].sent, 2_000, "{transport}");
        assert_eq!(world.usage().connections, 1, "{transport}");
    }
}

/// The requests of the first connection ask both, and then the network forgets the second. A request
/// that may not be sent twice does not go there without a question.
#[test]
fn a_forgotten_connection_beside_a_used_one_takes_no_request() {
    let extra = "%7B%22xmux%22:%7B%22maxConnections%22:2%7D%7D";
    for mode in ["stream-one", "stream-up", "packet-up"] {
        let transport = format!("type=xhttp&path=/p&mode={mode}&extra={extra}");
        let mut tasks = vec![(0, 1_000), (100, 1_000)];
        tasks.extend((1..5).map(|number| (number * 4_000, 1_000)));
        tasks.extend([(20_000, 1_000), (20_500, 1_000)]);
        let mut world = world(1, &transport, Path::default(), &tasks);
        // It keeps the first connection busy, so the last request prefers the other.
        world.client.tasks[6].pause_after = 500;
        world.run(Duration::from_secs(18));
        assert!(
            world.client.tasks[..6]
                .iter()
                .all(|task| task.done.is_some())
        );
        assert_eq!(world.client.connections.len(), 2, "{mode}");
        let second = world.client.connections.values().nth(1).copied();
        world.client.silent.extend(second);
        world.run(Duration::from_secs(30));
        let last = &world.client.tasks[7];
        let took = last.done.expect(mode) - last.at;
        assert!(took < Duration::from_millis(1_500), "{mode}: {took:?}");
    }
}

/// The connection opened instead of the silent one died too. It had more patience, but not
/// without end.
#[test]
fn a_replacement_that_dies_is_replaced() {
    for transport in MODES {
        let tasks = [(0, 1_000), (3_000, 1_000), (8_000, 1_000)];
        let mut world = world(1, transport, Path::default(), &tasks);
        world.client.silence_at = Duration::from_secs(1);
        world.run(Duration::from_secs(4));
        world.client.silence_at = Duration::from_secs(5);
        world.run(Duration::from_secs(14));
        let last = &world.client.tasks[2];
        let took = last.done.expect(transport) - last.at;
        // 4.5 s of patience, a connection and the answer.
        assert!(took < Duration::from_secs(5), "{transport}: {took:?}");
        assert_eq!(world.usage().connections, 3, "{transport}");
    }
}

/// Runs `tasks` that may be sent twice; the network dies at `silence_at`.
fn rescued(transport: &str, silence_at: u64, tasks: &[(u64, usize)]) -> World<Phone> {
    let mut world = world(1, transport, Path::default(), tasks);
    world.client.silence_at = Duration::from_millis(silence_at);
    world.client.replays = true;
    world.run(Duration::from_secs(10));
    world
}

/// The request right after the silence is not lost if it may be sent twice.
#[test]
fn a_lost_request_goes_out_again() {
    for transport in MODES {
        for before in [vec![], vec![(700, 1_000), (800, 1_000), (900, 1_000)]] {
            let mut tasks = vec![(0, 1_000), (500, 1_000)];
            tasks.extend(before);
            tasks.push((1_010, 1_000));
            let world = rescued(transport, 1_000, &tasks);
            let last = world.client.tasks.last().unwrap();
            let took = last.done.expect(transport) - last.at;
            assert!(took < Duration::from_millis(700), "{transport}: {took:?}");
            assert_eq!(world.usage().connections, 2, "{transport}");
        }
    }
}

/// A request is lost right after an answer and saved on another connection, so nobody uses the dead one any more. It
/// does not stay in doubt for ever, but for 30 s: later the other dies too, and the next request goes to a third
/// without delay.
#[test]
fn a_connection_a_request_was_saved_from_is_asked() {
    for transport in TRYING {
        let tasks = [(0, 1_000), (500, 1_000), (40_000, 1_000)];
        let mut world = rescued(transport, 490, &tasks);
        assert!(world.client.tasks[1].done.is_some(), "{transport}");
        assert_eq!(world.usage().connections, 2, "{transport}");
        world.run(Duration::from_secs(39));
        let present: Vec<_> = world.client.connections.values().copied().collect();
        world.client.silent.extend(&present);
        world.run(Duration::from_secs(60));
        let last = &world.client.tasks[2];
        let took = last.done.expect(transport) - last.at;
        assert!(took < Duration::from_millis(500), "{transport}: {took:?}");
        assert_eq!(present.len(), 1, "{transport}");
    }
}

/// The same, but the other dies while the first is still asked, if it is still there. Nobody uses that one, so it
/// delays nobody.
#[test]
fn a_connection_a_request_was_saved_from_delays_nobody() {
    let found = MODES.map(|transport| {
        let tasks = [(0, 1_000), (500, 1_000), (20_000, 1_000)];
        let mut world = rescued(transport, 490, &tasks);
        world.run(Duration::from_secs(19));
        let present: Vec<_> = world.client.connections.values().copied().collect();
        world.client.silent.extend(&present);
        world.run(Duration::from_secs(40));
        let last = &world.client.tasks[2];
        let took = last.done.expect(transport) - last.at;
        (present.len(), world.usage().connections, took)
    });
    let is_quick =
        |&(_, all, took): &(usize, _, Duration)| all == 3 && took < Duration::from_millis(500);
    assert!(found.iter().all(is_quick), "{MODES:?}: {found:?}");
    let present = found.map(|(present, ..)| present);
    assert_eq!(present, [1, 2, 2, 1, 1], "{MODES:?}");
}

/// Many are lost at once: one connection saves them all.
#[test]
fn one_connection_saves_all() {
    for transport in MODES {
        let mut tasks = vec![(0, 1_000)];
        tasks.extend((0..10).map(|number| (1_001 + number, 1_000)));
        let world = rescued(transport, 1_000, &tasks);
        for task in &world.client.tasks {
            let took = task.done.expect(transport) - task.at;
            assert!(took < Duration::from_millis(700), "{transport}: {took:?}");
        }
        assert_eq!(world.usage().connections, 2, "{transport}");
    }
}

/// Both connections die, and the second looks as alive as the first did.
#[test]
fn a_request_is_not_saved_on_another_dead_connection() {
    let extra = "%7B%22xmux%22:%7B%22maxConnections%22:2%7D%7D";
    for mode in ["stream-one", "stream-up", "packet-up"] {
        let transport = format!("type=xhttp&path=/p&mode={mode}&extra={extra}");
        let tasks = [
            (0, 1_000),
            (100, 1_000),
            (900, 1_000),
            (910, 1_000),
            (1_010, 1_000),
        ];
        let world = rescued(&transport, 1_000, &tasks);
        let last = world.client.tasks.last().unwrap();
        let took = last.done.expect(mode) - last.at;
        assert!(took < Duration::from_millis(500), "{mode}: {took:?}");
        assert_eq!(world.usage().connections, 3, "{mode}");
    }
}

/// The network dies under an upload that has filled the system's buffer.
#[test]
fn a_request_beside_a_stuck_upload_is_saved() {
    for transport in MODES {
        let mut world = world(
            1,
            transport,
            Path::default(),
            &[(0, 900_000), (1_010, 1_000)],
        );
        world.client.silence_at = Duration::from_millis(1_000);
        world.client.replays = true;
        world.client.is_full = true;
        world.run(Duration::from_secs(10));
        let last = &world.client.tasks[1];
        let took = last.done.expect(transport) - last.at;
        assert!(took < Duration::from_millis(1_500), "{transport}: {took:?}");
        assert_eq!(world.usage().connections, 2, "{transport}");
    }
}

/// The server got the request and answers the `PING`, but the target thinks for long.
#[test]
fn a_slow_target_does_not_ask_twice() {
    for transport in MODES {
        let mut world = World::new(1, Phone::new(transport, &[(0, 1_000), (100, 1_000)]));
        world.client.replays = true;
        let id = world.add_server(Path::default());
        world.listen(id, || {
            let mut echo = Echo::new();
            echo.holds = 1_100;
            Box::new(echo)
        });
        world.run(Duration::from_secs(10));
        assert_eq!(world.usage().connections, 1, "{transport}");
    }
}

/// The first connection took five seconds to open. That is not the usual round trip.
#[test]
fn a_slow_start_delays_the_rescue_by_seconds_at_most() {
    for transport in MODES {
        for asked_after in [10, 400] {
            let tasks = [(0, 1_000), (6_000 + asked_after, 1_000)];
            let mut world = World::new(1, Phone::new(transport, &tasks));
            world.client.silence_at = Duration::from_secs(6);
            let id = world.add_server(Path::default());
            let is_first = std::cell::Cell::new(true);
            world.listen(id, move || {
                let mut echo = Echo::new();
                if is_first.replace(false) {
                    echo.sleeps = Duration::from_secs(5);
                }
                Box::new(echo)
            });
            // Nobody saves the first request: it would get a connection of its own.
            world.run(Duration::from_millis(5_500));
            world.client.replays = true;
            world.run(Duration::from_secs(20));
            let last = &world.client.tasks[1];
            let took = last.done.expect(transport) - last.at;
            // Not by three times those five seconds. Sooner would cost connections on a
            // slow network, whose first round trip is as long.
            assert!(took < Duration::from_secs(5), "{transport}: {took:?}");
        }
    }
}

/// The server has the request and says it is alive, and then the network dies.
#[test]
fn a_request_that_waits_for_its_target_is_saved() {
    for transport in MODES {
        for silence_at in [300, 900, 2_500] {
            // gRPC servers do not like to be asked for the third time.
            if silence_at > 2_000 && transport.contains("grpc") {
                continue;
            }
            let mut world = World::new(1, Phone::new(transport, &[(0, 1_000)]));
            world.client.replays = true;
            world.client.silence_at = Duration::from_millis(silence_at);
            let id = world.add_server(Path::default());
            let is_first = std::cell::Cell::new(true);
            world.listen(id, move || {
                let mut echo = Echo::new();
                if is_first.replace(false) {
                    echo.holds = usize::MAX;
                }
                Box::new(echo)
            });
            world.run(Duration::from_secs(12));
            let done = world.client.tasks[0].done.expect(transport);
            assert!(done < Duration::from_secs(5), "{transport}: {done:?}");
            assert_eq!(world.usage().connections, 2, "{transport}");
        }
    }
}

/// Connections opened for nothing on networks that are bad, but alive.
#[test]
fn a_bad_network_is_seldom_taken_for_a_dead_one() {
    for (jitter, loss, rate) in [
        (30, 0, None),
        (100, 0, None),
        (30, 20, None),
        (100, 50, None),
        (0, 0, Some(12_000)),
        (0, 0, Some(100_000)),
    ] {
        let path = Path {
            jitter: Duration::from_millis(jitter),
            loss,
            rate,
            ..Path::default()
        };
        for transport in MODES {
            let (mut plain, mut saving, mut asking) = (0, 0, 0);
            // An upload beside small requests, one a second.
            let mut tasks = vec![(0, 60_000)];
            tasks.extend((1..20).map(|number| (number * 1_000 + 500, 500)));
            for seed in 0..20 {
                if TRYING.contains(&transport) && loss > 0 {
                    let mut world = world(seed, transport, path.clone(), &tasks);
                    world.client.machine = asking_first(transport);
                    world.client.replays = true;
                    world.run(Duration::from_secs(60));
                    asking += world.usage().connections;
                }
                for replays in [false, true] {
                    let mut world = world(seed, transport, path.clone(), &tasks);
                    world.client.replays = replays;
                    world.run(Duration::from_secs(60));
                    let all = world.client.tasks.iter().all(|task| task.done.is_some());
                    assert!(all, "{transport} {jitter} {loss} {rate:?} seed {seed}");
                    let count = world.usage().connections;
                    // One for every request at most.
                    assert!(
                        count <= 1 + 20,
                        "{transport} {jitter} {loss} {rate:?} seed {seed}"
                    );
                    *(if replays { &mut saving } else { &mut plain }) += count;
                }
            }
            println!(
                "jitter {jitter} ms, loss {loss}/1000, rate {rate:?}, {transport}: \
                 connections in 20 runs of 20 requests: {plain}, with rescue {saving}"
            );
            // A slow network loses nothing: there one more connection only takes its share.
            // Without a question first, one more for every hundred requests.
            let most = match asking {
                0 if loss > 0 => plain * 3 / 2,
                0 => plain,
                _ => asking + 4,
            };
            assert!(
                saving <= most,
                "{transport} {jitter} {loss} {rate:?}: {plain}, with rescue {saving}, asking first {asking}"
            );
        }
    }
}

#[test]
fn a_change_of_network_costs_the_next_request_nothing() {
    for transport in MODES {
        let tasks = [(0, 1_000), (500, 1_000), (1_010, 1_000)];
        let (took, connections) = after_silence(transport, true, &tasks);
        assert!(took < Duration::from_millis(500), "{transport}: {took:?}");
        assert_eq!(connections, 2, "{transport}");
    }
}

/// Nobody uses the connection of the former network, and the one opened instead of it falls silent. The next
/// request goes to another as soon as if the former had never been there.
#[test]
fn a_connection_left_behind_delays_nobody() {
    for transport in TRYING {
        // Without a former one; with one whose request was over before the change; or was dropped after it.
        for (has_former, is_dropped) in [(false, false), (true, false), (true, true)] {
            let mut tasks = vec![(2_000, 1_000), (5_000, 1_000)];
            if has_former {
                tasks.insert(0, (0, 1_000));
            }
            let mut world = world(1, transport, Path::default(), &tasks);
            if has_former {
                world.client.silence_at = Duration::from_secs(1);
                world.client.is_told = true;
            }
            if is_dropped {
                world.client.tasks[0].pause_after = 500;
                world.run(Duration::from_millis(1_020));
                let stream = world.client.tasks[0].stream.unwrap();
                world.client.streams.get_mut(stream).unwrap().abandoned = true;
                world.client.tasks[0].done = Some(Duration::ZERO);
            }
            world.run(Duration::from_secs(3));
            let present: Vec<_> = world.client.connections.values().copied().collect();
            world.client.silent.extend(present);
            world.run(Duration::from_secs(20));
            let last = world.client.tasks.last().unwrap();
            let took = last.done.expect(transport) - last.at;
            assert!(
                took < Duration::from_millis(500),
                "{transport}, {has_former}, {is_dropped}: {took:?}"
            );
        }
    }
}

/// Two requests go out right after a word of the server, the line dies, and the application cancels the first,
/// before its answer is late or after. The second gets its error in time.
#[test]
fn a_cancelled_request_does_not_leave_another_waiting() {
    for transport in TRYING {
        for cancelled_at in [3_530, 5_000] {
            // The second shows that the server answers before it has the data.
            let tasks = [(0, 1_000), (3_000, 1_000), (3_500, 1_000), (3_510, 1_000)];
            let mut world = world(1, transport, Path::default(), &tasks);
            world.client.silence_at = Duration::from_millis(3_490);
            world.client.endures = true;
            world.run(Duration::from_millis(cancelled_at));
            let [first, second] = [2, 3].map(|task| world.client.tasks[task].stream.unwrap());
            world.client.streams.get_mut(first).unwrap().abandoned = true;
            world.client.tasks[2].done = Some(Duration::ZERO);
            let mut has_failed = |second_of_world| {
                world.run(Duration::from_secs(second_of_world));
                let entry = world.client.streams.get(second).unwrap();
                matches!(entry.state, StreamState::Failed(_))
            };
            assert!(!has_failed(30), "{transport}, {cancelled_at}");
            assert!(has_failed(36), "{transport}, {cancelled_at}");
        }
    }
}

#[test]
fn a_slow_server_is_not_a_dead_one() {
    let path = Path {
        delay: Duration::from_millis(400),
        ..Path::default()
    };
    for transport in MODES {
        let tasks = [(0, 1_000), (4_000, 1_000), (9_000, 1_000), (9_100, 1_000)];
        let mut world = world(1, transport, path.clone(), &tasks);
        world.run(Duration::from_secs(30));
        let all = world.client.tasks.iter().all(|task| task.done.is_some());
        assert!(all, "{transport}");
        assert_eq!(world.usage().connections, 1, "{transport}");
    }
}

/// Five seconds of upload stand before every question, and the server is silent until it has
/// them all. Requests meanwhile may get one more connection, not one each.
#[test]
fn a_full_queue_does_not_open_connections_without_end() {
    const SIZE: usize = 60_000;
    let path = Path {
        rate: Some(12_000),
        ..Path::default()
    };
    let mut tasks = vec![(0, SIZE)];
    tasks.extend((0..6).map(|number| (1_000 + number * 700, 500)));
    for transport in MODES {
        let mut world = World::new(1, Phone::new(transport, &tasks));
        let id = world.add_server(path.clone());
        let is_first = std::cell::Cell::new(true);
        world.listen(id, move || {
            let mut echo = Echo::new();
            echo.holds = if is_first.replace(false) { SIZE } else { 0 };
            Box::new(echo)
        });
        world.run(Duration::from_secs(60));
        let all = world.client.tasks.iter().all(|task| task.done.is_some());
        assert!(all, "{transport}");
        let connections = world.usage().connections;
        assert!(connections <= 2, "{transport}: {connections}");
    }
}

/// Connections open, and nobody ever speaks.
#[test]
fn silence_everywhere_does_not_open_connections_without_end() {
    let tasks: Vec<_> = (0..10).map(|number| (number * 1_200, 1_000)).collect();
    for transport in MODES {
        let mut world = World::new(1, Phone::new(transport, &tasks));
        world.add_server(Path::default());
        world.run(Duration::from_secs(14));
        assert_eq!(world.usage().connections, 3, "{transport}");
    }
}

/// The connection has carried its requests and nobody pays for another: the upload goes on.
#[test]
fn an_upload_outlives_its_connections_share() {
    let extra = "%7B%22scMaxEachPostBytes%22:5000,%22xmux%22:%7B%22hMaxRequestTimes%22:3%7D%7D";
    let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
    let mut world = world(1, &transport, Path::default(), &[(0, 100_000)]);
    world.client.allowed = 1;
    world.client.failing_renewals = usize::MAX;
    world.run(Duration::from_secs(60));
    assert!(world.client.tasks[0].done.is_some());
    assert_eq!(world.usage().connections, 1);
}

/// An upload that wears out connection after connection still gets the answers to its last requests
/// on each, and the server gets it whole. A stream that failed is a panic in `Phone::work`.
#[test]
fn an_upload_moves_on_without_losing_answers() {
    let extra = "%7B%22scMaxEachPostBytes%22:5000,%22xmux%22:%7B%22hMaxRequestTimes%22:3%7D%7D";
    let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
    let mut world = World::new(1, Phone::new(&transport, &[(0, 100_000)]));
    let server = world.add_server(Path::default());
    // The opening pays for the first connection only.
    world.client.allowed = 1;
    let posts = Posts::default();
    let taken = posts.clone();
    world.listen(server, move || {
        let mut echo = Echo::new();
        echo.posts = taken.clone();
        Box::new(echo)
    });
    // Only what comes over the download's connection comes back: the server's side is compared.
    world.client.tasks[0].is_echoed = false;
    world.run(Duration::from_secs(60));
    let arrived: Vec<u8> = posts.borrow().values().flatten().copied().collect();
    let sent: Vec<u8> = (0..100_000_usize).map(|place| (place * 7) as u8).collect();
    assert!(arrived == sent, "{} bytes arrived", arrived.len());
    // The third one opens when the second has carried its share.
    assert!(world.usage().connections > 2);
}

/// Enough for all that an upload of [`wearing`] may wait for.
const TO_END: Duration = Duration::from_secs(200);

/// Uploads of 2400 `POST`s each, one every 10 ms, over connections that carry 600 requests by our
/// count. Only the first one is paid by an opening; `failing` of the next ones do not open. `share`:
/// what the server takes over one. How many `POST`s arrived, and the most over one connection.
fn wearing(
    uploads: usize,
    failing: usize,
    share: usize,
    until: Duration,
) -> (World<Phone>, usize, usize) {
    wearing_until_one_ends(uploads, failing, share, until, usize::MAX)
}

/// The same, and the server ends the first download after `ends_after` bytes.
fn wearing_until_one_ends(
    uploads: usize,
    failing: usize,
    share: usize,
    until: Duration,
    ends_after: usize,
) -> (World<Phone>, usize, usize) {
    wearing_over(uploads, failing, until, move |echo| {
        echo.share = share;
        (echo.ends_after, echo.ends_first) = (ends_after, true);
    })
}

/// The same with servers that `change` makes what they are.
fn wearing_over(
    uploads: usize,
    failing: usize,
    until: Duration,
    change: impl Fn(&mut Echo) + 'static,
) -> (World<Phone>, usize, usize) {
    let extra = "%7B%22scMaxEachPostBytes%22:1000,%22scMinPostsIntervalMs%22:10,%22xmux%22:%7B%22hMaxRequestTimes%22:600%7D%7D";
    let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
    let tasks = vec![(0, 2_400_000); uploads];
    let mut world = World::new(1, Phone::new(&transport, &tasks));
    let server = world.add_server(Path::default());
    world.client.allowed = 1;
    world.client.failing_renewals = failing;
    world.client.endures = true;
    let taken = Rc::new(RefCell::new(Vec::<Heard>::new()));
    let connections = taken.clone();
    world.listen(server, move || {
        let mut echo = Echo::new();
        change(&mut echo);
        connections.borrow_mut().push(echo.heard.clone());
        Box::new(echo)
    });
    for task in &mut world.client.tasks {
        task.is_echoed = false;
    }
    world.run(until);
    let each: Vec<usize> = taken
        .borrow()
        .iter()
        .map(|one| one.borrow().len())
        .collect();
    let most = each.iter().copied().max().unwrap_or(0);
    (world, each.iter().sum(), most)
}

/// Uploads in pieces of 1000 bytes, one every 10 ms and each a `POST` of its own, to a server whose
/// connections are made by `echo`, which gets their number. What arrived, by numbers, and how many
/// requests each connection refused.
fn pieces(
    tasks: &[(u64, usize)],
    requests: u32,
    until: Duration,
    echo: impl Fn(usize) -> Echo + 'static,
) -> (World<Phone>, Posts, Vec<usize>) {
    pieces_over(1, Path::default(), tasks, requests, until, echo)
}

fn pieces_over(
    seed: u64,
    path: Path,
    tasks: &[(u64, usize)],
    requests: u32,
    until: Duration,
    echo: impl Fn(usize) -> Echo + 'static,
) -> (World<Phone>, Posts, Vec<usize>) {
    let usual: NewMachine = |transport| machine(transport, Second::Crowded);
    pieces_of(seed, path, tasks, requests, until, usual, echo)
}

fn pieces_of(
    seed: u64,
    path: Path,
    tasks: &[(u64, usize)],
    requests: u32,
    until: Duration,
    client: NewMachine,
    echo: impl Fn(usize) -> Echo + 'static,
) -> (World<Phone>, Posts, Vec<usize>) {
    let extra = format!(
        "%7B%22scMaxEachPostBytes%22:1000,%22scMinPostsIntervalMs%22:10,%22xmux%22:%7B%22hMaxRequestTimes%22:{requests}%7D%7D"
    );
    let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
    let mut world = World::new(seed, Phone::new(&transport, tasks));
    world.client.machine = client(&transport);
    let server = world.add_server(path);
    world.client.endures = true;
    for task in &mut world.client.tasks {
        task.is_echoed = false;
    }
    let posts = Posts::default();
    let taken = posts.clone();
    let refused = Rc::new(RefCell::new(Vec::<Rc<Cell<usize>>>::new()));
    let connections = refused.clone();
    world.listen(server, move || {
        let mut echo = echo(connections.borrow().len());
        echo.posts = taken.clone();
        connections.borrow_mut().push(echo.refused.clone());
        Box::new(echo)
    });
    world.run(until);
    let refused = refused.borrow().iter().map(|one| one.get()).collect();
    (world, posts, refused)
}

/// One upload of 300 pieces.
fn in_pieces(echo: impl Fn(usize) -> Echo + 'static) -> (World<Phone>, Posts) {
    let (world, posts, _) = pieces(&[(0, 300_000)], 600, Duration::from_secs(120), echo);
    (world, posts)
}

/// Every piece is there, once and in its place.
fn is_whole(posts: &Posts, pieces: u32) -> bool {
    let posts = posts.borrow();
    let all: Vec<u8> = posts.values().flatten().copied().collect();
    posts.keys().copied().eq(0..pieces)
        && posts.values().all(|body| body.len() == 1000)
        && all
            .iter()
            .enumerate()
            .all(|(place, got)| *got == (place * 7) as u8)
}

/// Nothing arrived twice, whatever became of the rest.
fn is_nothing_doubled(posts: &Posts) -> bool {
    posts.borrow().values().all(|body| body.len() <= 1000)
}

/// Several `POST`s are on their way when the server says that it takes no more.
#[test]
fn what_a_leaving_server_refused_goes_out_again() {
    let (world, posts) = in_pieces(|_| Echo {
        share: 100,
        ..Echo::new()
    });
    assert!(!has_failed(&world));
    assert!(is_whole(&posts, 300), "{:?}", posts.borrow().keys());
    assert!((4..=6).contains(&world.usage().connections));
}

/// How an upload of 1000 pieces went over connections that carry `share` requests each.
struct Replaced {
    renewals: usize,
    /// The most connections at a time.
    most: usize,
    /// The longest time there were more than two.
    worst: Duration,
    /// What there was when there were more than three: the age of each connection and its state.
    crowded: Vec<String>,
}

/// Every piece arrives once, or this is a panic.
fn replaced(seed: u64, path: Path, share: u32, end: Duration) -> Replaced {
    let usual: NewMachine = |transport| machine(transport, Second::Crowded);
    replaced_by(seed, path, share, end, usual)
}

type NewMachine = fn(&str) -> Box<dyn Multiplexer>;

fn replaced_by(seed: u64, path: Path, share: u32, end: Duration, client: NewMachine) -> Replaced {
    const STEP: Duration = Duration::from_millis(5);
    let mut until = Duration::from_secs(1);
    let tasks = [(0, 1_000_000)];
    let (mut world, posts, _) =
        pieces_of(seed, path, &tasks, share, until, client, |_| Echo::new());
    let (mut most, mut now, mut worst) = (0, Duration::ZERO, Duration::ZERO);
    let mut crowded = Vec::new();
    while until < end {
        until += STEP;
        world.run(until);
        let client = &mut world.client;
        let alive = client.connections.len();
        if alive > 3 && alive > most {
            let time = client.now.unwrap();
            for (link, connection) in &client.connections {
                let age = client.dialed.get(connection).map(|at| time - *at);
                client.links.drive(*link, |entry| {
                    let waits = entry.pipes.up.len();
                    let state = &entry.state;
                    crowded.push(format!(
                        "{until:?}: {link:?} {age:?} {state:?} {waits} wait"
                    ));
                    false
                });
            }
        }
        most = most.max(alive);
        now = if alive > 2 {
            now + STEP
        } else {
            Duration::ZERO
        };
        worst = worst.max(now);
    }
    let renewals = world.client.renewals;
    println!("{share}, seed {seed}: {renewals} renewals, at most {most}, three for {worst:?}");
    println!("{crowded:#?}");
    assert!(is_whole(&posts, 1_000), "{} arrived", posts.borrow().len());
    Replaced {
        renewals,
        most,
        worst,
        crowded,
    }
}

/// A slow line that loses packets: a handshake takes seconds.
fn lossy() -> Path {
    Path {
        delay: Duration::from_millis(150),
        loss: 30,
        rate: Some(60_000),
        ..Path::default()
    }
}

/// A new connection takes the place of the worn-out one: the download's own stays, and beside it there
/// is one for the upload, two only until the old one has its last answers.
#[test]
fn a_new_connection_takes_the_place_of_the_old_one() {
    let got = replaced(1, Path::default(), 100, Duration::from_secs(20));
    assert!((8..=12).contains(&got.renewals), "{}", got.renewals);
    assert!(got.most <= 3, "{:?}", got.crowded);
    assert!(got.worst < Duration::from_millis(400), "{:?}", got.worst);
}

/// On a slow line a new one may fall silent before the old one has its answers, and a fourth is opened. That
/// is chance, and not more frequent than with a question before every request.
#[test]
fn a_slow_line_seldom_brings_a_fourth_connection() {
    let usual: NewMachine = |transport| machine(transport, Second::Crowded);
    let [now, asking] = [usual, asking_first].map(|client| {
        let (mut fourth, mut long) = (Vec::new(), Vec::new());
        for seed in 1..=20 {
            let got = replaced_by(seed, lossy(), 100, Duration::from_secs(120), client);
            assert!((8..=12).contains(&got.renewals), "{}", got.renewals);
            assert!(got.most <= 4, "seed {seed}: {:?}", got.crowded);
            if got.most > 3 {
                fourth.push(seed);
            }
            if got.worst >= Duration::from_secs(5) {
                long.push((seed, got.worst));
            }
        }
        (fourth, long)
    });
    assert!(now.0.len() <= asking.0.len() + 2, "{now:?}, {asking:?}");
    assert!(now.1.len() <= asking.1.len() + 2, "{now:?}, {asking:?}");
}

/// The same where the next replacement is due before the last one has its first answer: the old ones
/// do not add up. With seed 2 the newest one falls silent while the one before it still owes answers, and
/// a fourth is opened in its stead, as before `POST`s became smaller.
#[test]
fn replacements_in_a_row_do_not_add_up() {
    let mut wrong = Vec::new();
    for (seed, most) in [(1, 3), (2, 4), (3, 3), (4, 3), (5, 3)] {
        let got = replaced(seed, lossy(), 20, Duration::from_secs(120));
        assert!(got.renewals >= 20, "{}", got.renewals);
        if got.most > most || got.worst >= Duration::from_secs(10) {
            wrong.push((seed, got.most, got.worst, got.crowded));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// An upload may be over while its last replacement still opens. The worn-out connection goes all the
/// same once it has its answers and the new one is ready, and not only with the tunnel.
#[test]
fn a_replacement_nobody_writes_to_lets_the_old_one_go() {
    let mut wrong = Vec::new();
    // Wherever the end falls: before a replacement is begun, while it opens, or after that. It opens
    // long after the last answer, which would give the upload another turn.
    for count in 40..=160 {
        let tasks = [(0, count * 1_000)];
        let end = Duration::from_secs(5);
        let (mut world, posts, _) = pieces(&tasks, 20, Duration::ZERO, |_| Echo::new());
        world.client.slow_renewals = Duration::from_millis(300);
        world.run(end);
        assert!(!has_failed(&world));
        assert!(is_whole(&posts, count as u32), "{count}");
        // The download's own and the newest one.
        let left = world.client.connections.len();
        if left > 2 {
            wrong.push((count, left));
        }
    }
    assert!(wrong.is_empty(), "pieces, connections: {wrong:?}");
}

/// The same where no replacement is begun, because two worn-out ones are there already: an upload that has
/// been silent for a while keeps no connection that has carried its share, as nobody else may use it.
#[test]
fn a_silent_upload_keeps_no_worn_out_connection() {
    const SHARE: u32 = 20;
    let (mut wrong, mut most) = (Vec::new(), 0);
    // The last answer to a connection's requests comes after the next one has carried its share, too.
    let path = Path {
        delay: Duration::from_millis(150),
        ..Path::default()
    };
    for count in 40..=160 {
        // Of every connection, in the order they came.
        let requests = Rc::new(RefCell::new(Vec::<Rc<Cell<usize>>>::new()));
        let all = requests.clone();
        let echo = move |_| {
            let echo = Echo::new();
            all.borrow_mut().push(echo.requests.clone());
            echo
        };
        let tasks = [(0, count * 1_000)];
        let (mut world, posts, _) =
            pieces_over(1, path.clone(), &tasks, SHARE, Duration::from_secs(3), echo);
        most = most.max(world.client.connections.len());
        world.run(Duration::from_secs(20));
        assert!(!has_failed(&world));
        assert!(is_whole(&posts, count as u32), "{count}");
        let left = world.client.connections.len();
        let newest = requests.borrow().last().unwrap().get();
        // The download's own stays, whatever it has carried.
        if left > 2 || left == 2 && newest >= SHARE as usize {
            wrong.push((count, left, newest));
        }
    }
    println!("at most {most} after 3 s; wrong: {wrong:?}");
    assert!(wrong.is_empty(), "pieces, connections, requests: {wrong:?}");
}

/// An application that says a little every 3 to 5 s for two hours, longer than an upload keeps what is worn
/// out: new connections come with their shares, not with the pauses.
#[test]
fn an_upload_with_pauses_opens_few_connections() {
    const PIECES: usize = 1_800;
    let count = |share: Option<usize>| {
        let xmux = share.map_or_else(String::new, |share| {
            format!(",%22xmux%22:%7B%22hMaxRequestTimes%22:{share}%7D")
        });
        let extra = format!("%7B%22scMaxEachPostBytes%22:1000{xmux}%7D");
        let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
        let mut world = World::new(1, Phone::new(&transport, &[(0, PIECES * 1_000)]));
        let server = world.add_server(Path::default());
        // What comes over another connection than the download is not sent back.
        world.client.tasks[0].is_echoed = false;
        let posts = Posts::default();
        let taken = posts.clone();
        world.listen(server, move || {
            let mut echo = Echo::new();
            echo.posts = taken.clone();
            Box::new(echo)
        });
        let mut at = Duration::ZERO;
        for one in 0..PIECES {
            world.client.speech.push((at, (one + 1) * 1_000));
            at += Duration::from_millis(3_000 + (one as u64 * 7_919) % 2_001);
        }
        let (mut opened, mut now) = (Vec::new(), Duration::ZERO);
        while now < at {
            now += Duration::from_secs(1);
            world.run(now);
            opened.resize(world.usage().connections as usize, now.as_secs());
        }
        assert!(!has_failed(&world));
        assert_eq!(posts.borrow().len(), PIECES, "each is a request of its own");
        let nearest = opened.windows(2).map(|two| two[1] - two[0]).min();
        println!(
            "share {share:?}: {} connections in {} s, the nearest two {nearest:?} s apart: {opened:?}",
            opened.len(),
            at.as_secs()
        );
        (opened.len(), nearest)
    };
    // As a link without `xmux` has it: 600 to 900 requests, half an hour to 50 minutes.
    let (opened, nearest) = count(None);
    assert!(opened <= 6, "{opened}");
    assert!(nearest.is_none_or(|nearest| nearest >= 10), "{nearest:?}");
    for share in [100, 20] {
        let (opened, _) = count(Some(share));
        assert!(opened <= PIECES / share + 2, "{share}: {opened}");
    }
}

/// Not where that one is the only way on: the first connection's server takes no more, and new ones do not
/// open. What the application says after a long silence still arrives.
#[test]
fn a_silent_upload_keeps_its_only_way_on() {
    const GAP: Duration = Duration::from_millis(20);
    let requests = Rc::new(RefCell::new(Vec::<Rc<Cell<usize>>>::new()));
    let all = requests.clone();
    let echo = move |_| {
        let echo = Echo {
            share: 985,
            ..Echo::new()
        };
        all.borrow_mut().push(echo.requests.clone());
        echo
    };
    let tasks = [(0, 10_000_000)];
    let (mut world, posts, _) = pieces_over(1, Path::default(), &tasks, 900, Duration::ZERO, echo);
    // The first one carries on until its server takes no more, and the next one works.
    world.client.slow_renewals = Duration::from_secs(3);
    world.client.speech = (0..5_000)
        .map(|one| (GAP * one, (one as usize + 1) * 1_000))
        .collect();
    let carried = |place: usize| requests.borrow().get(place).map_or(0, |one| one.get());
    let mut until = Duration::ZERO;
    while carried(1) < 910 {
        until += GAP;
        assert!(
            until < Duration::from_secs(90),
            "{} and {}",
            carried(0),
            carried(1)
        );
        world.run(until);
        if carried(1) > 0 {
            world.client.failing_renewals = usize::MAX;
        }
    }
    assert!(carried(0) >= 980, "{}", carried(0));
    let sent = world.client.tasks[0].sent;
    let again = until + Duration::from_secs(20);
    world.client.speech = vec![(Duration::ZERO, sent), (again, sent + 1_000)];
    world.run(again - GAP);
    assert_eq!(posts.borrow().len() * 1_000, sent, "something waits");
    let before = carried(1);
    world.run(again + Duration::from_secs(5));
    assert!(!has_failed(&world));
    assert_eq!(
        posts.borrow().len() * 1_000,
        sent + 1_000,
        "it did not arrive"
    );
    assert_eq!(carried(1), before + 1);
}

/// Uploads that never end send `size` bytes together over a fast line, and a connection carries a tenth
/// of the usual share of requests, so this is what ten times as much is with the usual one. How many
/// connections there were, how many of them in place of worn-out ones, and how many `POST`s.
fn crowd(uploads: usize, size: usize) -> (u64, usize, usize) {
    let extra = "%7B%22xmux%22:%7B%22maxConcurrency%22:%2216-32%22,%22hMaxRequestTimes%22:%2260-90%22%7D%7D";
    let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
    let tasks = vec![(0, 1_000_000_000); uploads];
    let mut world = World::new(1, Phone::new(&transport, &tasks));
    let server = world.add_server(Path {
        delay: Duration::from_millis(25),
        rate: Some(62_500_000),
        ..Path::default()
    });
    let (requests, posts) = (Rc::new(Cell::new(0)), Posts::default());
    let (count, taken) = (requests.clone(), posts.clone());
    world.listen(server, move || {
        Box::new(Echo {
            requests: count.clone(),
            posts: taken.clone(),
            // It never gives more: enough for all.
            window: 1_000_000_000,
            ..Echo::new()
        })
    });
    for task in &mut world.client.tasks {
        task.is_echoed = false;
    }
    let (mut until, mut arrived) = (Duration::ZERO, 0);
    while arrived < size {
        until += Duration::from_millis(100);
        assert!(until < Duration::from_secs(120), "{arrived} arrived");
        world.run(until);
        let new = std::mem::take(&mut *posts.borrow_mut());
        arrived += new.values().map(Vec::len).sum::<usize>();
    }
    println!("{uploads} uploads: {arrived} arrived in {until:?}");
    let renewals = world.client.renewals;
    (world.usage().connections, renewals, requests.get())
}

/// Smaller requests wear a connection out sooner, but not by much. As many bytes as 500 Mbit/s carry in 20 s,
/// scaled, but not so fast: here a connection gets no more than 21 Mbit/s, see `Path::rate` of the simulated
/// network. So this counts connections for that many bytes and says nothing about a crowd on a line that is
/// really so fast. With requests of 512 KiB there were 4 connections for 12 uploads and 5 for 28, measured here.
#[test]
fn a_crowd_of_uploads_opens_few_connections() {
    let mut wrong = Vec::new();
    for (uploads, before, more) in [(12, 4, 2), (28, 5, 3)] {
        let (connections, renewals, requests) = crowd(uploads, 250 * 512 * 1024);
        println!("{connections} connections, {renewals} renewals, {requests} requests");
        assert!(renewals >= 2, "{uploads}: nothing wore out");
        if connections > before + more {
            wrong.push((uploads, connections));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// What waits for the next `POST` and what is left of the one on its way out count together, however
/// the server's window cuts it, and an upload of any size gets to its end.
#[test]
fn an_upload_holds_no_more_than_one_post() {
    const KB: usize = 1024;
    let run = |size: usize, window: usize, until: u64| {
        let transport = "type=xhttp&path=/p&mode=packet-up";
        let mut world = World::new(1, Phone::new(transport, &[(0, size)]));
        let server = world.add_server(Path {
            rate: Some(2_000_000),
            ..Path::default()
        });
        let posts = Posts::default();
        let taken = posts.clone();
        world.listen(server, move || {
            Box::new(Echo {
                posts: taken.clone(),
                window,
                ..Echo::new()
            })
        });
        world.client.tasks[0].is_echoed = false;
        world.run(Duration::from_secs(until));
        let arrived: Vec<u8> = posts.borrow().values().flatten().copied().collect();
        (world.client.tasks[0].sent, arrived)
    };
    // The window closes in the middle of a request and never opens again.
    for window in [100_000, 400_000, 700_000] {
        let (sent, arrived) = run(5_000_000, window, 5);
        let held = sent - arrived.len();
        println!("{window}: {held} held");
        // The queue above, and a write that found the last byte of room in each.
        assert!(held < 352 * KB + 64 * KB + 2 * 5_000, "{window}: {held}");
    }
    // It opens as fast as the server reads: what is left at the end is smaller than one step.
    for size in [288, 351, 352, 353, 416, 417, 480, 800] {
        for size in [size * KB - 1, size * KB, size * KB + 1] {
            let (_, arrived) = run(size, 0, 20);
            let sent = (0..size).map(|place| (place * 7) as u8);
            assert!(
                arrived.iter().copied().eq(sent),
                "{size}: {}",
                arrived.len()
            );
        }
    }
}

/// Full queues and as many copies as there may be, all at once.
#[test]
fn an_upload_at_its_worst_holds_what_the_document_says() {
    const KB: usize = 1024;
    // Six `POST`s of 40 KiB, of which five are kept, so many milliseconds apart. Then, before the pause
    // after the last one is over, all the rest. The last piece overshoots the most when the first is one
    // byte short of the others.
    let held = |delay: u64, apart: u64, first: usize| {
        let transport = "type=xhttp&path=/p&mode=packet-up";
        let mut world = World::new(1, Phone::new(transport, &[(0, 3_000_000)]));
        let server = world.add_server(Path {
            delay: Duration::from_millis(delay),
            ..Path::default()
        });
        // It answers no `POST`, and its window closes in a large one.
        world.listen(server, move || {
            Box::new(Echo {
                is_mute: true,
                window: 400_000,
                ..Echo::new()
            })
        });
        let at = |count: u64| Duration::from_millis(500 + count * apart);
        let small = (1..=6).map(|count| (at(count), count as usize * 40 * KB));
        let rest = [(5, 240 * KB + first), (6, usize::MAX)];
        let rest = rest.map(|(later, size)| (at(6) + Duration::from_millis(later), size));
        world.client.speech = small.chain(rest).collect();
        world.client.tasks[0].pause_after = 0;
        world.client.tasks[0].is_echoed = false;
        world.client.piece = Some(32 * KB);
        HELD.set([(0, 0); 2]);
        world.run(Duration::from_secs(5));
        HELD.get()[0]
    };
    let mut worst = (0, 0);
    for delay in [1, 10, 40] {
        for apart in [35, 50, 100, 200] {
            for first in [1, 16 * KB, 32 * KB - 1, 32 * KB] {
                let held = held(delay, apart, first);
                println!("{delay} ms, {apart} ms apart, {first}: {held:?}");
                worst = worst.max(held);
            }
        }
    }
    let (held, copies) = worst;
    println!("at worst {held} bytes, {copies} of them copies");
    assert_eq!(copies, 200 * KB, "not the worst case: {held}");
    assert!(held >= 640 * KB, "not the worst case: {held}");
    assert!(held <= 648 * KB, "{held}");
}

/// An opening is tried a second time only while its first small piece is all there is. What the
/// application writes from then on waits in front of both tunnels, so nothing else is full.
#[test]
fn a_second_try_never_meets_a_full_upload() {
    const KB: usize = 1024;
    let mut worst = (0, 0);
    let (mut tried, mut not_tried) = (0, 0);
    for is_full in [false, true] {
        // The rest comes before the silence is noticed, during the second try and after it.
        for later in (1..800).step_by(20) {
            let transport = "type=xhttp&path=/p&mode=packet-up";
            let tasks = [(0, 1_000), (1_001, 1_000_000)];
            let mut world = world(1, transport, Path::default(), &tasks);
            world.client.silence_at = Duration::from_millis(1_000);
            world.client.replays = true;
            world.client.is_full = is_full;
            world.client.endures = true;
            world.client.piece = Some(32 * KB);
            world.client.speech = vec![
                (Duration::from_millis(1_001), 16 * KB),
                (Duration::from_millis(1_001 + later), usize::MAX),
            ];
            HELD.set([(0, 0); 2]);
            world.run(Duration::from_secs(4));
            let [alone, beside] = HELD.get();
            assert!(alone.0 <= 648 * KB, "{later}: {alone:?}");
            *(if beside.0 > 0 {
                &mut tried
            } else {
                &mut not_tried
            }) += 1;
            worst = worst.max(beside);
        }
    }
    let (held, copies) = worst;
    println!(
        "beside a second try {held} bytes, {copies} of them copies: {tried} tried, {not_tried} not"
    );
    assert!(tried > 0 && not_tried > 0, "{tried}, {not_tried}");
    assert!(held >= 80 * KB, "the queue was not full: {held}");
    // The queue in front, and the first piece with a copy of it in both tunnels.
    assert!(held <= 64 * KB + 4 * MAX_REPLAY, "{held}");
}

/// A second refusal of the same piece is the end.
#[test]
fn a_piece_goes_out_again_only_once() {
    let (world, posts) = in_pieces(|number| Echo {
        share: if number == 0 { 100 } else { 1 },
        ..Echo::new()
    });
    assert!(has_failed(&world));
    assert!(is_nothing_doubled(&posts));
    assert!(posts.borrow().len() < 110, "{:?}", posts.borrow().keys());
}

/// Only `REFUSED_STREAM` says that nothing was done with it. In doubt the application sees an error.
#[test]
fn a_piece_that_may_have_arrived_does_not_go_out_again() {
    let resets = (0..14).map(Fault::Reset);
    for fault in resets.chain([Fault::End]) {
        let (world, posts) = in_pieces(move |number| Echo {
            fault: (number == 0).then_some((50, fault)),
            ..Echo::new()
        });
        let is_refused = fault == Fault::Reset(7);
        assert_eq!(has_failed(&world), !is_refused, "{fault:?}");
        assert_eq!(is_whole(&posts, 300), is_refused, "{fault:?}");
        assert!(is_nothing_doubled(&posts), "{fault:?}");
    }
}

/// `POST`s larger than the server's window, over connections that carry three requests each. The second
/// one on the second connection, which does not have the download, fails while it is still going out.
/// `pause`: the least time between two. After a long one the first there has its answer, and only the piece
/// that fails can tell of the loss.
#[test]
fn a_large_piece_fails_on_another_connection_than_the_download() {
    const SIZE: usize = 2_000_000;
    for (post, pause, fault, is_whole) in [
        (100_000, 30, Fault::Reset(7), true),
        (100_000, 30, Fault::Leave, true),
        (100_000, 30, Fault::End, false),
        (100_000, 1_000, Fault::End, false),
        // Too large for a copy.
        (250_000, 30, Fault::Reset(7), false),
    ] {
        let what = format!("{post} bytes, {pause} ms, {fault:?}");
        let extra = format!(
            "%7B%22scMaxEachPostBytes%22:{post},%22scMinPostsIntervalMs%22:{pause},%22xmux%22:%7B%22hMaxRequestTimes%22:3%7D%7D"
        );
        let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
        let mut world = World::new(1, Phone::new(&transport, &[(0, SIZE)]));
        let server = world.add_server(Path::default());
        world.client.endures = true;
        world.client.tasks[0].is_echoed = false;
        let posts = Posts::default();
        let hits = Rc::new(Cell::new(0));
        let (taken, count) = (posts.clone(), hits.clone());
        let mut number = 0;
        world.listen(server, move || {
            number += 1;
            Box::new(Echo {
                posts: taken.clone(),
                refused: count.clone(),
                fault: (number == 2).then_some((1, fault)),
                ..Echo::new()
            })
        });
        world.run(Duration::from_secs(30));
        assert_eq!(hits.get(), 1, "{what}");
        assert_eq!(has_failed(&world), !is_whole, "{what}");
        let posts = posts.borrow();
        assert!(posts.values().all(|body| body.len() <= post), "{what}");
        let all: Vec<u8> = posts.values().flatten().copied().collect();
        assert_eq!(all.len() == SIZE, is_whole, "{what}: {}", all.len());
        if is_whole {
            let mut bytes = all.iter().enumerate();
            assert!(
                bytes.all(|(place, got)| *got == (place * 7) as u8),
                "{what}"
            );
        }
    }
}

/// Short uploads one after another, each of them a `GET` and two `POST`s.
fn short_ones(count: u64) -> Vec<(u64, usize)> {
    (0..count).map(|number| (number * 40, 2_000)).collect()
}

/// Only the first connection learns the hard way how much the server takes.
#[test]
fn the_next_connections_are_replaced_in_time() {
    let tasks = [(0, 1_300_000), (16_000, 2_500_000)];
    let (world, _, refused) = pieces(&tasks, 2000, TO_END, |_| Echo {
        share: 1000,
        ..Echo::new()
    });
    assert!(refused.len() >= 4 && refused[0] > 0, "{refused:?}");
    assert!(refused[1..].iter().all(|one| *one == 0), "{refused:?}");
    // Much more waited than is kept, but little was on its way.
    assert!(!has_ended_badly(&world, 0) && !has_ended_badly(&world, 1));
}

/// Something that breaks off early, once: soon the server is trusted again.
#[test]
fn a_single_early_goaway_is_forgotten() {
    let (_, _, refused) = pieces(&short_ones(1500), 600, TO_END, |number| Echo {
        share: if number == 0 { 70 } else { usize::MAX },
        ..Echo::new()
    });
    assert!(refused[1..].iter().all(|one| *one == 0), "{refused:?}");
    // 4500 requests are eight connections; with the limit of 70 there would be more than a hundred.
    assert!(refused.len() <= 18, "{refused:?}");
}

/// A long upload with much waiting, which cannot go out again, and short ones beside it. Only what is
/// there when the server shows its limit for the first time may be lost.
#[test]
fn a_limit_costs_nothing_later() {
    let mut tasks = vec![(0, 600_000), (8_000, 3_300_000)];
    tasks.extend((0..60).map(|number| (9_000 + number * 500, 5_000)));
    let (world, _, refused) = pieces(&tasks, 600, TO_END, |_| Echo {
        share: 100,
        ..Echo::new()
    });
    assert!(refused.len() >= 40, "{refused:?}");
    let failed: Vec<usize> = (0..tasks.len())
        .filter(|task| has_ended_badly(&world, *task))
        .collect();
    assert!(
        failed.is_empty() || failed == [0],
        "{failed:?}, {refused:?}"
    );
    assert!(
        world.client.tasks[1..]
            .iter()
            .all(|task| task.sent == task.size)
    );
}

/// Where the server takes only 100 requests, a page still costs few handshakes.
#[test]
fn a_limit_costs_few_connections() {
    let connections = |more: Vec<(u64, usize)>| {
        // The first upload makes it known.
        let tasks: Vec<_> = [(0, 200_000)].into_iter().chain(more).collect();
        let (_, _, refused) = pieces(&tasks, 600, TO_END, |_| Echo {
            share: 100,
            ..Echo::new()
        });
        refused.len()
    };
    let before = connections(Vec::new());
    let at_once = connections(vec![(10_000, 2_000); 12]);
    assert!(at_once <= before + 2, "{before}, {at_once}");
    let in_a_row = connections(
        (0..28)
            .map(|number| (10_000 + number * 700, 2_000))
            .collect(),
    );
    assert!(in_a_row <= before + 3, "{before}, {in_a_row}");
}

/// A long upload uses nearly all that the server takes over one connection, and loses nothing.
#[test]
fn a_known_limit_is_used_up() {
    for delay in [20, 150] {
        let connections = |tasks: &[(u64, usize)]| {
            let path = Path {
                delay: Duration::from_millis(delay),
                ..Path::default()
            };
            let (world, _, refused) = pieces_over(1, path, tasks, 600, TO_END, |_| Echo {
                share: 100,
                ..Echo::new()
            });
            let failed = (0..tasks.len()).filter(|task| has_ended_badly(&world, *task));
            assert_eq!(failed.count(), 0, "{delay} ms: {refused:?}");
            refused.len()
        };
        let first = (0, 200_000);
        let before = connections(&[first]);
        let all = connections(&[first, (10_000, 2_000_000)]);
        // 2000 `POST`s, more than 90 over each.
        assert!(all <= before + 22, "{delay} ms: {before}, {all}");
    }
}

/// The link gives a connection a second. Then an upload leaves it, whatever the server would still take: before the
/// connection has carried its share, and between that and the server's limit.
#[test]
fn a_known_limit_does_not_outlast_the_connections_time() {
    for (pause, most) in [(20, 60), (12, 88)] {
        let extra = format!(
            "%7B%22scMaxEachPostBytes%22:1000,%22scMinPostsIntervalMs%22:{pause},%22xmux%22:%7B%22hMaxRequestTimes%22:600,%22hMaxReusableSecs%22:1%7D%7D"
        );
        let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
        // Eight at once are fast enough to meet the limit within the second. The last one is alone.
        let mut tasks = vec![(0, 40_000); 8];
        tasks.push((10_000, 600_000));
        let mut world = World::new(1, Phone::new(&transport, &tasks));
        let server = world.add_server(Path::default());
        world.client.endures = true;
        for task in &mut world.client.tasks {
            task.is_echoed = false;
        }
        let taken = Rc::new(RefCell::new(Vec::<Heard>::new()));
        let refused = Rc::new(Cell::new(0));
        let (connections, count) = (taken.clone(), refused.clone());
        world.listen(server, move || {
            let echo = Echo {
                share: 100,
                refused: count.clone(),
                ..Echo::new()
            };
            connections.borrow_mut().push(echo.heard.clone());
            Box::new(echo)
        });
        world.run(Duration::from_secs(9));
        let before = taken.borrow().len();
        assert!(refused.get() > 0, "{pause} ms: nobody met the limit");
        world.run(Duration::from_secs(60));
        let each: Vec<usize> = taken.borrow()[before..]
            .iter()
            .map(|one| one.borrow().len())
            .collect();
        assert!(!has_ended_badly(&world, 8), "{pause} ms: {each:?}");
        assert_eq!(each.iter().sum::<usize>(), 600, "{pause} ms: {each:?}");
        assert!(
            each.iter().all(|posts| *posts <= most),
            "{pause} ms: {each:?}"
        );
    }
}

/// Two limits, one after the other: the second one is found out in the same way.
#[test]
fn another_limit_takes_the_place_of_the_first() {
    let (world, _, refused) = pieces(&short_ones(1000), 600, TO_END, |number| Echo {
        share: if number < 3 { 100 } else { 200 },
        ..Echo::new()
    });
    // What was on its way when a limit showed itself for the first time, a `GET` among it.
    let failed = (0..1000)
        .filter(|task| has_ended_badly(&world, *task))
        .count();
    assert!(failed <= 8, "{failed}, {refused:?}");
    // 3000 requests: a few connections with 100 and fewer, then about 170 each.
    assert!((15..=30).contains(&refused.len()), "{refused:?}");
}

/// The second of two connections ends early, when the first one has long carried more. So that is no limit of the
/// server, and the upload on the first one stays there to its end.
#[test]
fn a_limit_that_another_connection_has_passed_is_none() {
    let extra = "%7B%22scMaxEachPostBytes%22:1000,%22scMinPostsIntervalMs%22:10,%22xmux%22:%7B%22maxConnections%22:2,%22hMaxRequestTimes%22:600%7D%7D";
    let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
    let tasks = [(0, 400_000), (2_500, 100_000)];
    let mut world = World::new(1, Phone::new(&transport, &tasks));
    let server = world.add_server(Path::default());
    world.client.endures = true;
    for task in &mut world.client.tasks {
        task.is_echoed = false;
    }
    let taken = Rc::new(RefCell::new(Vec::<Heard>::new()));
    let all = taken.clone();
    world.listen(server, move || {
        let mut all = all.borrow_mut();
        let echo = Echo {
            share: if all.len() == 1 { 70 } else { usize::MAX },
            ..Echo::new()
        };
        all.push(echo.heard.clone());
        Box::new(echo)
    });
    world.run(Duration::from_secs(20));
    let each: Vec<usize> = taken
        .borrow()
        .iter()
        .map(|one| one.borrow().len())
        .collect();
    assert!(!has_ended_badly(&world, 0), "{each:?}");
    assert!((60..=70).contains(&each[1]), "{each:?}");
    assert!(each[0] >= 400, "{each:?}");
}

/// The newest 200 KiB are kept, and nothing waits for room: what the server refuses may be less than what
/// has no answer yet, but not more than what is kept.
#[test]
fn what_is_kept_has_a_limit() {
    const SIZE: usize = 2_000_000;
    // A `POST` of 40 KB every so many milliseconds, 80 ms there and back.
    // `late`: so many the server has refused before it says so.
    for (pause, late, is_kept) in [(40, 0, true), (5, 8, false)] {
        let extra =
            format!("%7B%22scMaxEachPostBytes%22:40000,%22scMinPostsIntervalMs%22:{pause}%7D");
        let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
        let mut world = World::new(1, Phone::new(&transport, &[(0, SIZE)]));
        let server = world.add_server(Path::default());
        let posts = Posts::default();
        let refused = Rc::new(Cell::new(0));
        let (taken, count) = (posts.clone(), refused.clone());
        world.listen(server, move || {
            Box::new(Echo {
                posts: taken.clone(),
                refused: count.clone(),
                window: 10_000_000,
                share: 20,
                late,
                ..Echo::new()
            })
        });
        world.client.endures = true;
        world.client.tasks[0].is_echoed = false;
        world.run(Duration::from_secs(60));
        let arrived: usize = posts.borrow().values().map(Vec::len).sum();
        let refused = refused.get();
        assert_eq!(arrived == SIZE, is_kept, "{pause}: {arrived}, {refused}");
        assert_eq!(has_failed(&world), !is_kept, "{pause}");
        if !is_kept {
            // Nothing of what was refused goes out when a part of it is lost: only the first
            // connection took anything, and one of its requests was the download.
            assert!(posts.borrow().len() <= 19, "{:?}", posts.borrow().keys());
        }
    }
}

/// The application may have written everything and ended its side before the server says what it has
/// refused. It hears of it all the same: an error, not an ordinary end.
#[test]
fn what_is_lost_after_our_end_is_told() {
    const SIZE: usize = 480_000;
    let extra = "%7B%22scMaxEachPostBytes%22:40000,%22scMinPostsIntervalMs%22:5%7D";
    let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
    let mut world = World::new(1, Phone::new(&transport, &[(0, SIZE)]));
    let server = world.add_server(Path::default());
    let refused = Rc::new(Cell::new(0));
    let (posts, count) = (Posts::default(), refused.clone());
    let taken = posts.clone();
    world.listen(server, move || {
        Box::new(Echo {
            posts: taken.clone(),
            refused: count.clone(),
            window: 10_000_000,
            share: 2,
            late: 8,
            ..Echo::new()
        })
    });
    world.client.endures = true;
    world.client.lingers = true;
    world.client.tasks[0].is_echoed = false;
    world.run(Duration::from_secs(10));
    assert!(refused.get() >= 8, "{}", refused.get());
    assert!(posts.borrow().len() <= 1, "{:?}", posts.borrow().keys());
    let task = &world.client.tasks[0];
    let entry = world.client.streams.get(task.stream.unwrap()).unwrap();
    // A failed stream takes nothing more, so this was before.
    assert!(task.sent == SIZE && entry.pipes.up.is_ended());
    assert!(has_failed(&world) && !entry.pipes.down.is_ended());
}

/// A `POST` with a copy and a large one without are refused together: then none goes out again.
#[test]
fn a_part_of_what_was_refused_does_not_go_out() {
    let extra = "%7B%22scMaxEachPostBytes%22:250000,%22scMinPostsIntervalMs%22:40%7D";
    let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
    // The other one only wakes the client, before the server's first word is there.
    let mut world = World::new(1, Phone::new(&transport, &[(0, 1_000_000), (100, 1000)]));
    let server = world.add_server(Path::default());
    let refused = Rc::new(Cell::new(0));
    let (arrived, count) = (Posts::default(), refused.clone());
    let taken = arrived.clone();
    world.listen(server, move || {
        Box::new(Echo {
            posts: taken.clone(),
            refused: count.clone(),
            window: 10_000_000,
            share: 1,
            ..Echo::new()
        })
    });
    world.client.endures = true;
    world.client.tasks[0].is_echoed = false;
    world.client.tasks[0].pause_after = 50_000;
    world.run(Duration::from_millis(90));
    world.client.tasks[0].pause_after = usize::MAX;
    world.run(Duration::from_secs(10));
    assert!(refused.get() >= 3, "{}", refused.get());
    assert!(has_failed(&world));
    assert!(arrived.borrow().is_empty(), "{:?}", arrived.borrow().keys());
}

/// An upload does not slow down for the copies, however small the link wants its `POST`s.
#[test]
fn copies_do_not_hold_an_upload_back() {
    for post in [50_000, 150_000, 210_000] {
        let extra = format!("%7B%22scMaxEachPostBytes%22:{post}%7D");
        let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
        let mut world = World::new(1, Phone::new(&transport, &[(0, 3_000_000)]));
        let server = world.add_server(Path::default());
        let posts = Posts::default();
        let taken = posts.clone();
        world.listen(server, move || {
            Box::new(Echo {
                posts: taken.clone(),
                is_mute: true,
                ..Echo::new()
            })
        });
        world.client.endures = true;
        world.client.tasks[0].is_echoed = false;
        world.run(Duration::from_secs(5));
        let arrived: usize = posts.borrow().values().map(Vec::len).sum();
        assert!(arrived > 12 * post, "{post}: {arrived}");
    }
}

fn has_failed(world: &World<Phone>) -> bool {
    has_ended_badly(world, 0)
}

/// Whether the upload ended with an error. One whose data all came back is gone.
fn has_ended_badly(world: &World<Phone>, task: usize) -> bool {
    let id = world.client.tasks[task].stream.unwrap();
    let entry = world.client.streams.get(id);
    entry.is_some_and(|entry| matches!(entry.state, StreamState::Failed(_)))
}

/// A new connection may fail once, or twice in a row: the old one goes on below the server's limit,
/// and then the upload waits for the try after a minute.
#[test]
fn an_upload_outlives_failed_renewals() {
    for failing in 0..3 {
        let (world, posts, most) = wearing(1, failing, 1000, TO_END);
        assert!(!has_failed(&world), "{failing}");
        assert!(posts >= 2400, "{failing}: {posts}");
        assert!(most < 1000, "{failing}: {most}");
        assert!(world.usage().connections > 2, "{failing}");
    }
}

/// Without any other connection an upload ends with an error when the server takes no more. A server
/// without a limit gets all of it, and the upload never stands still for long.
#[test]
fn an_upload_that_gets_no_connection_does_not_end_in_silence() {
    for (share, is_whole) in [(1000, false), (usize::MAX, true)] {
        let (world, posts, _) = wearing(1, usize::MAX, share, TO_END);
        assert_eq!(
            (has_failed(&world), posts >= 2400),
            (!is_whole, is_whole),
            "{posts}"
        );
        assert_eq!(world.usage().connections, 1);
        // At once, after 2 s, then once a minute, and once more at the end.
        let renewals = world.client.renewals;
        assert!((3..=6).contains(&renewals), "{renewals}");
    }
}

/// Uploads that send one after another over a worn-out connection take turns, however far the server
/// is, and one that ends does not hold up the others.
#[test]
fn uploads_over_a_worn_out_connection_take_turns() {
    let (mut world, ..) = wearing(3, usize::MAX, usize::MAX, Duration::from_secs(20));
    let received = |world: &World<Phone>| {
        let tasks = world.client.tasks.iter();
        tasks.map(|task| task.received).collect::<Vec<_>>()
    };
    let before = received(&world);
    let turns = TURNS.with(std::cell::Cell::get);
    world.run(Duration::from_secs(60));
    let middle = received(&world);
    // Nobody looks again and again whether the answer is there: that alone took 48 for each `POST`.
    let turns = TURNS.with(std::cell::Cell::get) - turns;
    let posts = (middle.iter().sum::<usize>() - before.iter().sum::<usize>()) / 1_000;
    assert!(turns < posts * 30, "{turns} turns for {posts}");
    for (one, other) in middle.iter().zip(&before) {
        // One after another every 80 ms or a little more.
        assert!(
            (100_000..180_000).contains(&(one - other)),
            "{before:?}, {middle:?}"
        );
    }
    let id = world.client.tasks[0].stream.unwrap();
    world.client.streams.get_mut(id).unwrap().abandoned = true;
    world.client.tasks[0].done = Some(Duration::from_secs(60));
    world.run(Duration::from_secs(100));
    let after = received(&world);
    for number in 1..3 {
        let more = after[number] - middle[number];
        assert!((150_000..270_000).contains(&more), "{middle:?}, {after:?}");
    }
}

/// The same where only the answers to the `POST`s come, so that nothing else wakes the next in line.
/// Another tunnel is served first every time, and with some numbers of them the next in line always
/// happens to come after the one that got the answer.
#[test]
fn an_answer_alone_wakes_the_next_in_line() {
    for uploads in 2..=5 {
        let posts = |seconds| {
            let until = Duration::from_secs(seconds);
            wearing_over(uploads, usize::MAX, until, |echo| echo.is_quiet = true).1
        };
        let (before, after) = (posts(20), posts(60));
        // One every 80 ms or a little more.
        assert!(
            (300..=520).contains(&(after - before)),
            "{uploads}: {before}, {after}"
        );
    }
}

/// An upload that waits for an answer on a worn-out connection asks for another one when it is time,
/// though nothing happens then.
#[test]
fn who_waits_for_its_turn_asks_for_a_connection_in_time() {
    let renewals = |seconds| {
        let until = Duration::from_secs(seconds);
        let (world, ..) = wearing_over(1, usize::MAX, until, |echo| echo.answers = 1_000);
        world.client.renewals
    };
    // The share is used up after 6 s: at once, after 2 s and after a minute more. The server falls
    // silent after 12 s, and the connection is asked if it lives long before and long after that.
    assert_eq!((renewals(60), renewals(75)), (2, 3));
}

/// The server ends one of them, and the application leaves it open: it is not in the way.
#[test]
fn an_upload_the_server_has_ended_gives_up_its_turn() {
    let until = Duration::from_secs(60);
    let (mut world, ..) = wearing_until_one_ends(3, usize::MAX, usize::MAX, until, 450_000);
    let received = |world: &World<Phone>| {
        let tasks = world.client.tasks.iter();
        tasks.map(|task| task.received).collect::<Vec<_>>()
    };
    let middle = received(&world);
    assert_eq!(
        middle.iter().filter(|bytes| **bytes == 450_000).count(),
        1,
        "{middle:?}"
    );
    world.run(Duration::from_secs(100));
    let after = received(&world);
    for (more, before) in after
        .iter()
        .zip(&middle)
        .filter(|(_, before)| **before != 450_000)
    {
        assert!(
            (150_000..270_000).contains(&(more - before)),
            "{middle:?}, {after:?}"
        );
    }
}

/// An upload that waits for a connection takes no more from the application than usual, and is gone at
/// once when the application closes it.
#[test]
fn an_upload_that_waits_holds_little_and_lets_go() {
    let (mut world, ..) = wearing(1, usize::MAX, 1000, Duration::from_secs(40));
    let sent = world.client.tasks[0].sent;
    world.run(Duration::from_secs(50));
    let client = &mut world.client;
    assert_eq!(client.tasks[0].sent, sent, "it goes on");
    // The server has taken 999 `POST`s.
    assert!((999_000..2_100_000).contains(&sent), "{sent}");
    let id = client.tasks[0].stream.unwrap();
    client.streams.get_mut(id).unwrap().abandoned = true;
    client.tasks[0].done = Some(Duration::from_secs(50));
    // What wakes the client next is the end of its try.
    world.run(Duration::from_secs(75));
    assert!(world.client.streams.get(id).is_none());
}

/// Uploads that share a worn-out connection share the next one too, and the tries.
#[test]
fn many_uploads_renew_together() {
    let (world, posts, most) = wearing(32, 0, 1000, TO_END);
    assert!(posts >= 32 * 2400, "{posts}");
    assert!(most < 1000, "{most}");
    let (renewals, least) = (world.client.renewals, 32 * 2400 / 600);
    assert!(renewals <= least + 2, "{renewals}");
    let (failing, ..) = wearing(32, usize::MAX, usize::MAX, TO_END);
    let renewals = failing.client.renewals;
    assert!(renewals <= 6, "{renewals}");
}

/// While one `POST` waits for its answer, those over other connections do not run far ahead: a
/// server keeps only so many that came out of order.
#[test]
fn posts_do_not_run_ahead_of_one_without_an_answer() {
    let extra = "%7B%22scMaxEachPostBytes%22:5000,%22xmux%22:%7B%22hMaxRequestTimes%22:3%7D%7D";
    let transport = format!("type=xhttp&path=/p&mode=packet-up&extra={extra}");
    let mut world = World::new(1, Phone::new(&transport, &[(0, 300_000)]));
    let server = world.add_server(Path::default());
    let posts = Posts::default();
    let taken = posts.clone();
    let is_first = std::cell::Cell::new(true);
    world.listen(server, move || {
        let mut echo = Echo::new();
        echo.posts = taken.clone();
        echo.is_mute = is_first.replace(false);
        Box::new(echo)
    });
    world.client.tasks[0].is_echoed = false;
    world.client.endures = true;
    world.run(Duration::from_secs(5));
    let numbers: Vec<u32> = posts.borrow().keys().copied().collect();
    assert!(world.usage().connections > 2, "{numbers:?}");
    assert_eq!(numbers, (0..16).collect::<Vec<_>>());
}

/// Uploads that are over but still have their place do not send the next ones all to the other
/// connection.
#[test]
fn finished_uploads_do_not_count() {
    const LATER: usize = 200_000;
    // Four on the first connection, the fifth opens the second. `gives`: what the first four still
    // download when the others come.
    for (gives, wanted) in [(0, [4, 4]), (3_000_000, [2, 6])] {
        let mut tasks = vec![(0, 1_000); 5];
        tasks.extend([(2_000, LATER); 8]);
        let phone = Phone::new("type=xhttp&path=/p&mode=packet-up", &tasks);
        let mut world = World::new(1, phone);
        let server = world.add_server(Path {
            rate: Some(1_000_000),
            ..Path::default()
        });
        let taken = Rc::new(RefCell::new(Vec::<Posts>::new()));
        let connections = taken.clone();
        world.listen(server, move || {
            let mut echo = Echo::new();
            if connections.borrow().is_empty() {
                echo.gives = gives;
            }
            connections.borrow_mut().push(echo.posts.clone());
            Box::new(echo)
        });
        world.client.lingers = true;
        for task in &mut world.client.tasks {
            task.is_echoed = gives == 0;
        }
        world.run(Duration::from_secs(60));
        let total = |posts: &Posts| posts.borrow().values().map(Vec::len).sum::<usize>();
        let shares: Vec<usize> = taken.borrow().iter().map(total).collect();
        assert_eq!(shares.iter().sum::<usize>(), 5_000 + 8 * LATER);
        let later: Vec<usize> = shares.iter().map(|bytes| bytes / LATER).collect();
        assert_eq!(later, wanted, "{gives}: {shares:?}");
    }
}

/// Two answers nobody reads and then `later` small requests, on a line that is no limit.
fn beside_unread(transport: &str, later: &[(u64, usize)]) -> World<Phone> {
    let mut tasks = vec![(0, 5_500_000); 2];
    tasks.extend(later);
    let mut world = world(1, transport, near(Some(5_000_000)), &tasks);
    for task in &mut world.client.tasks[..2] {
        task.is_deaf = true;
    }
    world
}

/// How long the slowest of `tasks` took.
fn slowest(tasks: &[Task]) -> Duration {
    let took = tasks.iter().map(|task| task.done.unwrap() - task.at);
    took.max().unwrap()
}

/// They get through on the same connection, and one that cannot have another does not ask for it
/// again and again.
#[test]
fn requests_beside_unread_answers_need_no_other_connection() {
    let tasks: Vec<_> = (0..10)
        .map(|number| (70_000 + number * 1_000, 300))
        .collect();
    let one = format!("{STREAM_ONE}&extra=%7B%22xmux%22:%7B%22maxConnections%22:1%7D%7D");
    for (transport, second, tries) in [
        (STREAM_ONE, Second::Limited, 1),
        (STREAM_ONE, Second::Never, 0),
        (one.as_str(), Second::Limited, 0),
        ("type=grpc&serviceName=p", Second::Limited, 0),
    ] {
        let mut world = beside_unread(transport, &tasks);
        world.client.machine = machine(transport, second);
        world.client.allowed = 1;
        world.run(Duration::from_secs(90));
        let took = slowest(&world.client.tasks[2..]);
        assert!(took < Duration::from_millis(500), "{transport}: {took:?}");
        assert_eq!(world.usage().connections, 1, "{transport}");
        assert_eq!(world.client.refused, tries, "{transport}, {second:?}");
    }
}

/// Nobody waits for the second connection, also when it takes long and comes to nothing.
#[test]
fn nobody_beside_unread_answers_waits_for_the_second_connection() {
    let tasks = [70_000, 70_030, 72_000, 77_000, 85_000].map(|at| (at, 300));
    let mut world = beside_unread(STREAM_ONE, &tasks);
    world.client.is_first_only = true;
    world.run(Duration::from_secs(90));
    let took = slowest(&world.client.tasks[2..]);
    assert!(took < Duration::from_millis(500), "{took:?}");
    assert_eq!(world.usage().connections, 2);
}

/// Once it is open, the next ones go there, and it does not matter to them what becomes of the old.
#[test]
fn the_next_requests_leave_unread_answers_alone() {
    for is_silent in [false, true] {
        let mut world = beside_unread(STREAM_ONE, &[(70_000, 300), (75_000, 300)]);
        let taken = Rc::new(RefCell::new(Vec::<Heard>::new()));
        let connections = taken.clone();
        world.listen(ServerId(0), move || {
            let echo = Echo::new();
            connections.borrow_mut().push(echo.heard.clone());
            Box::new(echo)
        });
        // How many pieces of requests each connection has got.
        let pieces = || -> Vec<usize> {
            let each = taken.borrow();
            each.iter().map(|one| one.borrow().len()).collect()
        };
        world.run(Duration::from_secs(74));
        let before = pieces();
        assert_eq!((before.len(), before[1]), (2, 0));
        if is_silent {
            let old = world.client.dialed.keys().next().copied();
            world.client.silent.extend(old);
        }
        world.run(Duration::from_secs(80));
        let after = pieces();
        assert!(
            after[0] == before[0] && after[1] > 0,
            "{before:?} {after:?}"
        );
        assert!(world.client.tasks[3].done.is_some());
        assert_eq!(world.usage().connections, 2);
    }
}

/// Requests that come less than once a minute find the second connection still there, and it goes
/// away when they stop.
#[test]
fn rare_requests_beside_unread_answers_share_one_more_connection() {
    let tasks = [70_000, 140_000, 210_000].map(|at| (at, 300));
    let mut world = beside_unread(STREAM_ONE, &tasks);
    let taken = Rc::new(RefCell::new(Vec::<Heard>::new()));
    let connections = taken.clone();
    world.listen(ServerId(0), move || {
        let echo = Echo::new();
        connections.borrow_mut().push(echo.heard.clone());
        Box::new(echo)
    });
    // How many pieces of requests came over the first connection.
    let on_the_first = || taken.borrow()[0].borrow().len();
    world.run(Duration::from_secs(100));
    let before = on_the_first();
    world.run(Duration::from_secs(500));
    assert_eq!(world.usage().connections, 2);
    assert_eq!(on_the_first(), before);
    let took = slowest(&world.client.tasks[2..]);
    assert!(took < Duration::from_millis(200), "{took:?}");
    assert_eq!(world.client.connections.len(), 2);
    world.run(Duration::from_secs(560));
    assert_eq!(world.client.connections.len(), 1);
}

/// When the second one is full of them as well, there is no third.
#[test]
fn unread_answers_bring_one_more_connection_and_not_two() {
    let mut later = vec![(70_000, 300)];
    later.extend([(80_000, 5_500_000); 2]);
    // Later than the pause after a handshake, which would keep a third one away by itself.
    later.extend([(135_000, FILE); 4]);
    let mut world = beside_unread(STREAM_ONE, &later);
    for task in &mut world.client.tasks[3..5] {
        task.is_deaf = true;
    }
    world.run(Duration::from_secs(165));
    let late = &world.client.tasks[5..];
    assert!(late.iter().all(|task| task.done.is_some()));
    assert_eq!(world.usage().connections, 2);
}

/// The pause between two `POST`s does not limit a long upload to half of what the link allows,
/// unless the link itself names a pause.
#[test]
fn the_pause_follows_the_size_of_the_post() {
    const SIZE: usize = 20_000_000;
    let run = |extra: &str| {
        let transport = format!("type=xhttp&path=/p&mode=packet-up{extra}");
        let mut world = World::new(1, Phone::new(&transport, &[(0, SIZE)]));
        let server = world.add_server(Path {
            delay: Duration::from_millis(2),
            ..Path::default()
        });
        let posts = Posts::default();
        let taken = posts.clone();
        world.listen(server, move || {
            let mut echo = Echo::new();
            echo.posts = taken.clone();
            // It never gives more: enough for the whole upload.
            echo.window = 32 * 1024 * 1024;
            Box::new(echo)
        });
        world.client.tasks[0].is_echoed = false;
        // 56 `POST`s with 30 ms between them would take longer. The application is never late here.
        world.run(Duration::from_millis(1_000));
        let sizes: Vec<usize> = posts.borrow().values().map(Vec::len).collect();
        assert!(sizes.iter().all(|size| *size < 600_000), "{sizes:?}");
        sizes.iter().sum::<usize>()
    };
    assert_eq!(run(""), SIZE);
    let named = "&extra=%7B%22scMinPostsIntervalMs%22%3A31%7D";
    assert!(run(named) < SIZE);
}

/// When `POST`s go out, in milliseconds, if the application writes `size` bytes as soon as the last ones
/// have left. The server takes and answers everything at once.
fn post_times(size: usize, extra: &str, until: u64) -> Vec<u64> {
    let mut written = 0;
    posts_of(extra, until, |_, count, up| {
        if written == count {
            written += 1;
            up.push_slice(&vec![7; size]);
        }
    })
}

/// The same for an application that writes as `write` says, which gets the time and the number of `POST`s so far.
fn posts_of(extra: &str, until: u64, mut write: impl FnMut(u64, usize, &mut Pipe)) -> Vec<u64> {
    let mut layer = Alone::new(&format!("type=xhttp&path=/p&mode=packet-up{extra}"));
    let start = Instant::now();
    let status = Encoder::new().encode(&[(":status".to_owned(), "200".to_owned())]);
    let mut times = Vec::new();
    for millis in 0..until {
        let entry = layer.streams.get_mut(layer.stream).unwrap();
        write(millis, times.len(), &mut entry.pipes.up);
        loop {
            let env = &mut Env {
                now: start + Duration::from_millis(millis),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            layer
                .machine
                .advance(env, &mut layer.streams, &mut layer.links);
            let link = layer.links.get_mut(LinkId(0)).unwrap();
            if !matches!(link.state, LinkState::Open { .. }) {
                link.state = LinkState::Open { alpn: None };
                // Everything fits into the server's window.
                let mut head = BytesMut::new();
                frame(&mut head, 4, 0, 0, &[0, 4, 1, 0, 0, 0]);
                frame(&mut head, 8, 0, 0, &[0x70, 0, 0, 0]);
                link.pipes.down.push(head);
                continue;
            }
            let mut sent = BytesMut::new();
            while let Some(part) = link.pipes.up.pop() {
                sent.extend_from_slice(&part);
            }
            if sent.is_empty() {
                break;
            }
            let greeting = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            let mut left = sent.strip_prefix(&greeting[..]).unwrap_or(&sent);
            let mut answers = BytesMut::new();
            while let [_, high, low, kind, flags, a, b, c, d, rest @ ..] = left {
                left = &rest[usize::from(u16::from_be_bytes([*high, *low]))..];
                let id = u32::from_be_bytes([*a, *b, *c, *d]);
                // The first request is the download.
                if *kind == 1 && id != 1 {
                    times.push(millis);
                } else if *kind == 0 && flags & 1 != 0 {
                    frame(&mut answers, 1, 5, id, &status);
                }
            }
            if !answers.is_empty() {
                link.pipes.down.push(answers);
            }
        }
    }
    times
}

/// Where many uploads share a processor, the application is a little late, and a `POST` is not full. That
/// does not cost the whole pause, but there is one: for each byte as much as after 1 MB, the most that a
/// link allows as a rule. One that could still grow goes 20 ms after a large one, and small ones wait for all of
/// the pause.
#[test]
fn the_pause_after_a_smaller_post_is_shorter() {
    const KB: usize = 1024;
    for (size, wanted) in [
        (352 * KB, 11),
        (300 * KB, 10),
        (289 * KB, 9),
        // The next one could still grow, and waits for that.
        (288 * KB, 20),
        (130 * KB, 20),
        (128 * KB, 20),
        (128 * KB - 1, 30),
        (64 * KB, 30),
        (1_000, 30),
    ] {
        let times = post_times(size, "", 1_000);
        let gaps: Vec<u64> = times.windows(2).map(|two| two[1] - two[0]).collect();
        // The bytes come with the next turn, and that is a millisecond later.
        let is_right = |gap: &u64| (wanted..=wanted + 1).contains(gap);
        assert!(
            !gaps.is_empty() && gaps.iter().all(is_right),
            "{size}: {gaps:?}"
        );
        assert!(times.len() as u64 <= 1_000 / wanted + 1, "{}", times.len());
        // Never faster than 1 MB in 30 ms.
        assert!(gaps.iter().all(|gap| gap * 1_000_000 >= 30 * size as u64));
    }
}

/// Requests wear a connection out, large and small alike. So after a large one the next waits up to 20 ms for the
/// rest of what the application is writing, but for nothing that cannot come any more.
#[test]
fn after_a_large_post_the_next_one_waits_for_the_rest() {
    const KB: usize = 1024;
    /// What the application writes and when, when it ends, and when requests go.
    type Case = (&'static str, &'static [(u64, usize)], u64, &'static [u64]);
    let cases: [Case; 8] = [
        (
            "a small one behind it",
            &[(100, 200 * KB), (101, 100)],
            900,
            &[100, 120],
        ),
        (
            "later than that",
            &[(100, 200 * KB), (125, 100)],
            900,
            &[100, 125],
        ),
        (
            "after a silence",
            &[(100, 200 * KB), (400, 100)],
            900,
            &[100, 400],
        ),
        (
            "it gets as large as it can",
            &[(100, 200 * KB), (101, 200 * KB), (112, 100 * KB)],
            900,
            &[100, 112],
        ),
        (
            "the end with it",
            &[(100, 200 * KB), (101, 100)],
            101,
            &[100, 107],
        ),
        (
            "the end behind it",
            &[(100, 200 * KB), (101, 100)],
            111,
            &[100, 111],
        ),
        // As before: the whole pause of 30 ms, and none without another request.
        (
            "two small ones",
            &[(100, 100), (101, 100)],
            900,
            &[100, 130],
        ),
        (
            "a large one behind a small one",
            &[(100, 100), (101, 200 * KB)],
            900,
            &[100, 130],
        ),
    ];
    let mut wrong = Vec::new();
    for (what, writes, end, wanted) in cases {
        let times = posts_of("", 600, |millis, _, up| {
            for (_, size) in writes.iter().filter(|(at, _)| *at == millis) {
                up.push_slice(&vec![7; *size]);
            }
            if millis == end {
                up.finish();
            }
        });
        if times != wanted {
            wrong.push(format!("{what}: {times:?}, not {wanted:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A pause that the link names stays as it is. But 30 ms are the default, and links often spell out the
/// defaults: that means the same as nothing. A `POST` of the size that the link allows has the whole
/// pause in any case.
#[test]
fn a_pause_that_the_link_names_stays() {
    for (extra, wanted) in [
        ("%22scMinPostsIntervalMs%22:30", 10),
        ("%22scMinPostsIntervalMs%22:31", 31),
        ("%22scMinPostsIntervalMs%22:100", 100),
        ("%22scMaxEachPostBytes%22:307200", 30),
    ] {
        let times = post_times(307_200, &format!("&extra=%7B{extra}%7D"), 400);
        let gaps: Vec<u64> = times.windows(2).map(|two| two[1] - two[0]).collect();
        let is_right = |gap: &u64| (wanted..=wanted + 1).contains(gap);
        assert!(
            !gaps.is_empty() && gaps.iter().all(is_right),
            "{extra}: {gaps:?}"
        );
    }
}

/// One stream of a multiplexer on one connection, as a [`Layer`].
struct Alone {
    machine: Box<dyn Multiplexer>,
    streams: Streams,
    links: Links,
    stream: StreamId,
}

impl Alone {
    fn new(transport: &str) -> Self {
        let mut streams = Streams::default();
        Self {
            machine: machine(transport, Second::Crowded),
            stream: streams.add(),
            streams,
            links: Links::default(),
        }
    }
}

impl Layer for Alone {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        let entry = self.streams.get_mut(self.stream).unwrap();
        std::mem::swap(&mut entry.pipes, app);
        if self.links.is_empty() {
            // The request goes out before anything comes: a server does not answer sooner.
            self.machine
                .advance(env, &mut self.streams, &mut self.links);
            let link = self.links.get_mut(LinkId(0)).unwrap();
            link.state = LinkState::Open { alpn: None };
            self.machine
                .advance(env, &mut self.streams, &mut self.links);
            let link = self.links.get_mut(LinkId(0)).unwrap();
            while let Some(part) = link.pipes.up.pop() {
                wire.up.push(part);
            }
        }
        // Another connection, after a goodbye on the first, never opens.
        if let Some(link) = self.links.get_mut(LinkId(0)) {
            std::mem::swap(&mut link.pipes, wire);
        }
        self.machine
            .advance(env, &mut self.streams, &mut self.links);
        if let Some(link) = self.links.get_mut(LinkId(0)) {
            std::mem::swap(&mut link.pipes, wire);
        }
        let entry = self.streams.get_mut(self.stream).unwrap();
        std::mem::swap(&mut entry.pipes, app);
        match &entry.state {
            StreamState::Failed(error) => Err(error.clone()),
            _ => Ok(()),
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        self.machine.wake_at()
    }
}

/// A whole answer to the first request: settings, headers, a ping, data and the end.
fn whole_answer(data: &[u8]) -> Vec<u8> {
    let mut out = BytesMut::new();
    let mut encoder = Encoder::new();
    let field = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    frame(&mut out, 4, 0, 0, &[0, 4, 0, 1, 0, 0, 0, 3, 0, 0, 0, 100]);
    let head = [field(":status", "200"), field("content-type", "text/plain")];
    frame(&mut out, 1, 4, 1, &encoder.encode(&head));
    frame(&mut out, 6, 0, 0, &[7; 8]);
    let (one, two) = data.split_at(data.len() / 2);
    frame(&mut out, 0, 0, 1, one);
    frame(&mut out, 8, 0, 0, &[0, 0, 4, 0]);
    frame(&mut out, 0, 0, 1, two);
    let end = [field("grpc-status", "0")];
    frame(&mut out, 1, 5, 1, &encoder.encode(&end));
    out.to_vec()
}

#[test]
fn whatever_the_server_sends_ends() {
    for transport in MODES {
        let data: &[u8] = if transport.contains("grpc") {
            b"\0\0\0\0\x0d\x0a\x0bhalf a word\0\0\0\0\0"
        } else {
            b"half a word"
        };
        let answer = whole_answer(data);
        let ended = play(0, &mut Alone::new(transport), b"question", &answer);
        assert_eq!(ended, End::Finished(11), "{transport}");
        for seed in 1..3_000 {
            play(seed, &mut Alone::new(transport), b"question", &answer);
        }
    }
}

/// A request that may go out twice, and did: the first connection fell silent after its settings, and
/// the second has no answer yet either.
struct Race {
    machine: Box<dyn Multiplexer>,
    streams: Streams,
    links: Links,
    stream: StreamId,
    random: SeededRandom,
    now: Instant,
}

impl Race {
    const QUESTION: &'static [u8] = b"question";

    fn new(transport: &str) -> Self {
        let mut streams = Streams::default();
        let stream = streams.add();
        let entry = streams.get_mut(stream).unwrap();
        entry.pipes.up.push_slice(Self::QUESTION);
        entry.replay = Some(BytesMut::from(Self::QUESTION));
        let mut race = Self {
            machine: machine(transport, Second::Never),
            streams,
            links: Links::default(),
            stream,
            random: SeededRandom(1),
            now: Instant::now(),
        };
        for _ in 0..100 {
            race.turn();
            for (_, link) in race.links.iter_mut() {
                if link.state == LinkState::Connecting {
                    link.state = LinkState::Open { alpn: None };
                    let mut settings = BytesMut::new();
                    frame(&mut settings, 4, 0, 0, &[]);
                    link.pipes.down.push(settings);
                }
            }
            if race.links.get_mut(LinkId(1)).is_some() {
                break;
            }
            race.now += Duration::from_millis(100);
        }
        race.turn();
        race.turn();
        let sent = race.sent(LinkId(1));
        assert!(Self::has(&sent, Self::QUESTION), "{transport}");
        race
    }

    fn turn(&mut self) {
        let env = &mut Env {
            now: self.now,
            unix_time: Duration::ZERO,
            random: &mut self.random,
        };
        self.machine
            .advance(env, &mut self.streams, &mut self.links);
    }

    fn fail(&mut self, link: LinkId, reason: Reason) {
        let error = DialError::new(Stage::Transport, reason, "a test");
        self.links.get_mut(link).unwrap().state = LinkState::Failed(error);
    }

    /// What has gone into a connection since the last time.
    fn sent(&mut self, link: LinkId) -> Vec<u8> {
        let up = &mut self.links.get_mut(link).unwrap().pipes.up;
        let mut sent = Vec::new();
        while let Some(part) = up.pop() {
            sent.extend_from_slice(&part);
        }
        sent
    }

    fn has(sent: &[u8], data: &[u8]) -> bool {
        sent.windows(data.len()).any(|part| part == data)
    }

    fn failure(&self) -> Option<Reason> {
        match &self.streams.get(self.stream).unwrap().state {
            StreamState::Failed(error) => Some(error.reason),
            _ => None,
        }
    }
}

/// Of two tunnels for one stream the first fails, then the second. The first failure is nobody's
/// business, the second is the stream's, and what was written meanwhile waits in its place.
#[test]
fn a_stream_fails_with_the_last_of_its_tunnels() {
    for transport in [MODES[0], MODES[3]] {
        let mut race = Race::new(transport);
        let entry = race.streams.get_mut(race.stream).unwrap();
        entry.pipes.up.push_slice(b"more");
        race.turn();
        race.fail(LinkId(0), Reason::Closed);
        race.turn();
        assert_eq!(race.failure(), None, "{transport}");
        let entry = race.streams.get(race.stream).unwrap();
        assert_eq!(entry.state, StreamState::Open, "{transport}");
        assert_eq!(entry.pipes.up.len(), 4, "{transport}");
        let sent = race.sent(LinkId(1));
        assert!(!Race::has(&sent, b"more"), "{transport}");
        race.fail(LinkId(1), Reason::Timeout);
        race.turn();
        assert_eq!(race.failure(), Some(Reason::Timeout), "{transport}");
    }
}

/// The first tunnel gets a part of its answer and fails in the same turn. The second one's answer is
/// another one: the application gets the part and the error, not both answers in a row.
#[test]
fn a_broken_answer_does_not_go_on_with_another_one() {
    let status = [(":status".to_owned(), "200".to_owned())];
    for transport in [MODES[0], MODES[3]] {
        let mut race = Race::new(transport);
        let mut part = BytesMut::new();
        frame(&mut part, 1, 4, 1, &Encoder::new().encode(&status));
        frame(&mut part, 0, 0, 1, b"half");
        let first = race.links.get_mut(LinkId(0)).unwrap();
        first.pipes.down.push(part);
        race.fail(LinkId(0), Reason::Closed);
        race.turn();
        if let Some(second) = race.links.get_mut(LinkId(1)) {
            second.pipes.down.push_slice(&whole_answer(b"another"));
        }
        race.turn();
        let mut got = Vec::new();
        let entry = race.streams.get_mut(race.stream).unwrap();
        while let Some(data) = entry.pipes.down.pop() {
            got.extend_from_slice(&data);
        }
        assert_eq!(got, b"half", "{transport}");
        assert!(!entry.pipes.down.is_ended(), "{transport}");
        assert_eq!(race.failure(), Some(Reason::Closed), "{transport}");
    }
}

/// A server that hangs up at once gets one connection from a request, not an endless row.
#[test]
fn a_goodbye_before_the_first_request_is_the_answer() {
    let mut goodbye = BytesMut::new();
    frame(&mut goodbye, 7, 0, 0, &[0; 8]);
    for transport in MODES {
        let mut machine = machine(transport, Second::Crowded);
        let (mut streams, mut links) = (Streams::default(), Links::default());
        let id = streams.add();
        let mut random = SeededRandom(1);
        let mut env = Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut random,
        };
        machine.advance(&mut env, &mut streams, &mut links);
        for (_, link) in links.iter_mut() {
            link.state = LinkState::Open { alpn: None };
            link.pipes.down.push(goodbye.clone());
        }
        machine.advance(&mut env, &mut streams, &mut links);
        let StreamState::Failed(error) = &streams.get_mut(id).unwrap().state else {
            panic!("{transport}: still trying");
        };
        assert_eq!(error.reason, Reason::Closed, "{transport}");
    }
}

/// The application goes on talking after the only connection fell silent, and nobody can pay for
/// another. The upload stays with the one there is and in the end says what became of it.
#[test]
fn an_upload_seldom_asks_for_a_connection_nobody_pays_for() {
    let mut machine = machine("type=xhttp&path=/p&mode=packet-up", Second::Limited);
    let (mut streams, mut links) = (Streams::default(), Links::default());
    let id = streams.add();
    let mut random = SeededRandom(1);
    let start = Instant::now();
    let mut first = None;
    let mut refused = 0;
    for tenth in 0..600 {
        let env = &mut Env {
            now: start + Duration::from_millis(tenth * 100),
            unix_time: Duration::ZERO,
            random: &mut random,
        };
        let entry = streams.get_mut(id).unwrap();
        if matches!(entry.state, StreamState::Failed(_)) {
            break;
        }
        if tenth % 10 == 0 {
            entry.pipes.up.push_slice(b"still here");
        }
        // As the driver does: again while a connection has news.
        let mut moved = true;
        while moved {
            moved = false;
            machine.advance(env, &mut streams, &mut links);
            for (link, entry) in links.iter_mut() {
                if entry.state == LinkState::Connecting && *first.get_or_insert(link) == link {
                    entry.state = LinkState::Open {
                        alpn: Some("h2".to_owned()),
                    };
                    // The server's settings are the last thing it says.
                    let mut settings = BytesMut::new();
                    frame(&mut settings, 4, 0, 0, &[]);
                    entry.pipes.down.push(settings);
                    moved = true;
                } else if entry.state == LinkState::Connecting {
                    let error = DialError::new(Stage::Connect, Reason::BudgetSpent, "");
                    entry.state = LinkState::Failed(error);
                    refused += 1;
                    assert!(refused < 10, "asks without end");
                    moved = true;
                }
                entry.pipes.up.skip(usize::MAX);
            }
        }
    }
    // At once and after 2 s; the next try would come a minute later.
    assert_eq!(refused, 2);
    let StreamState::Failed(error) = &streams.get_mut(id).unwrap().state else {
        panic!("nobody told the application");
    };
    assert_eq!(error.reason, Reason::Timeout, "{error}");
}

#[test]
fn a_refusal_says_what_it_was() {
    let mut out = BytesMut::new();
    let status = [(":status".to_owned(), "404".to_owned())];
    frame(&mut out, 1, 5, 1, &Encoder::new().encode(&status));
    for transport in MODES {
        let End::Failed(error) = play(0, &mut Alone::new(transport), b"question", &out) else {
            panic!("{transport}: accepted");
        };
        assert_eq!(error.stage, Stage::Transport);
        assert_eq!(error.reason, Reason::HttpStatus(404), "{transport}");
    }
}

/// The answer ends while the last `POST` waits for its own. That may still come and say whether the
/// server took it. The reader waits for nothing.
#[test]
fn the_last_answer_tells_what_became_of_an_upload() {
    let status = |status: &str| {
        let mut out = BytesMut::new();
        let field = (":status".to_owned(), status.to_owned());
        frame(&mut out, 1, 5, 3, &Encoder::new().encode(&[field]));
        out
    };
    let mut reset = BytesMut::new();
    frame(&mut reset, 3, 0, 3, &[0, 0, 0, 8]);
    for (what, answer, millis, more, expected) in [
        ("nothing yet", BytesMut::new(), 1_900, 0, Upload::Asked),
        ("taken", status("200"), 100, 0, Upload::Taken),
        ("refused", status("500"), 100, 0, Upload::Cut),
        ("reset", reset, 100, 0, Upload::Cut),
        ("silence", BytesMut::new(), 2_000, 0, Upload::Cut),
        ("more after the end", BytesMut::new(), 100, 1, Upload::Cut),
        (
            "more after all was taken",
            status("200"),
            100,
            1,
            Upload::Cut,
        ),
    ] {
        let mut layer = Alone::new("type=xhttp&path=/p&mode=packet-up");
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let start = Instant::now();
        app.up.push_slice(&[7; 1_000]);
        let mut turn = |millis, says: &[u8], app: &mut Duplex| {
            wire.down.push_slice(says);
            let env = &mut Env {
                now: start + Duration::from_millis(millis),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            layer.advance(env, app, &mut wire).unwrap();
            let entry = layer.streams.get(layer.stream).unwrap();
            (entry.upload, entry.is_sending)
        };
        assert_eq!(turn(0, &[], &mut app), (Upload::Open, true), "{what}");
        let ended = turn(1_000, &whole_answer(b"word"), &mut app);
        assert_eq!(ended, (Upload::Asked, true), "{what}");
        assert!(app.down.is_ended(), "{what}");
        app.up.push_slice(&vec![7; more]);
        let later = turn(1_000 + millis, &answer, &mut app);
        assert_eq!(later, (expected, expected == Upload::Asked), "{what}");
        assert!(app.up.is_empty(), "{what}");
        // What is known stays so.
        app.up.finish();
        let last = turn(60_000, &[], &mut app).0;
        let is_taken = expected == Upload::Taken;
        assert_eq!(
            last,
            if is_taken { Upload::Taken } else { Upload::Cut },
            "{what}"
        );
    }
}

/// A server may answer a `POST` before it has all of it, and take no more. Then a part of the upload is
/// lost, whatever the answer says.
#[test]
fn an_answer_to_a_part_of_a_post_does_not_make_it_whole() {
    let status = [(":status".to_owned(), "200".to_owned())];
    // The second does not fit into the server's window.
    for (size, expected) in [(1_000, Upload::Open), (200_000, Upload::Cut)] {
        let mut layer = Alone::new("type=xhttp&path=/p&mode=packet-up");
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let start = Instant::now();
        app.up.push_slice(&vec![7; size]);
        let mut encoder = Encoder::new();
        let mut says = BytesMut::new();
        frame(&mut says, 1, 4, 1, &encoder.encode(&status));
        frame(&mut says, 1, 5, 3, &encoder.encode(&status));
        if expected == Upload::Cut {
            frame(&mut says, 3, 0, 3, &[0; 4]);
        }
        let mut turn = |millis, says: &[u8]| {
            wire.down.push_slice(says);
            let env = &mut Env {
                now: start + Duration::from_millis(millis),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            layer.advance(env, &mut app, &mut wire).unwrap();
            wire.up.skip(usize::MAX);
            layer.streams.get(layer.stream).unwrap().upload
        };
        assert_eq!(turn(0, &[]), Upload::Open, "{size}");
        assert_eq!(turn(100, &says), expected, "{size}");
    }
}

/// A server refuses the rest of an upload once the target has left. That may come over another
/// connection and overtake what the target has said: the reader still gets it, and the writer hears of
/// the loss at once.
#[test]
fn a_refusal_does_not_overtake_the_answer() {
    let whole = whole_answer(b"word");
    // The headers are in the second frame, the first half of the data in the fourth.
    let after = |frames| first_frames(&whole, frames);
    let refusal = whole_status(3, "500");
    let mut reset = BytesMut::new();
    frame(&mut reset, 3, 0, 3, &[0, 0, 0, 8]);
    for (what, before, no, pause, rest, expected) in [
        ("before the data", after(2), &refusal, 1_900, true, Ok(())),
        ("amid the data", after(4), &refusal, 1_900, true, Ok(())),
        ("a reset", after(2), &reset, 1_900, true, Ok(())),
        ("and silence", after(2), &refusal, 2_000, false, Err(500)),
        ("before the headers", 0, &refusal, 1_900, true, Ok(())),
        ("nothing at all", 0, &refusal, 2_000, false, Err(500)),
    ] {
        let mut layer = Alone::new("type=xhttp&path=/p&mode=packet-up");
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let start = Instant::now();
        app.up.push_slice(&[7; 1_000]);
        let forget = |layer: &mut Alone| {
            layer.streams.get_mut(layer.stream).unwrap().upload = Upload::Open;
        };
        let mut turn = |layer: &mut Alone, millis, says: &[u8], app: &mut Duplex| {
            wire.down.push_slice(says);
            let env = &mut Env {
                now: start + Duration::from_millis(millis),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            let result = layer.advance(env, app, &mut wire);
            let known = layer.streams.get(layer.stream).unwrap().known_upload();
            (result, known, layer.wake_at())
        };
        turn(&mut layer, 0, &[], &mut app).0.unwrap();
        turn(&mut layer, 100, &whole[..before], &mut app).0.unwrap();
        while app.down.pop().is_some() {}
        let mut last = turn(&mut layer, 200, no, &mut app);
        assert_eq!(last.1, Some(Upload::Cut), "{what}");
        assert!(last.0.is_ok(), "{what}: {last:?}");
        let wake = last.2.unwrap();
        assert!(wake <= start + Duration::from_millis(2_200), "{what}");
        // Nobody takes what is written now.
        app.up.push_slice(b"more");
        // While a second tunnel tries the same, the word of this one is put aside. It is said
        // again with every turn, and at the end.
        forget(&mut layer);
        last = turn(&mut layer, 300, &[], &mut app);
        assert_eq!(last.1, Some(Upload::Cut), "{what}");
        forget(&mut layer);
        let rest = if rest { &whole[before..] } else { &[] };
        last = turn(&mut layer, 200 + pause, rest, &mut app);
        assert!(app.up.is_empty(), "{what}");
        let end = last.0.map_err(|error| error.reason);
        assert_eq!(end, expected.map_err(Reason::HttpStatus), "{what}");
        assert_eq!(app.down.is_ended(), expected.is_ok(), "{what}");
        assert_eq!(last.1, Some(Upload::Cut), "{what}");
    }
}

/// How long the first so many frames are.
fn first_frames(all: &[u8], frames: usize) -> usize {
    (0..frames).fold(0, |at, _| {
        let length = u32::from_be_bytes([0, all[at], all[at + 1], all[at + 2]]);
        at + 9 + length as usize
    })
}

/// An answer that is only a status.
fn whole_status(id: u32, status: &str) -> BytesMut {
    let mut out = BytesMut::new();
    let status = [(":status".to_owned(), status.to_owned())];
    frame(&mut out, 1, 5, id, &Encoder::new().encode(&status));
    out
}

/// One stream over several connections, each of which says what the test puts there.
struct Several {
    machine: Box<dyn Multiplexer>,
    streams: Streams,
    stream: StreamId,
    links: Links,
    start: Instant,
    got: Vec<u8>,
}

impl Several {
    fn new(transport: &str) -> Self {
        let mut streams = Streams::default();
        Self {
            machine: machine(transport, Second::Crowded),
            stream: streams.add(),
            streams,
            links: Links::default(),
            start: Instant::now(),
            got: Vec::new(),
        }
    }

    fn turn(&mut self, millis: u64) {
        let env = &mut Env {
            now: self.start + Duration::from_millis(millis),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        self.machine
            .advance(env, &mut self.streams, &mut self.links);
        for (_, link) in self.links.iter_mut() {
            link.pipes.up.skip(usize::MAX);
        }
        let entry = self.streams.get_mut(self.stream).unwrap();
        while let Some(part) = entry.pipes.down.pop() {
            self.got.extend(part);
        }
    }

    fn write(&mut self, data: &[u8]) {
        let entry = self.streams.get_mut(self.stream).unwrap();
        entry.pipes.up.push_slice(data);
    }

    fn open(&mut self, link: u64) {
        let link = self.links.get_mut(LinkId(link)).expect("a connection");
        let alpn = Some("h2".to_owned());
        link.state = LinkState::Open { alpn };
    }

    fn says(&mut self, link: u64, data: &[u8]) {
        let link = self.links.get_mut(LinkId(link)).expect("a connection");
        link.pipes.down.push_slice(data);
    }

    fn upload(&self) -> Option<Upload> {
        self.streams.get(self.stream).unwrap().known_upload()
    }

    fn failure(&self) -> Option<Reason> {
        match &self.streams.get(self.stream).unwrap().state {
            StreamState::Failed(error) => Some(error.reason),
            _ => None,
        }
    }
}

/// A request goes out again over a second connection, and then the server refuses the first upload.
/// While the second one may still arrive, nothing is lost. If it fails as well, the writer hears of
/// the loss, and the reader gets what the first one brings.
#[test]
fn a_refusal_beside_a_second_try_is_told_only_if_that_fails() {
    let whole = whole_answer(b"word");
    let headers = first_frames(&whole, 2);
    for is_saved in [true, false] {
        let mut one = Several::new("type=xhttp&path=/p&mode=packet-up");
        one.write(b"question");
        let entry = one.streams.get_mut(one.stream).unwrap();
        entry.replay = Some(b"question"[..].into());
        one.turn(0);
        one.open(0);
        one.turn(10);
        one.says(0, &whole[..headers]);
        let mut now = 20;
        one.turn(now);
        while one.links.ids().count() < 2 {
            now += 50;
            assert!(now < 10_000, "nobody tries again");
            one.turn(now);
        }
        one.open(1);
        one.turn(now + 10);
        one.says(0, &whole_status(3, "500"));
        one.turn(now + 20);
        assert_eq!(one.failure(), None, "{is_saved}");
        assert_eq!(one.upload(), Some(Upload::Open), "{is_saved}");
        if is_saved {
            one.says(1, &whole);
            one.says(1, &whole_status(3, "200"));
            one.turn(now + 30);
        } else {
            let error = DialError::new(Stage::Transport, Reason::Closed, "");
            one.links.get_mut(LinkId(1)).unwrap().state = LinkState::Failed(error);
            one.turn(now + 30);
            assert_eq!(one.upload(), Some(Upload::Cut));
            one.says(0, &whole[headers..]);
            one.turn(now + 40);
        }
        assert_eq!(one.failure(), None, "{is_saved}");
        assert_eq!(one.got, b"word", "{is_saved}");
        let entry = one.streams.get(one.stream).unwrap();
        assert!(entry.pipes.down.is_ended(), "{is_saved}");
        let expected = if is_saved { Upload::Taken } else { Upload::Cut };
        assert_eq!(one.upload(), Some(expected), "{is_saved}");
    }
}

/// Both tries lose the upload. The writer hears of it as soon as one of them has the answer, which the
/// reader gets, and otherwise when the second one gives up.
#[test]
fn a_loss_by_both_tries_is_told_with_the_answer_or_at_the_end() {
    let whole = whole_answer(b"word");
    let headers = first_frames(&whole, 2);
    let mut greeting = BytesMut::new();
    frame(&mut greeting, 4, 0, 0, &[]);
    for answers in [Some(0), Some(1), None] {
        let mut one = Several::new("type=xhttp&path=/p&mode=packet-up");
        one.write(b"question");
        let entry = one.streams.get_mut(one.stream).unwrap();
        entry.replay = Some(b"question"[..].into());
        one.turn(0);
        one.open(0);
        one.turn(10);
        one.says(0, &whole[..headers]);
        let mut now = 20;
        one.turn(now);
        while one.links.ids().count() < 2 {
            now += 50;
            assert!(now < 10_000, "nobody tries again");
            one.turn(now);
        }
        one.open(1);
        one.turn(now + 10);
        one.says(0, &whole_status(3, "500"));
        one.turn(now + 20);
        // A little later, so that the second one is the last to give up.
        let lost = now + 120;
        one.says(1, &greeting);
        one.says(1, &whole_status(3, "500"));
        one.turn(lost);
        assert_eq!(one.failure(), None, "{answers:?}");
        assert_eq!(one.upload(), Some(Upload::Open), "{answers:?}");
        if let Some(link) = answers {
            let begun = if link == 0 { headers } else { 0 };
            one.says(link, &whole[begun..]);
            one.turn(lost + 100);
            assert_eq!(one.failure(), None, "{answers:?}");
            assert_eq!(one.got, b"word", "{answers:?}");
            let entry = one.streams.get(one.stream).unwrap();
            assert!(entry.pipes.down.is_ended(), "{answers:?}");
        } else {
            let until = one.start + Duration::from_millis(lost + 2_000);
            assert!(one.machine.wake_at().unwrap() <= until);
            one.turn(lost + 1_999);
            assert_eq!(one.failure(), None);
            assert_eq!(one.upload(), Some(Upload::Open));
            // The first one has given up by now, so this is the time of the second.
            assert!(one.machine.wake_at().unwrap() <= until);
            one.turn(lost + 2_000);
            assert_eq!(one.failure(), Some(Reason::HttpStatus(500)));
        }
        assert_eq!(one.upload(), Some(Upload::Cut), "{answers:?}");
    }
}

/// The first connection takes no more requests, so the rest of the upload goes over another one. That
/// it is lost there may be known before the headers of the answer come. The reader gets what comes
/// with pauses under 2 s, and the headers alone count, too.
#[test]
fn a_loss_over_another_connection_does_not_overtake_the_headers() {
    let whole = whole_answer(b"word");
    let (headers, data) = whole.split_at(first_frames(&whole, 2));
    let mut greeting = BytesMut::new();
    frame(&mut greeting, 4, 0, 0, &[]);
    let refused = Some(Reason::HttpStatus(500));
    let broken = Some(Reason::Closed);
    for (what, is_refused, says, expected) in [
        ("an answer", true, vec![(2_200, &whole[..])], None),
        (
            "headers first",
            true,
            vec![(2_200, headers), (4_100, data)],
            None,
        ),
        ("only headers", true, vec![(2_200, headers)], refused),
        ("nothing", true, vec![], refused),
        ("an answer, broken", false, vec![(2_200, &whole[..])], None),
        ("nothing, broken", false, vec![], broken),
    ] {
        let mut one = Several::new("type=xhttp&path=/p&mode=packet-up");
        one.write(&[7; 1_000]);
        one.turn(0);
        one.open(0);
        one.turn(10);
        let mut goodbye = greeting.clone();
        frame(&mut goodbye, 7, 0, 0, &[0, 0, 0, 3, 0, 0, 0, 0]);
        one.says(0, &goodbye);
        one.says(0, &whole_status(3, "200"));
        one.turn(20);
        one.write(&[7; 1_000]);
        one.turn(100);
        one.open(1);
        one.turn(110);
        one.turn(200);
        if is_refused {
            one.says(1, &greeting);
            one.says(1, &whole_status(1, "500"));
        } else {
            let error = DialError::new(Stage::Transport, Reason::Closed, "");
            one.links.get_mut(LinkId(1)).unwrap().state = LinkState::Failed(error);
        }
        let mut last = 300;
        one.turn(last);
        assert_eq!(one.upload(), Some(Upload::Cut), "{what}");
        for (at, data) in says {
            one.turn(at - 1);
            assert_eq!(one.failure(), None, "{what}");
            one.says(0, data);
            one.turn(at);
            last = at;
        }
        if expected.is_some() {
            let until = one.start + Duration::from_millis(last + 2_000);
            let wake = one.machine.wake_at().expect(what);
            assert!(wake <= until, "{what}: {:?} late", wake - until);
        }
        one.turn(last + 1_999);
        assert_eq!(one.failure(), None, "{what}");
        one.turn(last + 2_000);
        assert_eq!(one.failure(), expected, "{what}");
        let is_there = expected.is_none();
        assert_eq!(one.got == b"word", is_there, "{what}");
        let entry = one.streams.get(one.stream).unwrap();
        assert_eq!(entry.pipes.down.is_ended(), is_there, "{what}");
        assert_eq!(one.upload(), Some(Upload::Cut), "{what}");
    }
}

/// The application ends first. Its end waits until the server has taken all of it, but not for long:
/// a server may answer late, and the stream fails if it refuses something after that.
#[test]
fn the_end_of_an_application_waits_for_the_last_answer() {
    let mut taken = BytesMut::new();
    let field = (":status".to_owned(), "200".to_owned());
    frame(&mut taken, 1, 5, 3, &Encoder::new().encode(&[field]));
    for (what, answer, millis, expected) in [
        ("nothing yet", BytesMut::new(), 1_900, Upload::Asked),
        ("taken", taken, 100, Upload::Taken),
        ("silence", BytesMut::new(), 2_000, Upload::Untold),
    ] {
        let mut layer = Alone::new("type=xhttp&path=/p&mode=packet-up");
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let start = Instant::now();
        app.up.push_slice(&[7; 1_000]);
        app.up.finish();
        let mut turn = |millis, says: &[u8]| {
            wire.down.push_slice(says);
            let env = &mut Env {
                now: start + Duration::from_millis(millis),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            layer.advance(env, &mut app, &mut wire).unwrap();
            let entry = layer.streams.get(layer.stream).unwrap();
            assert!(matches!(entry.state, StreamState::Open));
            entry.upload
        };
        assert_eq!(turn(0, &[]), Upload::Asked, "{what}");
        assert_eq!(turn(millis, &answer), expected, "{what}");
    }
}

/// The answer is whole when the connection breaks. What still waits in the connection's queue is lost, and
/// only that.
#[test]
fn what_waits_in_the_wire_is_lost_with_the_connection() {
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        for (has_left, is_refused, is_closed, upload) in [
            (true, false, false, Upload::Taken),
            (false, false, false, Upload::Cut),
            (true, false, true, Upload::Taken),
            (false, false, true, Upload::Cut),
            // The connection has the last of it and did not get rid of it.
            (true, true, false, Upload::Cut),
        ] {
            let what = format!(
                "{transport}, it has left: {has_left}, refused: {is_refused}, closed: {is_closed}"
            );
            let answer = if transport.contains("grpc") {
                super::super::grpc::message(b"the whole answer").to_vec()
            } else {
                b"the whole answer".to_vec()
            };
            let mut layer = Alone::new(transport);
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            let start = Instant::now();
            let turn = |layer: &mut Alone, millis, app: &mut Duplex, wire: &mut Duplex| {
                let env = &mut Env {
                    now: start + Duration::from_millis(millis),
                    unix_time: Duration::ZERO,
                    random: &mut SeededRandom(1),
                };
                layer.advance(env, app, wire).unwrap();
                layer.streams.get(layer.stream).unwrap().upload
            };
            app.up.push_slice(b"first");
            turn(&mut layer, 0, &mut app, &mut wire);
            wire.up.skip(usize::MAX);
            app.up.push_slice(b"more");
            turn(&mut layer, 10, &mut app, &mut wire);
            assert!(app.up.is_empty() && !wire.up.is_empty(), "{what}");
            // All but the last byte is as good as nothing.
            let left = usize::from(!has_left || is_refused);
            wire.up.skip(wire.up.len() - left);
            if is_refused {
                assert_eq!(wire.up.pop_held().unwrap().len(), 1, "{what}");
            }
            wire.down.push_slice(&whole_answer(&answer));
            let error = DialError::new(Stage::Transport, Reason::Closed, "gone");
            let link = layer.links.get_mut(LinkId(0)).unwrap();
            if is_closed {
                // The server ends the connection in good order.
                wire.down.finish();
            } else {
                link.state = LinkState::Failed(error);
            }
            assert_eq!(turn(&mut layer, 20, &mut app, &mut wire), upload, "{what}");
            assert_eq!(turn(&mut layer, 30, &mut app, &mut wire), upload, "{what}");
            let got = app.down.take(app.down.len()).unwrap();
            assert_eq!(&got[..], b"the whole answer", "{what}");
            assert!(app.down.is_finished(), "{what}");
        }
    }
}

/// The server ends the answer and wants no more of the upload (RFC 9113, 8.1). The answer is whole with
/// an ordinary end. What has not left by then is lost, and so is all that comes later; the other streams
/// of the connection go on.
#[test]
fn an_upload_that_is_not_wanted_is_cut() {
    // The transport, the streams of the upload and of the next answer.
    for (transport, upload, next) in [
        (MODES[0], 1, 3),
        (MODES[1], 3, 5),
        (MODES[3], 1, 3),
        (MODES[4], 1, 3),
    ] {
        let is_grpc = transport.contains("grpc");
        let framed = |data: &[u8]| {
            if is_grpc {
                super::super::grpc::message(data).to_vec()
            } else {
                data.to_vec()
            }
        };
        let mut stop = whole_answer(&framed(b"the whole answer"));
        let mut reset = BytesMut::new();
        frame(&mut reset, 3, 0, upload, &[0; 4]);
        stop.extend_from_slice(&reset);
        // More than the server lets come before its first word.
        for (size, is_early, before, after) in [
            (1_000, false, Upload::Open, Upload::Taken),
            (1_000, true, Upload::Untold, Upload::Taken),
            (200_000, false, Upload::Open, Upload::Cut),
            (200_000, true, Upload::Asked, Upload::Cut),
        ] {
            let what = format!("{transport}, {size} bytes, our end first: {is_early}");
            let mut layer = Alone::new(transport);
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            let start = Instant::now();
            let mut turn = |layer: &mut Alone, millis, says: &[u8], app: &mut Duplex| {
                wire.down.push_slice(says);
                let env = &mut Env {
                    now: start + Duration::from_millis(millis),
                    unix_time: Duration::ZERO,
                    random: &mut SeededRandom(1),
                };
                layer.advance(env, app, &mut wire).unwrap();
                wire.up.skip(usize::MAX);
                layer.streams.get(layer.stream).unwrap().upload
            };
            app.up.push_slice(&vec![7; size]);
            if is_early {
                app.up.finish();
            }
            assert_eq!(turn(&mut layer, 0, &[], &mut app), before, "{what}");
            if before == Upload::Asked {
                let still = turn(&mut layer, 1_900, &[], &mut app);
                assert_eq!(still, Upload::Asked, "{what}");
                let later = turn(&mut layer, 2_000, &[], &mut app);
                assert_eq!(later, Upload::Untold, "{what}");
            }
            assert_eq!(turn(&mut layer, 2_100, &stop, &mut app), after, "{what}");
            let mut answer = Vec::new();
            while let Some(part) = app.down.pop() {
                answer.extend_from_slice(&part);
            }
            assert_eq!(answer, b"the whole answer", "{what}");
            assert!(app.down.is_finished(), "{what}");
            if !is_early {
                // As with a last word of TLS inside.
                app.up.push_slice(b"bye");
                let late = turn(&mut layer, 2_200, &[], &mut app);
                assert_eq!(late, Upload::Cut, "{what}");
                assert!(app.up.is_empty(), "{what}");
            }

            let other = layer.streams.add();
            let entry = layer.streams.get_mut(other).unwrap();
            entry.pipes.up.push_slice(b"question");
            turn(&mut layer, 2_300, &[], &mut app);
            let mut says = BytesMut::new();
            let status = [(":status".to_owned(), "200".to_owned())];
            frame(&mut says, 1, 4, next, &Encoder::new().encode(&status));
            frame(&mut says, 0, 0, next, &framed(b"fine"));
            turn(&mut layer, 2_400, &says, &mut app);
            let entry = layer.streams.get_mut(other).unwrap();
            assert_eq!(entry.upload, Upload::Open, "{what}");
            let answer = entry.pipes.down.pop().expect(&what);
            assert_eq!(answer[..], *b"fine", "{what}");
        }
    }
}

/// The server's word that it wants no more of the upload comes a little later than the end of the
/// answer. The application ended long ago and reads: its end waits for that word, but not for long once the
/// server has said to a `PING` that it has everything, and not for ever if it does not say so.
#[test]
fn the_end_of_the_answer_waits_for_what_becomes_of_the_rest() {
    for (transport, upload) in [(MODES[0], 1), (MODES[1], 3), (MODES[3], 1), (MODES[4], 1)] {
        let answer = if transport.contains("grpc") {
            super::super::grpc::message(b"answer").to_vec()
        } else {
            b"answer".to_vec()
        };
        // When the server answers the `PING` after the end of its answer, when it stops the upload, and when
        // which end is told. Without an answer to the `PING`: it is waited for 85 s, and then the last 2 s run.
        for (what, answers_at, stops_at, expected) in [
            ("stopped", None, Some(100), (100, Upload::Cut)),
            ("silence", Some(100), None, (2_100, Upload::Cut)),
            (
                "no answer to the PING",
                None,
                None,
                (87_000, Upload::Untold),
            ),
        ] {
            let mut layer = Alone::new(transport);
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            let start = Instant::now();
            app.up.push_slice(&vec![7; 200_000]);
            app.up.finish();
            let mut turn = |millis, says: &[u8]| {
                wire.down.push_slice(says);
                let mut sent = Vec::new();
                // As long as the line takes something.
                loop {
                    let env = &mut Env {
                        now: start + Duration::from_millis(millis),
                        unix_time: Duration::ZERO,
                        random: &mut SeededRandom(1),
                    };
                    layer.advance(env, &mut app, &mut wire).unwrap();
                    if wire.up.is_empty() {
                        break;
                    }
                    while let Some(part) = wire.up.pop() {
                        sent.extend_from_slice(&part);
                    }
                }
                (layer.streams.get(layer.stream).unwrap().upload, sent)
            };
            let (asked, sent) = turn(0, &[]);
            assert_eq!(asked, Upload::Asked, "{transport}, {what}");
            let mut says = BytesMut::new();
            let greeting = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            for one in frames(sent.strip_prefix(&greeting[..]).unwrap_or(&sent)) {
                if (one.0, one.1) == (6, 0) {
                    frame(&mut says, 6, 1, 0, one.3);
                }
            }
            assert_eq!(turn(2_000, &[]).0, Upload::Untold, "{transport}, {what}");
            says.extend_from_slice(&whole_answer(&answer));
            let (over, sent) = turn(5_000, &says);
            assert_eq!(over, Upload::Awaited, "{transport}, {what}");
            let sent = frames(&sent);
            let pings: Vec<_> = sent.iter().filter(|one| (one.0, one.1) == (6, 0)).collect();
            assert_eq!(pings.len(), 1, "{transport}, {what}");
            let mut told = None;
            for millis in (100..90_000).step_by(100) {
                let mut says = BytesMut::new();
                if answers_at == Some(millis) {
                    frame(&mut says, 6, 1, 0, pings[0].3);
                }
                if stops_at == Some(millis) {
                    frame(&mut says, 3, 0, upload, &[0; 4]);
                }
                // The server is alive.
                if millis % 1_000 == 0 {
                    frame(&mut says, 6, 0, 0, &[7; 8]);
                }
                let state = turn(5_000 + millis, &says).0;
                if state != Upload::Awaited {
                    told = Some((millis, state));
                    break;
                }
            }
            assert_eq!(told, Some(expected), "{transport}, {what}");
        }
    }
}

/// The same while others ask for something every second and get it. Each of their requests goes with a `PING`,
/// and the answers to those do not put the end off.
#[test]
fn the_requests_of_others_do_not_put_off_the_end() {
    for (transport, upload) in [(MODES[0], 1), (MODES[1], 3), (MODES[3], 1), (MODES[4], 1)] {
        let answer = if transport.contains("grpc") {
            super::super::grpc::message(b"answer").to_vec()
        } else {
            b"answer".to_vec()
        };
        let mut encoder = Encoder::new();
        let mut layer = Alone::new(transport);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let start = Instant::now();
        app.up.push_slice(&vec![7; 200_000]);
        app.up.finish();
        let mut says = BytesMut::new();
        let (mut pings, mut known_at, mut told_at) = (0, None, None);
        for millis in (0..40_000).step_by(500) {
            if millis == 5_000 {
                says.extend_from_slice(&whole_answer(&answer));
            }
            if millis > 5_000 && millis % 1_000 == 0 {
                let other = layer.streams.add();
                let entry = layer.streams.get_mut(other).unwrap();
                entry.pipes.up.push_slice(b"question");
            }
            wire.down.push_slice(&says.split());
            let env = &mut Env {
                now: start + Duration::from_millis(millis),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            layer.advance(env, &mut app, &mut wire).unwrap();
            let mut sent = Vec::new();
            while let Some(part) = wire.up.pop() {
                sent.extend_from_slice(&part);
            }
            let greeting = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            for (kind, flags, id, payload) in
                frames(sent.strip_prefix(&greeting[..]).unwrap_or(&sent))
            {
                // Nothing is said before the answer.
                if millis < 5_000 {
                    continue;
                }
                if (kind, flags) == (6, 0) {
                    frame(&mut says, 6, 1, 0, payload);
                    pings += 1;
                    known_at.get_or_insert(millis + 500);
                } else if kind == 1 && id > upload {
                    let status = (":status".to_owned(), "200".to_owned());
                    frame(&mut says, 1, 4, id, &encoder.encode(&[status]));
                }
            }
            if layer.streams.get(layer.stream).unwrap().upload == Upload::Cut {
                told_at = Some(millis);
                break;
            }
        }
        println!("{transport}: known at {known_at:?} ms, told at {told_at:?} ms, {pings} PINGs");
        let (known_at, told_at) = (known_at.unwrap(), told_at.expect(transport));
        assert!(
            told_at <= known_at + 4_000,
            "{transport}: {known_at}, {told_at}"
        );
    }
}

/// Has a last word at the application's end, as some protocols do.
#[derive(Default)]
struct Polite {
    is_over: bool,
}

impl Layer for Polite {
    fn advance(
        &mut self,
        _env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        while wire.up.room() > 0
            && let Some(part) = app.up.pop()
        {
            wire.up.push(part);
        }
        wire.down.forward(&mut app.down);
        if app.up.is_finished() && !std::mem::replace(&mut self.is_over, true) {
            wire.up.push_slice(b"bye");
            wire.up.finish();
        }
        Ok(())
    }
}

/// Serves one connection with `echo`, and pauses before every read. After its first bytes the server
/// reads nothing until `goes_on` says after how much of it the answer ends. One that dies has ended it
/// by then, and `goes_on` brings it back to life.
async fn serve(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    mut echo: Echo,
    pause: Duration,
    mut goes_on: Option<oneshot::Receiver<usize>>,
) {
    let mut wire = Duplex::default();
    let mut buffer = vec![0; 16 * 1024];
    loop {
        let env = &mut Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        echo.advance(env, &mut wire).unwrap();
        while let Some(part) = wire.down.pop() {
            stream.write_all(&part).await.unwrap();
        }
        if echo.out.is_empty() {
            let is_dead = echo.dies && echo.ends_after == 0;
            if (is_dead || echo.greeted && !echo.dies)
                && let Some(goes_on) = goes_on.take()
            {
                echo.ends_after = goes_on.await.unwrap();
                echo.dies = false;
            } else if is_dead {
                return std::future::pending().await;
            }
            tokio::time::sleep(pause).await;
            let opening = async {
                match echo.opens_at {
                    Some((at, _)) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            let count = tokio::select! {
                count = stream.read(&mut buffer) => count.unwrap_or(0),
                () = opening => {
                    let (_, id) = echo.opens_at.take().unwrap();
                    for id in [0, id] {
                        frame(&mut echo.out, 8, 0, id, &1_000_000_u32.to_be_bytes());
                    }
                    continue;
                }
            };
            if count == 0 {
                return std::future::pending().await;
            }
            wire.up.push_slice(&buffer[..count]);
        }
    }
}

/// The server ends the session in the middle of an upload, after an answer. The application gets the
/// whole answer, and an error after it or where it asks about its own data. An upload that the server
/// took to its end is no error.
#[tokio::test]
async fn an_upload_cut_by_the_end_of_the_session_is_an_error_for_somebody() {
    for (what, size, ends_after, is_mute, is_whole) in [
        ("all taken", 1_000, 1_000, false, true),
        ("cut", 3_000_000, 100_000, false, false),
        ("the last piece is not answered", 1_000, 1_000, true, false),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap().into();
        let platform = Platform::new(Arc::new(SystemDialer));
        let connector = Arc::new(Connector::new(server, &Security::None, &platform).unwrap());
        let mut echo = Echo::new();
        (echo.ends_after, echo.is_mute) = (ends_after, is_mute);
        let application = async {
            let machine = machine("type=xhttp&path=/p&mode=packet-up", Second::Crowded);
            let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
            let shared = Shared::new(machine);
            let stream = shared.open(&connector, Alpn::Default, &opening).await;
            let stream = LayerStream::new(Box::<Polite>::default(), stream.unwrap())
                .parting(Parting::new(false, true));
            let (mut reader, mut writer) = tokio::io::split(stream);
            let reading = async {
                let mut got = Vec::new();
                let end = reader.read_to_end(&mut got).await;
                (got, end, Instant::now())
            };
            let writing = async {
                writer.write_all(&vec![7; size]).await?;
                writer.flush().await
            };
            let ((got, end, ended_at), written) = tokio::join!(reading, writing);
            assert!(got.len() >= ends_after && got.iter().all(|byte| *byte == 7));
            let flushed = writer.flush().await;
            let shut = writer.shutdown().await;
            assert_eq!(shut.is_ok(), is_whole, "{what}: {shut:?}");
            assert_eq!(flushed.is_ok(), is_whole, "{what}: {flushed:?}");
            assert!(
                (written.is_ok() && end.is_ok()) || !is_whole,
                "{what}: {written:?}, {end:?}"
            );
            for error in [shut, end.map(drop)].into_iter().filter_map(Result::err) {
                let error = error.to_string();
                assert!(error.contains("whole upload"), "{what}: {error}");
            }
            // The answer did not wait for the word about the upload.
            assert!(!is_mute || ended_at.elapsed() > Duration::from_secs(1));
        };
        let serving = async {
            let (stream, _) = listener.accept().await.unwrap();
            serve(stream, echo, Duration::ZERO, None).await;
        };
        tokio::select! {
            () = serving => unreachable!("it serves until the end"),
            result = tokio::time::timeout(Duration::from_secs(20), application) => {
                result.expect(what);
            }
        }
    }
}

/// Trojan tells the end late, and the application goes right after its `shutdown`. The stream is one of a
/// real shared connection, not of the simulated ones.
#[tokio::test]
async fn a_late_end_is_told_to_a_shared_stream() {
    const SIZE: usize = 100_000;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = listener.local_addr().unwrap().into();
    let platform = Platform::new(Arc::new(SystemDialer));
    let connector = Arc::new(Connector::new(server, &Security::None, &platform).unwrap());
    let echo = Echo::new();
    let (taken, ends) = (echo.taken.clone(), echo.ends.clone());
    let [_, (_, head, trojan), _] = layers();
    let application = async {
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
        let shared = Shared::new(machine(MODES[0], Second::Crowded));
        let stream = shared.open(&connector, Alpn::Default, &opening).await;
        let mut stream = LayerStream::new(trojan, stream.unwrap());
        stream.write_all(&vec![7; SIZE]).await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);
        while ends.get() == (0, 0, 0) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let serving = async {
        let (stream, _) = listener.accept().await.unwrap();
        serve(stream, echo, Duration::ZERO, None).await;
    };
    tokio::select! {
        () = serving => unreachable!("it serves until the end"),
        result = tokio::time::timeout(Duration::from_secs(20), application) => {
            result.expect("the server hears of it");
        }
    }
    // One end, no reset, and no upload cut.
    assert_eq!((taken.get(), ends.get()), (SIZE + head, (1, 0, 0)));
}

/// A TLS server that chooses `protocol`.
fn chooses(protocol: &str) -> tokio_rustls::TlsAcceptor {
    let made = rcgen::generate_simple_self_signed(vec!["front.test".to_owned()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.key_pair.serialize_der());
    #[allow(deprecated)] // the test needs no post-quantum groups
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key.into())
        .unwrap();
    config.alpn_protocols = vec![protocol.as_bytes().to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

/// The server chooses HTTP/1.1 on a new connection. `has_other`: there is an older one that was full when
/// the new one began and has room when it fails. How the opening ended, and the failures it was told of.
async fn over_a_wrong_protocol(has_other: bool) -> (Result<(), DialError>, Vec<DialError>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let link = format!(
        "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@127.0.0.1:{port}\
         ?encryption=none&security=tls&sni=front.test&insecure=1&{STREAM_ONE}#x"
    );
    let ServerSettings::Stream(server) = Link::parse(&link).unwrap().settings else {
        panic!("not a stream server");
    };
    let platform = Platform::new(Arc::new(SystemDialer));
    let connector = Connector::new(server.server.clone(), &server.security, &platform);
    let connector = Arc::new(connector.unwrap());
    let Plan::Multiplexer { alpn, machine } = plan(&server, &platform.limits).unwrap() else {
        panic!("it does not share connections");
    };
    let (has_begun, mut begun) = oneshot::channel();
    let older = async {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = chooses("h2").accept(stream).await.unwrap();
        let mut echo = Echo::new();
        frame(&mut echo.out, 4, 0, 0, &[0, 3, 0, 0, 0, 1]);
        let (mut wire, mut is_full) = (Duplex::default(), true);
        let mut buffer = vec![0; 16 * 1024];
        loop {
            let env = &mut Env {
                now: Instant::now(),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            echo.advance(env, &mut wire).unwrap();
            while let Some(part) = wire.down.pop() {
                stream.write_all(&part).await.unwrap();
            }
            stream.flush().await.unwrap();
            tokio::select! {
                _ = &mut begun, if is_full => {
                    is_full = false;
                    frame(&mut echo.out, 4, 0, 0, &[0, 3, 0, 0, 0, 100]);
                }
                count = stream.read(&mut buffer) => match count.unwrap_or(0) {
                    0 => return std::future::pending::<()>().await,
                    count => wire.up.push_slice(&buffer[..count]),
                },
            }
        }
    };
    let newer = async {
        let (stream, _) = listener.accept().await.unwrap();
        has_begun.send(()).ok();
        // The older one says first that it has room.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _stream = chooses("http/1.1").accept(stream).await;
        std::future::pending::<()>().await;
    };
    let serving = async {
        if has_other {
            // In this order: the first connection is the older one's.
            tokio::join!(biased; older, newer);
        } else {
            newer.await;
        }
    };
    let application = async {
        let shared = Shared::new(machine);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut heard = [0; 3];
        let mut other = None;
        if has_other {
            let opening = Opening::silent(deadline, 1);
            let stream = shared.open(&connector, alpn, &opening).await;
            let stream = other.insert(stream.unwrap());
            stream.write_all(b"one").await.unwrap();
            stream.read_exact(&mut heard).await.unwrap();
        }
        let steps = Arc::new(std::sync::Mutex::new(Vec::new()));
        let told = steps.clone();
        let observer = Arc::new(move |step: Progress| told.lock().unwrap().push(step));
        let opening = Opening::new(deadline, 3, observer);
        let result = match shared.open(&connector, alpn, &opening).await {
            Ok(mut stream) => {
                stream.write_all(b"two").await.unwrap();
                stream.read_exact(&mut heard).await.unwrap();
                assert_eq!(&heard, b"two");
                Ok(())
            }
            Err(error) => Err(error),
        };
        let steps = std::mem::take(&mut *steps.lock().unwrap());
        let failures = steps.into_iter().filter_map(|step| match step {
            Progress::AttemptFailed(error) => Some(error),
            _ => None,
        });
        (result, failures.collect())
    };
    tokio::select! {
        () = serving => unreachable!("it serves until the end"),
        result = tokio::time::timeout(Duration::from_secs(20), application) => {
            result.expect("in time")
        }
    }
}

fn is_wrong_protocol(error: &DialError) -> bool {
    let what = "the server chose http/1.1, the transport needs h2";
    *error == DialError::new(Stage::Transport, Reason::Unsupported, what)
}

/// The request goes over the older connection, and still somebody learns what is wrong with the new one.
#[tokio::test]
async fn a_wrong_protocol_is_told_though_another_connection_helps() {
    let (result, failures) = over_a_wrong_protocol(true).await;
    assert_eq!(result, Ok(()));
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(is_wrong_protocol(&failures[0]), "{failures:?}");
}

#[tokio::test]
async fn a_wrong_protocol_is_told_once_and_is_the_result() {
    let (result, failures) = over_a_wrong_protocol(false).await;
    assert!(is_wrong_protocol(&result.unwrap_err()));
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(is_wrong_protocol(&failures[0]), "{failures:?}");
}

/// A multiplexer whose only connection leads to `wire`.
struct OverOne {
    machine: Box<dyn Multiplexer>,
    links: Links,
    wire: Wire<Recorded>,
    /// The server may end the connection.
    may_end: bool,
}

impl OverOne {
    /// And the server's side of it.
    fn new(transport: &str) -> (Self, DuplexStream) {
        Self::with(transport, 16 * 1024)
    }

    /// `buffer`: what the system takes.
    fn with(transport: &str, buffer: usize) -> (Self, DuplexStream) {
        let (mut one, server) = Self::until_the_end(transport, buffer, false);
        one.may_end = false;
        (one, server)
    }

    /// The same, but the server may end the connection. `is_tls`: records are in between.
    fn until_the_end(transport: &str, buffer: usize, is_tls: bool) -> (Self, DuplexStream) {
        let (wire, server) = tokio::io::duplex(buffer);
        let one = Self {
            machine: machine(transport, Second::Crowded),
            links: Links::default(),
            wire: Wire::new(Recorded::new(wire, is_tls)),
            may_end: true,
        };
        (one, server)
    }

    /// How much waits in the queue of the connection, and how much the network has not taken yet.
    fn on_the_line(&mut self) -> (usize, u64) {
        let up = &self.links.get_mut(LinkId(0)).unwrap().pipes.up;
        (up.len(), up.added() - up.removed())
    }

    /// `true`: something moved.
    fn pump(&mut self, cx: &mut Context<'_>) -> bool {
        // Another connection never opens.
        let Some(link) = self.links.get_mut(LinkId(0)) else {
            return false;
        };
        let is_new = link.state == LinkState::Connecting;
        if is_new {
            let alpn = Some("h2".to_owned());
            link.state = LinkState::Open { alpn };
        }
        if matches!(link.state, LinkState::Failed(_)) {
            return false;
        }
        let has_moved = match self.wire.pump_shared(&mut link.pipes, cx) {
            Ok(has_moved) => has_moved,
            Err(error) => {
                assert!(self.may_end, "{error}");
                link.state = LinkState::Failed(error);
                true
            }
        };
        assert!(
            self.may_end || !link.pipes.down.is_ended(),
            "the server is there to the end"
        );
        is_new || has_moved
    }
}

impl Muxed for OverOne {
    fn turn(&mut self, env: &mut Env<'_>, streams: &mut Streams, cx: &mut Context<'_>) -> bool {
        // As the driver does it when a time has run out.
        if self.machine.wake_at().is_some_and(|at| at <= env.now) {
            self.pump(cx);
        }
        self.machine.advance(env, streams, &mut self.links);
        self.pump(cx)
    }
}

/// An application writes more than the target takes before somebody reads its answer, ends, and reads
/// only then. Its end does not wait for ever, whatever is still here: with the machine, or with the
/// driver, which has no room for it there. Nothing is thrown away: the rest goes out while the
/// application reads, and only a loss is an error, after the whole answer.
#[tokio::test(start_paused = true)]
async fn the_end_of_an_application_does_not_wait_for_a_target_that_waits() {
    /// What the driver has. Nothing gets there by writing: all queues have one limit.
    const REST: usize = 50_000;
    let mut wrong = Vec::new();
    for transport in &MODES[..4] {
        // The first is all with the machine, whatever the server has read: its first window takes 65 535
        // bytes, and the common limit of the queues is 65 536.
        for limit in [120_000, usize::MAX] {
            for is_cut in [false, true] {
                // Only there does nothing leave before the server lets it in.
                if is_cut && *transport != MODES[2] {
                    continue;
                }
                let what = format!("{transport}, {limit} bytes at most, cut: {is_cut}");
                let (one, server) = OverOne::new(transport);
                let (go_on, goes_on) = oneshot::channel();
                let application = async {
                    let mut application = Application::new(one);
                    let mut sent = application.fill(limit).await;
                    assert!(sent == limit || limit == usize::MAX, "{what}: {sent}");
                    if limit == usize::MAX {
                        application.stuff(REST);
                        sent += REST;
                    }
                    let ended = application.end().await;
                    if !matches!(ended, Ok(took) if took.as_millis().abs_diff(2_000) < 100) {
                        wrong.push(format!("{what}, {sent} bytes: {ended:?}"));
                        return;
                    }
                    // Once is enough.
                    assert_eq!(application.end().await, Ok(Duration::ZERO), "{what}");
                    let answer = if is_cut { 50_000 } else { sent };
                    go_on.send(answer).unwrap();
                    let (got, end) = application.read().await;
                    assert!(got.iter().all(|byte| *byte == 7), "{what}");
                    if is_cut {
                        assert!((answer..sent).contains(&got.len()), "{what}: {}", got.len());
                        assert!(end.unwrap_err().contains("whole upload"), "{what}");
                    } else {
                        assert_eq!((got.len(), end), (sent, Ok(())), "{what}");
                    }
                };
                tokio::select! {
                    () = serve(server, Echo::new(), Duration::ZERO, Some(goes_on)) => unreachable!(),
                    () = application => {}
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Takes the first `taken` bytes of the upload and sends them back. After `goes_on` it ends that answer and then
/// the connection, in good order or without a word.
async fn answer_the_first(
    mut server: DuplexStream,
    taken: usize,
    goes_on: oneshot::Receiver<()>,
    is_refusing: bool,
) {
    let (mut echo, mut wire) = (Echo::new(), Duplex::default());
    let mut buffer = vec![0; 16 * 1024];
    while echo.taken.get() < taken {
        let count = server.read(&mut buffer).await.unwrap();
        wire.up.push_slice(&buffer[..count]);
        let env = &mut Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        echo.advance(env, &mut wire).unwrap();
        while let Some(part) = wire.down.pop() {
            server.write_all(&part).await.unwrap();
        }
    }
    // Now it reads nothing more.
    goes_on.await.unwrap();
    let answered = *echo.echoed.keys().next_back().unwrap();
    let mut end = BytesMut::new();
    frame(&mut end, 0, 1, answered, &[]);
    server.write_all(&end).await.unwrap();
    if is_refusing {
        drop(server);
    } else {
        server.shutdown().await.unwrap();
    }
    std::future::pending().await
}

/// The connection ends after a whole answer, and the network has taken all of the upload but the last piece, or
/// but a part of that. It is with the driver or with TLS then, and the queue of the connection is empty.
/// Somebody has to hear of it, unless all has left.
#[tokio::test(start_paused = true)]
async fn the_last_piece_is_lost_with_the_connection() {
    const FIRST: usize = 1_000;
    /// In one frame.
    const LAST: usize = 10_000;
    let cases = (0..16).map(|case| [case & 1, case & 2, case & 4, case & 8].map(|bit| bit != 0));
    for [has_left, ends_first, is_tls, is_refusing] in cases {
        // With `packet-up` whatever is not answered counts as lost.
        for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
            let what = format!(
                "{transport}, all has left: {has_left}, our end comes first: {ends_first}, \
                 TLS: {is_tls}, the connection refuses more: {is_refusing}"
            );
            let room = if has_left { 64 * 1024 } else { 4_096 };
            let (one, server) = OverOne::until_the_end(transport, room, is_tls);
            let (go_on, goes_on) = oneshot::channel();
            let application = async {
                let mut application = Application::new(one);
                application.write(&[7; FIRST]).await;
                assert!(application.read_some(FIRST).await >= FIRST, "{what}");
                application.write(&[7; LAST]).await;
                application.idle(Duration::from_millis(100)).await;
                let (waits, stays) = application.look(OverOne::on_the_line);
                assert_eq!(waits, 0, "{what}: it is not only the last piece");
                assert_eq!(stays == 0, has_left, "{what}: {stays} bytes are here");
                if ends_first {
                    application.end().await.expect(&what);
                }
                go_on.send(()).unwrap();
                let (got, read) = application.read().await;
                assert!(got.iter().all(|byte| *byte == 7), "{what}");
                if ends_first {
                    assert_eq!(read.is_ok(), has_left, "{what}: {read:?}");
                    let is_known = |error: String| error.contains("whole upload");
                    assert!(read.err().is_none_or(is_known), "{what}");
                } else {
                    // Whoever still writes hears of it there.
                    assert_eq!(read, Ok(()), "{what}");
                    let ended = application.end().await;
                    assert_eq!(ended.is_ok(), has_left, "{what}: {ended:?}");
                }
            };
            tokio::select! {
                () = answer_the_first(server, FIRST, goes_on, is_refusing) => unreachable!(),
                () = application => {}
            }
        }
    }
}

/// Two uploads over one connection. The first is through, and of the second the last piece is still here when
/// the first answer ends and the connection with it. That is no loss for the first.
#[tokio::test(start_paused = true)]
async fn the_last_piece_of_one_upload_is_not_lost_by_another() {
    const FIRST: usize = 1_000;
    /// So much that more of it stays here than leaves.
    const OTHER: usize = 10_000;
    let cases = (0..4).map(|case| [case & 1, case & 2].map(|bit| bit != 0));
    for [is_tls, is_refusing] in cases {
        for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
            let what = format!("{transport}, TLS: {is_tls}, refuses more: {is_refusing}");
            let (one, server) = OverOne::until_the_end(transport, 4_096, is_tls);
            let (go_on, goes_on) = oneshot::channel();
            let application = async {
                let mut application = Application::new(one);
                application.write(&[7; FIRST]).await;
                let got = application.read_some(FIRST).await;
                application.end().await.expect(&what);
                // After a second without a word nothing more would go out over this connection.
                application.idle(Duration::from_millis(100)).await;
                assert_eq!(application.look(OverOne::on_the_line), (0, 0), "{what}");
                application.beside(OTHER);
                application.idle(Duration::from_millis(100)).await;
                let (waits, stays) = application.look(OverOne::on_the_line);
                assert_eq!(waits, 0, "{what}: it is not only the last piece");
                assert!(stays > OTHER as u64 / 2, "{what}: {stays} bytes are here");
                go_on.send(()).unwrap();
                let (rest, read) = application.read().await;
                assert_eq!((got + rest.len(), read), (FIRST, Ok(())), "{what}");
            };
            tokio::select! {
                () = answer_the_first(server, FIRST, goes_on, is_refusing) => unreachable!(),
                () = application => {}
            }
        }
    }
}

/// Trojan and Shadowsocks tell the end late, so for a while nobody below knows that the application has
/// ended, though its `shutdown` succeeded. If the server does not take the rest, the reader hears of it
/// after the answer. If it took everything, the end is an ordinary one and comes no later for that.
#[tokio::test]
async fn an_end_told_late_hides_no_loss() {
    /// More than the server's window, and the rest is less than the pipe of the stream: nothing of it is
    /// with the layer.
    const MUCH: usize = 100_000;
    /// Before each read of the server, so that the application has ended before the answer comes.
    const PAUSE: Duration = Duration::from_millis(50);
    let trojan = Protocol::Trojan(TrojanSettings {
        password: "secret".to_owned(),
    });
    let shadowsocks = Protocol::Shadowsocks(ShadowsocksSettings {
        method: ShadowsocksMethod::None,
        password: String::new(),
    });
    let mut all = Vec::new();
    for transport in &MODES {
        for (name, protocol) in [("Trojan", &trojan), ("Shadowsocks", &shadowsocks)] {
            // Whether the server ends first, whether it refuses the rest then, and whether it reads all.
            for (size, ends_after, refuses_rest) in [
                (1_000, 1_000, false),
                (1_000, 1_000, true),
                (1_000, usize::MAX, false),
                // More than a read of the server, 16 KiB: the first goes back before it knows where to end, and
                // past that place it never ends. And its first window and all that it gave back with the last
                // piece of the answer, 16 KiB again, are together less than the upload. So some of that is
                // always still here at the end, whoever is faster.
                (MUCH, 17_000, true),
            ] {
                // Its session is over with the download, whatever the server says of a `POST`.
                let refuses_rest = refuses_rest && *transport != MODES[2];
                // This server ends the answer with the upload only if both are one request.
                if ends_after == usize::MAX && [MODES[1], MODES[2]].contains(transport) {
                    continue;
                }
                all.push((*transport, name, protocol, size, ends_after, refuses_rest));
            }
        }
    }
    let count = all.len();
    let cases = tokio::task::LocalSet::new();
    let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
    for (transport, name, protocol, size, ends_after, refuses_rest) in all {
        let what = format!("{name}, {transport}, {size}, {ends_after}, refuses: {refuses_rest}");
        let mut server = server_of(transport);
        server.protocol = protocol.clone();
        let target = Target::new(zray_machine::Host::parse("chat.example"), 443);
        let layer = crate::client::protocol::protocol(&server).unwrap();
        let layer = layer.tcp(&target).unwrap();
        let parting = Parting::new(is_end_answered(&server), is_reach_told(&server));
        let tell = tell.clone();
        cases.spawn_local(async move {
            let (one, wire) = OverOne::new(transport);
            let (go_on, goes_on) = oneshot::channel();
            let mut echo = Echo::new();
            echo.refuses_rest = refuses_rest;
            let taken = echo.taken.clone();
            // The upload that is cut has to be here as a whole before the server goes on. A small one is
            // read at once, so its server knows from the start.
            let goes_on = (size == MUCH).then_some(goes_on);
            if goes_on.is_none() {
                echo.ends_after = ends_after;
            }
            let application = async {
                let mut application = Application::over(one, layer).parting(parting);
                assert_eq!(application.fill(size).await, size, "{what}");
                let shut = application.end().await.expect(&what);
                let _ = go_on.send(ends_after);
                let begun = tokio::time::Instant::now();
                let (got, end) = application.read().await;
                (shut, got.len(), end, begun.elapsed())
            };
            let result = tokio::select! {
                () = serve(wire, echo, PAUSE, goes_on) => unreachable!(),
                result = application => result,
            };
            let _ = tell.send((what, size, ends_after, taken.get(), result));
        });
    }
    drop(tell);
    cases.await;
    let (mut wrong, mut seen) = (Vec::new(), 0);
    while let Some((what, size, ends_after, taken, (shut, got, end, took))) = told.recv().await {
        seen += 1;
        let line = format!(
            "{what}: shut after {shut:?}, the server took {taken}, {got} bytes came back, {end:?} after {took:?}"
        );
        println!("{line}");
        let is_good = if size == MUCH {
            // Or nothing was cut, and the test is about something else.
            taken < size
                && (ends_after..size).contains(&got)
                && end.is_err_and(|error| error.contains("whole upload"))
        } else {
            // A server that waits for our end gets it after 2 s of silence, and with `stream-one` and
            // gRPC after 2 s more.
            let limit = Duration::from_millis(match ends_after {
                usize::MAX if what.contains(MODES[0]) || what.contains(MODES[4]) => 5_000,
                usize::MAX => 3_000,
                _ => 1_000,
            });
            got >= size && end.is_ok() && took < limit
        };
        // Otherwise the end has waited, and this is another way.
        if !is_good || shut > Duration::from_secs(1) {
            wrong.push(line);
        }
    }
    assert_eq!(seen, count);
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// The same with encryption. The answer has to end with a whole chunk, or that would be the error: so the
/// server sends the first bytes back, and later only an end.
#[tokio::test]
async fn an_end_told_late_hides_no_loss_with_encryption() {
    const FIRST: usize = 1_000;
    /// See [`an_end_told_late_hides_no_loss`].
    const MUCH: usize = 100_000;
    const PAUSE: Duration = Duration::from_millis(50);
    let cases = tokio::task::LocalSet::new();
    let mut all = Vec::new();
    for method in [
        ShadowsocksMethod::Aes128Gcm,
        ShadowsocksMethod::Chacha20IetfPoly1305,
    ] {
        for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
            for is_cut in [false, true] {
                let what = format!("{method:?}, {transport}, cut: {is_cut}");
                let mut server = server_of(transport);
                server.protocol = Protocol::Shadowsocks(ShadowsocksSettings {
                    method,
                    password: "secret".to_owned(),
                });
                let target = Target::new(zray_machine::Host::parse("chat.example"), 443);
                let layer = crate::client::protocol::protocol(&server).unwrap();
                let layer = layer.tcp(&target).unwrap();
                let parting = Parting::new(is_end_answered(&server), is_reach_told(&server));
                all.push(cases.spawn_local(async move {
                    let (one, wire) = OverOne::new(transport);
                    let mut echo = Echo::new();
                    echo.refuses_rest = is_cut;
                    if !is_cut {
                        echo.ends_after = FIRST;
                    }
                    let (stops, taken) = (echo.stops.clone(), echo.taken.clone());
                    let application = async {
                        let mut application = Application::over(one, layer).parting(parting);
                        assert_eq!(application.fill(FIRST).await, FIRST, "{what}");
                        let mut got = 0;
                        if is_cut {
                            got = application.read_some(FIRST).await;
                            assert_eq!(application.fill(MUCH).await, MUCH, "{what}");
                        }
                        let shut = application.end().await.expect(&what);
                        stops.set(is_cut);
                        let begun = tokio::time::Instant::now();
                        let (rest, end) = application.read().await;
                        got += rest.len();
                        (shut, got, end, begun.elapsed())
                    };
                    let (shut, got, end, took) = tokio::select! {
                        () = serve(wire, echo, PAUSE, None) => unreachable!(),
                        result = application => result,
                    };
                    let taken = taken.get();
                    let line = format!(
                        "{what}: shut after {shut:?}, the server took {taken}, {got} bytes came back, {end:?} after {took:?}"
                    );
                    println!("{line}");
                    let is_good = if is_cut {
                        taken < MUCH && end.is_err_and(|error| error.contains("whole upload"))
                    } else {
                        end.is_ok() && took < Duration::from_secs(1)
                    };
                    let is_good = is_good && got >= FIRST && shut < Duration::from_secs(1);
                    (!is_good).then_some(line)
                }));
            }
        }
    }
    let wrong = cases.run_until(async {
        let mut wrong = Vec::new();
        for case in all {
            wrong.extend(case.await.unwrap());
        }
        wrong
    });
    let wrong = wrong.await;
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// An application leaves after its end, with much of its upload still here: that goes on while it moves,
/// also in pieces, and the stream does not stay for ever. The same if the driver still had a part of it.
#[tokio::test(start_paused = true)]
async fn an_upload_outlives_its_application() {
    const SIZE: usize = 120_000;
    /// What the driver has. Nothing gets there by writing: all queues have one limit.
    const REST: usize = 50_000;
    for transport in &MODES[..4] {
        for (limit, goes_on) in [
            (SIZE, true),
            (SIZE, false),
            (usize::MAX, true),
            (usize::MAX, false),
        ] {
            let what = format!("{transport}, {limit} bytes at most, the server goes on: {goes_on}");
            let (one, server) = OverOne::new(transport);
            let (go_on, waits) = oneshot::channel();
            let echo = Echo::new();
            let taken = echo.taken.clone();
            let application = async {
                let mut application = Application::new(one);
                let mut sent = application.fill(limit).await;
                assert!(sent == limit || limit == usize::MAX, "{what}: {sent}");
                if limit == usize::MAX {
                    application.stuff(REST);
                    sent += REST;
                }
                let took = application.end().await.expect(&what);
                assert!(took < Duration::from_millis(2_100), "{what}: {took:?}");
                let _kept = if goes_on {
                    go_on.send(usize::MAX).unwrap();
                    None
                } else {
                    Some(go_on)
                };
                // The line takes 16 KiB in a tick, and the time without movement begins after the last of it.
                let left = tokio::time::Instant::now();
                let arriving = async {
                    while taken.get() < sent {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    left.elapsed()
                };
                let arriving = tokio::time::timeout(Duration::from_secs(60), arriving);
                let (stayed, arrived) = tokio::join!(application.leave(), arriving);
                if goes_on {
                    assert_eq!(taken.get(), sent, "{what}");
                    let arrived = arrived.expect(&what);
                    let latest = arrived + Duration::from_millis(10_500);
                    assert!(
                        stayed < latest,
                        "{what}: {stayed:?}, all there after {arrived:?}"
                    );
                } else {
                    let stayed = stayed.as_millis();
                    assert!((9_900..30_100).contains(&stayed), "{what}: {stayed} ms");
                }
            };
            tokio::select! {
                () = serve(server, echo, Duration::ZERO, Some(waits)) => unreachable!(),
                () = application => {}
            }
        }
    }
}

/// Lets so many bytes through and keeps the rest above it. And whether it would ever take more, as after a
/// handshake.
struct Narrow(usize, bool);

impl Layer for Narrow {
    fn advance(
        &mut self,
        _env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        while self.0 > 0
            && let Some(data) = app.up.pop_up_to(self.0)
        {
            self.0 -= data.len();
            wire.up.push(data);
        }
        wire.down.forward(&mut app.down);
        Ok(())
    }

    fn is_open(&self) -> bool {
        !self.1
    }
}

/// One layer has given all of the data and the end to the next, and that one still has some of it when the
/// application goes. The server must see a cut upload then, not an end.
#[tokio::test]
async fn an_end_is_not_told_while_a_layer_holds_data() {
    const ALL: usize = 2_000;
    let mut wrong = Vec::new();
    for transport in [MODES[0], MODES[3]] {
        for (passes, expected) in [(1_000, (0, 1, 1)), (ALL, (1, 0, 0))] {
            let (one, wire) = OverOne::new(transport);
            let echo = Echo::new();
            let (taken, ends) = (echo.taken.clone(), echo.ends.clone());
            let layer = Box::new(Stack::new(Transparent, Narrow(passes, false)));
            let application = async {
                let mut application = Application::over(one, layer);
                assert_eq!(application.fill(ALL).await, ALL);
                // It does not wait for `shutdown` to return.
                let _ = tokio::time::timeout(Duration::from_millis(100), application.end()).await;
                application.leave_for(Duration::from_secs(1)).await;
            };
            tokio::select! {
                () = serve(wire, echo, Duration::ZERO, None) => unreachable!(),
                () = application => (),
            }
            let seen = (taken.get(), ends.get());
            if seen != (passes, expected) {
                wrong.push(format!(
                    "{transport}, {passes} of {ALL} pass: the server took, and ends, resets and cut uploads: {seen:?}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// The same if that layer still waits for the server: it gets 10 s, and then the upload is cut.
#[tokio::test(start_paused = true)]
async fn an_end_is_not_told_if_a_handshake_never_ends() {
    let mut wrong = Vec::new();
    for transport in [MODES[0], MODES[3]] {
        let (one, wire) = OverOne::new(transport);
        let echo = Echo::new();
        let (taken, ends) = (echo.taken.clone(), echo.ends.clone());
        let layer = Box::new(Stack::new(Transparent, Narrow(1_000, true)));
        let application = async {
            let mut application = Application::over(one, layer);
            assert_eq!(application.fill(2_000).await, 2_000);
            let _ = tokio::time::timeout(Duration::from_millis(100), application.end()).await;
            application.leave_for(Duration::from_secs(1)).await
        };
        let stayed = tokio::select! {
            () = serve(wire, echo, Duration::ZERO, None) => unreachable!(),
            stayed = application => stayed,
        };
        let seen = (taken.get(), ends.get());
        if seen != (1_000, (0, 1, 1)) || !(9_900..10_200).contains(&stayed.as_millis()) {
            wrong.push(format!(
                "{transport}: the server took, and ends, resets and cut uploads: {seen:?}, after {stayed:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// VLESS with encryption sends nothing of the application's before the server has answered its handshake,
/// and the rest of its own padding may wait as well. An application that has written, ended and left by then
/// has been told that all is well: so the server gets all of it, and then the end.
#[tokio::test]
async fn an_upload_that_waits_for_a_handshake_outlives_its_application() {
    const SIZE: usize = 1_000;
    /// What VLESS says before it.
    const HEAD: usize = 35;
    /// The server answers after so long.
    const PAUSE: Duration = Duration::from_millis(100);
    let mut wrong = Vec::new();
    for transport in [MODES[0], MODES[1], MODES[3]] {
        // The second one's last piece leaves 300 ms after the first.
        for padding in [".100-50-50", ".100-50-50.100-300-300.100-60-60"] {
            // One that stays for a second to read.
            for stays in [1_000, 0] {
                let (taker, setting, taken) = Taker::new(padding);
                let mut server = server_of(transport);
                let Protocol::Vless(settings) = &mut server.protocol else {
                    panic!("not VLESS");
                };
                settings.encryption = Some(setting);
                let target = Target::new(zray_machine::Host::parse("chat.example"), 443);
                let layer = crate::client::protocol::protocol(&server).unwrap();
                let layer = layer.tcp(&target).unwrap();
                let (one, wire) = OverOne::new(transport);
                let mut echo = Echo::new();
                echo.behind = Some((Box::new(taker), Duplex::default()));
                let ends = echo.ends.clone();
                let application = async {
                    let mut application = Application::over(one, layer);
                    assert_eq!(application.fill(SIZE).await, SIZE);
                    let shut = application.end().await;
                    let reading = application.read();
                    let _ = tokio::time::timeout(Duration::from_millis(stays), reading).await;
                    let stayed = application.leave_for(Duration::from_secs(1)).await;
                    (shut, stayed)
                };
                let (shut, stayed) = tokio::select! {
                    () = serve(wire, echo, PAUSE, None) => unreachable!(),
                    result = application => result,
                };
                let (taken, (ends, resets, cuts)) = (taken.get(), ends.get());
                let line = format!(
                    "{transport}, padding {padding}, leaves after {stays} ms: shut after {shut:?}, kept {stayed:?}, the server took {taken} of {}, {ends} ends, {resets} resets, {cuts} uploads cut",
                    HEAD + SIZE
                );
                println!("{line}");
                let is_whole = taken == HEAD + SIZE && ends == 1 && cuts == 0;
                if !is_whole && shut.is_ok() {
                    wrong.push(line);
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// What the server of [`an_upload_over_a_late_end_outlives_its_application`] does.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Taking {
    /// It takes all as it comes.
    All,
    /// Nothing before the application has gone.
    Later,
    /// Nothing at all.
    Nothing,
}

/// The same over protocols that tell the end late: it is told when the application has gone, once and
/// behind all of its data. A server that takes nothing keeps the stream no longer than any other. With
/// VLESS and without a protocol the end is told at once, and all is the same.
#[tokio::test]
async fn an_upload_over_a_late_end_outlives_its_application() {
    /// What the layer still has. Nothing gets there by writing: all queues have one limit.
    const REST: usize = 50_000;
    let cases = tokio::task::LocalSet::new();
    let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
    for transport in &MODES[..4] {
        // What there is to send fits below the layer, or the layer has some of it as well. The
        // application goes at once, or reads for so long.
        for (taking, limit, stays) in [
            (Taking::Later, 100_000, 0),
            (Taking::Later, usize::MAX, 0),
            (Taking::Later, usize::MAX, 3_000),
            (Taking::All, 1_000, 0),
            (Taking::All, 100_000, 0),
            (Taking::All, 1_000_000, 0),
            (Taking::Nothing, usize::MAX, 0),
        ] {
            for (name, head, layer) in layers().into_iter().chain([vless()]) {
                // To it this server's answer is no answer.
                if stays > 0 && name == "VLESS" {
                    continue;
                }
                let tell = tell.clone();
                cases.spawn_local(async move {
                    let (one, wire) = OverOne::new(transport);
                    let (go_on, waits) = oneshot::channel();
                    let mut go_on = Some(go_on);
                    if taking == Taking::All {
                        go_on.take().unwrap().send(usize::MAX).unwrap();
                    }
                    let echo = Echo::new();
                    let (taken, ends) = (echo.taken.clone(), echo.ends.clone());
                    let application = async {
                        let mut application = Application::over(one, layer);
                        let mut sent = application.fill(limit).await;
                        if limit == usize::MAX {
                            application.stuff(REST);
                            sent += REST;
                        }
                        let shut = application.end().await;
                        let begun = Instant::now();
                        let reading = application.read();
                        let reading = tokio::time::timeout(Duration::from_millis(stays), reading);
                        let answer = reading.await.ok();
                        let answer = answer.map(|(got, end)| (got.len(), end, begun.elapsed()));
                        if taking == Taking::Later {
                            go_on.take().unwrap().send(usize::MAX).unwrap();
                        }
                        // The connection lives on without the stream, as a real one does.
                        let stayed = application.leave_for(Duration::from_secs(2)).await;
                        (shut, answer, stayed, sent + head)
                    };
                    let (shut, answer, stayed, sent) = tokio::select! {
                        () = serve(wire, echo, Duration::ZERO, Some(waits)) => unreachable!(),
                        result = application => result,
                    };
                    let (taken, (ends, resets, cuts)) = (taken.get(), ends.get());
                    let is_one_request = !transport.contains("packet-up");
                    let is_well = if taking == Taking::Nothing {
                        // As long as the other protocols' streams stay.
                        taken < sent && (9_900..30_300).contains(&stayed.as_millis())
                    } else {
                        taken == sent && cuts == 0 && (ends == 1 || (!is_one_request && ends > 1))
                    };
                    let line = format!(
                        "{name}, {transport}, the server takes {taking:?}, leaves after {stays} ms: shut after {shut:?}, answer {answer:?}, kept {stayed:?}, the server took {taken} of {sent}, {ends} ends, {resets} resets, {cuts} uploads cut"
                    );
                    let is_well = is_well && shut.is_ok();
                    let _ = tell.send((line, is_well));
                });
            }
        }
    }
    drop(tell);
    cases.await;
    let (mut wrong, mut count) = (Vec::new(), 0);
    while let Some((line, is_well)) = told.recv().await {
        count += 1;
        if !is_well {
            wrong.push(line);
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    // A task that panics tells nobody.
    assert_eq!(count, 4 * (3 * 7 + 6));
}

/// Over protocols that tell the end late, an application that stays and reads gets the answer as ever, and
/// its end in time. In a test of its own: with everything in the one above on the same thread, a slow
/// computer has no time for either.
#[tokio::test]
async fn an_answer_over_a_late_end_ends_in_time() {
    let cases = tokio::task::LocalSet::new();
    let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
    for transport in &MODES[..4] {
        // This server ends the answer only where it travels with the upload.
        let is_ended = transport.contains("stream-one") || transport.starts_with("type=http&");
        for (name, head, layer) in layers() {
            let tell = tell.clone();
            cases.spawn_local(async move {
                let (one, wire) = OverOne::new(transport);
                let echo = Echo::new();
                let (taken, ends) = (echo.taken.clone(), echo.ends.clone());
                let application = async {
                    let mut application = Application::over(one, layer);
                    let sent = application.fill(1_000_000).await + head;
                    let shut = application.end().await;
                    let stays = Duration::from_secs(if is_ended { 60 } else { 8 });
                    let answer = tokio::time::timeout(stays, application.read_timed()).await;
                    // The connection lives on without the stream, as a real one does.
                    application.leave_for(Duration::from_secs(2)).await;
                    (sent, shut, answer.ok())
                };
                let (sent, shut, answer) = tokio::select! {
                    () = serve(wire, echo, Duration::ZERO, None) => unreachable!(),
                    result = application => result,
                };
                let (taken, (ends, resets, cuts)) = (taken.get(), ends.get());
                let is_one_request = !transport.contains("packet-up");
                let is_whole =
                    taken == sent && cuts == 0 && (ends == 1 || (!is_one_request && ends > 1));
                // Over `stream-one` the transport waits for a quiet answer as well, after the layer has: 2 s
                // each. One such wait more would be too long.
                let is_late_twice =
                    transport.contains("stream-one") && ["Trojan", "Shadowsocks"].contains(&name);
                let longest = Duration::from_millis(if is_late_twice { 5_900 } else { 3_900 });
                let is_answered = !is_ended
                    || answer.as_ref().is_some_and(|(got, end, after)| {
                        *got == sent && end.is_ok() && *after < longest
                    });
                let line = format!(
                    "{name}, {transport}: shut after {shut:?}, the answer, its end, and how long after the last of it: {answer:?}, the server took {taken} of {sent}, {ends} ends, {resets} resets, {cuts} uploads cut"
                );
                let _ = tell.send((line, is_whole && is_answered && shut.is_ok()));
            });
        }
    }
    drop(tell);
    cases.await;
    let (mut wrong, mut count) = (Vec::new(), 0);
    while let Some((line, is_well)) = told.recv().await {
        count += 1;
        if !is_well {
            wrong.push(line);
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    // A task that panics tells nobody.
    assert_eq!(count, 4 * 3);
}

/// Sends the first download without a pause once it is there. How much of it, in `poured`.
async fn pour(mut stream: DuplexStream, mut echo: Echo, poured: Rc<Cell<usize>>) {
    let mut wire = Duplex::default();
    let mut buffer = vec![0; 16 * 1024];
    loop {
        let env = &mut Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        echo.advance(env, &mut wire).unwrap();
        while let Some(part) = wire.down.pop() {
            stream.write_all(&part).await.unwrap();
        }
        if !echo.out.is_empty() {
            continue;
        }
        let reading = stream.read(&mut buffer);
        match tokio::time::timeout(Duration::from_millis(5), reading).await {
            Ok(count) => wire.up.push_slice(&buffer[..count.unwrap()]),
            Err(_) if echo.last > 0 => {
                frame(&mut echo.out, 0, 0, 1, &[1; 16_384]);
                poured.set(poured.get() + 16_384);
            }
            Err(_) => {}
        }
    }
}

/// An application asks, ends, and leaves in the middle of a long answer. While that comes, a late end is
/// not told, so it is told when the application goes, and the server is to waste no more on that than
/// over a protocol that has told its end long ago.
#[tokio::test]
async fn a_cancelled_download_over_a_late_end_does_not_go_on() {
    let cases = tokio::task::LocalSet::new();
    let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
    for transport in &MODES[..4] {
        for (name, _, layer) in layers() {
            // Here the answer ends with the upload, and there is nothing to cancel.
            if name == "none" && transport.starts_with("type=http&") {
                continue;
            }
            let tell = tell.clone();
            cases.spawn_local(async move {
                let (one, wire) = OverOne::new(transport);
                let poured = Rc::new(Cell::new(0));
                let application = async {
                    let mut application = Application::over(one, layer);
                    application.fill(1_000).await;
                    let shut = application.end().await;
                    let long = Duration::from_millis(3_500);
                    let read = tokio::time::timeout(long, application.read()).await;
                    let before = poured.get();
                    let stayed = application.leave().await;
                    let is_cut_short = shut.is_ok() && read.is_err() && before > 1_000_000;
                    (is_cut_short, before, poured.get() - before, stayed)
                };
                let (is_cut_short, before, wasted, stayed) = tokio::select! {
                    () = pour(wire, Echo::new(), poured.clone()) => unreachable!(),
                    result = application => result,
                };
                let line = format!(
                    "{name}, {transport}: {before} bytes before, {wasted} after, kept {stayed:?}"
                );
                let _ = tell.send((line, is_cut_short && wasted <= 6 * 65_536));
            });
        }
    }
    drop(tell);
    cases.await;
    let (mut lines, mut are_well) = (Vec::new(), Vec::new());
    while let Some((line, is_well)) = told.recv().await {
        lines.push(line);
        are_well.push(is_well);
    }
    // For whoever compares them.
    println!("{}", lines.join("\n"));
    assert_eq!(are_well, [true; 11], "\n{}", lines.join("\n"));
}

/// An end that is let through leaves more in the pipe than it has room for, and in larger parts than a
/// message takes. The messages are the same as ever: each fits a frame, and all of them are whole.
#[tokio::test(start_paused = true)]
async fn grpc_messages_fit_whatever_the_pipe_takes_at_once() {
    /// The most data in a message that fills a frame.
    const PIECE: usize = 16_367;
    let data: Vec<u8> = (0..=250).cycle().take(300_000).collect();
    let (one, server) = OverOne::new(MODES[4]);
    let (go_on, waits) = oneshot::channel();
    let echo = Echo::new();
    let taken = echo.taken.clone();
    let application = async {
        let mut stream = Direct::new(one);
        let mut sent = 0;
        let pause = Duration::from_secs(5);
        while let Ok(count) = tokio::time::timeout(pause, stream.write(&data[sent..])).await {
            sent += count.unwrap();
        }
        let rest = data.len() - sent;
        assert!(rest > 4 * PIECE, "{rest} bytes are left");
        stream.take_all();
        assert_eq!(stream.write(&data[sent..]).await.unwrap(), rest);
        stream.shutdown().await.unwrap();
        go_on.send(usize::MAX).unwrap();
        let mut got = Vec::new();
        let reading = tokio::time::timeout(Duration::from_secs(60), stream.read_to_end(&mut got));
        reading.await.expect("no end").unwrap();
        assert!(got == data, "{} bytes came back", got.len());
        // Each message costs 7 bytes or 8.
        let overhead = taken.get() - data.len();
        assert!(overhead >= 7 * data.len().div_ceil(PIECE), "{overhead}");
    };
    tokio::select! {
        () = serve(server, echo, Duration::ZERO, Some(waits)) => unreachable!(),
        () = application => {}
    }
}

/// The answer ends while a part of the upload is still here, and the server says nothing of the rest and
/// takes nothing more. The reader has its end before the application ends: only `shutdown` is left to tell
/// of the loss.
#[tokio::test(start_paused = true)]
async fn an_end_after_the_readers_hides_no_loss() {
    const SIZE: usize = 100_000;
    let mut silent = Vec::new();
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        let (one, server) = OverOne::new(transport);
        let mut echo = Echo::new();
        (echo.stays_shut, echo.ends_after) = (true, 50_000);
        let taken = echo.taken.clone();
        let application = async {
            let mut application = Application::new(one);
            assert_eq!(application.fill(SIZE).await, SIZE, "{transport}");
            let (got, read) = application.read().await;
            (got.len(), read, application.end().await)
        };
        let (got, read, ended) = tokio::select! {
            () = serve(server, echo, Duration::ZERO, None) => unreachable!(),
            result = application => result,
        };
        let taken = taken.get();
        let line = format!(
            "{transport}: the server took {taken} of {SIZE}, {got} bytes came back, the reader: {read:?}, the end: {ended:?}"
        );
        println!("{line}");
        assert!(taken < SIZE, "nothing is lost: {line}");
        // To wait for ever is no way to tell of it.
        let hangs = read.as_ref().is_err_and(|error| error == "no end") || ended == Err("no end");
        if hangs || (read.is_ok() && ended.is_ok()) {
            silent.push(line);
        }
    }
    assert!(silent.is_empty(), "\n{}", silent.join("\n"));
}

/// What is left of an upload is in a frame that the server's window has cut, and nothing of it waits
/// anywhere else. The server ends its answer then. The reader or the application's end has to tell.
#[tokio::test(start_paused = true)]
async fn an_end_with_a_part_of_a_frame_left_hides_no_loss() {
    /// All that the server takes: its first window.
    const WINDOW: usize = 65_535;
    const FIRST: usize = 60_000;
    const LAST: usize = 14_000;
    let mut silent = Vec::new();
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        let (one, server) = OverOne::new(transport);
        let mut echo = Echo::new();
        (echo.is_quiet, echo.stays_shut, echo.ends_at) = (true, true, WINDOW);
        let taken = echo.taken.clone();
        let application = async {
            let mut application = Application::new(one);
            assert_eq!(application.fill(FIRST).await, FIRST, "{transport}");
            application.write(&[7; LAST]).await;
            let ended = application.end().await;
            let (got, read) = application.read().await;
            (got.len(), read, ended)
        };
        let (got, read, ended) = tokio::select! {
            () = serve(server, echo, Duration::ZERO, None) => unreachable!(),
            result = application => result,
        };
        let taken = taken.get();
        let line = format!(
            "{transport}: the server took {taken} of {}, {got} bytes came back, the end: {ended:?}, the reader: {read:?}",
            FIRST + LAST
        );
        println!("{line}");
        assert_eq!(taken, WINDOW, "{line}");
        // To wait for ever is no way to tell of it.
        let hangs = read.as_ref().is_err_and(|error| error == "no end") || ended == Err("no end");
        if hangs || (read.is_ok() && ended.is_ok()) {
            silent.push(line);
        }
    }
    assert!(silent.is_empty(), "\n{}", silent.join("\n"));
}

/// The answer has ended, and the server takes the rest of the upload over a line that moves only every
/// three seconds. That is slow, but no loss, wherever the rest waits meanwhile.
#[tokio::test(start_paused = true)]
async fn a_slow_line_after_the_answer_is_no_loss() {
    let mut wrong = Vec::new();
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        for size in (90_000..=150_000).step_by(6_000) {
            for reads_first in [false, true] {
                let (one, server) = OverOne::new(transport);
                let mut echo = Echo::new();
                (echo.window, echo.ends_at) = (1_000_000, 1);
                echo.contents = (transport == MODES[4]).then(BTreeMap::new);
                let taken = echo.data.clone();
                let application = async {
                    let mut application = Application::new(one);
                    assert_eq!(application.fill(size).await, size, "{transport}");
                    let (read, ended) = if reads_first {
                        let read = application.read().await;
                        (read, application.end().await)
                    } else {
                        let ended = application.end().await;
                        (application.read().await, ended)
                    };
                    // What had left the queue is on its way.
                    application.idle(Duration::from_secs(60)).await;
                    (read.1, ended)
                };
                let (read, ended) = tokio::select! {
                    () = serve(server, echo, Duration::from_secs(3), None) => unreachable!(),
                    result = application => result,
                };
                let taken = taken.get();
                let line = format!(
                    "{transport}, reads first: {reads_first}: the server took {taken} of {size}, no more came back, the reader: {read:?}, the end: {ended:?}"
                );
                println!("{line}");
                if read.is_err() || ended.is_err() || taken != size {
                    wrong.push(line);
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Another upload fills the connection's window and the line, and what is left of ours waits behind it.
/// The answer to ours has ended, and the server takes everything.
#[tokio::test(start_paused = true)]
async fn an_upload_behind_another_one_is_no_loss() {
    const FIRST: usize = 1_000;
    const LAST: usize = 14_000;
    const OTHER: usize = 150_000;
    let mut wrong = Vec::new();
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        for reads_first in [false, true] {
            let (one, server) = OverOne::new(transport);
            let mut echo = Echo::new();
            (echo.is_quiet, echo.ends_at) = (true, 1);
            echo.contents = (transport == MODES[4]).then(BTreeMap::new);
            let taken = echo.data.clone();
            let application = async {
                let mut application = Application::new(one);
                application.write(&[7; FIRST]).await;
                application.beside(OTHER);
                tokio::time::sleep(Duration::from_millis(100)).await;
                application.write(&[7; LAST]).await;
                let (read, ended) = if reads_first {
                    let read = application.read().await;
                    (read, application.end().await)
                } else {
                    let ended = application.end().await;
                    (application.read().await, ended)
                };
                application.idle(Duration::from_secs(120)).await;
                (read.1, ended)
            };
            let (read, ended) = tokio::select! {
                () = serve(server, echo, Duration::from_secs(5), None) => unreachable!(),
                result = application => result,
            };
            let (taken, all) = (taken.get(), FIRST + LAST + OTHER);
            let line = format!(
                "{transport}, reads first: {reads_first}: the server took {taken} of {all}, no more came back, the reader: {read:?}, the end: {ended:?}"
            );
            println!("{line}");
            if read.is_err() || ended.is_err() || taken != all {
                wrong.push(line);
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Another upload has filled the connection's window, the system has taken all of it, and the line is slow:
/// the server gives nothing back for up to 8 s, because it has not seen half of the window yet. That is no
/// loss either.
#[tokio::test(start_paused = true)]
async fn a_window_that_the_server_has_not_seen_full_is_no_loss() {
    const FIRST: usize = 1_000;
    /// More than a goodbye.
    const LAST: usize = 20_000;
    const OTHER: usize = 3_000_000;
    const WINDOW: usize = 1_048_576;
    let mut wrong = Vec::new();
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        for (after, reads_first) in [(400, false), (3_100, true), (9_100, true), (10_900, false)] {
            let (one, server) = OverOne::with(transport, WINDOW);
            let mut echo = Echo::new();
            (echo.is_quiet, echo.ends_at) = (true, 1);
            (echo.window, echo.batch) = (WINDOW, Some(WINDOW / 2));
            echo.contents = (transport == MODES[4]).then(BTreeMap::new);
            let (taken, pings) = (echo.data.clone(), echo.pings.clone());
            let application = async {
                let mut application = Application::new(one);
                application.write(&[7; FIRST]).await;
                application.beside(OTHER);
                application.idle(Duration::from_millis(after)).await;
                application.write(&[7; LAST]).await;
                let (read, ended) = if reads_first {
                    let read = application.read().await;
                    (read, application.end().await)
                } else {
                    let ended = application.end().await;
                    (application.read().await, ended)
                };
                application.idle(Duration::from_secs(60)).await;
                (read.1, ended)
            };
            // 16 KiB in so long are 0.5 Mbit/s.
            let (read, ended) = tokio::select! {
                () = serve(server, echo, Duration::from_millis(262), None) => unreachable!(),
                result = application => result,
            };
            let (taken, all) = (taken.get(), FIRST + LAST + OTHER);
            let line = format!(
                "{transport}, after {after} ms, reads first: {reads_first}: the server took {taken} of {all}, no more came back, the reader: {read:?}, the end: {ended:?}, {} PINGs",
                pings.get().0
            );
            println!("{line}");
            if read.is_err() || ended.is_err() || taken != all {
                wrong.push(line);
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Four long uploads share a small window with ours, and the server says nothing that lets a client ask again.
/// They fill whatever room it gives. It takes everything, so nothing is lost.
#[tokio::test(start_paused = true)]
async fn a_small_window_shared_by_many_is_no_loss() {
    const FIRST: usize = 1_000;
    const LAST: usize = 40_000;
    const OTHER: usize = 60_000;
    let mut wrong = Vec::new();
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        for after in [100, 4_100, 8_100] {
            let (one, server) = OverOne::with(transport, 1_048_576);
            let mut echo = Echo::new();
            (echo.is_quiet, echo.ends_at) = (true, 1);
            (echo.window, echo.batch) = (65_535, Some(65_535 / 2));
            echo.contents = (transport == MODES[4]).then(BTreeMap::new);
            let (taken, pings) = (echo.data.clone(), echo.pings.clone());
            let application = async {
                let mut application = Application::new(one);
                application.write(&[7; FIRST]).await;
                for _ in 0..4 {
                    application.beside(OTHER);
                }
                application.idle(Duration::from_millis(after)).await;
                application.write(&[7; LAST]).await;
                let (_, read) = application.read().await;
                let ended = application.end().await;
                application.idle(Duration::from_secs(120)).await;
                (read, ended)
            };
            let (read, ended) = tokio::select! {
                () = serve(server, echo, Duration::from_secs(3), None) => unreachable!(),
                result = application => result,
            };
            let (taken, all) = (taken.get(), FIRST + LAST + 4 * OTHER);
            let line = format!(
                "{transport}, after {after} ms: the server took {taken} of {all}, the reader: {read:?}, the end: {ended:?}, {} PINGs",
                pings.get().0
            );
            println!("{line}");
            if read.is_err() || ended.is_err() || taken != all {
                wrong.push(line);
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// A small window of the request's own opens and closes many times on a very slow line, and the server says
/// nothing that lets a client ask again. It takes everything, so nothing is lost.
#[tokio::test(start_paused = true)]
async fn a_small_window_on_a_very_slow_line_is_no_loss() {
    const FIRST: usize = 1_000;
    const LAST: usize = 60_000;
    let mut wrong = Vec::new();
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        for ends_first in [false, true] {
            let (one, server) = OverOne::with(transport, 1_048_576);
            let mut echo = Echo::new();
            (echo.is_quiet, echo.ends_at) = (true, 1);
            (echo.window, echo.batch) = (8_192, Some(4_096));
            echo.contents = (transport == MODES[4]).then(BTreeMap::new);
            let (taken, pings) = (echo.data.clone(), echo.pings.clone());
            let application = async {
                let mut application = Application::new(one);
                application.write(&[7; FIRST]).await;
                application.idle(Duration::from_secs(9)).await;
                application.write(&vec![7; LAST]).await;
                let (read, ended) = if ends_first {
                    let ended = application.end().await;
                    (application.read().await.1, ended)
                } else {
                    let read = application.read().await.1;
                    (read, application.end().await)
                };
                application.idle(Duration::from_secs(120)).await;
                (read, ended)
            };
            let (read, ended) = tokio::select! {
                () = serve(server, echo, Duration::from_secs(4), None) => unreachable!(),
                result = application => result,
            };
            let taken = taken.get();
            let line = format!(
                "{transport}, the end first: {ends_first}: the server took {taken} of {}, the reader: {read:?}, the end: {ended:?}, {} PINGs",
                FIRST + LAST,
                pings.get().0
            );
            println!("{line}");
            if read.is_err() || ended.is_err() || taken != FIRST + LAST {
                wrong.push(line);
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// The server has all that its window let in, and takes no more after its answer. That is told 2 s after it
/// has said so to a `PING`, one for each upload, and within 90 s if it never does.
#[tokio::test(start_paused = true)]
async fn a_server_that_takes_no_more_is_found_out_by_one_ping() {
    const WINDOW: usize = 65_535;
    /// There and back.
    const TRIP: Duration = Duration::from_millis(400);
    let mut wrong = Vec::new();
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        for (last, ignores_pings) in [(14_000, false), (60_000, false), (14_000, true)] {
            let (one, server) = OverOne::new(transport);
            let mut echo = Echo::new();
            (echo.is_quiet, echo.stays_shut, echo.ends_at) = (true, true, WINDOW);
            echo.ignores_pings = ignores_pings;
            let pings = echo.pings.clone();
            let application = async {
                let mut application = Application::new(one);
                assert_eq!(application.fill(60_000).await, 60_000, "{transport}");
                assert_eq!(application.fill(last).await, last, "{transport}");
                let begun = tokio::time::Instant::now();
                let (mut read, mut ended) = (Err("no end".to_owned()), Err("no end"));
                // Each waits a minute at most.
                for _ in 0..2 {
                    if ended == Err("no end") {
                        ended = application.end().await;
                    }
                    if read == Err("no end".to_owned()) {
                        read = application.read().await.1;
                    }
                }
                (read, ended, begun)
            };
            let (read, ended, begun) = tokio::select! {
                () = serve(server, echo, TRIP / 2, None) => unreachable!(),
                result = application => result,
            };
            let (count, answered_at) = pings.get();
            let took = begun.elapsed();
            let since = answered_at.map(|at| at.elapsed());
            let line = format!(
                "{transport}, {last} more, no answer to a PING: {ignores_pings}: the reader: {read:?}, the end: {ended:?}, all after {took:?}, {since:?} after the last of {count} PINGs"
            );
            println!("{line}");
            let hangs = read == Err("no end".to_owned()) || ended == Err("no end");
            let is_silent = read.is_ok() && ended.is_ok();
            let is_late = if ignores_pings {
                took > Duration::from_secs(90)
            } else {
                since.is_none_or(|since| since > Duration::from_secs(2) + TRIP) || count != 1
            };
            if hangs || is_silent || is_late {
                wrong.push(line);
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// The answer has ended, some of the upload stands in line, and the line never moves again. Whoever waits
/// hears of it once the connection counts as dead.
#[tokio::test(start_paused = true)]
async fn a_dead_line_after_the_answer_does_not_hold_anybody() {
    const SIZE: usize = 120_000;
    let mut wrong = Vec::new();
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        for reads_first in [false, true] {
            let (one, server) = OverOne::new(transport);
            let mut echo = Echo::new();
            (echo.window, echo.ends_at, echo.dies) = (1_000_000, 1, true);
            let taken = echo.taken.clone();
            let application = async {
                let mut application = Application::new(one);
                assert_eq!(application.fill(SIZE).await, SIZE, "{transport}");
                let begun = tokio::time::Instant::now();
                let (mut read, mut ended) = (Err("no end".to_owned()), Err("no end"));
                // Each waits a minute at most.
                for _ in 0..3 {
                    for reads in [reads_first, !reads_first] {
                        if reads && read == Err("no end".to_owned()) {
                            read = application.read().await.1;
                        } else if !reads && ended == Err("no end") {
                            ended = application.end().await;
                        }
                    }
                }
                (read, ended, begun.elapsed())
            };
            let (read, ended, took) = tokio::select! {
                () = serve(server, echo, Duration::ZERO, None) => unreachable!(),
                result = application => result,
            };
            let taken = taken.get();
            let line = format!(
                "{transport}, reads first: {reads_first}: the server took {taken} of {SIZE}, no more came back, the reader: {read:?}, the end: {ended:?}, all after {took:?}"
            );
            println!("{line}");
            assert!(taken < SIZE, "nothing stands in line: {line}");
            let hangs = read == Err("no end".to_owned()) || ended == Err("no end");
            let is_silent = read.is_ok() && ended.is_ok();
            if hangs || is_silent || took > Duration::from_secs(90) {
                wrong.push(line);
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// The same, but the line has only a long pause, and the system freezes the application for that time. Whatever ran
/// out meanwhile: the line takes the rest as soon as it is tried, and the upload is whole. That may be the time of a
/// line that takes nothing, or, if the application has waited before, that of a `PING`.
#[tokio::test(start_paused = true)]
async fn a_frozen_application_does_not_take_the_time_for_a_dead_line() {
    const SIZE: usize = 120_000;
    let mut wrong = Vec::new();
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        for (waits, frozen) in [(0, 20), (0, 90), (0, 600), (12, 20), (12, 600)] {
            let (one, server) = OverOne::new(transport);
            let mut echo = Echo::new();
            (echo.window, echo.ends_at, echo.dies) = (1_000_000, 1, true);
            let taken = echo.taken.clone();
            let (go_on, goes_on) = oneshot::channel();
            let application = async {
                let mut application = Application::new(one);
                assert_eq!(application.fill(SIZE).await, SIZE, "{transport}");
                let ended = application.end().await;
                application.idle(Duration::from_secs(waits)).await;
                let before = taken.get();
                go_on.send(0).unwrap();
                // Nobody gives the application a turn, and what the system holds for it goes out.
                tokio::time::sleep(Duration::from_secs(frozen)).await;
                let meanwhile = taken.get();
                let read = application.read().await.1;
                application.idle(Duration::from_secs(1)).await;
                (ended, before, meanwhile, read)
            };
            let (ended, before, meanwhile, read) = tokio::select! {
                () = serve(server, echo, Duration::ZERO, Some(goes_on)) => unreachable!(),
                result = application => result,
            };
            let all = taken.get();
            let line = format!(
                "{transport}, frozen for {frozen} s after {waits}: the server had {before} of {SIZE}, after that {meanwhile}, in the end {all}, the end: {ended:?}, the reader: {read:?}"
            );
            println!("{line}");
            assert!(
                before < meanwhile && meanwhile < SIZE,
                "nothing stands in line: {line}"
            );
            if all < SIZE || ended.is_err() || read.is_err() {
                wrong.push(line);
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// The answer has ended, and some of the upload is still here: behind a closed window, with a server that answers no
/// `PING`, or in line, with a system that takes nothing more. While the application waits to hear of the rest, its
/// device sleeps: the turns are those of the connection, and not one every 2 s. If the server still sends something
/// to others every second, the device is awake anyway, but the application does not wait longer for that.
#[test]
fn an_upload_that_waits_for_an_answer_lets_the_device_sleep() {
    let mut lines = Vec::new();
    let mut is_wrong = false;
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        for (is_in_line, others_go_on) in [(false, false), (true, false), (true, true)] {
            // In line: the line has carried some 40 KB by the time of the silence, and the server has answered the first
            // frame. The system holds 128 KiB, and the connection 64 KiB and a frame.
            let (size, window, rate) = if is_in_line {
                (280_000, 1_000_000, Some(50_000))
            } else {
                (100_000, 65_535, None)
            };
            let mut world = World::new(1, Phone::new(transport, &[(0, size)]));
            let server = world.add_server(Path {
                rate,
                ..Path::default()
            });
            let contents = transport == MODES[4];
            world.listen(server, move || {
                Box::new(Echo {
                    is_quiet: true,
                    ends_at: 1,
                    window,
                    batch: Some(2_000_000),
                    ignores_pings: true,
                    contents: contents.then(BTreeMap::new),
                    chats_at: others_go_on.then(Instant::now),
                    ..Echo::new()
                })
            });
            (world.client.lingers, world.client.endures) = (true, true);
            let still_at = Duration::from_secs(1);
            if others_go_on {
                world.client.takes_until = still_at;
            } else if is_in_line {
                world.client.silence_at = still_at;
            }
            // By then the answer has ended.
            world.run(Duration::from_secs(3));
            let id = world.client.tasks[0].stream.unwrap();
            let entry = world.client.streams.get(id).unwrap();
            assert!(
                entry.pipes.up.is_ended(),
                "{transport}: it has not sent all"
            );
            assert!(entry.pipes.down.is_ended(), "{transport}: no answer");
            assert!(!entry.pipes.up.is_empty(), "{transport}: nothing waits");
            let before = TURNS.get();
            let mut times = (31..1_000).map(|tenths| Duration::from_millis(tenths * 100));
            let end = times.find(|at| {
                world.run(*at);
                let entry = world.client.streams.get(id).unwrap();
                entry.upload == Upload::Cut || matches!(entry.state, StreamState::Failed(_))
            });
            let turns = TURNS.get() - before;
            lines.push(format!(
                "{transport}, in line: {is_in_line}, others go on: {others_go_on}: {turns} turns, the end at {end:?}"
            ));
            let waited = end.map_or(0, |end| end.as_secs() - 3);
            is_wrong |= end.is_none_or(|end| end > still_at + Duration::from_secs(90));
            // There are up to 13 turns, and up to 24 in line. A look every 2 s makes them 24 or more, and 43 or more.
            let most = if is_in_line { 32 } else { 18 };
            is_wrong |= waited < 10 || !others_go_on && turns > most;
        }
    }
    assert!(!is_wrong, "\n{}", lines.join("\n"));
}

/// The answer has ended, and the server's window opens for the rest only later. What the application
/// hears is one thing. The rest is not thrown away in any case, neither before the application leaves nor
/// after it.
#[tokio::test(start_paused = true)]
async fn a_window_that_opens_late_gets_the_rest() {
    const SIZE: usize = 74_000;
    let mut wrong = Vec::new();
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        for (opens_after, leaves) in [(1, false), (3, false), (3, true), (10, false), (10, true)] {
            let (one, server) = OverOne::new(transport);
            let mut echo = Echo::new();
            (echo.is_quiet, echo.stays_shut, echo.ends_at) = (true, true, 65_535);
            echo.opens_after = Some(Duration::from_secs(opens_after));
            echo.contents = (transport == MODES[4]).then(BTreeMap::new);
            let taken = echo.data.clone();
            let application = async {
                let mut application = Application::new(one);
                assert_eq!(application.fill(60_000).await, 60_000, "{transport}");
                application.write(&[7; SIZE - 60_000]).await;
                let ended = application.end().await;
                let (_, read) = application.read().await;
                if leaves {
                    application.leave_for(Duration::from_secs(20)).await;
                } else {
                    application.idle(Duration::from_secs(20)).await;
                }
                (read, ended)
            };
            let (read, ended) = tokio::select! {
                () = serve(server, echo, Duration::ZERO, None) => unreachable!(),
                result = application => result,
            };
            let taken = taken.get();
            let line = format!(
                "{transport}, opens after {opens_after} s, leaves: {leaves}: the server took {taken} of {SIZE}, nothing came back, the reader: {read:?}, the end: {ended:?}"
            );
            println!("{line}");
            let is_silent = taken < SIZE && read.is_ok() && ended.is_ok();
            // Whoever leaves with an error in hand does not wait for the rest.
            if is_silent || (!leaves && taken < SIZE) || (opens_after == 1 && read.is_err()) {
                wrong.push(line);
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// A message goes straight into its frame while the server takes whole frames, and waits in a queue
/// when it does not. The server gets the same messages in the same order, and the end once, after all.
#[test]
fn grpc_messages_keep_their_order_on_both_ways_out() {
    const WHOLE: usize = super::connection::MAX_DATA;
    let mut layer = Alone::new(MODES[4]);
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    let start = Instant::now();
    let mut sent = Vec::new();
    let mut turn = |millis, says: &[u8], app: &mut Duplex| {
        wire.down.push_slice(says);
        let env = &mut Env {
            now: start + Duration::from_millis(millis),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        layer.advance(env, app, &mut wire).unwrap();
        while let Some(part) = wire.up.pop() {
            sent.extend_from_slice(&part);
        }
    };
    let data: Vec<u8> = (0..=250).cycle().take(200_000).collect();
    STRAIGHT.set(0);
    app.up.push_slice(&data[..5]);
    turn(0, &[], &mut app);
    app.up.push_slice(&data[5..]);
    for millis in 1..20 {
        turn(millis, &[], &mut app);
    }
    assert!(!app.up.is_empty(), "the window of the server is too large");
    // The frames are the same on both ways, so they do not tell which one was taken.
    let before = STRAIGHT.get();
    assert!(before > 0, "no message went straight into its frame");
    let mut more = BytesMut::new();
    frame(&mut more, 4, 0, 0, &[]);
    for id in [0, 1] {
        frame(&mut more, 8, 0, id, &1_000_000_u32.to_be_bytes());
    }
    turn(20, &more, &mut app);
    for millis in 21..60 {
        turn(millis, &[], &mut app);
    }
    assert!(app.up.is_empty());
    assert!(STRAIGHT.get() > before, "none did after the queue");
    app.up.finish();
    turn(60, &[], &mut app);
    turn(3_000, &[], &mut app);

    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".len();
    let body = frames(&sent[preface..]);
    let body: Vec<_> = body.iter().filter(|(kind, ..)| *kind == 0).collect();
    let ends = body.iter().filter(|(_, flags, ..)| flags & 1 != 0).count();
    assert_eq!(ends, 1);
    assert_eq!(body.last().unwrap().1 & 1, 1, "the end is not the last");

    let all: Vec<u8> = body.iter().flat_map(|one| one.3).copied().collect();
    let (mut got, mut starts, mut at) = (Vec::new(), vec![0], 0);
    while at < all.len() {
        let size = u32::from_be_bytes(all[at + 1..at + 5].try_into().unwrap()) as usize;
        let field = &all[at + 5..at + 5 + size];
        assert_eq!((all[at], field[0]), (0, 0x0a));
        let length = 1 + field[1..].iter().take_while(|&&byte| byte >= 0x80).count() + 1;
        got.extend_from_slice(&field[length..]);
        at += 5 + size;
        starts.push(at);
    }
    assert!(got == data, "{} bytes came", got.len());

    // The window cut a message, so the queue was in use, and whole frames of whole messages came after it.
    let mut at = 0;
    let mut was_split = false;
    let mut is_whole_again = false;
    for (.., payload) in body {
        is_whole_again |= was_split && payload.len() == WHOLE && starts.contains(&at);
        at += payload.len();
        was_split |= !starts.contains(&at);
    }
    assert!(was_split && is_whole_again);
}

/// As long as the data moves, the end waits for it.
#[tokio::test(start_paused = true)]
async fn the_end_of_an_application_waits_while_its_data_moves() {
    let (one, server) = OverOne::new(MODES[2]);
    let application = async {
        let mut application = Application::new(one);
        assert_eq!(application.fill(400_000).await, 400_000);
        application.end().await
    };
    let pause = Duration::from_millis(1_500);
    tokio::select! {
        () = serve(server, Echo::new(), pause, None) => unreachable!(),
        ended = application => assert!(ended.unwrap() > Duration::from_secs(10), "{ended:?}"),
    }
}

/// Some servers drop the rest of the answer at the end of a gRPC request. Xray's does it over XHTTP, too,
/// a second later.
#[test]
fn a_request_ends_after_a_quiet_answer() {
    let word = b"\0\0\0\0\x06\x0a\x04word";
    ends_after_a_quiet_answer("type=grpc&serviceName=p", word);
    ends_after_a_quiet_answer(STREAM_ONE, b"word");
    ends_after_a_quiet_answer(MODES[1], b"word");
}

/// The frames in it: kind, flags, stream and payload.
fn frames(mut data: &[u8]) -> Vec<(u8, u8, u32, &[u8])> {
    let mut frames = Vec::new();
    while let [_, high, low, kind, flags, a, b, c, d, rest @ ..] = data {
        let (payload, rest) = rest.split_at(usize::from(u16::from_be_bytes([*high, *low])));
        frames.push((*kind, *flags, u32::from_be_bytes([*a, *b, *c, *d]), payload));
        data = rest;
    }
    frames
}

/// The application gives up before any answer, and its beginning could have been sent twice. Its stream
/// stays for a while, but costs no turns without a reason: a time in the past would be one after another.
#[test]
fn a_stream_without_an_application_does_not_turn_in_circles() {
    for transport in [MODES[0], MODES[1], MODES[3], MODES[4]] {
        let mut layer = Alone::new(transport);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let start = Instant::now();
        let mut random = SeededRandom(1);
        app.up.push_slice(b"question");
        let entry = layer.streams.get_mut(layer.stream).unwrap();
        entry.replay = Some(BytesMut::from(&b"question"[..]));
        let mut env = Env {
            now: start,
            unix_time: Duration::ZERO,
            random: &mut random,
        };
        layer.advance(&mut env, &mut app, &mut wire).unwrap();
        app.up.finish();
        let Alone {
            machine,
            streams,
            links,
            stream,
        } = &mut layer;
        let entry = streams.get_mut(*stream).unwrap();
        assert!(entry.replay.is_some(), "{transport}");
        std::mem::swap(&mut entry.pipes, &mut app);
        entry.abandoned = true;
        std::mem::swap(&mut links.get_mut(LinkId(0)).unwrap().pipes, &mut wire);
        let mut news = BytesMut::new();
        frame(&mut news, 4, 0, 0, &[]);
        let mut turns = 0;
        while streams.get(*stream).is_some() {
            turns += 1;
            assert!(turns < 100, "{transport}");
            // The server is well and answers every `PING`, but the target says nothing.
            links
                .get_mut(LinkId(0))
                .unwrap()
                .pipes
                .down
                .push(news.split());
            machine.advance(&mut env, streams, links);
            let mut sent = BytesMut::new();
            while let Some(part) = links.get_mut(LinkId(0)).unwrap().pipes.up.pop() {
                sent.extend_from_slice(&part);
            }
            let greeting = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            for (kind, flags, _, payload) in
                frames(sent.strip_prefix(&greeting[..]).unwrap_or(&sent))
            {
                if kind == 6 && flags == 0 {
                    frame(&mut news, 6, 1, 0, payload);
                }
            }
            if news.is_empty() && streams.get(*stream).is_some() {
                let next = machine.wake_at().unwrap();
                assert!(next > env.now, "{transport}: turn {turns}");
                env.now = next;
            }
        }
        let stayed = env.now - start;
        assert!(
            (10..=31).contains(&stayed.as_secs()),
            "{transport}: {stayed:?}"
        );
    }
}

/// Which of two tunnels for one stream loses the upload, and which one's answer comes first.
/// `is_early`: the first loses it before there is a second. `fails`: the second one's connection breaks
/// before any answer. What is known of the upload then.
fn told_beside(loses: [bool; 2], is_early: bool, fails: bool, winner: usize) -> Upload {
    let mut layer = Alone::new(MODES[1]);
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    let start = Instant::now();
    let mut random = SeededRandom(1);
    let mut env = Env {
        now: start,
        unix_time: Duration::ZERO,
        random: &mut random,
    };
    // A server that lets nothing in, and one that does.
    let settings = |is_closed: bool| {
        let mut news = BytesMut::new();
        let no_window: &[u8] = &[0, 4, 0, 0, 0, 0];
        frame(&mut news, 4, 0, 0, if is_closed { no_window } else { &[] });
        news
    };
    let status = || Encoder::new().encode(&[(":status".to_owned(), "200".to_owned())]);
    // The upload's request is answered and wants no more.
    let refusal = || {
        let mut news = BytesMut::new();
        frame(&mut news, 1, 5, 3, &status());
        frame(&mut news, 3, 0, 3, &[0; 4]);
        news
    };
    let answer = || {
        let mut news = BytesMut::new();
        frame(&mut news, 1, 4, 1, &status());
        frame(&mut news, 0, 1, 1, b"answer");
        news
    };
    wire.down.push(settings(loses[0]));
    layer.advance(&mut env, &mut app, &mut wire).unwrap();
    app.up.push_slice(b"question");
    let entry = layer.streams.get_mut(layer.stream).unwrap();
    entry.replay = Some(BytesMut::from(&b"question"[..]));
    if is_early {
        wire.down.push(refusal());
    }
    while layer.links.get_mut(LinkId(1)).is_none() {
        env.now += Duration::from_millis(100);
        assert!(env.now < start + Duration::from_secs(10), "no second one");
        while wire.up.pop().is_some() {}
        layer.advance(&mut env, &mut app, &mut wire).unwrap();
    }
    let link = layer.links.get_mut(LinkId(1)).unwrap();
    link.pipes.down.push(settings(loses[1]));
    link.state = LinkState::Open { alpn: None };
    layer.advance(&mut env, &mut app, &mut wire).unwrap();
    // Both requests of the second one are out, and its data if the server lets it in.
    let mut sent = BytesMut::new();
    while let Some(part) = layer.links.get_mut(LinkId(1)).unwrap().pipes.up.pop() {
        sent.extend_from_slice(&part);
    }
    let sent = frames(
        sent.strip_prefix(&b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..])
            .unwrap(),
    );
    assert_eq!(sent.iter().filter(|(kind, ..)| *kind == 1).count(), 2);
    let has_data = sent
        .iter()
        .any(|(kind, _, _, data)| *kind == 0 && *data == b"question");
    assert_eq!(has_data, !loses[1]);

    // The loss comes turns before the answer.
    if loses[0] && !is_early {
        wire.down.push(refusal());
    }
    if loses[1] {
        let link = layer.links.get_mut(LinkId(1)).unwrap();
        link.pipes.down.push(refusal());
    }
    layer.advance(&mut env, &mut app, &mut wire).unwrap();
    assert!(app.down.is_empty());
    if fails {
        let error = DialError::new(Stage::Transport, Reason::Closed, "broken");
        layer.links.get_mut(LinkId(1)).unwrap().state = LinkState::Failed(error);
        layer.advance(&mut env, &mut app, &mut wire).unwrap();
        assert!(app.down.is_empty());
    }
    if winner == 0 {
        wire.down.push(answer());
    } else {
        let link = layer.links.get_mut(LinkId(1)).unwrap();
        link.pipes.down.push(answer());
    }
    // The one that is left has another turn.
    app.up.finish();
    for _ in 0..2 {
        layer.advance(&mut env, &mut app, &mut wire).unwrap();
    }
    assert_eq!(app.down.pop().unwrap(), b"answer"[..]);
    assert!(app.down.is_finished());
    layer.streams.get(layer.stream).unwrap().upload
}

/// Two tunnels try, and what counts is what the winner lost.
#[test]
fn a_loss_beside_another_tunnel_counts_if_its_tunnel_wins() {
    for (loses, is_early, fails, winner, expected) in [
        ([true, false], false, false, 0, Upload::Cut),
        ([false, true], false, false, 1, Upload::Cut),
        ([true, true], false, false, 1, Upload::Cut),
        ([true, false], false, false, 1, Upload::Taken),
        ([false, true], false, false, 0, Upload::Taken),
        ([false, false], false, false, 1, Upload::Taken),
        // Before there was another.
        ([true, false], true, false, 0, Upload::Cut),
        ([true, false], true, false, 1, Upload::Taken),
        // The first is alone again.
        ([true, false], false, true, 0, Upload::Cut),
        ([false, false], false, true, 0, Upload::Taken),
    ] {
        let upload = told_beside(loses, is_early, fails, winner);
        let what = format!("{loses:?}, early: {is_early}, fails: {fails}, {winner}");
        assert_eq!(upload, expected, "{what}");
    }
}

/// The application ends and leaves before the end is told, and before the server has passed anything on.
/// The end goes out at once. The request is given up only when the target says something to it,
/// or after a long silence: a server may drop what it still has together with the request. An answer to
/// what came earlier says nothing about the end, and does not keep an upload that has stopped.
#[test]
fn what_an_application_sent_last_outlives_it() {
    for (transport, id) in [(MODES[0], 1), (MODES[1], 3), (MODES[3], 1), (MODES[4], 1)] {
        let word = if transport.contains("grpc") {
            super::super::grpc::message(b"word").to_vec()
        } else {
            b"word".to_vec()
        };
        let mut unfinished = BytesMut::new();
        // Without the frame that ends the response.
        for (kind, flags, stream, payload) in &frames(&whole_answer(&word))[..6] {
            frame(&mut unfinished, *kind, *flags, *stream, payload);
        }
        let mut more = BytesMut::new();
        frame(&mut more, 0, 0, 1, &word);
        // How much is asked, whether the answer has begun before, and when it goes on.
        for (what, size, is_ended, is_begun, says, last) in [
            ("an answer", 8, true, false, vec![3_100], 3_100),
            ("an answer at once", 8, true, false, vec![1_100], 2_100),
            ("silence", 8, true, false, vec![], 10_100),
            ("an answer before", 8, true, true, vec![], 10_100),
            ("no end before", 8, false, false, vec![], 100),
            (
                "a target that only talks",
                100_000,
                true,
                true,
                (100..=10_100).step_by(1_000).collect(),
                10_100,
            ),
        ] {
            let mut layer = Alone::new(transport);
            let (mut app, mut wire) = (Duplex::default(), Duplex::default());
            let start = Instant::now();
            app.up.push_slice(&vec![7; size]);
            if is_ended {
                app.up.finish();
            }
            let mut env = Env {
                now: start,
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            layer.advance(&mut env, &mut app, &mut wire).unwrap();
            if is_begun {
                wire.down.push_slice(&unfinished);
                layer.advance(&mut env, &mut app, &mut wire).unwrap();
            }
            // The line takes all that the server's window lets out: nothing moves after that.
            while size > 8 && !wire.up.is_empty() {
                while wire.up.pop().is_some() {}
                layer.advance(&mut env, &mut app, &mut wire).unwrap();
            }
            let Alone {
                machine,
                streams,
                links,
                stream,
            } = &mut layer;
            let entry = streams.get_mut(*stream).unwrap();
            std::mem::swap(&mut entry.pipes, &mut app);
            entry.abandoned = true;
            links.get_mut(LinkId(0)).unwrap().pipes = wire;
            // The server itself is well, and answers every `PING`.
            let mut news = BytesMut::new();
            frame(&mut news, 4, 0, 0, &[]);
            let mut ends = Vec::new();
            let mut turn = |millis| {
                let pipes = &mut links.get_mut(LinkId(0)).unwrap().pipes;
                pipes.down.push(news.split());
                if says.contains(&millis) {
                    pipes
                        .down
                        .push_slice(if is_begun { &more } else { &unfinished });
                }
                env.now = start + Duration::from_millis(millis);
                let mut sent = BytesMut::new();
                loop {
                    machine.advance(&mut env, streams, links);
                    let up = &mut links.get_mut(LinkId(0)).unwrap().pipes.up;
                    if up.is_empty() {
                        break;
                    }
                    // The line takes it, and the driver comes again.
                    while let Some(part) = up.pop() {
                        sent.extend_from_slice(&part);
                    }
                }
                // The first ones stand behind the greeting of the client.
                let greeting = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                for (kind, flags, one, payload) in
                    frames(sent.strip_prefix(&greeting[..]).unwrap_or(&sent))
                {
                    if kind == 6 && flags == 0 {
                        frame(&mut news, 6, 1, 0, payload);
                    }
                    if one == id && (kind == 3 || kind == 0 && flags & 1 == 1) {
                        ends.push(kind);
                    }
                }
                (ends.clone(), streams.get(*stream).is_some())
            };
            let what = format!("{transport}, {what}");
            // The server's window is smaller than the longest question.
            let told = if is_ended && size == 8 {
                vec![0]
            } else {
                vec![]
            };
            for millis in (100..last).step_by(1_000) {
                assert_eq!(turn(millis), (told.clone(), true), "{what}, {millis}");
            }
            let given_up = [told, vec![3]].concat();
            assert_eq!(turn(last), (given_up, false), "{what}");
        }
    }
}

/// Applications that have said all they had, over one connection to a server that is silent but well.
struct Crowd {
    layer: Alone,
    ids: Vec<StreamId>,
    start: Instant,
    /// Answers to our `PING`s.
    news: BytesMut,
    /// Requests whose body has ended.
    ended: Vec<u32>,
}

impl Crowd {
    fn new(count: usize, size: usize) -> Self {
        Self::over(STREAM_ONE, 1024, count, size)
    }

    /// The server takes `limit` requests at a time.
    fn over(transport: &str, limit: u16, count: usize, size: usize) -> Self {
        let transport =
            format!("{transport}&extra=%7B%22xmux%22:%7B%22hMaxRequestTimes%22:9000%7D%7D");
        let mut layer = Alone::new(&transport);
        let mut news = BytesMut::new();
        let [high, low] = limit.to_be_bytes();
        frame(&mut news, 4, 0, 0, &[0, 3, 0, 0, high, low]);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        wire.down.push(news.split());
        let start = Instant::now();
        let mut env = Env {
            now: start,
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        layer.advance(&mut env, &mut app, &mut wire).unwrap();
        let ids: Vec<StreamId> = (0..count).map(|_| layer.streams.add()).collect();
        for id in &ids {
            let up = &mut layer.streams.get_mut(*id).unwrap().pipes.up;
            up.push_slice(&vec![7; size]);
            up.finish();
        }
        let mut crowd = Self {
            layer,
            ids,
            start,
            news,
            ended: Vec::new(),
        };
        crowd.turn(0);
        crowd
    }

    /// The line takes everything. How many requests ended, and how many were given up.
    fn turn(&mut self, millis: u64) -> (usize, usize) {
        let (mut ended, mut given_up) = (0, 0);
        let mut env = Env {
            now: self.start + Duration::from_millis(millis),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        loop {
            let Alone {
                machine,
                streams,
                links,
                ..
            } = &mut self.layer;
            let pipes = &mut links.get_mut(LinkId(0)).unwrap().pipes;
            pipes.down.push(self.news.split());
            machine.advance(&mut env, streams, links);
            let mut sent = BytesMut::new();
            while let Some(part) = links.get_mut(LinkId(0)).unwrap().pipes.up.pop() {
                sent.extend_from_slice(&part);
            }
            if sent.is_empty() {
                return (ended, given_up);
            }
            for (kind, flags, id, payload) in frames(&sent) {
                match kind {
                    0 if flags & 1 == 1 => {
                        ended += 1;
                        self.ended.push(id);
                    }
                    3 => given_up += 1,
                    6 if flags == 0 => frame(&mut self.news, 6, 1, 0, payload),
                    _ => {}
                }
            }
        }
    }

    /// The server answers the requests whose body has ended.
    fn answer(&mut self) {
        let status = Encoder::new().encode(&[(":status".to_owned(), "200".to_owned())]);
        for id in self.ended.drain(..) {
            frame(&mut self.news, 1, 5, id, &status);
        }
    }

    fn leave(&mut self, which: std::ops::Range<usize>) {
        for id in &self.ids[which] {
            self.layer.streams.get_mut(*id).unwrap().abandoned = true;
        }
    }

    fn stays(&self, number: usize) -> bool {
        self.layer.streams.get(self.ids[number]).is_some()
    }

    fn left(&self) -> usize {
        (0..self.ids.len()).filter(|one| self.stays(*one)).count()
    }
}

/// The line takes nothing for longer than a silent upload is kept. That is no reason to give it up.
#[test]
fn packets_wait_for_the_line_without_their_application() {
    for extra in ["", "&extra=%7B%22uplinkDataPlacement%22:%22header%22%7D"] {
        let transport = format!("{}{extra}", MODES[2]);
        let mut layer = Alone::new(&transport);
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let start = Instant::now();
        let mut random = SeededRandom(1);
        let mut env = Env {
            now: start,
            unix_time: Duration::ZERO,
            random: &mut random,
        };
        layer.advance(&mut env, &mut app, &mut wire).unwrap();
        while wire.up.pop().is_some() {}
        app.up.push_slice(b"question");
        app.up.finish();
        let Alone {
            machine,
            streams,
            links,
            stream,
        } = &mut layer;
        let entry = streams.get_mut(*stream).unwrap();
        std::mem::swap(&mut entry.pipes, &mut app);
        std::mem::swap(&mut links.get_mut(LinkId(0)).unwrap().pipes, &mut wire);
        machine.advance(&mut env, streams, links);
        streams.get_mut(*stream).unwrap().abandoned = true;
        for millis in (100..12_000).step_by(500) {
            env.now = start + Duration::from_millis(millis);
            // The server says something, so the connection is well.
            let mut news = BytesMut::new();
            frame(&mut news, 4, 0, 0, &[]);
            let pipes = &mut links.get_mut(LinkId(0)).unwrap().pipes;
            pipes.down.push(news);
            machine.advance(&mut env, streams, links);
            assert!(streams.get(*stream).is_some(), "{extra}: {millis}");
        }
        let mut sent = BytesMut::new();
        while let Some(part) = links.get_mut(LinkId(0)).unwrap().pipes.up.pop() {
            sent.extend_from_slice(&part);
        }
        let sent = frames(&sent);
        if extra.is_empty() {
            let data = sent
                .iter()
                .filter(|(kind, _, id, _)| (*kind, *id) == (0, 3));
            let arrived: Vec<u8> = data.flat_map(|(.., payload)| payload.to_vec()).collect();
            assert_eq!(arrived, b"question");
        } else {
            let is_whole =
                |(kind, flags, id, _): &(u8, u8, u32, &[u8])| (*kind, *id, flags & 1) == (1, 3, 1);
            assert!(sent.iter().any(is_whole), "no request");
        }
        assert!(
            sent.iter().all(|(kind, ..)| *kind != 3),
            "{extra}: given up"
        );
    }
}

/// The line is slow and always full of what others send, so an upload whose application is gone has nothing
/// there yet. It waits for its turn, but not for a server that does not let it out.
#[test]
fn an_upload_without_its_application_waits_for_a_full_line() {
    for is_let_out in [true, false] {
        let mut layer = Alone::new(STREAM_ONE);
        let start = Instant::now();
        let mut random = SeededRandom(1);
        let Alone {
            machine,
            streams,
            links,
            stream,
        } = &mut layer;
        let mut sent = BytesMut::new();
        let mut gone_at = None;
        for millis in (0..40_000).step_by(100) {
            let mut env = Env {
                now: start + Duration::from_millis(millis),
                unix_time: Duration::ZERO,
                random: &mut random,
            };
            // The connection itself is well.
            let mut news = BytesMut::new();
            let window = if is_let_out { 255 } else { 0 };
            frame(&mut news, 4, 0, 0, &[0, 4, 0, 0, window, window]);
            if let Some(link) = links.get_mut(LinkId(0)) {
                link.pipes.down.push(news);
            }
            machine.advance(&mut env, streams, links);
            if streams.get(*stream).is_none() {
                gone_at = Some(millis);
                break;
            }
            let link = links.get_mut(LinkId(0)).unwrap();
            if millis == 0 {
                link.state = LinkState::Open { alpn: None };
                continue;
            }
            let is_free = millis >= 15_000;
            while let Some(part) = link.pipes.up.pop() {
                sent.extend_from_slice(&part);
                if !is_free && millis > 100 {
                    break;
                }
            }
            while !is_free && link.pipes.up.room() > 0 {
                // Of a kind that nobody knows.
                let mut other = BytesMut::new();
                frame(&mut other, 99, 0, 0, &[0; 1_000]);
                link.pipes.up.push(other);
            }
            if millis == 100 {
                // Its request is out.
                let entry = streams.get_mut(*stream).unwrap();
                entry.pipes.up.push_slice(b"question");
                entry.pipes.up.finish();
                entry.abandoned = true;
            }
        }
        let gone_at = gone_at.expect("never given up");
        let greeting = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let sent = frames(sent.strip_prefix(&greeting[..]).unwrap());
        let has_arrived = sent
            .iter()
            .any(|(kind, _, _, payload)| *kind == 0 && *payload == b"question");
        assert_eq!(has_arrived, is_let_out);
        let from = if is_let_out { 25_000 } else { 10_000 };
        assert!(
            (from..=from + 500).contains(&gone_at),
            "{is_let_out}: {gone_at}"
        );
    }
}

/// An application has said all it had and left. The machine gets a turn every `pause` ms, and the line takes
/// nothing before `free` ms. `data_at`: only the end is left to say, the driver has the data already and gets rid
/// of it then, in ms. When the request is given up.
fn given_up_after_the_line(data_at: Option<u64>, is_answered: bool, pause: u64, free: u64) -> u64 {
    let mut layer = Alone::new(STREAM_ONE);
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    let start = Instant::now();
    let mut random = SeededRandom(1);
    let mut env = Env {
        now: start,
        unix_time: Duration::ZERO,
        random: &mut random,
    };
    if data_at.is_some() {
        app.up.push_slice(&[7; 1_000]);
    }
    layer.advance(&mut env, &mut app, &mut wire).unwrap();
    let mut held = BytesMut::new();
    while let Some(part) = wire.up.pop_held() {
        held.extend_from_slice(&part);
    }
    if data_at.is_none() {
        wire.up.passed_on(held.split().len() as u64);
        app.up.push_slice(b"question");
    }
    app.up.finish();
    let Alone {
        machine,
        streams,
        links,
        stream,
    } = &mut layer;
    let entry = streams.get_mut(*stream).unwrap();
    std::mem::swap(&mut entry.pipes, &mut app);
    entry.abandoned = true;
    std::mem::swap(&mut links.get_mut(LinkId(0)).unwrap().pipes, &mut wire);
    let mut news = BytesMut::new();
    for millis in (0..60_000).step_by(50) {
        if millis % pause == 0 {
            // The connection itself is well.
            frame(&mut news, 4, 0, 0, &[]);
            if is_answered && millis == 2 * pause {
                // Without the frame that ends the response.
                for (kind, flags, id, payload) in &frames(&whole_answer(b"word"))[..6] {
                    frame(&mut news, *kind, *flags, *id, payload);
                }
            }
            env.now = start + Duration::from_millis(millis);
            let pipes = &mut links.get_mut(LinkId(0)).unwrap().pipes;
            pipes.down.push(news.split());
            machine.advance(&mut env, streams, links);
            if streams.get(*stream).is_none() {
                return millis;
            }
        }
        let up = &mut links.get_mut(LinkId(0)).unwrap().pipes.up;
        let mut sent = BytesMut::new();
        if !held.is_empty() && data_at.is_some_and(|at| millis >= at) {
            up.passed_on(held.len() as u64);
            sent = held.split();
        }
        if millis >= free {
            while let Some(part) = up.pop() {
                sent.extend_from_slice(&part);
            }
        }
        let greeting = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        for (kind, flags, _, payload) in frames(sent.strip_prefix(&greeting[..]).unwrap_or(&sent)) {
            if kind == 6 && flags == 0 {
                frame(&mut news, 6, 1, 0, payload);
            }
        }
    }
    panic!("never given up");
}

/// The server gets its time from the first turn that finds the line free, not from the one before.
#[test]
fn the_time_to_pass_on_begins_when_the_line_is_free() {
    for (data_at, is_answered, pause, free, expected) in [
        // The line takes the last of it just before the time is up.
        (None, true, 2_000, 5_900, 8_000),
        (None, true, 100, 5_950, 8_000),
        (None, false, 2_000, 5_900, 16_000),
        (None, false, 10_000, 9_900, 20_000),
        (Some(0), false, 10_000, 9_900, 20_000),
        // Nothing but the line has moved.
        (None, false, 100, 950, 11_000),
        // The data leaves the driver long before the end behind it.
        (Some(2_950), false, 100, 7_950, 18_000),
    ] {
        let end = given_up_after_the_line(data_at, is_answered, pause, free);
        let what =
            format!("data: {data_at:?}, answered: {is_answered}, {pause} ms, free at {free} ms");
        assert_eq!(end, expected, "{what}");
    }
}

/// The server never answers an upload, and somebody else's data always waits for the line. It counts for
/// the upload only as long as some of its own is there: until `free` ms the line takes nothing.
#[test]
fn a_silent_upload_does_not_live_on_the_data_of_others() {
    for free in [0, 5_000] {
        let mut layer = Alone::new(MODES[2]);
        let start = Instant::now();
        let mut random = SeededRandom(1);
        let up = &mut layer.streams.get_mut(layer.stream).unwrap().pipes.up;
        up.push_slice(b"question");
        up.finish();
        let Alone {
            machine,
            streams,
            links,
            stream,
        } = &mut layer;
        let mut news = BytesMut::new();
        let mut gone_at = None;
        for millis in (0..60_000).step_by(100) {
            let mut env = Env {
                now: start + Duration::from_millis(millis),
                unix_time: Duration::ZERO,
                random: &mut random,
            };
            // The connection itself is well.
            frame(&mut news, 4, 0, 0, &[]);
            if let Some(link) = links.get_mut(LinkId(0)) {
                link.pipes.down.push(news.split());
            }
            machine.advance(&mut env, streams, links);
            if streams.get(*stream).is_none() {
                gone_at = Some(millis);
                break;
            }
            let link = links.get_mut(LinkId(0)).unwrap();
            if millis == 0 {
                link.state = LinkState::Open { alpn: None };
                continue;
            }
            if millis == 200 {
                // Its request went out in the turn before.
                assert!(!link.pipes.up.is_empty() || free == 0);
                streams.get_mut(*stream).unwrap().abandoned = true;
            }
            if millis >= free {
                let mut sent = BytesMut::new();
                while let Some(part) = link.pipes.up.pop() {
                    sent.extend_from_slice(&part);
                }
                let greeting = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                for (kind, flags, _, payload) in
                    frames(sent.strip_prefix(&greeting[..]).unwrap_or(&sent))
                {
                    if kind == 6 && flags == 0 {
                        frame(&mut news, 6, 1, 0, payload);
                    }
                }
            }
            if link.pipes.up.len() < 10_000 {
                // Of a kind that nobody knows.
                let mut other = BytesMut::new();
                frame(&mut other, 99, 0, 0, &[0; 1_000]);
                link.pipes.up.push(other);
            }
        }
        let gone_at = gone_at.expect("never given up");
        let from = free + 10_000;
        assert!((from..=from + 400).contains(&gone_at), "{free}: {gone_at}");
    }
}

/// A page is closed, and all its requests at once.
#[test]
fn a_hundred_applications_leave_at_once_and_lose_nothing() {
    let mut crowd = Crowd::new(100, 8);
    crowd.leave(0..100);
    for millis in (100..9_000).step_by(500) {
        let (_, given_up) = crowd.turn(millis);
        assert_eq!((given_up, crowd.left()), (0, 100), "{millis}");
    }
    // The server never says a word.
    assert_eq!(crowd.turn(11_000), (0, 100));
    assert_eq!(crowd.left(), 0);
}

/// Those who have left keep all the places the server has. Who comes then does not wait for them.
#[test]
fn a_new_application_does_not_wait_for_those_who_left() {
    // One more has a request there from the beginning.
    let mut crowd = Crowd::over(STREAM_ONE, 101, 100, 8);
    crowd.leave(0..100);
    crowd.turn(100);
    assert_eq!(
        (crowd.left(), crowd.layer.links.iter_mut().count()),
        (100, 1)
    );
    let new = crowd.layer.streams.add();
    crowd.turn(200);
    let link = crowd.layer.links.get_mut(LinkId(1)).unwrap();
    link.state = LinkState::Open { alpn: None };
    crowd.turn(300);
    assert_eq!(
        crowd.layer.streams.get(new).unwrap().state,
        StreamState::Open
    );
    assert_eq!(crowd.left(), 100);
}

/// But where no other connection opens, one of them makes room, and only one.
#[test]
fn those_who_left_make_room_if_no_other_connection_opens() {
    let mut crowd = Crowd::over(STREAM_ONE, 101, 100, 8);
    crowd.leave(0..100);
    crowd.turn(100);
    let new = crowd.layer.streams.add();
    crowd.turn(200);
    assert_eq!(crowd.left(), 100);
    let link = crowd.layer.links.get_mut(LinkId(1)).unwrap();
    let error = DialError::new(Stage::Connect, Reason::Closed, "refused");
    link.state = LinkState::Failed(error);
    assert_eq!(crowd.turn(300).1, 1);
    let state = &crowd.layer.streams.get(new).unwrap().state;
    assert_eq!(*state, StreamState::Open);
    assert_eq!(crowd.left(), 99);
}

/// Somebody waits for a connection of its own, because the first one was full, and that one has a place
/// again since 0.2 s.
fn waits_beside_a_place() -> (Crowd, StreamId) {
    let mut crowd = Crowd::over(STREAM_ONE, 2, 1, 8);
    let new = crowd.layer.streams.add();
    crowd.turn(100);
    assert!(crowd.layer.links.get_mut(LinkId(1)).is_some());
    // The second request there gets its whole answer.
    let status = Encoder::new().encode(&[(":status".to_owned(), "200".to_owned())]);
    frame(&mut crowd.news, 1, 5, 3, &status);
    crowd.turn(200);
    assert_eq!(crowd.ended, [3]);
    (crowd, new)
}

impl Crowd {
    fn refuse(&mut self, link: LinkId) {
        let error = DialError::new(Stage::Connect, Reason::Closed, "refused");
        self.layer.links.get_mut(link).unwrap().state = LinkState::Failed(error);
    }

    /// One step in which the server says only this on the first connection. What went out there: the
    /// `PING`s and the number of requests.
    fn step(&mut self, millis: u64, news: &[u8]) -> (Vec<Vec<u8>>, usize) {
        let mut env = Env {
            now: self.start + Duration::from_millis(millis),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        let layer = &mut self.layer;
        if let Some(link) = layer.links.get_mut(LinkId(0)) {
            link.pipes.down.push(BytesMut::from(news));
        }
        layer
            .machine
            .advance(&mut env, &mut layer.streams, &mut layer.links);
        let mut sent = BytesMut::new();
        if let Some(link) = layer.links.get_mut(LinkId(0)) {
            while let Some(part) = link.pipes.up.pop() {
                sent.extend_from_slice(&part);
            }
        }
        let (mut pings, mut requests) = (Vec::new(), 0);
        for (kind, flags, _, payload) in frames(&sent) {
            match kind {
                1 => requests += 1,
                6 if flags == 0 => pings.push(payload.to_vec()),
                _ => {}
            }
        }
        (pings, requests)
    }

    /// Whether the refusal has reached the application.
    fn is_refused(&self, stream: StreamId) -> bool {
        match &self.layer.streams.get(stream).unwrap().state {
            StreamState::Failed(error) => {
                assert_eq!(
                    (error.stage, error.reason),
                    (Stage::Connect, Reason::Closed)
                );
                true
            }
            _ => false,
        }
    }
}

/// No other connection opens, and the first has been silent for long: it is asked, and the request goes
/// there once.
#[test]
fn a_refused_request_asks_the_silent_connection() {
    let (mut crowd, new) = waits_beside_a_place();
    crowd.refuse(LinkId(1));
    let (pings, requests) = crowd.step(2_000, &[]);
    assert_eq!((pings.len(), requests), (1, 0));
    assert!(!crowd.is_refused(new));
    let mut pong = BytesMut::new();
    frame(&mut pong, 6, 1, 0, &pings[0]);
    assert_eq!(crowd.step(2_040, &pong).1, 1);
    let state = &crowd.layer.streams.get(new).unwrap().state;
    assert_eq!(*state, StreamState::Open);
    assert_eq!(crowd.step(2_050, &[]).1, 0);
    assert!(crowd.layer.links.get_mut(LinkId(2)).is_none());
}

/// It does not answer: the application soon learns why there was no other, and nobody tries again.
#[test]
fn a_refusal_stands_if_the_silent_connection_is_dead() {
    let (mut crowd, new) = waits_beside_a_place();
    crowd.refuse(LinkId(1));
    assert_eq!(crowd.step(2_000, &[]).0.len(), 1);
    // Late, but not yet given up. A request that was not refused would open another one now.
    assert_eq!(crowd.step(2_100, &[]), (vec![], 0));
    assert!(!crowd.is_refused(new));
    assert!(crowd.layer.links.get_mut(LinkId(2)).is_none());
    let soon = crowd.start + Duration::from_millis(2_300);
    assert!(crowd.layer.machine.wake_at().is_some_and(|at| at <= soon));
    assert_eq!(crowd.step(2_300, &[]), (vec![], 0));
    assert!(crowd.is_refused(new));
    assert!(crowd.layer.links.get_mut(LinkId(2)).is_none());
}

/// The silent connection was asked twice already without any data since. After a short silence the request
/// goes there without a question, as any other does. Of a connection in use something should have been
/// heard within 30 s, so then the refusal stands.
#[test]
fn a_refusal_stands_if_who_may_not_be_asked_was_silent_for_long() {
    for (silence, is_sent) in [(5_000, true), (29_000, true), (31_000, false)] {
        let (mut crowd, new) = waits_beside_a_place();
        let (mut millis, mut asked) = (200, 0);
        while asked < 2 {
            millis += 1_000;
            assert!(millis < 200_000, "asked only {asked} times");
            for ping in crowd.step(millis, &[]).0 {
                let mut pong = BytesMut::new();
                frame(&mut pong, 6, 1, 0, &ping);
                crowd.step(millis, &pong);
                asked += 1;
            }
        }
        assert!(!crowd.is_refused(new));
        crowd.refuse(LinkId(1));
        let sent = crowd.step(millis + silence, &[]);
        assert_eq!(sent, (vec![], usize::from(is_sent)), "{silence} ms");
        assert_eq!(crowd.is_refused(new), !is_sent, "{silence} ms");
        assert!(crowd.layer.links.get_mut(LinkId(2)).is_none());
    }
}

/// Nobody is there to be asked: no connection, one that says goodbye, a broken one.
#[test]
fn a_refusal_without_another_connection_is_told_at_once() {
    let mut goodbye = BytesMut::new();
    frame(&mut goodbye, 7, 0, 0, &[0, 0, 0, 3, 0, 0, 0, 0]);
    for is_broken in [false, true] {
        let (mut crowd, new) = waits_beside_a_place();
        if is_broken {
            crowd.refuse(LinkId(0));
            crowd.step(1_000, &[]);
        } else {
            crowd.step(1_000, &goodbye);
        }
        assert!(!crowd.is_refused(new));
        crowd.refuse(LinkId(1));
        assert_eq!(crowd.step(2_000, &[]), (vec![], 0), "{is_broken}");
        assert!(crowd.is_refused(new), "{is_broken}");
    }
    let mut machine = machine(STREAM_ONE, Second::Never);
    let (mut streams, mut links) = (Streams::default(), Links::default());
    let id = streams.add();
    let mut random = SeededRandom(1);
    let mut env = Env {
        now: Instant::now(),
        unix_time: Duration::ZERO,
        random: &mut random,
    };
    machine.advance(&mut env, &mut streams, &mut links);
    let error = DialError::new(Stage::Connect, Reason::Closed, "refused");
    links.get_mut(LinkId(0)).unwrap().state = LinkState::Failed(error);
    machine.advance(&mut env, &mut streams, &mut links);
    let state = &streams.get(id).unwrap().state;
    assert!(matches!(state, StreamState::Failed(_)));
}

/// Nobody is given up if that makes no room: the server now takes fewer than there are.
#[test]
fn those_who_left_stay_if_that_makes_no_room() {
    let mut crowd = Crowd::over(STREAM_ONE, 101, 100, 8);
    crowd.leave(0..100);
    frame(&mut crowd.news, 4, 0, 0, &[0, 3, 0, 0, 0, 50]);
    crowd.turn(100);
    crowd.layer.streams.add();
    crowd.turn(200);
    let link = crowd.layer.links.get_mut(LinkId(1)).unwrap();
    let error = DialError::new(Stage::Connect, Reason::Closed, "refused");
    link.state = LinkState::Failed(error);
    assert_eq!(crowd.turn(300).1, 0);
    assert_eq!(crowd.left(), 100);
}

/// Only who needs a place gets one. An upload that has nothing to send now may hold on to the connection
/// that never opened.
#[test]
fn nobody_makes_room_for_an_idle_upload() {
    let mut crowd = Crowd::over(MODES[2], 1024, 5, 8);
    crowd.answer();
    crowd.turn(100);
    // Now the downloads take all the places there are.
    frame(&mut crowd.news, 4, 0, 0, &[0, 3, 0, 0, 0, 6]);
    crowd.leave(0..5);
    crowd.turn(200);
    assert_eq!(crowd.left(), 5);
    let upload = crowd.layer.stream;
    let up = &mut crowd.layer.streams.get_mut(upload).unwrap().pipes.up;
    up.push_slice(b"a word");
    crowd.turn(300);
    let link = crowd.layer.links.get_mut(LinkId(1)).unwrap();
    let error = DialError::new(Stage::Connect, Reason::Closed, "refused");
    link.state = LinkState::Failed(error);
    crowd.turn(400);
    assert_eq!((crowd.left(), crowd.ended.len()), (4, 1));
    crowd.answer();
    crowd.turn(500);
    // The free place is taken, and nobody waits.
    let new = crowd.layer.streams.add();
    for millis in (600..1_000).step_by(100) {
        crowd.turn(millis);
        let state = &crowd.layer.streams.get(new).unwrap().state;
        assert_eq!(*state, StreamState::Open);
        assert_eq!(crowd.left(), 4, "{millis}");
    }
}

/// One upload holds on to a connection that did not open and needs nothing, and somebody waits for another
/// connection, which is still opening. A place on the first one would help neither.
#[test]
fn nobody_makes_room_for_who_waits_elsewhere() {
    // One stream for each connection.
    let extra = "%7B%22xmux%22:%7B%22maxConcurrency%22:1,%22hMaxRequestTimes%22:9000%7D%7D";
    let mut layer = Alone::new(&format!("{}&extra={extra}", MODES[2]));
    let start = Instant::now();
    // The server lets the first two in, takes everything and answers every `POST`.
    let turn = |layer: &mut Alone, millis| {
        let env = &mut Env {
            now: start + Duration::from_millis(millis),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        let status = Encoder::new().encode(&[(":status".to_owned(), "200".to_owned())]);
        let mut has_moved = true;
        while std::mem::take(&mut has_moved) {
            layer
                .machine
                .advance(env, &mut layer.streams, &mut layer.links);
            for (id, link) in layer.links.iter_mut() {
                let mut news = BytesMut::new();
                if link.state == LinkState::Connecting && id.0 < 2 {
                    link.state = LinkState::Open { alpn: None };
                    // The second one takes only the download.
                    let limit = if id.0 == 0 { 100 } else { 1 };
                    frame(&mut news, 4, 0, 0, &[0, 3, 0, 0, 0, limit]);
                }
                let mut sent = BytesMut::new();
                while let Some(part) = link.pipes.up.pop() {
                    sent.extend_from_slice(&part);
                }
                let greeting = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
                for (kind, flags, id, payload) in
                    frames(sent.strip_prefix(&greeting[..]).unwrap_or(&sent))
                {
                    match kind {
                        0 if flags & 1 == 1 => frame(&mut news, 1, 5, id, &status),
                        6 if flags == 0 => frame(&mut news, 6, 1, 0, payload),
                        _ => {}
                    }
                }
                has_moved |= !sent.is_empty() || !news.is_empty();
                link.pipes.down.push(news);
            }
        }
    };
    let refuse = |layer: &mut Alone, id| {
        let error = DialError::new(Stage::Connect, Reason::Closed, "refused");
        layer.links.get_mut(id).unwrap().state = LinkState::Failed(error);
    };
    let left = layer.stream;
    let up = &mut layer.streams.get_mut(left).unwrap().pipes.up;
    up.push_slice(b"a word");
    up.finish();
    turn(&mut layer, 0);
    turn(&mut layer, 100);
    layer.streams.get_mut(left).unwrap().abandoned = true;
    turn(&mut layer, 200);

    let idle = layer.streams.add();
    turn(&mut layer, 300);
    let up = &mut layer.streams.get_mut(idle).unwrap().pipes.up;
    up.push_slice(b"a word");
    turn(&mut layer, 400);
    assert!(layer.links.get_mut(LinkId(2)).is_some());
    // Its first connection takes the upload after all.
    let mut news = BytesMut::new();
    frame(&mut news, 4, 0, 0, &[0, 3, 0, 0, 0, 7]);
    let link = layer.links.get_mut(LinkId(1)).unwrap();
    link.pipes.down.push(news);
    turn(&mut layer, 500);
    turn(&mut layer, 600);

    let new = layer.streams.add();
    turn(&mut layer, 700);
    assert!(layer.links.get_mut(LinkId(3)).is_some());
    refuse(&mut layer, LinkId(2));
    turn(&mut layer, 800);
    assert!(layer.streams.get(left).is_some(), "given up for nobody");
    assert_eq!(layer.streams.get(new).unwrap().state, StreamState::Opening);
    // More to send goes over the connection it has. The second piece waits there for its time, 30 ms.
    for (millis, data) in [(850, &b"more"[..]), (860, b"and more"), (890, b"")] {
        let up = &mut layer.streams.get_mut(idle).unwrap().pipes.up;
        up.push_slice(data);
        turn(&mut layer, millis);
        assert!(layer.streams.get(left).is_some(), "{millis}: for nobody");
    }
    // Now somebody needs the place.
    // The first connection has been silent for less than a second (`QUIET_AFTER`): on a quieter one nobody
    // makes room.
    refuse(&mut layer, LinkId(3));
    turn(&mut layer, 900);
    assert!(layer.streams.get(left).is_none());
    assert_eq!(layer.streams.get(new).unwrap().state, StreamState::Open);
}

/// The rest of an upload waits for the server's window, not for a connection.
#[test]
fn nobody_makes_room_for_an_upload_that_is_held_up() {
    let mut crowd = Crowd::over(MODES[2], 1024, 5, 8);
    crowd.answer();
    crowd.turn(100);
    frame(&mut crowd.news, 4, 0, 0, &[0, 3, 0, 0, 0, 6]);
    crowd.leave(0..5);
    crowd.turn(200);
    let upload = crowd.layer.stream;
    let up = &mut crowd.layer.streams.get_mut(upload).unwrap().pipes.up;
    // More than one `POST` takes, 1 MB.
    up.push_slice(&vec![7; 1_500_000]);
    crowd.turn(300);
    assert!(crowd.layer.links.get_mut(LinkId(1)).is_some());
    // The first connection has a place again before the second one is there.
    frame(&mut crowd.news, 4, 0, 0, &[0, 3, 0, 0, 0, 7]);
    crowd.turn(400);
    let link = crowd.layer.links.get_mut(LinkId(1)).unwrap();
    let error = DialError::new(Stage::Connect, Reason::Closed, "refused");
    link.state = LinkState::Failed(error);
    for millis in (500..1_000).step_by(100) {
        crowd.turn(millis);
        // The request holds a part of it, and the next part waits behind.
        let entry = crowd.layer.streams.get(upload).unwrap();
        assert!(entry.pipes.up.is_empty() && crowd.ended.is_empty());
        assert_eq!(crowd.left(), 5, "{millis}");
    }
}

/// Somebody cancels a large download. How much of it still comes before the request is given up, and when:
/// `after` ms after the upload. With `packet-up` the server answers its request after `answered` ms.
/// `is_busy`: somebody else's data always waits for the line. `opens`: the server's window is closed until
/// then, and nothing happens before the application goes.
fn wasted(
    transport: &str,
    answered: u64,
    after: u64,
    is_busy: bool,
    opens: Option<u64>,
) -> (usize, u64) {
    wasted_beside(transport, answered, after, is_busy, opens, 0, false)
}

/// The same with `rest` bytes of an upload left when the application goes, and maybe beside another upload
/// that has filled the connection's window for good.
fn wasted_beside(
    transport: &str,
    answered: u64,
    after: u64,
    is_busy: bool,
    opens: Option<u64>,
    rest: usize,
    is_beside: bool,
) -> (usize, u64) {
    let mut layer = Alone::new(transport);
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    let start = Instant::now();
    let mut head = BytesMut::new();
    let no_window: [u8; 6] = [0, 4, 0, 0, 0, 0];
    // The first turn is before the server's settings.
    let begins = if opens.is_some() { 40 } else { 0 };
    frame(
        &mut head,
        4,
        0,
        0,
        if opens.is_some() { &no_window } else { &[] },
    );
    let status = (":status".to_owned(), "200".to_owned());
    frame(&mut head, 1, 4, 1, &Encoder::new().encode(&[status]));
    wire.down.push(head);
    let mut piece = vec![1; 16_384];
    if transport == MODES[4] {
        // The message, and the bytes in it.
        piece[..8].copy_from_slice(&[0, 0, 0, 0x3f, 0xfb, 0x0a, 0xf8, 0x7f]);
    }
    let mut came = 0;
    for millis in (0..60_000).step_by(20) {
        if opens.is_some() && (100..after).contains(&millis) {
            continue;
        }
        if millis == begins {
            app.up.push_slice(b"question");
        }
        if is_beside && millis == 200 {
            let id = layer.streams.add();
            let up = &mut layer.streams.get_mut(id).unwrap().pipes.up;
            up.push_slice(&vec![7; 300_000]);
            up.finish();
        }
        if opens == Some(millis) {
            let mut window = BytesMut::new();
            frame(&mut window, 8, 0, 1, &[0, 0, 0xff, 0xff]);
            wire.down.push(window);
        }
        let env = &mut Env {
            now: start + Duration::from_millis(millis),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        let has_left = millis >= after;
        if transport == MODES[2] && millis == answered {
            let status = (":status".to_owned(), "200".to_owned());
            let mut answer = BytesMut::new();
            frame(&mut answer, 1, 5, 3, &Encoder::new().encode(&[status]));
            wire.down.push(answer);
        }
        if has_left {
            for _ in 0..4 {
                let mut part = BytesMut::new();
                frame(&mut part, 0, 0, 1, &piece);
                wire.down.push(part);
                came += 16_384;
            }
        }
        if millis == after {
            app.up.push_slice(&vec![7; rest]);
            app.up.finish();
            let entry = layer.streams.get_mut(layer.stream).unwrap();
            entry.abandoned = true;
            std::mem::swap(&mut entry.pipes, &mut app);
        }
        if has_left {
            let pipes = &mut layer.links.get_mut(LinkId(0)).unwrap().pipes;
            std::mem::swap(pipes, &mut wire);
            layer
                .machine
                .advance(env, &mut layer.streams, &mut layer.links);
            let pipes = &mut layer.links.get_mut(LinkId(0)).unwrap().pipes;
            std::mem::swap(pipes, &mut wire);
        } else {
            layer.advance(env, &mut app, &mut wire).unwrap();
        }
        let mut sent = BytesMut::new();
        while let Some(part) = wire.up.pop() {
            sent.extend_from_slice(&part);
        }
        if is_busy {
            // Of a kind that nobody knows.
            let mut other = BytesMut::new();
            frame(&mut other, 99, 0, 0, &[0; 1_000]);
            wire.up.push(other);
        }
        let greeting = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let sent = frames(sent.strip_prefix(&greeting[..]).unwrap_or(&sent));
        let is_asked = sent
            .iter()
            .any(|(kind, flags, ..)| (*kind, *flags) == (6, 0));
        assert!(!has_left || !is_asked, "a PING for nobody");
        if sent.iter().any(|(kind, _, id, _)| (*kind, *id) == (3, 1)) {
            return (came, millis - after);
        }
    }
    panic!("never given up");
}

/// What the application sent long ago has most likely arrived, so only its end is at stake.
#[test]
fn a_cancelled_download_does_not_go_on() {
    for (transport, answered, is_busy) in [
        (STREAM_ONE, 0, false),
        (STREAM_ONE, 0, true),
        (MODES[2], 1_000, false),
    ] {
        let (came, time) = wasted(transport, answered, 5_000, is_busy, None);
        assert!(came <= 6 * 65_536 && time <= 100, "{came} bytes, {time} ms");
    }
    // It has just sent something, or the server has just got it: there are 2 s to pass that on.
    for (transport, answered, after) in [(STREAM_ONE, 0, 500), (MODES[2], 4_500, 5_000)] {
        let (_, time) = wasted(transport, answered, after, false, None);
        assert!((2_000..=2_100).contains(&time), "{transport}: {time} ms");
    }
    // It still waited for the server's window when the application went.
    for transport in [STREAM_ONE, MODES[4]] {
        let (_, time) = wasted(transport, 0, 5_000, false, Some(5_500));
        assert!((2_500..=2_600).contains(&time), "{transport}: {time} ms");
    }
}

/// Some of its upload is left, and somebody else's has filled the connection's window. Nobody is there to
/// hear of a loss, and the download costs: it goes on no longer than beside a window that is just closed.
#[test]
fn a_cancelled_download_behind_another_upload_does_not_go_on() {
    for transport in [STREAM_ONE, MODES[1], MODES[4]] {
        let (_, time) = wasted_beside(transport, 0, 5_000, true, None, 14_000, true);
        assert!((9_900..=10_100).contains(&time), "{transport}: {time} ms");
    }
}

/// All of an upload left long ago, and only a connection that nobody needs any more still opens. That is
/// no upload on its way: the cancelled download does not go on for longer.
#[test]
fn a_connection_still_opening_does_not_prolong_a_cancelled_download() {
    const LEAVES: u64 = 5_000;
    let extra = "%7B%22xmux%22:%7B%22hMaxRequestTimes%22:2%7D%7D";
    let mut layer = Alone::new(&format!("{}&extra={extra}", MODES[2]));
    let start = Instant::now();
    let status = Encoder::new().encode(&[(":status".to_owned(), "200".to_owned())]);
    let mut news = [BytesMut::new(), BytesMut::new()];
    let mut posts = [0, 0];
    for millis in (0..LEAVES + 10_000).step_by(20) {
        // The second one asks for another connection, and so does the fifth, for one that never opens.
        if millis <= 400 && millis % 100 == 0 {
            let entry = layer.streams.get_mut(layer.stream).unwrap();
            entry.pipes.up.push_slice(b"question");
        }
        if millis == LEAVES {
            let entry = layer.streams.get_mut(layer.stream).unwrap();
            entry.pipes.up.finish();
            entry.abandoned = true;
        }
        if millis >= LEAVES {
            for _ in 0..4 {
                frame(&mut news[0], 0, 0, 1, &[1; 16_384]);
            }
        }
        for (number, news) in news.iter_mut().enumerate() {
            if let Some(link) = layer.links.get_mut(LinkId(number as u64)) {
                if !matches!(link.state, LinkState::Open { .. }) {
                    link.state = LinkState::Open { alpn: None };
                    frame(news, 4, 0, 0, &[]);
                }
                link.pipes.down.push(news.split());
            }
        }
        let env = &mut Env {
            now: start + Duration::from_millis(millis),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        let before = TURNS.with(std::cell::Cell::get);
        layer
            .machine
            .advance(env, &mut layer.streams, &mut layer.links);
        // The download's connection has carried its share, so it is closed with its last request, and no
        // reset says that this one was given up.
        if layer.streams.get(layer.stream).is_none() {
            assert!(millis >= LEAVES, "gone after {millis} ms");
            let time = millis - LEAVES;
            assert!(time <= 200, "{time} ms");
            return;
        }
        if millis == LEAVES - 20 {
            assert_eq!(posts, [2, 3]);
            let last = layer.links.get_mut(LinkId(2)).unwrap();
            assert!(!matches!(last.state, LinkState::Open { .. }));
            // It still looks whether that one is open.
            assert!(TURNS.with(std::cell::Cell::get) > before);
        }
        for (number, news) in news.iter_mut().enumerate() {
            let Some(link) = layer.links.get_mut(LinkId(number as u64)) else {
                continue;
            };
            let mut sent = BytesMut::new();
            while let Some(part) = link.pipes.up.pop() {
                sent.extend_from_slice(&part);
            }
            let greeting = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            for (kind, flags, id, payload) in
                frames(sent.strip_prefix(&greeting[..]).unwrap_or(&sent))
            {
                match kind {
                    0 if flags & 1 != 0 => {
                        posts[number] += 1;
                        frame(news, 1, 5, id, &status);
                    }
                    1 if (number, id) == (0, 1) => frame(news, 1, 4, id, &status),
                    6 if flags == 0 => frame(news, 6, 1, 0, payload),
                    _ => {}
                }
            }
        }
    }
    panic!("never given up");
}

/// Then those go that have told their end, the first of them first, whenever they began.
#[test]
fn few_streams_stay_after_their_application() {
    let mut crowd = Crowd::new(300, 8);
    crowd.leave(100..300);
    crowd.turn(100);
    assert_eq!(crowd.left(), 300);
    crowd.leave(0..100);
    assert_eq!(crowd.turn(1_100).1, 44);
    assert_eq!(crowd.left(), 256);
    assert!((0..100).all(|number| crowd.stays(number)));
}

/// With `packet-up` the machine itself holds more than the pipe does.
#[test]
fn packets_without_an_application_hold_little_memory() {
    const SIZE: usize = 400_000;
    let mut crowd = Crowd::over(MODES[2], 1024, 60, SIZE);
    crowd.leave(0..60);
    assert_eq!(crowd.turn(100).0, 0);
    // Some of it has left, and of some there is a copy to send again.
    let left = crowd.left();
    assert!((8..=8 * 1024 * 1024 / SIZE + 5).contains(&left), "{left}");
    assert!(crowd.stays(59));
}

/// The server takes nothing, so every stream holds what its pipe does.
#[test]
fn streams_without_an_application_hold_little_memory() {
    const PIPE: usize = 64 * 1024;
    let mut crowd = Crowd::new(200, PIPE);
    crowd.leave(0..100);
    // As many as a page has.
    assert_eq!(crowd.turn(100), (0, 0));
    assert_eq!(crowd.left(), 200);
    crowd.leave(100..200);
    // Resets and not ends: the target must not take a part for the whole.
    let (ended, given_up) = crowd.turn(200);
    assert_eq!((ended, given_up), (0, 200 - crowd.left()));
    let held = crowd
        .ids
        .iter()
        .filter_map(|id| crowd.layer.streams.get(*id));
    let held: usize = held.map(|entry| entry.pipes.up.len()).sum();
    assert!(
        (7 * 1024 * 1024..=8 * 1024 * 1024).contains(&held),
        "{held}"
    );
    // The oldest are gone.
    assert!((100..200).all(|number| crowd.stays(number)));
}

fn ends_after_a_quiet_answer(transport: &str, word: &[u8]) {
    let mut layer = Alone::new(transport);
    let (mut app, mut wire) = (Duplex::default(), Duplex::default());
    let start = Instant::now();
    let mut ends = |millis, app: &mut Duplex, answer: &[u8]| {
        wire.down.push_slice(answer);
        let env = &mut Env {
            now: start + Duration::from_millis(millis),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        layer.advance(env, app, &mut wire).unwrap();
        let mut sent = BytesMut::new();
        while let Some(part) = wire.up.pop() {
            sent.extend_from_slice(&part);
        }
        let mut frames = sent
            .strip_prefix(&b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..])
            .unwrap_or(&sent);
        let mut is_ended = false;
        while let [_, high, low, kind, flags, _, _, _, _, rest @ ..] = frames {
            is_ended |= *kind == 0 && flags & 1 != 0;
            frames = &rest[usize::from(u16::from_be_bytes([*high, *low]))..];
        }
        (
            is_ended,
            layer
                .wake_at()
                .is_some_and(|at| at <= start + Duration::from_millis(millis + 2_000)),
        )
    };
    app.up.push_slice(b"question");
    app.up.finish();
    assert_eq!(ends(0, &mut app, b""), (false, true));
    let mut answer = BytesMut::new();
    let field = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    let head = Encoder::new().encode(&[field(":status", "200")]);
    frame(&mut answer, 4, 0, 0, &[]);
    frame(&mut answer, 1, 4, 1, &head);
    frame(&mut answer, 0, 0, 1, word);
    assert_eq!(ends(1_500, &mut app, &answer), (false, true));
    assert_eq!(app.down.pop().unwrap()[..], *b"word");
    // Taking it is a sign of life as well.
    assert_eq!(ends(1_600, &mut app, b""), (false, true));
    assert!(!ends(3_500, &mut app, b"").0);
    assert!(ends(3_600, &mut app, b"").0);
}

const STREAM_ONE: &str = MODES[0];
/// More than the window the server gives a connection. There and back is 60 ms below, so one
/// connection carries at most 1.09 MB/s.
const FILE: usize = 200_000;

fn uploads(world: &mut World<Phone>) -> u64 {
    world.run(Duration::from_secs(120));
    assert!(world.client.tasks.iter().all(|task| task.done.is_some()));
    world.usage().connections
}

fn near(rate: Option<u64>) -> Path {
    Path {
        delay: Duration::from_millis(30),
        rate,
        ..Path::default()
    }
}

/// The server's window is 1/16 of what Xray gives, and so are the lines: these are 30 and
/// 100 Mbit/s. There the line is the limit, and a second connection would only take from the first.
#[test]
fn a_second_connection_comes_only_where_the_window_is_the_limit() {
    for (rate, at, wanted) in [
        (Some(234_000), 61_000, 1),
        (Some(780_000), 61_000, 1),
        (None, 61_000, 2),
        // One more handshake would leave none for a network that falls silent.
        (None, 2_000, 1),
    ] {
        for second in [Second::Limited, Second::Crowded] {
            let mut tasks = vec![(0, 300)];
            tasks.extend([(at, FILE); 8]);
            let mut world = world(1, STREAM_ONE, near(rate), &tasks);
            world.client.machine = machine(STREAM_ONE, second);
            assert_eq!(uploads(&mut world), wanted, "{rate:?}, {at}, {second:?}");
        }
    }
}

/// Jitter and losses neither make a slow line look like a full window nor hide that the
/// connection is one. Lines of 5, 10 and 100 Mbit/s, scaled like the window; the same networks
/// without a second connection show which connections were opened for other reasons. Where jitter
/// makes the round trip so long that the window does hold the line back, one more is right.
#[test]
fn a_bad_network_does_not_bring_a_second_connection() {
    let mut wrong = Vec::new();
    for rate in [39_000, 78_000, 780_000] {
        for (jitter, loss) in [(30, 0), (100, 0), (0, 20), (0, 50), (30, 20), (100, 50)] {
            // Each way adds half the jitter on average.
            let on_the_way = rate * (60 + jitter) / 1000;
            let is_window_the_limit = on_the_way > 65_535;
            for seed in 0..10 {
                let path = Path {
                    jitter: Duration::from_millis(jitter),
                    loss,
                    ..near(Some(rate))
                };
                let connections = [Second::Never, Second::Limited].map(|second| {
                    let mut tasks = vec![(0, 300)];
                    tasks.extend([(61_000, FILE / 2); 8]);
                    let mut world = world(seed, STREAM_ONE, path.clone(), &tasks);
                    world.client.machine = machine(STREAM_ONE, second);
                    world.run(Duration::from_secs(400));
                    world.usage().connections
                });
                let more = connections[1].checked_sub(connections[0]);
                if more != Some(0) && !(is_window_the_limit && more == Some(1)) {
                    wrong.push((rate, jitter, loss, seed, connections));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} of 180: {wrong:?}", wrong.len());
}

/// Uploads needed the second connection, and it was closed as unused. An application that says that
/// it woke up has it back before the next uploads, instead of during them.
#[test]
fn waking_up_brings_the_second_connection_back() {
    // `paid`: connections that an opening pays for, as long as there is one.
    let run = |revives_at: Option<u64>, size: usize, paid: usize| {
        let mut tasks = vec![(0, 300)];
        tasks.extend([(61_000, size); 8]);
        tasks.extend([(151_000, size); 8]);
        let mut world = world(1, STREAM_ONE, near(None), &tasks);
        world.client.machine = machine(STREAM_ONE, Second::Limited);
        world.client.revives_at = revives_at.map_or(Duration::MAX, Duration::from_millis);
        world.client.allowed = paid;
        world.run(Duration::from_secs(200));
        let ends = world.client.tasks[9..]
            .iter()
            .map(|task| task.done.unwrap());
        let took = ends.max().unwrap() - Duration::from_secs(151);
        (took, world.usage().connections)
    };
    let (alone, connections) = run(None, FILE, 3);
    // It comes before anybody who could pay.
    let (ahead, more) = run(Some(150_500), FILE, 2);
    assert_eq!((connections, more), (3, 3));
    assert!(ahead * 4 < alone * 3, "{ahead:?} instead of {alone:?}");
    // While the second is still there, waking up opens none, neither then nor when it is closed.
    let (took, connections) = run(Some(70_000), FILE, 3);
    assert_eq!(connections, 3);
    assert!(took * 4 > alone * 3, "{took:?}: one opened for nobody");
    // Nothing was ever held back: waking up opens nothing.
    assert_eq!(run(Some(150_500), 300, 1).1, 1);
}

/// The same uploads that open a second connection otherwise.
#[test]
fn the_second_connection_can_be_turned_off() {
    let mut tasks = vec![(0, 300)];
    tasks.extend([(61_000, FILE); 8]);
    tasks.extend([(65_000, FILE); 8]);
    let mut world = world(1, STREAM_ONE, near(None), &tasks);
    world.client.machine = machine(STREAM_ONE, Second::Never);
    assert_eq!(uploads(&mut world), 1);
}

#[test]
fn a_crowd_at_the_start_opens_two_connections_and_few_requests_one() {
    let rate = Some(234_000);
    for (count, second, wanted) in [
        (8, Second::Crowded, 2),
        (12, Second::Crowded, 2),
        (4, Second::Crowded, 1),
        (8, Second::Limited, 1),
    ] {
        let mut world = world(1, STREAM_ONE, near(rate), &vec![(0, 300); count]);
        world.client.machine = machine(STREAM_ONE, second);
        assert_eq!(uploads(&mut world), wanted, "{count}, {second:?}");
    }
    // The link knows better.
    let transport = format!("{STREAM_ONE}&extra=%7B%22xmux%22:%7B%22maxConcurrency%22:20%7D%7D");
    let mut world = world(1, &transport, near(rate), &[(0, 300); 8]);
    assert_eq!(uploads(&mut world), 1);
}

/// The second connection is refused: everybody goes on over the first, and nobody tries again.
#[test]
fn a_refused_second_connection_is_no_loss() {
    let mut tasks = vec![(0, FILE); 8];
    tasks.extend([(5_000, FILE); 8]);
    let mut world = world(1, STREAM_ONE, near(None), &tasks);
    world.client.allowed = 1;
    assert_eq!(uploads(&mut world), 1);
}

/// It goes away when nobody needs it, and the first one stays.
#[test]
fn an_unused_second_connection_is_closed() {
    let mut world = world(1, STREAM_ONE, near(None), &[(0, 300); 8]);
    world.run(Duration::from_secs(50));
    assert_eq!(world.client.connections.len(), 2);
    world.run(Duration::from_secs(70));
    assert_eq!(world.client.connections.len(), 1);
}

/// All packets disappear for `pause` seconds while eight requests wait for a slow target and
/// more come every second. How many of the requests end without an answer, and how many
/// connections there were.
fn lost_in_a_pause(seed: u64, transport: &str, pause: u64) -> (usize, u64) {
    let mut tasks = vec![(0, 1_000)];
    tasks.extend((0..8).map(|number| (9_900 + number * 10, 40_000)));
    tasks.extend((0..pause.min(20)).map(|number| (10_500 + number * 1_000, 500)));
    let path = Path {
        rate: Some(400_000),
        ..Path::default()
    };
    let mut world = world(seed, transport, path, &tasks);
    world.client.machine = machine(transport, Second::Never);
    world.client.endures = true;
    world.run(Duration::from_secs(10));
    world.net().set_offline(true);
    world.run(Duration::from_secs(10 + pause));
    world.net().set_offline(false);
    world.run(Duration::from_secs(10 + pause * 3 + 60));
    let lost = world.client.tasks.iter().filter(|task| task.done.is_none());
    (lost.count(), world.usage().connections)
}

/// A lift or a tunnel: the network is gone and comes back with the same address.
#[test]
fn a_network_that_comes_back_brings_the_requests_back() {
    for transport in MODES {
        // After 20 s those who came first have failed: `a_long_time_away_takes_one_more_try`.
        for pause in [5, 10, 12, 15] {
            let (lost, connections): (Vec<usize>, Vec<u64>) = (0..5)
                .map(|seed| lost_in_a_pause(seed, transport, pause))
                .unzip();
            println!(
                "{transport}: pause {pause} s, lost of a run's requests: {lost:?}, \
                 connections: {connections:?}"
            );
            assert_eq!(lost.iter().sum::<usize>(), 0, "{transport}, {pause} s");
            // The one there was, a new try every eight seconds, and one more afterwards if more
            // requests wait than one connection takes.
            let most = 2 + pause.div_ceil(8);
            let is_modest = connections.iter().all(|count| *count <= most);
            assert!(is_modest, "{transport}, {pause} s: {connections:?}");
        }
    }
}

/// Clients that lost the network at one moment do not try again at one moment, and what each
/// of them does repeats from its seed.
#[test]
fn clients_do_not_come_back_all_at_once() {
    for transport in MODES {
        let second_try = |seed| {
            let tasks = [(0, 1_000), (6_000, 1_000)];
            let mut world = world(seed, transport, Path::default(), &tasks);
            world.client.machine = machine(transport, Second::Never);
            world.client.endures = true;
            world.run(Duration::from_secs(5));
            world.net().set_offline(true);
            world.run(Duration::from_secs(20));
            let start = world.client.start.unwrap();
            let mut dialed: Vec<_> = world.client.dialed.values().map(|at| *at - start).collect();
            dialed.sort_unstable();
            assert!(dialed.len() >= 3, "{transport}: {dialed:?}");
            dialed[2] - dialed[1]
        };
        let tries: Vec<_> = (0..8).map(second_try).collect();
        let different: std::collections::BTreeSet<_> = tries.iter().collect();
        assert!(different.len() >= 7, "{transport}: {tries:?}");
        for wait in &tries {
            let is_modest = (8_000..=9_000).contains(&wait.as_millis());
            assert!(is_modest, "{transport}: {tries:?}");
        }
        assert_eq!(second_try(3), tries[3], "{transport}");
    }
}

/// Who waits through a long time without a network does not keep dialing.
#[test]
fn a_long_time_away_takes_one_more_try() {
    for transport in MODES {
        let tasks = [(0, 1_000), (6_000, 1_000), (7_000, 1_000), (12_000, 1_000)];
        let mut world = world(1, transport, Path::default(), &tasks);
        world.client.machine = machine(transport, Second::Never);
        world.client.endures = true;
        world.run(Duration::from_secs(5));
        world.net().set_offline(true);
        world.run(Duration::from_secs(90));
        // The one there was, one for the first who came, and one more.
        assert_eq!(world.usage().connections, 3, "{transport}");
        assert_eq!(failed(&mut world), 3, "{transport}");
    }
}

/// Whatever is left alone would have done nothing: with a turn for every tunnel every time the same
/// packets go out at the same moments. Silent tunnels, uploads that wait for the server's window,
/// lost requests, a network that goes away and one that changes, and downloads that end while their
/// uploads still run.
#[test]
fn silent_tunnels_miss_nothing() {
    let bad = Path {
        loss: 30,
        loss_run: 300,
        jitter: Duration::from_millis(30),
        rate: Some(400_000),
        ..Path::default()
    };
    for transport in MODES {
        for seed in 0..18 {
            let run = |is_thorough| {
                let mut tasks: Vec<_> = (0..30).map(|number| (number * 40, 2_000)).collect();
                tasks.extend([(1_500, 200_000), (1_500, 90_000), (1_600, 1_000)]);
                tasks.extend([(1_990, 1_000), (2_400, 1_000), (30_000, 60_000)]);
                let path = if seed % 2 == 0 {
                    Path::default()
                } else {
                    bad.clone()
                };
                let mut world = World::new(seed, Phone::new(transport, &tasks));
                let server = world.add_server(path);
                world.listen(server, move || {
                    let mut echo = Echo::new();
                    if seed >= 12 {
                        echo.ends_after = 30_000;
                    }
                    Box::new(echo)
                });
                world.client.is_thorough = is_thorough;
                world.client.replays = seed % 3 > 0;
                world.client.endures = true;
                for (number, task) in world.client.tasks[..30].iter_mut().enumerate() {
                    if number % 5 > 0 {
                        task.pause_after = 1_000;
                    }
                }
                if seed % 4 > 1 {
                    world.client.silence_at = Duration::from_secs(2);
                    world.client.is_told = seed % 4 == 3;
                }
                world.run(Duration::from_secs(8));
                for task in &mut world.client.tasks[..10] {
                    task.pause_after = usize::MAX;
                }
                world.net().set_offline(seed % 5 == 4);
                world.run(Duration::from_secs(20));
                world.net().set_offline(false);
                world.run(Duration::from_secs(90));
                if seed == 12 {
                    // A good network: nobody is left with an upload that nobody takes.
                    let sent = world.client.tasks[30..].iter();
                    assert!(
                        sent.clone().all(|task| task.sent == task.size),
                        "{transport}"
                    );
                    let left = world.client.streams.iter_mut();
                    let left: usize = left.map(|(_, entry)| entry.pipes.up.len()).sum();
                    assert_eq!(left, 0, "{transport}");
                }
                let tasks = world.client.tasks.iter();
                let ends: Vec<_> = tasks.map(|task| (task.received, task.done)).collect();
                (world.net().trace().digest(), ends)
            };
            assert_eq!(run(false), run(true), "{transport}, seed {seed}");
        }
    }
}

/// How many turns tunnels get while one carries a megabyte beside `silent` others.
fn turns_beside(transport: &str, silent: usize) -> usize {
    let mut tasks = vec![(0, 2_000); silent];
    tasks.push((5_000, 1_000_000));
    let mut world = world(1, transport, Path::default(), &tasks);
    for task in &mut world.client.tasks[..silent] {
        task.pause_after = 1_000;
    }
    world.run(Duration::from_millis(4_900));
    let answered = world.client.tasks[..silent].iter();
    assert!(answered.clone().all(|task| task.received == 1_000));
    let before = TURNS.with(std::cell::Cell::get);
    world.run(Duration::from_secs(30));
    assert!(world.client.tasks[silent].done.is_some(), "{transport}");
    TURNS.with(std::cell::Cell::get) - before
}

/// What a frame costs does not grow with the number of tunnels that have nothing to do.
#[test]
fn silent_tunnels_cost_nothing() {
    for transport in MODES {
        let (few, many) = (turns_beside(transport, 10), turns_beside(transport, 1_000));
        // The dice fall in another way, but there are a hundred times as many tunnels.
        assert!(many < few * 3 / 2, "{transport}: {few}, then {many}");
    }
}

/// Uploads use the whole window of the connection up. Nothing but the window comes back to those who
/// wait for it, and that belongs to no tunnel.
#[test]
fn who_waits_for_the_window_is_not_forgotten() {
    for transport in MODES {
        let mut tasks = vec![(0, 300_000); 6];
        tasks.extend([(300, 1_000), (400, 20_000)]);
        let path = Path {
            rate: Some(400_000),
            ..Path::default()
        };
        let mut world = world(1, transport, path, &tasks);
        world.client.machine = machine(transport, Second::Never);
        world.run(Duration::from_secs(60));
        for (number, task) in world.client.tasks.iter().enumerate() {
            assert!(
                task.done.is_some(),
                "{transport}, task {number}: {}",
                task.received
            );
        }
    }
}

fn failed(world: &mut World<Phone>) -> usize {
    let streams = world.client.streams.iter_mut();
    let failed = streams.filter(|(_, entry)| matches!(entry.state, StreamState::Failed(_)));
    failed.count()
}

/// The application says how long requests wait on a connection that fell silent under them.
#[test]
fn a_silent_connection_is_given_up_when_the_application_says() {
    assert_eq!(Limits::default().silence, Duration::from_secs(30));
    for transport in MODES {
        for silence in [30, 60] {
            // A request after a pause shows first that the server begins its responses at once.
            let shown = if TRYING.contains(&transport) { 2 } else { 0 };
            let mut tasks = vec![(0, 1_000), (shown * 1_000 + 600, 1_000)];
            if shown > 0 {
                tasks.insert(1, (shown * 1_000, 1_000));
            }
            let mut world = world(1, transport, Path::default(), &tasks);
            let limits = Limits {
                second: Second::Never,
                silence: Duration::from_secs(silence),
                ..Limits::default()
            };
            world.client.machine = machine_with(transport, &limits);
            world.client.endures = true;
            world.run(Duration::from_millis(shown * 1_000 + 610));
            world.net().set_offline(true);
            world.run(Duration::from_secs(shown + silence - 1));
            assert_eq!(failed(&mut world), 0, "{transport}, {silence} s");
            world.run(Duration::from_secs(shown + silence + 2));
            assert_eq!(failed(&mut world), 1, "{transport}, {silence} s");
        }
    }
}

/// Nobody asks for anything else while a large upload, or a few bytes on a stream that is open already,
/// go nowhere.
#[test]
fn an_upload_learns_soon_that_its_connection_is_dead() {
    for transport in MODES {
        for (size, pause_after) in [(3_000_000, usize::MAX), (2_000, 1_000)] {
            let tasks = [(0, 1_000), (9_500, size)];
            let path = Path {
                rate: Some(400_000),
                ..Path::default()
            };
            let mut world = world(1, transport, path, &tasks);
            world.client.machine = machine(transport, Second::Never);
            world.client.endures = true;
            world.client.silence_at = Duration::from_secs(10);
            world.client.tasks[1].pause_after = pause_after;
            world.run(Duration::from_millis(9_990));
            world.client.tasks[1].pause_after = usize::MAX;
            world.run(Duration::from_secs(39));
            assert_eq!(failed(&mut world), 0, "{transport}, {size}");
            world.run(Duration::from_secs(46));
            assert_eq!(failed(&mut world), 1, "{transport}, {size}");
        }
    }
}

/// The server lives and begins no response before the target has said something, and the target is silent. The
/// second application writes, or is silent too.
#[test]
fn a_server_that_waits_for_its_target_keeps_the_connection() {
    for transport in TRYING {
        for writes in [true, false] {
            let mut world = World::new(1, Phone::new(transport, &[(0, 1_000), (600, 1_000)]));
            let id = world.add_server(Path::default());
            world.listen(id, || {
                let mut echo = Echo::new();
                (echo.answers_late, echo.is_quiet) = (true, true);
                Box::new(echo)
            });
            if !writes {
                world.client.tasks[1].pause_after = 0;
            }
            world.client.machine = machine(transport, Second::Never);
            world.client.endures = true;
            world.run(Duration::from_secs(300));
            assert_eq!(failed(&mut world), 0, "{transport}, writes: {writes}");
            let connections = world.usage().connections;
            assert_eq!(connections, 1, "{transport}, writes: {writes}");
        }
    }
}

/// The line dies right after an answer, under an application with one stream that writes 100 bytes every
/// `period` milliseconds or, without one, only waits. After how many seconds it gets its error, if within
/// an hour.
fn told_after(transport: &str, period: Option<u64>, limits: &Limits) -> Option<u64> {
    let mut world = world(1, transport, Path::default(), &[(0, 1_000_000)]);
    world.client.machine = machine_with(transport, limits);
    world.client.endures = true;
    world.client.tasks[0].pause_after = 100;
    let mut dies_at = 1_000;
    if let Some(period) = period {
        let speech = (1..=80).map(|number| (number * period, 100 * (number as usize + 1)));
        let speech = speech.map(|(at, size)| (Duration::from_millis(at), size));
        world.client.speech = speech.collect();
        dies_at += 2 * period;
    }
    world.run(Duration::from_millis(dies_at));
    let said = if period.is_some() { 300 } else { 100 };
    assert_eq!(world.client.tasks[0].received, said, "{transport}");
    world.net().set_offline(true);
    (1..=3_600).find(|second| {
        world.run(Duration::from_millis(dies_at + second * 1_000));
        failed(&mut world) > 0
    })
}

#[test]
fn an_application_that_writes_learns_that_the_line_is_dead() {
    let limits = Limits {
        second: Second::Never,
        ..Limits::default()
    };
    for transport in TRYING {
        for (period, most) in [(22_500, 60), (45_000, 90)] {
            let told = told_after(transport, Some(period), &limits);
            println!("{transport}, writes every {period} ms: told after {told:?} s");
            assert!(
                told.is_some_and(|told| told <= most),
                "{transport}, {period} ms: {told:?}"
            );
        }
    }
}

#[test]
fn an_application_that_only_waits_learns_it_if_it_asked_for_that() {
    for transport in TRYING {
        let mut limits = Limits {
            second: Second::Never,
            ..Limits::default()
        };
        assert_eq!(told_after(transport, None, &limits), None, "{transport}");
        limits.keep_alive = Some(Duration::from_secs(45));
        let told = told_after(transport, None, &limits);
        assert!(told.is_some_and(|told| told <= 90), "{transport}: {told:?}");
        limits.keep_alive = None;
        let by_link =
            format!("{transport}&extra=%7B%22xmux%22%3A%7B%22hKeepAlivePeriod%22%3A45%7D%7D");
        assert_eq!(told_after(&by_link, None, &limits), told, "{transport}");
    }
}

/// More wait than a connection takes: those left without a place do not begin their own tries.
/// There are as many as the application allows.
#[test]
fn a_crowd_shares_the_tries_as_well() {
    assert_eq!(Limits::default().tries, 1);
    for transport in MODES {
        for (seed, tries) in [(0, 0), (1, 1), (2, 1), (3, 1), (4, 2), (5, 2)] {
            let mut tasks = vec![(0, 1_000)];
            tasks.extend((0..200).map(|number| (6_000 + number * 5, 1_000)));
            let mut world = world(seed, transport, Path::default(), &tasks);
            let limits = Limits {
                second: Second::Never,
                tries,
                ..Limits::default()
            };
            world.client.machine = machine_with(transport, &limits);
            world.client.endures = true;
            world.run(Duration::from_secs(5));
            world.net().set_offline(true);
            // As many as the crowd needs; none of them has failed yet.
            world.run(Duration::from_secs(13));
            let before = world.usage().connections;
            world.run(Duration::from_secs(65));
            let after = world.usage().connections;
            assert_eq!(after - before, u64::from(tries), "{transport}, seed {seed}");
            assert_eq!(failed(&mut world), 200, "{transport}, seed {seed}");
        }
    }
}

/// The tries are over and nothing was heard, but the network is back: who comes now gets through.
#[test]
fn a_new_request_gets_through_when_the_tries_are_over() {
    for transport in MODES {
        let mut tasks = vec![(0, 1_000)];
        tasks.extend([(6_000, 1_000); 40]);
        tasks.push((100_000, 1_000));
        let mut world = world(1, transport, Path::default(), &tasks);
        world.client.machine = machine(transport, Second::Never);
        world.client.endures = true;
        world.run(Duration::from_secs(5));
        world.net().set_offline(true);
        world.run(Duration::from_secs(95));
        world.net().set_offline(false);
        world.run(Duration::from_secs(110));
        assert!(world.client.tasks[41].done.is_some(), "{transport}");
    }
}

/// Turns the network off for `away` again and again, with a request every three seconds. Says how
/// many connections every time took.
fn connections_of_pauses(seed: u64, transport: &str, away: u64, times: u64) -> Vec<u64> {
    const APART: u64 = 30_000;
    let tasks: Vec<_> = (0..times * APART / 3_000)
        .map(|number| (number * 3_000, 1_000))
        .collect();
    let mut world = world(seed, transport, Path::default(), &tasks);
    world.client.machine = machine(transport, Second::Never);
    world.client.endures = true;
    let mut counts = Vec::new();
    for time in 0..times {
        let before = world.usage().connections;
        world.run(Duration::from_millis(time * APART + 5_000));
        world.net().set_offline(true);
        world.run(Duration::from_millis(time * APART + 5_000 + away));
        world.net().set_offline(false);
        world.run(Duration::from_millis((time + 1) * APART));
        counts.push(world.usage().connections - before);
    }
    counts
}

#[test]
fn many_short_pauses_do_not_add_up() {
    for transport in MODES {
        for seed in 0..5 {
            let counts = connections_of_pauses(seed, transport, 8_500, 12);
            // The first time there is also the first connection of all.
            let most = counts[1..].iter().max().unwrap();
            assert!(*most <= 3, "{transport}, seed {seed}: {counts:?}");
            let half = |part: &[u64]| part.iter().sum::<u64>();
            let (early, late) = (half(&counts[..6]), half(&counts[6..]));
            // The pauses are rolled, so one half may take a little more than the other.
            assert!(late <= early + 3, "{transport}, seed {seed}: {counts:?}");
        }
    }
}

/// Once the server has answered, the next time without a network has its try again.
#[test]
fn an_answer_gives_the_try_back() {
    for transport in MODES {
        let tasks = [(0, 1_000), (6_000, 1_000), (40_000, 1_000), (46_000, 1_000)];
        let mut world = world(1, transport, Path::default(), &tasks);
        world.client.machine = machine(transport, Second::Never);
        for from in [5, 45] {
            world.run(Duration::from_secs(from));
            world.net().set_offline(true);
            world.run(Duration::from_secs(from + 14));
            world.net().set_offline(false);
            world.run(Duration::from_secs(from + 33));
        }
        // Without another try a request fails, and that is a panic.
        let done = world.client.tasks.iter().filter(|task| task.done.is_some());
        assert_eq!(done.count(), 4, "{transport}");
    }
}

/// What has gone out on a connection is not taken to the next one by a new try to connect: the
/// server may have it.
#[test]
fn a_new_try_takes_only_what_was_never_sent() {
    for transport in MODES {
        for seed in 0..5 {
            // Some are on their way when the network goes, the others come later.
            let mut tasks = vec![(0, 300)];
            tasks.extend((0..10).map(|number| (4_950 + number * 10, 300)));
            tasks.extend((0..10).map(|number| (6_000 + number * 900, 300)));
            let heard = Heard::default();
            let mut world = World::new(seed, Phone::new(transport, &tasks));
            world.client.machine = machine(transport, Second::Never);
            world.client.endures = true;
            let server = world.add_server(Path::default());
            let hears = heard.clone();
            world.listen(server, move || {
                let mut echo = Echo::new();
                echo.heard = hears.clone();
                Box::new(echo)
            });
            world.run(Duration::from_secs(5));
            world.net().set_offline(true);
            world.run(Duration::from_secs(25));
            world.net().set_offline(false);
            world.run(Duration::from_secs(60));
            assert!(world.usage().connections > 2, "{transport}");
            // The last byte of a request is its own.
            let heard = heard.borrow();
            for (number, task) in world.client.tasks.iter().enumerate() {
                let last = (299 * 7 + number) as u8;
                let times = heard.iter().filter(|byte| **byte == last).count();
                let is_done = task.done.is_some();
                assert!(
                    times <= 1,
                    "{transport}, seed {seed}: {number} came {times} times"
                );
                assert!(times == 1 || !is_done, "{transport}, seed {seed}: {number}");
            }
        }
    }
}

/// The network comes back with another address while a request waits for a connection that was
/// begun without a network. The request does not wait for that one to give up.
#[test]
fn a_change_of_network_frees_the_requests_that_wait_for_a_connection() {
    for transport in MODES {
        let mut world = world(1, transport, Path::default(), &[(0, 1_000), (6_000, 1_000)]);
        world.client.silence_at = Duration::from_millis(10_010);
        world.client.is_told = true;
        world.run(Duration::from_secs(5));
        world.net().set_offline(true);
        world.run(Duration::from_secs(10));
        assert_eq!(world.usage().connections, 2, "{transport}");
        world.net().set_offline(false);
        world.run(Duration::from_secs(20));
        let done = world.client.tasks[1].done.expect(transport);
        assert!(
            done < Duration::from_millis(10_500),
            "{transport}: {done:?}"
        );
        assert_eq!(world.usage().connections, 3, "{transport}");
    }
}

/// A server that never answered is not asked over and over.
#[test]
fn a_server_that_is_not_there_is_reported_after_one_try() {
    for transport in MODES {
        let mut world = world(1, transport, Path::default(), &[(0, 1_000), (5_000, 1_000)]);
        world.client.endures = true;
        world.net().set_offline(true);
        world.run(Duration::from_secs(9));
        assert_eq!(world.usage().connections, 1, "{transport}");
        for (_, entry) in world.client.streams.iter_mut() {
            assert!(matches!(entry.state, StreamState::Failed(_)), "{transport}");
        }
    }
}

/// With the usual settings a network that goes away costs few connections, however long it stays
/// away. The bounds hold for these requests: an application that keeps asking while there is no
/// network begins more.
#[test]
fn a_network_that_goes_away_costs_few_connections() {
    let good = Path {
        rate: Some(400_000),
        ..Path::default()
    };
    let bad = Path {
        loss: 30,
        loss_run: 300,
        reorder: 20,
        jitter: Duration::from_millis(30),
        ..good.clone()
    };
    let wave = |number: u64| (10_500 + number * 20, 500);
    let small = (0..8).map(wave).collect::<Vec<_>>();
    let large = (0..12).map(wave).collect();
    // Eight wait for an answer when the network goes, and one more comes every second.
    let mut stream: Vec<_> = (0..8).map(|n| (9_900 + n * 10, 40_000)).collect();
    stream.extend((0..20).map(|n| (10_500 + n * 1_000, 500)));
    // With the first one, which was there before.
    for (requests, most) in [(small, 3), (large, 3), (stream, 4)] {
        let mut tasks = vec![(0, 1_000)];
        tasks.extend(&requests);
        for path in [&good, &bad] {
            for pause in [0, 3, 5, 8, 10, 12, 15, 20, 25, 30, u64::MAX] {
                for transport in MODES {
                    for seed in 0..8 {
                        let mut world = world(seed, transport, path.clone(), &tasks);
                        world.client.machine = machine(transport, Second::Never);
                        world.client.endures = true;
                        world.run(Duration::from_secs(10));
                        world.net().set_offline(pause > 0);
                        if pause < u64::MAX {
                            world.run(Duration::from_secs(10 + pause));
                            world.net().set_offline(false);
                        }
                        world.run(Duration::from_secs(140));
                        let count = world.usage().connections;
                        assert!(
                            count <= most,
                            "{transport}, seed {seed}, {} requests, loss {}, {pause} s: {count}",
                            requests.len(),
                            path.loss
                        );
                    }
                }
            }
        }
    }
}

/// A server that is gone for good is knocked at while requests keep coming: by one connection at a
/// time for all of them, so their number does not follow that of the requests.
#[test]
fn knocking_at_a_server_that_is_gone_has_a_rate() {
    let knock = Limits {
        knock: true,
        ..Limits::default()
    };
    for each_second in [1, 4] {
        let mut tasks = vec![(0, 1_000)];
        tasks.extend((0..180 * each_second).map(|n| (10_500 + n * 1_000 / each_second, 500)));
        for transport in MODES {
            for seed in 0..4 {
                let mut world = world(seed, transport, Path::default(), &tasks);
                world.client.machine = machine_with(transport, &knock);
                world.client.endures = true;
                world.run(Duration::from_secs(10));
                world.net().set_offline(true);
                let mut before = world.usage().connections;
                for minute in 1..=3 {
                    world.run(Duration::from_secs(10 + 60 * minute));
                    let now = world.usage().connections;
                    assert!(
                        now - before <= 7,
                        "{transport}, seed {seed}, minute {minute}: {}",
                        now - before
                    );
                    before = now;
                }
            }
        }
    }
}
