//! One connection to the server: frames, and at most one proxied connection at a time.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use zray_machine::{
    DialError, Duplex, Env, Pipe, Reason, Stage, StreamEntry, StreamId, StreamState, Upload,
};

use super::super::late_end::LateEnd;
use super::padding::Scheme;
use super::{HEADER, WASTE, put_header};

const SYN: u8 = 1;
const DATA: u8 = 2;
const FIN: u8 = 3;
const SETTINGS: u8 = 4;
const ALERT: u8 = 5;
const NEW_SCHEME: u8 = 6;
const SYN_ANSWER: u8 = 7;
const PING: u8 = 8;
const PONG: u8 = 9;
const SERVER_SETTINGS: u8 = 10;

/// A frame and its header fill one TLS record.
const MAX_DATA: usize = 16_384 - HEADER;

/// The largest frame that is neither data nor padding: a padding scheme.
const MAX_CONTROL: usize = 16 * 1024;

/// Servers and networks forget an unused connection sooner or later: we do it first.
const IDLE: Duration = Duration::from_secs(60);

/// Silence of a connection in use before we ask whether the server is there.
const SILENCE: Duration = Duration::from_secs(45);

/// The same until the server said whether it reached the target.
const FIRST_SILENCE: Duration = Duration::from_secs(10);

/// How long the answer may take: it waits behind everything sent before it.
pub const PATIENCE: Duration = Duration::from_secs(20);

/// The end of our side closes the stream for the server, the answer included. A target that has
/// not said a word is given this long to begin once the upload has gone out.
const THINKING: Duration = Duration::from_secs(30);

/// And this long a pause in its answer. The price: a target that ends its answer only after our
/// end hears of it that much later.
pub const PAUSE: Duration = Duration::from_secs(7);

/// The proxied connection a session carries.
#[derive(Debug)]
struct Tenant {
    id: StreamId,
    number: u32,
    /// The server knows of the stream.
    is_begun: bool,
    /// It has reached the target, or does not tell.
    is_accepted: bool,
    has_answer: bool,
    /// The application's end was seen, or, after it, some of its data still went out.
    ended_at: Option<Instant>,
    end: LateEnd,
    /// The end was sent; the stream is over with the server's answer to the question behind it, or, without
    /// one, when the end has gone out.
    is_told: bool,
    /// There is a question behind the end. Servers of the first version do not answer any.
    is_asked: bool,
}

/// The rest of a data or padding frame.
#[derive(Debug)]
struct Body {
    /// Whose data it is; nobody's when it is padding or its stream was over already.
    number: Option<u32>,
    left: usize,
}

/// What came of reading.
#[derive(Debug, Default)]
pub struct Received {
    pub scheme: Option<Scheme>,
    /// The tenant did not take everything: the rest waits.
    pub is_blocked: bool,
}

#[derive(Debug)]
pub struct Session {
    scheme: Arc<Scheme>,
    writes: u32,
    has_settings: bool,
    last_number: u32,
    tenant: Option<Tenant>,
    body: Option<Body>,
    /// Of the protocol; 1 until the server tells.
    version: u32,
    /// The server said something: it knows the password.
    pub is_heard: bool,
    heard_at: Instant,
    /// Asked and not answered yet, or the end was told without a question and has yet to go out.
    asked_at: Option<Instant>,
    /// Questions the server has not answered, also those that other bytes have made needless.
    /// Nothing in an answer surely says which question it is for, but they come in order.
    unanswered: u32,
    /// An answer came since the last end was told, but one to a question before it.
    is_answered: bool,
    /// Where in the upward pipe that end and its question stop.
    pub told_to: u64,
    /// Where in it the last data of a stream stops.
    data_to: u64,
    /// The upward pipe when it was last looked at: it moves while the network takes data.
    sent: u64,
    /// How much of the upward pipe the network had taken then.
    taken: u64,
    /// What is left of the last stream may still be on the way: the answer to our question comes
    /// after it.
    pub is_draining: bool,
    idle_since: Instant,
    /// Gets no new streams.
    is_retired: bool,
    is_questioned: bool,
    /// The server's question to answer.
    pong_due: Option<u32>,
}

fn broken(detail: &str) -> DialError {
    DialError::new(Stage::Proxy, Reason::Protocol, detail)
}

/// A server's words, fit for a log.
fn words(data: &[u8]) -> String {
    String::from_utf8_lossy(data)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect()
}

/// What had left counts as sent. If something had not, [`refuse`] finds it.
pub fn fail(entry: Option<&mut StreamEntry>, error: DialError) {
    if let Some(entry) = entry {
        entry.state = StreamState::Failed(error);
        entry.upload = Upload::Untold;
    }
}

impl Session {
    /// Greets the server on a new connection.
    pub fn new(env: &mut Env<'_>, token: &[u8; 32], scheme: Arc<Scheme>, wire: &mut Pipe) -> Self {
        let padding = scheme.first(env);
        let mut hello = BytesMut::with_capacity(34 + usize::from(padding));
        hello.put_slice(token);
        hello.put_u16(padding);
        hello.put_bytes(0, padding.into());
        wire.push(hello);
        Self {
            scheme,
            writes: 1,
            has_settings: false,
            last_number: 0,
            tenant: None,
            body: None,
            version: 1,
            is_heard: false,
            heard_at: env.now,
            asked_at: None,
            unanswered: 0,
            is_answered: false,
            told_to: 0,
            data_to: 0,
            sent: wire.version(),
            taken: wire.removed(),
            is_draining: false,
            idle_since: env.now,
            is_retired: false,
            is_questioned: false,
            pong_due: None,
        }
    }

    pub fn tenant(&self) -> Option<StreamId> {
        self.tenant.as_ref().map(|tenant| tenant.id)
    }

    /// Can take a stream.
    pub const fn is_free(&self) -> bool {
        self.tenant.is_none() && !self.is_draining && !self.is_retired
    }

    pub fn take(&mut self, now: Instant, id: StreamId) {
        self.last_number += 1;
        self.heard_at = now;
        self.asked_at = None;
        self.tenant = Some(Tenant {
            id,
            number: self.last_number,
            is_begun: false,
            is_accepted: false,
            has_answer: false,
            ended_at: None,
            end: LateEnd::after(PAUSE),
            is_told: false,
            is_asked: false,
        });
    }

    /// The connection may be dead without anybody saying so: no new streams, and a question for
    /// the present one.
    pub const fn doubt(&mut self) {
        self.is_retired = true;
        self.is_questioned = true;
    }

    /// Nobody needs the connection any more, or it does not answer. `taken`: how much of the upward pipe
    /// the driver has. Servers of the first version do not confirm an end, and it may still wait there
    /// behind the last of an upload whose application has gone. The driver and TLS may hold two more records,
    /// up to 32 KiB: with such a server a change of network can still lose those and the end.
    pub fn is_over(&self, now: Instant, taken: u64) -> bool {
        if self.tenant.is_none() && !self.is_draining {
            let is_out = taken >= self.told_to;
            return self.is_retired && is_out || now >= self.idle_since + IDLE;
        }
        self.asked_at.is_some_and(|at| now >= at + PATIENCE)
    }

    pub fn wake_at(&self) -> Option<Instant> {
        let Some(tenant) = &self.tenant else {
            return if self.is_draining {
                self.asked_at.map(|at| at + PATIENCE)
            } else {
                Some(self.idle_since + IDLE)
            };
        };
        let silence = match self.asked_at {
            Some(at) => Some(at + PATIENCE),
            None => (self.version >= 2 && tenant.is_begun)
                .then(|| self.heard_at + Self::silence(tenant)),
        };
        let end = tenant.ended_at.filter(|_| !tenant.is_told).map(|at| {
            let quiet = tenant.end.wake_at().unwrap_or(at + PAUSE);
            if tenant.has_answer {
                quiet
            } else {
                quiet.max(at + THINKING)
            }
        });
        silence.into_iter().chain(end).min()
    }

    const fn silence(tenant: &Tenant) -> Duration {
        if tenant.is_accepted {
            SILENCE
        } else {
            FIRST_SILENCE
        }
    }

    /// Returns where in the pipe it stops.
    fn write(&mut self, env: &mut Env<'_>, data: BytesMut, wire: &mut Pipe) -> u64 {
        let end = self.scheme.send(env, self.writes, data, wire);
        self.writes = self.writes.saturating_add(1);
        end
    }

    /// Reads everything that came, as far as the tenant takes it.
    pub fn receive(
        &mut self,
        env: &mut Env<'_>,
        wire: &mut Duplex,
        mut entry: Option<&mut StreamEntry>,
    ) -> Result<Received, DialError> {
        let mut received = Received::default();
        let before = wire.down.version();
        let was_answered = self.is_answered;
        let mut is_progress = false;
        loop {
            if let Some(body) = &mut self.body {
                // The stream may have left in the middle of the frame: the rest is not the next one's.
                let is_ours = self
                    .tenant
                    .as_ref()
                    .is_some_and(|tenant| body.number == Some(tenant.number));
                while body.left > 0 {
                    let to = entry.as_mut().filter(|_| is_ours);
                    if to.as_ref().is_some_and(|to| to.pipes.down.room() == 0) {
                        received.is_blocked = true;
                        break;
                    }
                    let Some(data) = wire.down.pop_up_to(body.left) else {
                        break;
                    };
                    body.left -= data.len();
                    if let Some(to) = to {
                        to.pipes.down.push(data);
                        is_progress = true;
                    }
                }
                if body.left > 0 {
                    break;
                }
                self.body = None;
            }
            let Some(&[command, n1, n2, n3, n4, high, low]) = wire.down.peek(HEADER) else {
                break;
            };
            let number = u32::from_be_bytes([n1, n2, n3, n4]);
            let length = usize::from(u16::from_be_bytes([high, low]));
            let is_ours = self.tenant.as_ref().is_some_and(|t| t.number == number);
            if !(WASTE..=SERVER_SETTINGS).contains(&command) {
                return Err(broken(
                    "the answer is not AnyTLS's: a wrong password may show a web site",
                ));
            }
            self.is_heard = true;
            if matches!(command, DATA | WASTE) {
                wire.down.skip(HEADER);
                let is_ours = is_ours && command == DATA;
                if let Some(tenant) = self.tenant.as_mut().filter(|_| is_ours) {
                    tenant.has_answer = true;
                    tenant.is_accepted = true;
                }
                self.body = Some(Body {
                    number: is_ours.then_some(number),
                    left: length,
                });
                continue;
            }
            if length > MAX_CONTROL {
                return Err(broken("a control frame above the limit"));
            }
            let Some(frame) = wire.down.take(HEADER + length) else {
                break;
            };
            let data = &frame[HEADER..];
            match command {
                FIN if is_ours => self.release(env.now, entry.take(), wire.up.removed()),
                SYN_ANSWER if is_ours && data.is_empty() => {
                    if let Some(tenant) = &mut self.tenant {
                        tenant.is_accepted = true;
                    }
                }
                SYN_ANSWER if is_ours => {
                    let error = DialError::new(Stage::Target, Reason::Refused, words(data));
                    fail(entry.take(), error);
                    self.leave(env, &mut wire.up);
                }
                ALERT => {
                    let detail = format!("the server says: {}", words(data));
                    return Err(DialError::new(Stage::Proxy, Reason::Refused, detail));
                }
                // A scheme we cannot read: the present one still works.
                NEW_SCHEME => received.scheme = Scheme::parse(data).or(received.scheme),
                // Several questions need one answer.
                PING => self.pong_due = Some(number),
                PONG => {
                    self.unanswered = self.unanswered.saturating_sub(1);
                    let is_last = self.unanswered == 0;
                    if is_last && self.is_draining {
                        self.is_draining = false;
                        self.idle_since = env.now;
                    }
                    self.is_answered = true;
                    if self.tenant.as_ref().is_some_and(|tenant| tenant.is_told) {
                        is_progress = true;
                        if is_last {
                            self.release(env.now, entry.take(), wire.up.removed());
                        }
                    }
                }
                SERVER_SETTINGS => {
                    let version = std::str::from_utf8(data)
                        .ok()
                        .and_then(|text| text.lines().find_map(|line| line.strip_prefix("v=")))
                        .and_then(|version| version.trim().parse().ok());
                    self.version = version.unwrap_or(1);
                }
                _ => {}
            }
        }
        // After an answer only what we sent up to the end counts, not our answers to the server.
        let is_told = self.is_draining || self.tenant.as_ref().is_some_and(|one| one.is_told);
        let was_sent = is_told && self.is_answered && self.taken >= self.told_to;
        let is_moving = self.sent != wire.up.version() && !was_sent;
        if wire.down.version() != before || received.is_blocked {
            self.heard_at = env.now;
            if is_told && !self.is_draining {
                // Late data is not the answer to our end, only a sign that the answer is coming. After
                // an answer there may be no other, and the server's own questions are no sign of one.
                if is_progress || received.is_blocked || !was_answered {
                    self.asked_at = self.asked_at.map(|_| env.now);
                }
            } else if !self.is_draining {
                self.asked_at = None;
            }
        }
        if is_moving && let Some(at) = &mut self.asked_at {
            *at = env.now;
        }
        if !received.is_blocked
            && let Some(tenant) = self.tenant.as_ref().filter(|one| one.is_told)
        {
            let taken = wire.up.removed();
            let is_late = self.asked_at.is_some_and(|at| env.now >= at + PATIENCE);
            if !tenant.is_asked && taken >= self.told_to {
                self.release(env.now, entry.take(), taken);
            } else if is_late && (self.is_answered || !tenant.is_asked) {
                // A server may answer several questions at once, then no other answer comes. If one comes
                // after all, it must not end another stream. And a queue that stands still is for nobody.
                self.is_retired = true;
                self.release(env.now, entry.take(), taken);
            }
        }
        Ok(received)
    }

    /// The stream is over on both sides. `taken`: how much of the upward pipe the network has. Data behind
    /// that is lost. How much of the other data the target read, nobody tells.
    fn release(&mut self, now: Instant, entry: Option<&mut StreamEntry>, taken: u64) {
        let is_silent = |tenant: &Tenant| tenant.is_told && !tenant.has_answer;
        if self.tenant.as_ref().is_some_and(is_silent) {
            let detail = "the server went silent after our end";
            fail(entry, DialError::new(Stage::Proxy, Reason::Timeout, detail));
        } else if let Some(entry) = entry {
            entry.pipes.down.finish();
            entry.upload = if self.data_to > taken {
                Upload::Cut
            } else {
                Upload::Taken
            };
            refuse(entry);
        }
        self.tenant = None;
        self.idle_since = now;
    }

    /// The application does not need the stream any more.
    pub fn leave(&mut self, env: &mut Env<'_>, wire: &mut Pipe) {
        let Some(tenant) = self.tenant.take() else {
            return;
        };
        self.idle_since = env.now;
        if tenant.is_begun {
            if tenant.is_told {
                self.is_draining = tenant.is_asked && self.asked_at.is_some();
            } else {
                self.tell_end(env, tenant.number, wire);
                self.is_draining = self.version >= 2;
            }
        }
    }

    /// Closes the stream, and asks: what the server sends afterwards belongs to the next one.
    fn tell_end(&mut self, env: &mut Env<'_>, number: u32, wire: &mut Pipe) {
        let mut out = BytesMut::with_capacity(2 * HEADER);
        put_header(&mut out, FIN, number, 0);
        if self.version >= 2 {
            put_header(&mut out, PING, 0, 0);
            self.unanswered += 1;
        }
        self.asked_at = Some(env.now);
        self.write(env, out, wire);
        self.is_answered = false;
        self.told_to = wire.added();
    }

    /// Sends what the tenant has, its end, our questions and answers.
    pub fn send(&mut self, env: &mut Env<'_>, wire: &mut Pipe, entry: Option<&mut StreamEntry>) {
        if wire.room() > 0
            && let Some(number) = self.pong_due.take()
        {
            let mut answer = BytesMut::with_capacity(HEADER);
            put_header(&mut answer, PONG, number, 0);
            self.write(env, answer, wire);
        }
        if let Some(entry) = entry
            && self.tenant.is_some()
        {
            // Whatever went out was in front of the tenant's last byte.
            let has_moved = entry.is_sending && wire.removed() > self.taken;
            if has_moved {
                entry.moves += 1;
                if let Some(tenant) = &mut self.tenant {
                    tenant.ended_at = tenant.ended_at.map(|_| env.now);
                }
            }
            self.send_data(env, wire, &mut entry.pipes.up);
            if !entry.abandoned {
                self.send_end(env, wire, entry, has_moved);
            } else if entry.pipes.up.is_finished() {
                // Nobody waits for the answer.
                self.leave(env, wire);
            }
            if let Some(tenant) = self.tenant.as_ref().filter(|one| one.is_begun) {
                let to = if tenant.is_told {
                    self.told_to
                } else {
                    self.data_to
                };
                let was_sending = std::mem::replace(&mut entry.is_sending, wire.removed() < to);
                // Our end follows long after the data: whoever counts from there has to look again.
                entry.moves += u64::from(entry.is_sending && !was_sending);
            }
        }
        if self.version >= 2
            && self.asked_at.is_none()
            && let Some(tenant) = self.tenant.as_ref().filter(|tenant| tenant.is_begun)
            && (self.is_questioned || env.now >= self.heard_at + Self::silence(tenant))
        {
            let mut question = BytesMut::with_capacity(HEADER);
            put_header(&mut question, PING, 0, 0);
            self.write(env, question, wire);
            self.asked_at = Some(env.now);
            self.unanswered += 1;
        }
        self.is_questioned = false;
        self.sent = wire.version();
        self.taken = wire.removed();
    }

    fn send_data(&mut self, env: &mut Env<'_>, wire: &mut Pipe, from: &mut Pipe) {
        while wire.room() > 0
            && let Some(tenant) = &mut self.tenant
            && let Some(first) = from.pop_up_to(MAX_DATA)
        {
            let mut out = BytesMut::with_capacity(HEADER + MAX_DATA);
            if !self.has_settings {
                self.has_settings = true;
                let settings = format!(
                    "v=2\nclient=zray/{}\npadding-md5={}",
                    env!("CARGO_PKG_VERSION"),
                    self.scheme.md5
                );
                put_header(&mut out, SETTINGS, 0, settings.len());
                out.put_slice(settings.as_bytes());
            }
            if !tenant.is_begun {
                tenant.is_begun = true;
                put_header(&mut out, SYN, tenant.number, 0);
            }
            // The scheme counts the application's writes; after it only full records matter.
            let more = if self.scheme.is_over(self.writes) {
                from.len().min(MAX_DATA - first.len())
            } else {
                0
            };
            put_header(&mut out, DATA, tenant.number, first.len() + more);
            out.put_slice(&first);
            let end = out.len() + more;
            while out.len() < end
                && let Some(next) = from.pop_up_to(end - out.len())
            {
                out.put_slice(&next);
            }
            self.data_to = self.write(env, out, wire);
        }
    }

    /// `has_moved`: some of the upload has just gone out. The server hears our end right behind the last of
    /// it, so the target's time to answer begins there.
    fn send_end(
        &mut self,
        env: &mut Env<'_>,
        wire: &mut Pipe,
        entry: &mut StreamEntry,
        has_moved: bool,
    ) {
        let down = &entry.pipes.down;
        let Some(tenant) = &mut self.tenant else {
            return;
        };
        if !entry.pipes.up.is_finished() || tenant.is_told {
            return;
        }
        let ended_at = *tenant.ended_at.get_or_insert(env.now);
        let is_quiet = tenant
            .end
            .is_quiet(env.now, down.version(), !down.is_empty() || has_moved);
        if !is_quiet || (!tenant.has_answer && env.now < ended_at + THINKING) {
            return;
        }
        tenant.is_told = true;
        // Its settings may come only afterwards.
        tenant.is_asked = self.version >= 2;
        if tenant.is_begun {
            let number = tenant.number;
            self.tell_end(env, number, wire);
        } else {
            self.release(env.now, Some(entry), wire.removed());
        }
    }
}

/// The stream is over, but its answer may still be read: what the application sends now is lost.
pub fn refuse(entry: &mut StreamEntry) {
    entry.is_sending = false;
    if entry.pipes.up.skip(usize::MAX) > 0 {
        entry.upload = Upload::Cut;
    }
}
