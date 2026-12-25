//! What a messenger asks of a connection.
//!
//! The target speaks the simplest protocol that has sizes: a request is `[answer size][body
//! size][body]`, the answer `[size][body]`, sizes are 32-bit big-endian. The bodies are made
//! from their sizes, so both sides notice a wrong byte.

use std::fmt;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use zray_machine::{DialError, Duplex, Env, Layer, Pipe, Reason, Stage};

use crate::net::{ConnectionId, ServerId};
use crate::world::{Client, Host, Service};

/// One question to the target and its answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub name: &'static str,
    pub up: u32,
    pub down: u32,
}

impl Step {
    #[must_use]
    pub const fn new(name: &'static str, up: u32, down: u32) -> Self {
        Self { name, up, down }
    }
}

/// From a cold start to a photo in each direction.
pub const SESSION: [Step; 5] = [
    Step::new("start", 600, 1_000),
    Step::new("chats", 1_200, 60_000),
    Step::new("send", 400, 1_000),
    Step::new("photo", 200, 524_288),
    Step::new("upload", 524_288, 100),
];

fn body(size: usize) -> BytesMut {
    (0..size).map(|place| (place * 7 + size) as u8).collect()
}

/// A message of the target's protocol: how much of its body was read.
#[derive(Debug, Default)]
struct Reading {
    size: Option<usize>,
    done: usize,
}

impl Reading {
    /// Takes what is there; `true` when the body is complete.
    fn advance(&mut self, pipe: &mut Pipe, size: usize) -> Result<bool, DialError> {
        let size = *self.size.get_or_insert(size);
        while self.done < size {
            let Some(chunk) = pipe.pop_up_to(size - self.done) else {
                return Ok(false);
            };
            for byte in &chunk {
                if *byte != (self.done * 7 + size) as u8 {
                    let detail = format!("a wrong byte at {} of {size}", self.done);
                    return Err(DialError::new(Stage::Target, Reason::Protocol, detail));
                }
                self.done += 1;
            }
        }
        Ok(true)
    }
}

/// The target behind the proxy, or a server without one.
#[derive(Debug, Default)]
pub struct Target {
    /// The answer asked for, while its question is still coming.
    question: Option<(usize, Reading)>,
    answer: BytesMut,
}

impl Service for Target {
    fn advance(&mut self, _env: &mut Env<'_>, wire: &mut Duplex) -> Result<(), DialError> {
        loop {
            while !self.answer.is_empty() && wire.down.room() > 0 {
                let size = self.answer.len().min(wire.down.room());
                wire.down.push(self.answer.split_to(size));
            }
            if !self.answer.is_empty() {
                return Ok(());
            }
            if self.question.is_none() {
                let Some(head) = wire.up.take(8) else {
                    break;
                };
                let reading = Reading {
                    size: Some(number(&head[4..])),
                    done: 0,
                };
                self.question = Some((number(&head[..4]), reading));
            }
            if let Some((size, reading)) = &mut self.question {
                if !reading.advance(&mut wire.up, 0)? {
                    break;
                }
                self.answer.extend_from_slice(&(*size as u32).to_be_bytes());
                self.answer.extend_from_slice(&body(*size));
                self.question = None;
            }
        }
        if wire.up.is_finished() {
            wire.down.finish();
        }
        Ok(())
    }
}

fn number(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .fold(0, |sum, byte| sum << 8 | usize::from(*byte))
}

/// When a step was asked and what came of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    pub step: Step,
    pub asked: Duration,
    /// The first byte of the answer that led to the end.
    pub first_byte: Option<Duration>,
    pub done: Option<Duration>,
}

impl fmt::Display for Timing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let since = |at: Option<Duration>| {
            at.map_or_else(
                || "none".into(),
                |at| (at - self.asked).as_millis().to_string(),
            )
        };
        write!(
            formatter,
            "{}: first byte {}, done {}",
            self.step.name,
            since(self.first_byte),
            since(self.done)
        )
    }
}

struct Line {
    id: ConnectionId,
    layer: Box<dyn Layer>,
    app: Duplex,
    wire: Duplex,
    asked: bool,
    size: Option<usize>,
    reading: Reading,
}

/// A client with one connection and no wits: it asks the steps one after another and connects
/// anew, a second later, only when the connection says that it is broken. Silence it does not
/// notice. The measure everything cleverer is compared with.
pub struct Simple {
    server: ServerId,
    new_layer: Box<dyn FnMut() -> Box<dyn Layer>>,
    timings: Vec<Timing>,
    current: usize,
    line: Option<Line>,
    retry_at: Option<Instant>,
    /// Why connections broke.
    pub failures: Vec<DialError>,
}

impl Simple {
    #[must_use]
    pub fn new(
        server: ServerId,
        steps: &[Step],
        new_layer: impl FnMut() -> Box<dyn Layer> + 'static,
    ) -> Self {
        let timing = |step: &Step| Timing {
            step: *step,
            asked: Duration::ZERO,
            first_byte: None,
            done: None,
        };
        Self {
            server,
            new_layer: Box::new(new_layer),
            timings: steps.iter().map(timing).collect(),
            current: 0,
            line: None,
            retry_at: None,
            failures: Vec::new(),
        }
    }

    /// The steps asked so far; one without an end was not answered.
    #[must_use]
    pub fn timings(&self) -> &[Timing] {
        &self.timings[..self.timings.len().min(self.current + 1)]
    }

    #[must_use]
    pub const fn is_done(&self) -> bool {
        self.current == self.timings.len()
    }

    /// Asks more steps after the ones there are.
    pub fn ask(&mut self, now: Duration, steps: &[Step]) {
        self.timings.extend(steps.iter().map(|step| Timing {
            step: *step,
            asked: now,
            first_byte: None,
            done: None,
        }));
    }

    fn advance_line(&mut self, host: &mut Host<'_>) -> Result<(), DialError> {
        let Some(line) = &mut self.line else {
            return Ok(());
        };
        loop {
            let before = line.app.version() + line.wire.version();
            host.pump(line.id, &mut line.wire)?;
            line.layer
                .advance(&mut host.env(), &mut line.app, &mut line.wire)?;
            if let Some(timing) = self.timings.get_mut(self.current) {
                if !line.asked && line.app.up.room() > 0 {
                    line.asked = true;
                    let mut question = BytesMut::new();
                    question.extend_from_slice(&timing.step.down.to_be_bytes());
                    question.extend_from_slice(&timing.step.up.to_be_bytes());
                    question.extend_from_slice(&body(timing.step.up as usize));
                    line.app.up.push(question);
                }
                if line.size.is_none() {
                    line.size = line.app.down.take(4).map(|head| number(&head));
                    if line.size.is_some() {
                        timing.first_byte = Some(host.elapsed());
                    }
                }
                if let Some(size) = line.size
                    && line.reading.advance(&mut line.app.down, size)?
                {
                    let now = host.elapsed();
                    timing.done = Some(now);
                    host.note(format!("done {}", timing.step.name));
                    (line.asked, line.size, line.reading) = (false, None, Reading::default());
                    self.current += 1;
                    if let Some(next) = self.timings.get_mut(self.current) {
                        next.asked = now;
                    }
                    continue;
                }
            }
            if line.app.down.is_finished() {
                return Err(DialError::new(Stage::Target, Reason::Closed, "the end"));
            }
            if line.app.version() + line.wire.version() == before {
                return Ok(());
            }
        }
    }
}

impl Client for Simple {
    fn advance(&mut self, host: &mut Host<'_>) {
        if self.line.is_none() && !self.is_done() && self.retry_at.is_none_or(|at| at <= host.now())
        {
            self.retry_at = None;
            self.line = Some(Line {
                id: host.connect(self.server),
                layer: (self.new_layer)(),
                app: Duplex::default(),
                wire: Duplex::default(),
                asked: false,
                size: None,
                reading: Reading::default(),
            });
        }
        if let Err(error) = self.advance_line(host) {
            host.note(format!("failed {error}"));
            self.failures.push(error);
            self.retry_at = Some(host.now() + Duration::from_secs(1));
            if let Some(line) = self.line.take() {
                host.close(line.id);
            }
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        let line = self.line.as_ref();
        line.and_then(|line| line.layer.wake_at()).or(self.retry_at)
    }
}
