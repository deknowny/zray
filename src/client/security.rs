//! Secured connections to the server: TCP, then nothing, browser TLS or REALITY.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, SemaphorePermit, oneshot};
use zray_browser_tls::{ClientConfig, Profile, TlsStream};
use zray_opener::{AttemptId, Grant, Hello, Lesson, Link, LinkNotes, NetworkNotes, Output, Policy};
use zray_outbound::{
    BoxFuture, DialError, Dialer, Opening, Progress, Reason, Stage, Target, connect_tcp,
};

use super::settings::{Fragment, Security};
use super::socket::{Socket, Watch};
use super::{Platform, pins};
use crate::reality::{self, BrowserChoice};

/// When XHTTP has two connections instead of one, unless the link has `xmux`. The server's window
/// is for a whole connection, so two carry twice as much; never more than two. Every step includes
/// the ones before it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Second {
    /// Only in place of a silent or worn out one.
    Never,
    /// When the server's window holds uploads back, also in advance where it did before on this
    /// network, and only a minute after the last handshake: some networks may punish the third
    /// one within a minute, and one may be needed when both connections fall silent.
    #[default]
    Limited,
    /// Also when many requests wait for the first one to open. The first burst of uploads on a
    /// fast line gets faster, but for the first minute no handshake is left in reserve.
    Crowded,
}

/// Deadlines of one connection attempt, and how freely connections are opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Name resolution and TCP connect.
    pub connect: Duration,
    /// TLS or REALITY.
    pub handshake: Duration,
    /// The transport's own setup (WebSocket upgrade, HTTP/2 settings, response headers).
    pub transport: Duration,
    /// Whether XHTTP uploads get a second connection.
    pub second: Second,
    /// Whether a TLS `ClientHello` that stays without an answer, or a first write the application
    /// allowed, is sent again over another connection. On networks that lose packets this opens
    /// more connections, so it is off by default.
    pub resend: bool,
    /// How many more times in a row HTTP/2 and gRPC try to connect for the requests that wait,
    /// after a server that has answered before does not even answer to TCP. With one a request
    /// lives through about 12 s without a network, with two about 20 s, and with none through less
    /// than eight. All who wait share a try, and an answer of the server gives them back. Over
    /// HTTP/3 it is QUIC that gets no answer, and one attempt takes 5 s, not 8.
    pub tries: u32,
    /// Whether a TCP connection without an answer within `connect` is followed by a new one, until
    /// the opening's time is over. A phone without a network for 15 s gets its connection soon
    /// after the network is back: the first packet of an old connection is repeated less and less
    /// often. Costs a silent server one packet more every few seconds, and no handshake. Without it
    /// a dead server is reported after `connect`, which is what a choice between servers wants.
    /// With it `tries` has no say: who shares a connection knocks together, and each until its own
    /// time is over.
    pub knock: bool,
    /// How long an HTTP/2 or gRPC connection may be silent while requests wait on it and nothing
    /// says that the network works. Then it is closed, and they fail. Longer than the default,
    /// they live through longer pauses of the network, but on a connection that is dead for good
    /// they learn it that much later. An upload adds the time that what is on its way needs, 45 s
    /// at most. Where the line was measured as slow within the last minute, that may be more, up to
    /// 90 s of silence in all. Once another connection hears the server it is 15 s after a question,
    /// plus the same time for an upload if the line was measured, and longer if the others heard
    /// nothing for long either. Once the application says that the network changed it is 15 s after a
    /// question, and never less than that. More than a day counts as a day. Over HTTP/3 it is always
    /// 30 s, after which QUIC itself ends a connection.
    pub silence: Duration,
    /// Silence before a `PING` while an application waits on XHTTP `packet-up` or `stream-up` over HTTP/2, a
    /// second at least. Without it, as by default, an application that only waits and sends nothing may never
    /// learn that the line is dead: see "Silent connections" in `docs/transports.md`. `hKeepAlivePeriod` of a
    /// link goes before it.
    pub keep_alive: Option<Duration>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(8),
            handshake: Duration::from_secs(8),
            transport: Duration::from_secs(8),
            second: Second::default(),
            resend: false,
            tries: 1,
            knock: false,
            silence: Duration::from_secs(30),
            keep_alive: None,
        }
    }
}

/// The alert `no_application_protocol` (RFC 7301).
const NO_ALPN: u8 = 120;

/// Which ALPN a transport needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alpn {
    /// The link's, else the browser's own (`h2`, `http/1.1`).
    Default,
    /// The same; and none at all if the server refuses the browser's.
    DefaultOrNone,
    /// Exactly these, whatever the link says (WebSocket cannot run over `h2`).
    Only(&'static [&'static str]),
}

/// Why a transport that needs `needed` cannot use a connection, if the server chose another protocol.
/// Without any choice it may try.
pub(super) fn wrong_protocol(chosen: Option<&str>, needed: &str) -> Option<DialError> {
    let other = chosen.filter(|chosen| *chosen != needed)?;
    Some(DialError::new(
        Stage::Transport,
        Reason::Unsupported,
        format!("the server chose {other}, the transport needs {needed}"),
    ))
}

/// The byte stream above the security layer.
#[derive(Debug)]
pub enum SecureStream {
    Plain(Socket),
    Tls(Box<TlsStream<Socket>>),
}

impl SecureStream {
    /// Whether there is a TLS 1.3 layer to step below (what Vision needs).
    #[must_use]
    pub const fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    /// Reads continue below TLS (see [`TlsStream::read_raw`]).
    pub fn read_raw(&mut self) {
        if let Self::Tls(stream) = self {
            stream.read_raw();
        }
    }

    /// Gives back empty read buffers (see [`TlsStream::release`]).
    pub fn release(&mut self) {
        if let Self::Tls(stream) = self {
            stream.release();
        }
    }

    /// Writes continue below TLS (see [`TlsStream::write_raw`]).
    pub fn write_raw(&mut self) {
        if let Self::Tls(stream) = self {
            stream.write_raw();
        }
    }
}

impl AsyncRead for SecureStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SecureStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, data),
            Self::Tls(stream) => Pin::new(stream).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// A secured connection and what TLS agreed on.
#[derive(Debug)]
pub struct Connection {
    pub stream: SecureStream,
    pub alpn: Option<String>,
}

/// Makes secured connections to one server.
#[derive(Debug)]
pub struct Connector {
    server: Target,
    dialer: Arc<dyn Dialer>,
    limits: Limits,
    layer: Layer,
    fragments: Vec<Fragment>,
    watch: Option<Watch>,
    /// What may be sent to the server, the link's own first; none without TLS.
    hellos: Vec<Hello>,
    /// What the connections of this server learnt about hellos, and those of all servers.
    link_notes: Mutex<LinkNotes>,
    network_notes: Arc<Mutex<NetworkNotes>>,
    probing: Probing,
    /// The server refused the browser's own ALPN, and a handshake without any succeeded.
    without_alpn: AtomicBool,
}

/// One connection at a time finds out whether another hello helps where the first is silent.
///
/// The network may lose that hello, or be tired of handshakes with this server: then every
/// further one, from each connection that waits, keeps the ban alive.
#[derive(Debug)]
struct Probing {
    turn: Semaphore,
    /// How the last one ended, and when.
    outcome: Mutex<Option<(Instant, Probe)>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Probe {
    /// The server answers the other hello: everybody may send it.
    Answered,
    /// Silence again: nobody else needs to try.
    Silent,
}

impl Probing {
    fn end(&self, probe: Probe) {
        *locked(&self.outcome) = Some((Instant::now(), probe));
    }

    /// What was found out since `start`.
    fn since(&self, start: Instant) -> Option<Probe> {
        locked(&self.outcome)
            .filter(|(at, _)| *at >= start)
            .map(|(_, probe)| probe)
    }
}

enum Step<'a> {
    /// It may probe.
    Turn(Option<SemaphorePermit<'a>>),
    Connected(TcpStream),
    Secured(Connection),
}

struct Attempt<'a> {
    id: AttemptId,
    hello: usize,
    connected: bool,
    /// Held while this one probes for the others.
    probe: Option<SemaphorePermit<'a>>,
    /// Tells when a hello that goes in pieces is out.
    sent: Option<oneshot::Receiver<()>>,
    step: BoxFuture<'a, Result<Step<'a>, DialError>>,
}

/// The first attempt whose step ends, and how; `None`: the last piece of its hello is out. Waits
/// for ever without attempts.
async fn first_done<'a>(
    attempts: &mut [Attempt<'a>],
) -> (usize, Option<Result<Step<'a>, DialError>>) {
    std::future::poll_fn(|cx| {
        for (index, attempt) in attempts.iter_mut().enumerate() {
            if let Some(sent) = &mut attempt.sent
                && let Poll::Ready(result) = Pin::new(sent).poll(cx)
            {
                attempt.sent = None;
                if result.is_ok() {
                    return Poll::Ready((index, None));
                }
            }
            if let Poll::Ready(result) = attempt.step.as_mut().poll(cx) {
                return Poll::Ready((index, Some(result)));
            }
        }
        Poll::Pending
    })
    .await
}

/// Notes stay usable after a panic elsewhere.
fn locked<T>(notes: &Mutex<T>) -> MutexGuard<'_, T> {
    notes.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs().try_into().unwrap_or(i64::MAX))
}

/// The browser's own hello, then the short one without X25519MLKEM768. No current browser
/// sends the short one, so it comes only after the other did not get through.
fn hellos(profile: Profile, post_quantum: bool) -> Vec<Hello> {
    let name = format!("{profile:?}").to_lowercase();
    let short = Hello {
        name: format!("{name}-short"),
        big: false,
    };
    if post_quantum && profile.has_post_quantum() {
        vec![Hello { name, big: true }, short]
    } else {
        vec![short]
    }
}

#[derive(Debug)]
enum Layer {
    None,
    Tls {
        server_name: String,
        config: ClientConfig,
    },
    Reality(reality::Client),
}

impl Connector {
    pub fn new(
        server: Target,
        security: &Security,
        platform: &Platform,
    ) -> Result<Self, DialError> {
        let (layer, hellos) = match security {
            Security::None => (Layer::None, Vec::new()),
            Security::Tls(settings) => {
                let mut config = ClientConfig::new(
                    tls_profile(&settings.fingerprint)?,
                    pins::verifier(settings, platform.certificates.clone()),
                );
                if !settings.alpn.is_empty() {
                    config.alpn = Some(settings.alpn.clone());
                }
                let hellos = hellos(config.profile, settings.post_quantum);
                let layer = Layer::Tls {
                    server_name: settings.server_name.clone(),
                    config,
                };
                (layer, hellos)
            }
            Security::Reality(settings) => {
                let browser = BrowserChoice::from_setting("fp", Some(&settings.fingerprint))
                    .map_err(|_| unknown_fingerprint(&settings.fingerprint))?;
                if browser.stand_in {
                    tracing::warn!(
                        asked = browser.name,
                        sent = ?browser.profile,
                        "no hello of this browser, the usual one is sent instead"
                    );
                }
                let client = reality::Client::new(
                    settings.server_name.clone(),
                    settings.public_key,
                    settings.short_id.clone(),
                    browser.profile,
                    settings.mldsa65_verify.clone(),
                );
                let hellos = hellos(browser.profile, settings.post_quantum);
                (Layer::Reality(client), hellos)
            }
        };
        Ok(Self {
            server,
            dialer: platform.dialer.clone(),
            limits: platform.limits,
            layer,
            fragments: Vec::new(),
            watch: None,
            hellos,
            link_notes: Mutex::default(),
            without_alpn: AtomicBool::new(false),
            network_notes: platform.network.clone(),
            probing: Probing {
                turn: Semaphore::new(1),
                outcome: Mutex::default(),
            },
        })
    }

    /// Cuts the first bytes of every connection.
    #[must_use]
    pub fn with_fragments(mut self, fragments: Vec<Fragment>) -> Self {
        self.fragments = fragments;
        self
    }

    /// Lets the system look after every connection.
    #[must_use]
    pub const fn with_watch(mut self, watch: Option<Watch>) -> Self {
        self.watch = watch;
        self
    }

    /// The server's address as configured.
    #[must_use]
    pub const fn server(&self) -> &Target {
        &self.server
    }

    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// The name TLS or REALITY uses; `None` without either.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        match &self.layer {
            Layer::None => None,
            Layer::Tls { server_name, .. } => Some(server_name),
            Layer::Reality(client) => Some(client.server_name()),
        }
    }

    /// Connects and secures one connection.
    ///
    /// Starts with the link's own hello. One that gets no answer, or is refused, is followed by
    /// the other size while the opening's budget and time last; what worked is remembered for
    /// the next connection. Every handshake is taken from the budget, every failure reported.
    /// After silence only one connection at a time tries the other size ([`Probing`]).
    pub async fn connect(&self, alpn: Alpn, opening: &Opening) -> Result<Connection, DialError> {
        let policy = Policy {
            // Every connection has its own limit in `dial`.
            connect: if self.limits.knock {
                opening.deadline.saturating_duration_since(Instant::now())
            } else {
                self.limits.connect
            },
            silence_max: self.limits.handshake,
            ..Policy::default()
        };
        let grant = Grant {
            attempts: opening.left(),
            deadline: opening.deadline,
        };
        let mut link = {
            let (network, link) = (locked(&self.network_notes), locked(&self.link_notes));
            Link::new(
                policy,
                self.hellos.clone(),
                &network,
                &link,
                grant,
                unix_time(),
            )
        };
        let start = Instant::now();
        let mut attempts: Vec<Attempt<'_>> = Vec::new();
        let mut last: Option<DialError> = None;
        // With whether the failure of another attempt brought it.
        let mut outputs: Vec<(Output, bool)> = Vec::new();
        loop {
            link.advance(Instant::now());
            while let Some(output) = link.poll_output() {
                outputs.push((output, false));
            }
            for (output, brought) in outputs.drain(..) {
                match output {
                    Output::Dial { attempt, hello } => {
                        let after_silence = attempts.iter().any(|other| other.connected)
                            || last.as_ref().is_some_and(is_silence);
                        let step: BoxFuture<'_, _> = if after_silence {
                            Box::pin(async {
                                Ok(Step::Turn(self.probing.turn.acquire().await.ok()))
                            })
                        } else {
                            Box::pin(std::future::ready(Ok(Step::Turn(None))))
                        };
                        attempts.push(Attempt {
                            id: attempt,
                            hello,
                            connected: false,
                            probe: None,
                            sent: None,
                            step,
                        });
                    }
                    // The opening is over because of another one: this one did not fail.
                    Output::Drop { attempt } if brought => {
                        attempts.retain(|other| other.id != attempt);
                    }
                    // Given up for its silence.
                    Output::Drop { attempt } => {
                        let mut connected = false;
                        if let Some(at) = attempts.iter().position(|other| other.id == attempt) {
                            let given_up = attempts.swap_remove(at);
                            connected = given_up.connected;
                            if connected && given_up.probe.is_some() {
                                self.probing.end(Probe::Silent);
                            }
                        }
                        let stage = if connected {
                            Stage::Security
                        } else {
                            Stage::Connect
                        };
                        let error = DialError::new(stage, Reason::Timeout, "no answer in time");
                        opening.report(Progress::AttemptFailed(error.clone()));
                        last = Some(error);
                    }
                    Output::Learnt(lesson) => self.learn(&lesson),
                    Output::Failed {
                        stage,
                        reason,
                        cause,
                        spent,
                    } => {
                        let detail = last
                            .filter(|error| error.stage == stage && error.reason == reason)
                            .map_or_else(
                                || "no handshake got through".to_owned(),
                                |error| error.detail,
                            );
                        let detail = format!("{detail} ({cause:?} after {spent} handshakes)");
                        return Err(DialError::new(stage, reason, detail));
                    }
                    // Said by `secured` and by a live connection, which is not followed here.
                    Output::TcpUp
                    | Output::Ready { .. }
                    | Output::Silent { .. }
                    | Output::Alive => {}
                }
            }
            let wake = link.wake_at().unwrap_or(opening.deadline);
            let Ok((index, result)) =
                tokio::time::timeout_at(wake.into(), first_done(&mut attempts)).await
            else {
                continue;
            };
            let Some(result) = result else {
                link.sent(Instant::now(), attempts[index].id);
                continue;
            };
            let Attempt {
                id, hello, probe, ..
            } = attempts.swap_remove(index);
            match result {
                Ok(Step::Turn(turn)) => {
                    let found = turn.as_ref().and_then(|_| self.probing.since(start));
                    if found == Some(Probe::Silent) {
                        // Not sent, so there is nothing to learn about it: the failure of the
                        // first hello stays the reason.
                        link.failed(id, Stage::Proxy, Reason::Timeout);
                        continue;
                    }
                    opening.begin(Instant::now())?;
                    link.dialing(Instant::now(), id);
                    attempts.push(Attempt {
                        id,
                        hello,
                        connected: false,
                        probe: turn.filter(|_| found.is_none()),
                        sent: None,
                        step: Box::pin(self.dial(opening)),
                    });
                }
                Ok(Step::Connected(tcp)) => {
                    link.connected(Instant::now(), id);
                    opening.report(Progress::Connected);
                    // Silence begins when the server has the whole hello.
                    let (told, sent) = if self.fragments.is_empty() || self.hellos.is_empty() {
                        (None, None)
                    } else {
                        link.sending(id);
                        let (told, sent) = oneshot::channel();
                        (Some(told), Some(sent))
                    };
                    let step = Box::pin(async move {
                        let socket = Socket::new(tcp, &self.fragments, told, self.watch.as_ref())
                            .map_err(|error| DialError::from_io(Stage::Connect, &error))?;
                        let short = self.is_short(hello);
                        let is_known = alpn == Alpn::DefaultOrNone
                            && self.without_alpn.load(Ordering::Relaxed);
                        let offered = if is_known { Alpn::Only(&[]) } else { alpn };
                        let first = self.secure(socket, offered, short).await;
                        if is_known && first.is_err() {
                            self.without_alpn.store(false, Ordering::Relaxed);
                        }
                        if let Some(connection) = first? {
                            return Ok(Step::Secured(connection));
                        }
                        // Nothing protects the refusal: anyone on the way can say it. So it is
                        // believed for this once, and later only if it led to the server.
                        opening.begin(Instant::now())?;
                        let limit = opening.remaining(Instant::now(), self.limits.connect);
                        let tcp = connect_tcp(&*self.dialer, &self.server, limit).await?;
                        let socket = Socket::new(tcp, &self.fragments, None, self.watch.as_ref())
                            .map_err(|error| DialError::from_io(Stage::Connect, &error))?;
                        let connection = self.secure(socket, Alpn::Only(&[]), short).await?;
                        self.without_alpn
                            .store(connection.is_some(), Ordering::Relaxed);
                        connection.map(Step::Secured).ok_or_else(|| {
                            DialError::new(Stage::Security, Reason::Tls, "no common ALPN")
                        })
                    });
                    attempts.push(Attempt {
                        id,
                        hello,
                        connected: true,
                        probe,
                        sent,
                        step,
                    });
                }
                Ok(Step::Secured(connection)) => {
                    if probe.is_some() {
                        self.probing.end(Probe::Answered);
                    }
                    // The others were overtaken, which is no failure: only lessons matter.
                    link.secured(Instant::now(), id);
                    while let Some(output) = link.poll_output() {
                        if let Output::Learnt(lesson) = output {
                            self.learn(&lesson);
                        }
                    }
                    opening.report(Progress::Secured);
                    return Ok(connection);
                }
                Err(error) => {
                    if probe.is_some() && error.stage == Stage::Security {
                        self.probing.end(if is_silence(&error) {
                            Probe::Silent
                        } else {
                            Probe::Answered
                        });
                    }
                    opening.report(Progress::AttemptFailed(error.clone()));
                    link.failed(id, error.stage, error.reason);
                    last = Some(error);
                    while let Some(output) = link.poll_output() {
                        outputs.push((output, true));
                    }
                }
            }
        }
    }

    async fn dial(&self, opening: &Opening) -> Result<Step<'_>, DialError> {
        loop {
            let start = Instant::now();
            let limit = opening.remaining(start, self.limits.connect);
            let result = connect_tcp(&*self.dialer, &self.server, limit).await;
            let now = Instant::now();
            // The one without an answer is closed by now. An answer, even a refusal, ends it, and
            // so does the system's own timeout: it may come at once.
            let is_unanswered = result.as_ref().is_err_and(|error| {
                error.stage == Stage::Connect && error.reason == Reason::Timeout
            }) && now >= start + limit;
            if !self.limits.knock || !is_unanswered || now >= opening.deadline {
                return result.map(Step::Connected);
            }
        }
    }

    fn learn(&self, lesson: &Lesson) {
        let now = unix_time();
        locked(&self.network_notes).learn(lesson, now);
        locked(&self.link_notes).learn(lesson, now);
    }

    /// The hello leaves X25519MLKEM768 out.
    fn is_short(&self, hello: usize) -> bool {
        self.hellos.get(hello).is_some_and(|hello| !hello.big)
    }

    /// `None`: the server knows none of the browser's protocols and may be offered none.
    async fn secure(
        &self,
        socket: Socket,
        alpn: Alpn,
        short: bool,
    ) -> Result<Option<Connection>, DialError> {
        let mut stream = match &self.layer {
            Layer::None => {
                return Ok(Some(Connection {
                    stream: SecureStream::Plain(socket),
                    alpn: None,
                }));
            }
            Layer::Tls {
                server_name,
                config,
            } => {
                let mut config = config.clone();
                config.post_quantum = !short;
                if let Alpn::Only(protocols) = alpn {
                    config.alpn = Some(protocols.iter().map(|&p| p.to_owned()).collect());
                }
                let result = zray_browser_tls::connect(socket, server_name, &config).await;
                if alpn == Alpn::DefaultOrNone
                    && config.alpn.is_none()
                    && matches!(result, Err(zray_browser_tls::Error::PeerAlert(NO_ALPN)))
                {
                    return Ok(None);
                }
                result.map_err(|error| tls_error(&error, Reason::Certificate))?
            }
            Layer::Reality(client) => client
                .connect(socket, !short)
                .await
                .map_err(|error| tls_error(&error, Reason::RealityRejected))?,
        };
        stream.set_close_notify(true);
        Ok(Some(Connection {
            alpn: stream.alpn().map(str::to_owned),
            stream: SecureStream::Tls(Box::new(stream)),
        }))
    }
}

/// The hello went out and nothing, or only the end, came back.
fn is_silence(error: &DialError) -> bool {
    error.stage == Stage::Security && matches!(error.reason, Reason::Timeout | Reason::Closed)
}

fn tls_error(error: &zray_browser_tls::Error, certificate: Reason) -> DialError {
    match error {
        zray_browser_tls::Error::Io(io) => DialError::from_io(Stage::Security, io),
        zray_browser_tls::Error::Certificate(detail) => {
            DialError::new(Stage::Security, certificate, detail.clone())
        }
        zray_browser_tls::Error::Random | zray_browser_tls::Error::InvalidInput(_) => {
            DialError::new(Stage::Security, Reason::Local, error.to_string())
        }
        other => DialError::new(Stage::Security, Reason::Tls, other.to_string()),
    }
}

fn unknown_fingerprint(name: &str) -> DialError {
    DialError::new(
        Stage::Security,
        Reason::Unsupported,
        format!("fingerprint {name:?}"),
    )
}

/// The browser for a TLS link's `fp`. Xray's `unsafe` is Go's own hello, recognisable as Go,
/// so it gets the default browser too.
pub(super) fn tls_profile(fingerprint: &str) -> Result<Profile, DialError> {
    let named = Some(fingerprint).filter(|name| *name != "unsafe");
    BrowserChoice::from_setting("fp", named)
        .map(|browser| browser.profile)
        .map_err(|_| unknown_fingerprint(fingerprint))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zray_outbound::SystemDialer;

    use super::*;
    use crate::client::ServerSettings;
    use crate::link::Link as ShareLink;

    const CONNECTIONS: usize = 6;

    /// Opens connections at once to a server that leaves hellos unanswered, or only the big
    /// ones and is no TLS server otherwise. Returns how many hellos came, and the time it took.
    async fn hellos_sent(answers_short: bool) -> (usize, Duration) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut header = [0; 5];
                    stream.read_exact(&mut header).await.unwrap();
                    seen.fetch_add(1, Ordering::Relaxed);
                    if answers_short && u16::from_be_bytes([header[3], header[4]]) < 1200 {
                        stream.write_all(b"HTTP/1.1 400 \r\n\r\n").await.unwrap();
                    }
                    let _ = stream.read_to_end(&mut Vec::new()).await;
                });
            }
        });
        let link = ShareLink::parse(&format!(
            "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@127.0.0.1:{port}?security=tls&sni=a.example"
        ))
        .unwrap();
        let ServerSettings::Stream(server) = link.settings else {
            panic!("a stream server");
        };
        let mut platform = Platform::new(Arc::new(SystemDialer));
        platform.limits.handshake = Duration::from_secs(2);
        let connector =
            Arc::new(Connector::new(server.server, &server.security, &platform).unwrap());
        let start = Instant::now();
        let mut openings = tokio::task::JoinSet::new();
        for _ in 0..CONNECTIONS {
            let connector = connector.clone();
            openings.spawn(async move {
                let opening = Opening::silent(start + Duration::from_secs(20), 3);
                connector.connect(Alpn::Default, &opening).await
            });
        }
        while let Some(result) = openings.join_next().await {
            assert!(result.unwrap().is_err());
        }
        (count.load(Ordering::Relaxed), start.elapsed())
    }

    /// Silent for some connections, then the system's own.
    #[derive(Debug, Default)]
    struct SilentAtFirst {
        silent: usize,
        refuses: bool,
        begun: AtomicUsize,
        open: Arc<AtomicUsize>,
    }

    impl Dialer for SilentAtFirst {
        fn resolve<'a>(
            &'a self,
            host: &'a str,
        ) -> BoxFuture<'a, std::io::Result<Vec<std::net::IpAddr>>> {
            SystemDialer.resolve(host)
        }

        fn connect(
            &self,
            address: std::net::SocketAddr,
        ) -> BoxFuture<'_, std::io::Result<tokio::net::TcpStream>> {
            struct Open(Arc<AtomicUsize>);
            impl Drop for Open {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::Relaxed);
                }
            }

            let number = self.begun.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move {
                assert_eq!(self.open.fetch_add(1, Ordering::Relaxed), 0, "two at once");
                let _open = Open(self.open.clone());
                if self.refuses {
                    return Err(std::io::ErrorKind::ConnectionRefused.into());
                }
                if number < self.silent {
                    std::future::pending::<()>().await;
                }
                SystemDialer.connect(address).await
            })
        }

        fn bind_udp(&self, peer: std::net::IpAddr) -> std::io::Result<std::net::UdpSocket> {
            SystemDialer.bind_udp(peer)
        }
    }

    /// TCP connections begun, whether one opened, and how long it took. One gets 200 ms.
    async fn knocked(silent: usize, refuses: bool, knock: bool) -> (usize, bool, Duration) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let link = ShareLink::parse(&format!(
            "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@127.0.0.1:{port}?security=none&type=tcp"
        ))
        .unwrap();
        let ServerSettings::Stream(server) = link.settings else {
            panic!("a stream server");
        };
        let dialer = Arc::new(SilentAtFirst {
            silent,
            refuses,
            ..SilentAtFirst::default()
        });
        let mut platform = Platform::new(dialer.clone());
        platform.limits.connect = Duration::from_millis(200);
        platform.limits.knock = knock;
        let connector = Connector::new(server.server, &server.security, &platform).unwrap();
        let start = Instant::now();
        // One handshake: knocking costs none.
        let opening = Opening::silent(start + Duration::from_secs(1), 1);
        let result = connector.connect(Alpn::Default, &opening).await;
        let begun = dialer.begun.load(Ordering::Relaxed);
        (begun, result.is_ok(), start.elapsed())
    }

    #[tokio::test]
    async fn a_silent_server_is_knocked_at_until_the_time_is_over() {
        let (begun, opened, _) = knocked(2, false, true).await;
        assert_eq!((begun, opened), (3, true));
        let (begun, opened, took) = knocked(100, false, true).await;
        assert!(!opened && (4..=6).contains(&begun), "{begun}");
        assert!(took >= Duration::from_secs(1) && took < Duration::from_secs(3));
        let (begun, opened, _) = knocked(2, false, false).await;
        assert_eq!((begun, opened), (1, false));
    }

    /// Only TCP is repeated: a server that opens it and then says nothing sees the same number of
    /// connections with knocking as without.
    #[tokio::test]
    async fn a_silent_handshake_is_not_knocked_at() {
        let mut seen = Vec::new();
        for knock in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let count = Arc::new(AtomicUsize::new(0));
            let counted = count.clone();
            tokio::spawn(async move {
                let mut open = Vec::new();
                while let Ok((stream, _)) = listener.accept().await {
                    counted.fetch_add(1, Ordering::Relaxed);
                    open.push(stream);
                }
            });
            let link = ShareLink::parse(&format!(
                "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@127.0.0.1:{port}?security=tls&sni=a.example"
            ))
            .unwrap();
            let ServerSettings::Stream(server) = link.settings else {
                panic!("a stream server");
            };
            let mut platform = Platform::new(Arc::new(SystemDialer));
            platform.limits.connect = Duration::from_millis(200);
            platform.limits.handshake = Duration::from_secs(2);
            platform.limits.knock = knock;
            let connector = Connector::new(server.server, &server.security, &platform).unwrap();
            let opening = Opening::silent(Instant::now() + Duration::from_secs(6), 3);
            assert!(connector.connect(Alpn::Default, &opening).await.is_err());
            seen.push(count.load(Ordering::Relaxed));
        }
        assert_eq!(seen[0], seen[1]);
        assert!(seen[1] <= 3, "{seen:?}");
    }

    #[tokio::test]
    async fn a_refusal_is_told_at_once() {
        let (begun, opened, took) = knocked(0, true, true).await;
        assert_eq!((begun, opened), (1, false));
        assert!(took < Duration::from_millis(150), "{took:?}");
    }

    /// Whether the hellos of some openings, one after another, offered the browser's protocols. The
    /// server refuses those that do; to the others it is a TLS server, or closes them.
    async fn offers(link: &str, alpn: Alpn, is_real: bool) -> Vec<bool> {
        let made = rcgen::generate_simple_self_signed(vec!["a.example".to_owned()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.key_pair.serialize_der());
        #[allow(deprecated)] // the test needs no post-quantum groups
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key.into())
            .unwrap();
        config.alpn_protocols = vec![b"own".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hellos = Arc::new(Mutex::new(Vec::new()));
        let seen = hellos.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut start = vec![0; 4096];
                let has_alpn = loop {
                    let count = stream.peek(&mut start).await.unwrap();
                    let length = usize::from(u16::from_be_bytes([start[3], start[4]]));
                    if count >= 5 + length {
                        break start[..count].windows(3).any(|part| part == b"\x02h2");
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                };
                locked(&seen).push(has_alpn);
                if is_real || has_alpn {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut stream) = acceptor.accept(stream).await {
                            let _ = stream.read_to_end(&mut Vec::new()).await;
                        }
                    });
                }
            }
        });
        let link = ShareLink::parse(&link.replace("PORT", &port.to_string())).unwrap();
        let ServerSettings::Stream(server) = link.settings else {
            panic!("a stream server");
        };
        let platform = Platform::new(Arc::new(SystemDialer));
        let connector = Connector::new(server.server, &server.security, &platform).unwrap();
        for _ in 0..2 {
            let opening = Opening::silent(Instant::now() + Duration::from_secs(5), 2);
            let result = connector.connect(alpn, &opening).await;
            let is_open =
                is_real && alpn == Alpn::DefaultOrNone && !locked(&hellos).ends_with(&[true]);
            assert_eq!(result.is_ok(), is_open, "{:?}", result.err());
        }
        locked(&hellos).clone()
    }

    #[tokio::test]
    async fn a_refused_alpn_is_left_out_only_where_that_helped() {
        let link = "anytls://pw@127.0.0.1:PORT?sni=a.example&insecure=1";
        let server = offers(link, Alpn::DefaultOrNone, true).await;
        assert_eq!(server, [true, false, false], "a server that needs it");
        // Said by somebody on the way, or in vain: the next opening is a browser's again.
        let forged = offers(link, Alpn::DefaultOrNone, false).await;
        assert_eq!(
            forged,
            [true, false, true, false],
            "a refusal that led nowhere"
        );
        for (link, alpn) in [
            (link.to_owned(), Alpn::Default),
            (format!("{link}&alpn=h2"), Alpn::DefaultOrNone),
        ] {
            let hellos = offers(&link, alpn, true).await;
            assert!(
                hellos.iter().all(|&has_alpn| has_alpn),
                "{alpn:?}: {hellos:?}"
            );
        }
    }

    #[tokio::test]
    async fn one_connection_probes_a_silent_server_for_all() {
        let (sent, took) = hellos_sent(false).await;
        assert_eq!(sent, CONNECTIONS + 1);
        // The probe starts after 1.2 s and gets the 2 s of any handshake.
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    #[tokio::test]
    async fn an_answered_probe_lets_the_others_follow_at_once() {
        let (sent, took) = hellos_sent(true).await;
        assert_eq!(sent, CONNECTIONS * 2);
        assert!(took < Duration::from_secs(4), "{took:?}");
    }
}
