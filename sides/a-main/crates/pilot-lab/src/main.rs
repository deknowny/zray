//! `zray-pilot-lab <links> <port>`: SOCKS5 in, the pilot over the file's links out.
//!
//! It stands where the messenger's engine will stand. The engine knows its requests: which are
//! unanswered, and how to ask again on another connection from where the answer stopped. To know
//! the same, this tool reads the lab's HTTP: a request ends with its headers (and the body's
//! length), an answer with `Content-Length`. SIGUSR1 tells it that the network changed, as the
//! phone tells an application.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::AbortHandle;
use zray::client::driver::SystemRandom;
use zray::client::{Platform, Security, ServerSettings, outbound};
use zray::link::parse_subscription;
use zray_machine::{DialError, Env, Random, Reason, Stage, Target};
use zray_outbound::{Opening, Outbound, Progress, SystemDialer};
use zray_pilot::{Action, AttemptId, FlowId, Hello, Memory, Need, Pilot, Policy, Route};

/// An upper bound only: the pilot gives up much earlier.
const OPENING_LIMIT: Duration = Duration::from_secs(15);

/// What a connection carries.
#[derive(Clone)]
enum Work {
    /// One request and where it goes.
    Request(Target, Bytes),
    /// Datagrams of a call.
    Call(Target, [u8; 8]),
}

enum Event {
    Open(Need, Work, UnboundedSender<Down>),
    /// A further request of a flow.
    Ask(FlowId, Bytes),
    /// A datagram of a call.
    Voice(FlowId, Bytes),
    Close(FlowId),
    Connected(AttemptId),
    Secured(AttemptId),
    /// Bytes of an answer; `true`: its end.
    Answer(AttemptId, Bytes, bool),
    Failed(AttemptId, DialError),
    NetworkChanged,
}

enum Down {
    Opened(FlowId),
    Bytes(Bytes),
}

/// A connection attempt's side here.
struct Line {
    flow: FlowId,
    route: usize,
    hello: usize,
    /// `None`: the settings did not make one.
    server: Option<Arc<dyn Outbound>>,
    up: UnboundedSender<Bytes>,
    task: AbortHandle,
    proven: bool,
    /// Bytes of the current answer that came through this connection.
    got: usize,
    /// Kept until the pilot chooses the connection.
    held: Vec<(Bytes, bool)>,
}

struct Flow {
    down: UnboundedSender<Down>,
    work: Work,
    current: Option<AttemptId>,
    pending: bool,
    /// Bytes of the current answer already given to the application.
    given: usize,
}

struct Server {
    settings: ServerSettings,
    hellos: Vec<Shape>,
    /// By hello: connections that carry several streams are shared through it. One that left an
    /// attempt without an answer is not here any more.
    outbounds: HashMap<usize, Arc<dyn Outbound>>,
}

/// A hello as the settings ask for it.
#[derive(Debug)]
struct Shape {
    fingerprint: String,
    post_quantum: bool,
}

struct Engine {
    pilot: Pilot,
    servers: Vec<Server>,
    events: UnboundedSender<Event>,
    flows: BTreeMap<FlowId, Flow>,
    lines: HashMap<AttemptId, Line>,
    networks: u32,
}

impl Engine {
    async fn run(mut self, mut events: UnboundedReceiver<Event>) {
        loop {
            self.steer();
            let wake = self.pilot.wake_at();
            let timer = async {
                match wake {
                    Some(at) => tokio::time::sleep_until(at.into()).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                event = events.recv() => match event {
                    Some(event) => self.take(event),
                    None => return,
                },
                () = timer => {}
            }
        }
    }

    fn take(&mut self, event: Event) {
        let now = Instant::now();
        match event {
            Event::Open(need, work, down) => {
                let id = self.pilot.open(now, need, now + OPENING_LIMIT);
                let _ = down.send(Down::Opened(id));
                self.flows.insert(
                    id,
                    Flow {
                        down,
                        work,
                        current: None,
                        pending: true,
                        given: 0,
                    },
                );
            }
            Event::Ask(id, request) => {
                let Some(flow) = self.flows.get_mut(&id) else {
                    return;
                };
                if let Work::Request(_, last) = &mut flow.work {
                    *last = request.clone();
                }
                flow.pending = true;
                flow.given = 0;
                for (attempt, line) in &mut self.lines {
                    if line.flow == id {
                        line.got = 0;
                        line.held.clear();
                        let _ = line.up.send(request.clone());
                        self.pilot.awaiting(now, *attempt, true);
                    }
                }
            }
            Event::Voice(id, packet) => {
                for line in self.lines.values().filter(|line| line.flow == id) {
                    let _ = line.up.send(packet.clone());
                }
            }
            Event::Close(id) => {
                self.pilot.close(id);
                self.flows.remove(&id);
            }
            Event::Connected(id) => self.pilot.connected(now, id),
            Event::Secured(id) => self.pilot.secured(now, id),
            Event::Answer(id, bytes, end) => self.answer(now, id, bytes, end),
            Event::Failed(id, error) => {
                if self.lines.remove(&id).is_some() {
                    eprintln!("attempt {} failed: {}", id.0, error);
                    self.pilot.failed(now, id, error.stage, error.reason);
                }
            }
            Event::NetworkChanged => {
                self.networks += 1;
                for shared in self.servers.iter().flat_map(|one| one.outbounds.values()) {
                    shared.network_changed();
                }
                self.pilot
                    .set_network(now, Some(format!("lab{}", self.networks)));
            }
        }
    }

    fn answer(&mut self, now: Instant, id: AttemptId, bytes: Bytes, end: bool) {
        let Some(line) = self.lines.get_mut(&id) else {
            return;
        };
        self.pilot.received(now, id, bytes.len() as u64);
        let first = !std::mem::replace(&mut line.proven, true);
        line.held.push((bytes, end));
        let flow = &self.flows[&line.flow];
        let is_call = matches!(flow.work, Work::Call(..));
        if first {
            self.pilot.proven(now, id);
        }
        self.pilot.awaiting(now, id, is_call || !end);
        if flow.current == Some(id) {
            self.deliver(id);
        }
    }

    /// Hands what a chosen connection holds to the application, without repeating anything.
    fn deliver(&mut self, id: AttemptId) {
        let line = self.lines.get_mut(&id).expect("chosen by the pilot");
        let flow = self.flows.get_mut(&line.flow).expect("a line has a flow");
        for (bytes, end) in line.held.drain(..) {
            if matches!(flow.work, Work::Call(..)) {
                let _ = flow.down.send(Down::Bytes(bytes));
                continue;
            }
            let from = line.got;
            line.got += bytes.len();
            if line.got > flow.given && flow.pending {
                let _ = flow
                    .down
                    .send(Down::Bytes(bytes.slice(flow.given.saturating_sub(from)..)));
                flow.given = line.got;
            }
            if end {
                flow.pending = false;
            }
        }
    }

    fn steer(&mut self) {
        let mut random = SystemRandom;
        self.pilot.advance(&mut Env {
            now: Instant::now(),
            unix_time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
            random: &mut random,
        });
        while let Some(action) = self.pilot.poll_action() {
            match action {
                Action::Dial {
                    attempt,
                    flow,
                    route,
                    hello,
                } => self.dial(attempt, flow, route, hello),
                Action::Use { flow, attempt, .. } => {
                    if let Some(flow) = self.flows.get_mut(&flow) {
                        flow.current = Some(attempt);
                    }
                    let is_call = self
                        .flows
                        .get(&flow)
                        .is_some_and(|flow| matches!(flow.work, Work::Call(..)));
                    self.deliver(attempt);
                    let owes = is_call || self.flows[&flow].pending;
                    self.pilot.awaiting(Instant::now(), attempt, owes);
                }
                // An unanswered request or a call already asks; an idle connection has nothing
                // to lose by being replaced.
                Action::Check { .. } => {}
                Action::Drop { attempt } => {
                    if let Some(line) = self.lines.remove(&attempt) {
                        line.task.abort();
                    }
                }
                Action::Stuck { flow, cause } => eprintln!("flow {} stuck: {cause:?}", flow.0),
                Action::Expired { flow, cause } => {
                    eprintln!("flow {} given up: {cause:?}", flow.0);
                    // Its channel to the application closes with it.
                    self.pilot.close(flow);
                    self.flows.remove(&flow);
                }
            }
        }
    }

    /// The pilot tries again because what the flow has is silent. Whoever comes next must not
    /// wait on the same connection: they start with a new outbound, once for all of them.
    fn forget_silent(&mut self, flow: FlowId) {
        for line in self.lines.values().filter(|line| line.flow == flow) {
            let known = &mut self.servers[line.route].outbounds;
            if let (Some(silent), Some(kept)) = (&line.server, known.get(&line.hello))
                && Arc::ptr_eq(silent, kept)
            {
                known.remove(&line.hello);
            }
        }
    }

    fn dial(&mut self, id: AttemptId, flow: FlowId, route: usize, hello: usize) {
        self.forget_silent(flow);
        let server = &mut self.servers[route];
        let mut settings = server.settings.clone();
        if let (ServerSettings::Stream(stream), Some(name)) =
            (&mut settings, server.hellos.get(hello))
        {
            match &mut stream.security {
                Security::Tls(tls) => {
                    tls.fingerprint.clone_from(&name.fingerprint);
                    tls.post_quantum = name.post_quantum;
                }
                Security::Reality(reality) => {
                    reality.fingerprint.clone_from(&name.fingerprint);
                    reality.post_quantum = name.post_quantum;
                }
                Security::None => {}
            }
        }
        eprintln!(
            "attempt {} flow {} route {route} hello {:?}",
            id.0,
            flow.0,
            server.hellos.get(hello)
        );
        let (up, requests) = unbounded_channel();
        let events = self.events.clone();
        let work = self.flows[&flow].work.clone();
        let made = match server.outbounds.get(&hello) {
            Some(known) => Ok(known.clone()),
            None => outbound(&settings, &Platform::new(Arc::new(SystemDialer))).inspect(|made| {
                server.outbounds.insert(hello, made.clone());
            }),
        };
        let kept = made.as_ref().ok().cloned();
        let task = tokio::spawn(async move {
            let done = match made {
                Ok(server) => carry(id, &*server, work, requests, &events).await,
                Err(error) => Err(error),
            };
            if let Err(error) = done {
                let _ = events.send(Event::Failed(id, error));
            }
        });
        self.lines.insert(
            id,
            Line {
                flow,
                route,
                hello,
                server: kept,
                up,
                task: task.abort_handle(),
                proven: false,
                got: 0,
                held: Vec::new(),
            },
        );
    }
}

/// One connection from the dial to its end.
async fn carry(
    id: AttemptId,
    server: &dyn Outbound,
    work: Work,
    mut requests: UnboundedReceiver<Bytes>,
    events: &UnboundedSender<Event>,
) -> Result<(), DialError> {
    // The pilot counts handshakes and limits every step itself.
    let heard = events.clone();
    let observer = Arc::new(move |step: Progress| {
        if step == Progress::Connected {
            let _ = heard.send(Event::Connected(id));
        }
    });
    let opening = Opening::new(Instant::now() + OPENING_LIMIT, 1, observer);
    match work {
        Work::Request(target, first) => {
            requests_over(id, server, &target, &opening, first, requests, events).await
        }
        Work::Call(target, resume) => {
            let mut session = server.open_udp(&target, resume, &opening).await?;
            let _ = events.send(Event::Secured(id));
            loop {
                tokio::select! {
                    packet = requests.recv() => match packet {
                        Some(packet) => session.sender.send_to(packet, &target).await?,
                        None => return Ok(()),
                    },
                    heard = session.receiver.recv_from() => match heard? {
                        Some((packet, _)) => {
                            let _ = events.send(Event::Answer(id, packet, false));
                        }
                        None => return Err(DialError::new(Stage::Proxy, Reason::Closed, "session")),
                    },
                }
            }
        }
    }
}

async fn requests_over(
    id: AttemptId,
    server: &dyn Outbound,
    target: &Target,
    opening: &Opening,
    first: Bytes,
    mut requests: UnboundedReceiver<Bytes>,
    events: &UnboundedSender<Event>,
) -> Result<(), DialError> {
    let stream = server.connect_tcp(target, opening).await?;
    let _ = events.send(Event::Secured(id));
    let io = |error: io::Error| DialError::from_io(Stage::Proxy, &error);
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write = async {
        let mut next = Some(first);
        while let Some(request) = next {
            writer.write_all(&request).await.map_err(io)?;
            writer.flush().await.map_err(io)?;
            next = requests.recv().await;
        }
        Ok::<(), DialError>(())
    };
    let read = async {
        // Bytes of the answer still to come; the headers are collected until they are whole.
        let mut left = 0_usize;
        let mut head = BytesMut::new();
        loop {
            let mut buffer = BytesMut::with_capacity(32 * 1024);
            if reader.read_buf(&mut buffer).await.map_err(io)? == 0 {
                return Err::<(), _>(DialError::new(Stage::Proxy, Reason::Closed, "closed"));
            }
            let mut bytes = buffer.freeze();
            if left == 0 {
                head.extend_from_slice(&bytes);
                let Some((end, body)) = length(&head) else {
                    continue;
                };
                bytes = head.split().freeze();
                left = end + body;
            }
            left = left.saturating_sub(bytes.len());
            let _ = events.send(Event::Answer(id, bytes, left == 0));
        }
    };
    tokio::select! {
        result = write => result,
        result = read => result,
    }
}

/// Length of the headers, and of the body as they give it.
fn length(head: &[u8]) -> Option<(usize, usize)> {
    let end = head.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
    let text = String::from_utf8_lossy(&head[..end]).to_ascii_lowercase();
    let body = text
        .lines()
        .find_map(|line| line.strip_prefix("content-length:")?.trim().parse().ok())
        // Without a length it goes on until the connection ends.
        .unwrap_or(usize::MAX / 2);
    Some((end, body))
}

/// An application's request: headers, and for PUT the body its path counts.
async fn request(app: &mut TcpStream, buffer: &mut BytesMut) -> io::Result<Option<Bytes>> {
    loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let mut whole = end + 4;
            if let Some(rest) = buffer.strip_prefix(b"PUT /") {
                let digits: Vec<u8> = rest
                    .iter()
                    .copied()
                    .take_while(u8::is_ascii_digit)
                    .collect();
                whole += String::from_utf8_lossy(&digits)
                    .parse::<usize>()
                    .unwrap_or(0);
            }
            if buffer.len() >= whole {
                return Ok(Some(buffer.split_to(whole).freeze()));
            }
        }
        if app.read_buf(buffer).await? == 0 {
            return Ok(None);
        }
    }
}

async fn application(mut app: TcpStream, events: UnboundedSender<Event>) -> io::Result<()> {
    let mut greeting = [0; 3];
    app.read_exact(&mut greeting).await?;
    app.write_all(&[5, 0]).await?;
    let mut head = [0; 10];
    app.read_exact(&mut head).await?;
    if head[3] != 1 {
        return Err(io::Error::other("only IPv4 in the lab"));
    }
    if head[1] == 3 {
        return call(app, events).await;
    }
    let target = address(&head[4..]);
    app.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut buffer = BytesMut::new();
    let Some(first) = request(&mut app, &mut buffer).await? else {
        return Ok(());
    };
    let need = if first.len() > 100_000 || first.windows(6).any(|w| w == b"/52428") {
        Need::Media
    } else {
        Need::Chat
    };
    let (down, mut answers) = unbounded_channel();
    let _ = events.send(Event::Open(need, Work::Request(target, first), down));
    let mut flow = None;
    loop {
        tokio::select! {
            next = request(&mut app, &mut buffer) => match (next, flow) {
                (Ok(Some(next)), Some(flow)) => { let _ = events.send(Event::Ask(flow, next)); }
                _ => break,
            },
            answer = answers.recv() => match answer {
                Some(Down::Opened(id)) => flow = Some(id),
                Some(Down::Bytes(bytes)) => if app.write_all(&bytes).await.is_err() { break },
                None => break,
            },
        }
    }
    if let Some(flow) = flow {
        let _ = events.send(Event::Close(flow));
    }
    Ok(())
}

fn address(bytes: &[u8]) -> Target {
    let ip = [bytes[0], bytes[1], bytes[2], bytes[3]];
    SocketAddr::from((ip, u16::from_be_bytes([bytes[4], bytes[5]]))).into()
}

async fn call(mut app: TcpStream, events: UnboundedSender<Event>) -> io::Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let port = socket.local_addr()?.port().to_be_bytes();
    app.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]])
        .await?;
    let mut buffer = [0; 2048];
    let (size, peer) = socket.recv_from(&mut buffer).await?;
    socket.connect(peer).await?;
    let head = Bytes::copy_from_slice(&buffer[..10]);
    let mut resume = [0; 8];
    SystemRandom.fill(&mut resume);
    let (down, mut answers) = unbounded_channel();
    let work = Work::Call(address(&head[4..]), resume);
    let _ = events.send(Event::Open(Need::Call, work, down));
    let mut flow = None;
    let mut early = Some(Bytes::copy_from_slice(&buffer[10..size]));
    let mut end = [0; 1];
    loop {
        tokio::select! {
            size = socket.recv(&mut buffer) => {
                let packet = Bytes::copy_from_slice(&buffer[10..size?]);
                match flow {
                    Some(flow) => { let _ = events.send(Event::Voice(flow, packet)); }
                    None => early = Some(packet),
                }
            }
            answer = answers.recv() => match answer {
                Some(Down::Opened(id)) => {
                    flow = Some(id);
                    if let Some(packet) = early.take() {
                        let _ = events.send(Event::Voice(id, packet));
                    }
                }
                Some(Down::Bytes(packet)) => {
                    socket.send(&[&head[..], &packet[..]].concat()).await?;
                }
                None => break,
            },
            _ = app.read(&mut end) => break,
        }
    }
    if let Some(flow) = flow {
        let _ = events.send(Event::Close(flow));
    }
    Ok(())
}

/// The link's own hello, then another browser's (some networks lose one browser's and not
/// another's), then the short one, which no browser sends.
fn hellos(security: &Security) -> Vec<Shape> {
    let own = match security {
        Security::None => return Vec::new(),
        Security::Tls(tls) => tls.fingerprint.as_str(),
        Security::Reality(reality) => reality.fingerprint.as_str(),
    };
    let own = if own.is_empty() { "chrome" } else { own };
    let other = if own == "safari" { "chrome" } else { "safari" };
    [(own, true), (other, true), (own, false)]
        .map(|(fingerprint, post_quantum)| Shape {
            fingerprint: fingerprint.to_owned(),
            post_quantum,
        })
        .into()
}

/// SIGUSR1 says that the network changed.
#[cfg(unix)]
fn listen_for_changes(events: UnboundedSender<Event>) -> io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut changes = signal(SignalKind::user_defined1())?;
    tokio::spawn(async move {
        while changes.recv().await.is_some() && events.send(Event::NetworkChanged).is_ok() {}
    });
    Ok(())
}

/// The lab itself runs on Unix; elsewhere this only has to build.
#[cfg(not(unix))]
fn listen_for_changes(_events: UnboundedSender<Event>) -> io::Result<()> {
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> io::Result<()> {
    let usage = || io::Error::other("usage: zray-pilot-lab <links> <port>");
    let mut args = std::env::args().skip(1);
    let text = std::fs::read_to_string(args.next().ok_or_else(usage)?)?;
    let port: u16 = args
        .next()
        .and_then(|port| port.parse().ok())
        .ok_or_else(usage)?;
    let mut servers = Vec::new();
    let mut routes = Vec::new();
    for (index, (_, link)) in parse_subscription(&text).into_iter().enumerate() {
        let settings = link.map_err(io::Error::other)?.settings;
        let ServerSettings::Stream(stream) = &settings else {
            return Err(io::Error::other("only stream servers in the lab"));
        };
        let names = hellos(&stream.security);
        routes.push(Route {
            key: format!("link{index}"),
            door: format!("{} {:?}", stream.server, stream.security.server_name()),
            hellos: names
                .iter()
                .map(|shape| Hello {
                    name: format!("{}/{}", shape.fingerprint, shape.post_quantum),
                    big: shape.post_quantum,
                })
                .collect(),
            udp: true,
        });
        servers.push(Server {
            settings,
            hellos: names,
            outbounds: HashMap::new(),
        });
    }
    let now = Instant::now();
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs().cast_signed());
    let mut policy = Policy::default();
    if let Some(free) = std::env::var("DOOR")
        .ok()
        .and_then(|text| text.parse().ok())
    {
        policy.door_free = free;
    }
    let mut pilot = Pilot::new(
        policy,
        Memory::default(),
        Some("lab0".to_owned()),
        now,
        unix,
    );
    pilot.set_routes(now, routes);
    let (events, received) = unbounded_channel();
    let engine = Engine {
        pilot,
        servers,
        events: events.clone(),
        flows: BTreeMap::new(),
        lines: HashMap::new(),
        networks: 0,
    };
    tokio::spawn(engine.run(received));
    listen_for_changes(events.clone())?;
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    loop {
        let (app, _) = listener.accept().await?;
        app.set_nodelay(true)?;
        let events = events.clone();
        tokio::spawn(async move {
            let _ = application(app, events).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use zray_machine::Host;
    use zray_outbound::{BoxFuture, BoxStream, UdpSession};

    use super::*;

    /// Counts what it is asked for and never answers.
    #[derive(Debug, Default)]
    struct Counted {
        opened: AtomicUsize,
        told: AtomicUsize,
    }

    impl Outbound for Counted {
        fn connect_tcp<'a>(
            &'a self,
            _target: &'a Target,
            _opening: &'a Opening,
        ) -> BoxFuture<'a, Result<BoxStream, DialError>> {
            self.opened.fetch_add(1, Ordering::Relaxed);
            Box::pin(std::future::pending())
        }

        fn open_udp<'a>(
            &'a self,
            _first: &'a Target,
            _resume: [u8; 8],
            _opening: &'a Opening,
        ) -> BoxFuture<'a, Result<UdpSession, DialError>> {
            Box::pin(std::future::pending())
        }

        fn network_changed(&self) {
            self.told.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn attempts_share_an_outbound_that_hears_of_a_new_network() {
        let link = "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:1\
                    ?security=tls&sni=example.com&type=tcp#one";
        let (_, parsed) = parse_subscription(link)
            .into_iter()
            .next()
            .expect("one link");
        let counted = Arc::new(Counted::default());
        let shared: Arc<dyn Outbound> = counted.clone();
        let now = Instant::now();
        let mut pilot = Pilot::new(
            Policy::default(),
            Memory::default(),
            Some("lab0".to_owned()),
            now,
            1_800_000_000,
        );
        pilot.set_routes(
            now,
            vec![Route {
                key: "one".to_owned(),
                door: "one".to_owned(),
                hellos: vec![Hello {
                    name: "chrome".to_owned(),
                    big: true,
                }],
                udp: true,
            }],
        );
        let (events, _received) = unbounded_channel();
        let mut engine = Engine {
            pilot,
            servers: vec![Server {
                settings: parsed.expect("a good link").settings,
                hellos: vec![Shape {
                    fingerprint: "chrome".to_owned(),
                    post_quantum: true,
                }],
                outbounds: HashMap::from([(0, shared)]),
            }],
            events,
            flows: BTreeMap::new(),
            lines: HashMap::new(),
            networks: 0,
        };
        let (down, _answers) = unbounded_channel();
        for _ in 0..2 {
            let target = Target::new(Host::parse("example.com"), 80);
            let work = Work::Request(target, Bytes::from_static(b"GET / HTTP/1.1\r\n\r\n"));
            engine.take(Event::Open(Need::Chat, work, down.clone()));
        }
        engine.steer();
        tokio::task::yield_now().await;
        assert_eq!(counted.opened.load(Ordering::Relaxed), 2);
        assert_eq!(engine.servers[0].outbounds.len(), 1);
        engine.take(Event::NetworkChanged);
        assert_eq!(counted.told.load(Ordering::Relaxed), 1);

        // The first flow asks again: it and the second one leave the silent outbound together.
        let flows: Vec<FlowId> = engine.flows.keys().copied().collect();
        engine.dial(AttemptId(1000), flows[0], 0, 0);
        let fresh = engine.servers[0].outbounds[&0].clone();
        engine.dial(AttemptId(1001), flows[1], 0, 0);
        assert!(Arc::ptr_eq(&fresh, &engine.servers[0].outbounds[&0]));
        tokio::task::yield_now().await;
        assert_eq!(counted.opened.load(Ordering::Relaxed), 2);
    }
}
