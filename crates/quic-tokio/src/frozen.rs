//! A process that stands still for a while, as systems do to applications in the background, while its connections
//! wait for an answer. Time has run out when it goes on, but the answers are there, and they count.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt};
use zray_machine::quic::{QuicLinks, QuicMultiplexer};
use zray_machine::{Env, LinkId, LinkState, StreamId, StreamState, Streams};
use zray_outbound::{DialError, Host, Opening, SystemDialer, Target};
use zray_quic::testing::Server;
use zray_quic::{Quic, Sockets};

use crate::connection::tests::Plain;
use crate::connection::{Connection, Parts, with_env};
use crate::shared::Shared;
use crate::stream::ProxiedStream;

const HOME: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Before the fix it was a matter of chance for each of them.
const TIMES: usize = 20;

/// What the connections wait for when everything stops.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    /// The handshake: 5 s without an answer are its end.
    Connecting,
    /// The answer to [`zray_outbound::Outbound::revive`]: here it is given 1 s.
    Asking,
    /// The same, and the application says at once that the process runs again.
    Revived,
}

impl Stage {
    /// Longer than the connections would wait.
    const fn freeze(self) -> Duration {
        match self {
            Self::Connecting => Duration::from_secs(6),
            Self::Asking | Self::Revived => Duration::from_secs(2),
        }
    }
}

/// Test servers on ports of their own, each in a thread, as they need it.
struct Servers {
    ports: Vec<u16>,
    state: Arc<State>,
}

struct State {
    /// They hear everything and answer nothing.
    is_held: AtomicBool,
    /// Instead of the answer they send what means nothing, without a pause.
    is_noisy: bool,
    /// Who has heard something since then.
    heard: Vec<AtomicBool>,
    is_over: AtomicBool,
}

impl Servers {
    fn new(count: usize, is_noisy: bool) -> Self {
        let state = Arc::new(State {
            is_held: AtomicBool::new(false),
            is_noisy,
            heard: (0..count).map(|_| AtomicBool::new(false)).collect(),
            is_over: AtomicBool::new(false),
        });
        let start = |number| {
            let socket = UdpSocket::bind((HOME, 0)).unwrap();
            let port = socket.local_addr().unwrap().port();
            let state = Arc::clone(&state);
            std::thread::spawn(move || state.serve(number, &socket));
            port
        };
        let ports = (0..count).map(start).collect();
        Self { ports, state }
    }

    fn hold(&self) {
        for heard in &self.state.heard {
            heard.store(false, Ordering::SeqCst);
        }
        self.state.is_held.store(true, Ordering::SeqCst);
    }

    fn release(&self) {
        self.state.is_held.store(false, Ordering::SeqCst);
    }

    /// Every connection waits for an answer that is held back.
    fn are_asked(&self) -> bool {
        let mut heard = self.state.heard.iter();
        self.state.is_held.load(Ordering::SeqCst) && heard.all(|one| one.load(Ordering::SeqCst))
    }
}

impl Drop for Servers {
    fn drop(&mut self) {
        self.state.is_over.store(true, Ordering::SeqCst);
    }
}

impl State {
    fn serve(&self, number: usize, socket: &UdpSocket) {
        let pause = Duration::from_millis(2);
        socket.set_read_timeout(Some(pause)).unwrap();
        let mut server = Server::default();
        let mut client: Option<SocketAddr> = None;
        let mut buffer = [0; 2048];
        while !self.is_over.load(Ordering::SeqCst) {
            if let Ok((length, from)) = socket.recv_from(&mut buffer) {
                server.receive(Instant::now(), BytesMut::from(&buffer[..length]));
                client = Some(from);
                self.heard[number].store(true, Ordering::SeqCst);
            }
            let Some(client) = client else { continue };
            if !self.is_held.load(Ordering::SeqCst) {
                for datagram in server.run(Instant::now()) {
                    let _ = socket.send_to(&datagram, client);
                }
            } else if self.is_noisy {
                // More than the client's socket holds.
                for _ in 0..1000 {
                    let _ = socket.send_to(&[0; 100], client);
                }
            }
        }
    }
}

/// A connection for every stream, which is open as long as that.
#[derive(Default)]
struct Each(BTreeMap<StreamId, LinkId>);

impl QuicMultiplexer<Quic> for Each {
    fn advance(&mut self, _: &mut Env<'_>, streams: &mut Streams, links: &mut QuicLinks<Quic>) {
        for (id, entry) in streams.iter_mut() {
            let link = *self.0.entry(id).or_insert_with(|| links.open());
            match links.get_mut(link).map(|link| &link.state) {
                Some(LinkState::Open { .. }) => entry.state = StreamState::Open,
                Some(LinkState::Failed(error)) => entry.state = StreamState::Failed(error.clone()),
                _ => {}
            }
        }
    }

    fn close_code(&self) -> u32 {
        0
    }
}

type Stream = Box<dyn AsyncRead + Send + Unpin>;

/// A client of each server, all in one runtime.
struct Clients {
    /// One machine has all the connections. Otherwise each has its own task.
    shared: Option<Arc<Shared>>,
    own: Vec<Arc<Connection>>,
    streams: Vec<Result<Stream, DialError>>,
}

impl Clients {
    async fn new(is_shared: bool, ports: &[u16]) -> Self {
        let opening = Opening::silent(Instant::now() + Duration::from_secs(60), 1);
        let begin = |port| {
            let bind = |server| {
                let socket = UdpSocket::bind((server, 0))?;
                socket.set_nonblocking(true)?;
                Ok(socket)
            };
            let quic = with_env(|env| Server::client_at(env, port));
            (quic, Sockets::new(HOME, Box::new(bind)))
        };
        if is_shared {
            let (all, next) = (ports.to_vec(), AtomicUsize::new(0));
            let make = move |_, _| Ok(begin(all[next.fetch_add(1, Ordering::SeqCst)]));
            let machine = Box::<Each>::default();
            let shared = Shared::new(machine, Host::Ip(HOME), Arc::new(SystemDialer), make);
            let shared = Arc::new(shared);
            let open = || {
                let (shared, opening) = (Arc::clone(&shared), Opening::silent(opening.deadline, 1));
                tokio::spawn(async move { shared.open(&opening).await })
            };
            let tasks: Vec<_> = ports.iter().map(|_| open()).collect();
            let mut streams = Vec::new();
            for task in tasks {
                let stream = task.await.unwrap();
                streams.push(stream.map(|stream| Box::new(stream) as Stream));
            }
            return Self {
                shared: Some(shared),
                own: Vec::new(),
                streams,
            };
        }
        let open = |&port: &u16| {
            let (quic, sockets) = begin(port);
            let protocol = Box::<Plain>::default();
            let opening = opening.clone();
            tokio::spawn(async move {
                let parts = Parts {
                    quic,
                    protocol,
                    sockets,
                };
                Connection::establish(parts, &opening).await
            })
        };
        let tasks: Vec<_> = ports.iter().map(open).collect();
        let (mut own, mut streams) = (Vec::new(), Vec::new());
        for task in tasks {
            streams.push(task.await.unwrap().map(|connection| {
                let connection = Arc::new(connection);
                own.push(Arc::clone(&connection));
                let target = Target::new(Host::parse("target.invalid"), 80);
                Box::new(ProxiedStream::new(connection, &target, &opening)) as Stream
            }));
        }
        Self {
            shared: None,
            own,
            streams,
        }
    }

    fn revive(&self) {
        self.shared.iter().for_each(|shared| shared.revive());
        self.own.iter().for_each(|connection| connection.revive());
    }

    /// How many are still connected.
    async fn alive(&mut self) -> usize {
        let mut count = 0;
        for stream in self.streams.iter_mut().flatten() {
            // The server has nothing to say on it: only an end would come.
            let read = tokio::time::timeout(Duration::from_millis(10), stream.read_u8());
            count += usize::from(read.await.is_err());
        }
        count
    }
}

/// How many of the connections outlive a freeze that comes while all of them wait. `ask`: they are connected, and it
/// is time to hold the answers back.
async fn survivors(is_shared: bool, stage: Stage, ports: &[u16], ask: impl FnOnce()) -> usize {
    let mut clients = Clients::new(is_shared, ports).await;
    if stage != Stage::Connecting {
        assert_eq!(clients.alive().await, ports.len(), "before the freeze");
        // The last words of the handshake.
        tokio::time::sleep(Duration::from_millis(300)).await;
        ask();
        clients.revive();
        loop {
            let began = Instant::now();
            tokio::time::sleep(Duration::from_millis(10)).await;
            if began.elapsed() > stage.freeze() / 2 {
                break;
            }
        }
        // Whoever has not heard the answer would be given up by then.
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
    clients.alive().await
}

fn in_a_runtime<T>(what: impl Future<Output = T>) -> T {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    runtime.enable_all().build().unwrap().block_on(what)
}

/// The thread that does everything stands still. The answers come meanwhile.
fn check(is_shared: bool, stage: Stage) {
    let servers = Arc::new(Servers::new(TIMES, false));
    if stage == Stage::Connecting {
        servers.hold();
    }
    let alive = in_a_runtime(async {
        let freezing = Arc::clone(&servers);
        tokio::spawn(async move {
            while !freezing.are_asked() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            freezing.release();
            std::thread::sleep(stage.freeze());
        });
        survivors(is_shared, stage, &servers.ports, || servers.hold()).await
    });
    assert_eq!(alive, TIMES, "{stage:?}");
}

/// The same with the application's word: nothing of ours has had a turn since the thread goes on.
fn check_revived(is_shared: bool) {
    let servers = Servers::new(TIMES, false);
    let stage = Stage::Revived;
    let alive = in_a_runtime(async {
        let mut clients = Clients::new(is_shared, &servers.ports).await;
        assert_eq!(clients.alive().await, TIMES, "before the freeze");
        tokio::time::sleep(Duration::from_millis(300)).await;
        servers.hold();
        clients.revive();
        while !servers.are_asked() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        servers.release();
        std::thread::sleep(stage.freeze());
        clients.revive();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        clients.alive().await
    });
    assert_eq!(alive, TIMES);
}

#[test]
fn an_answer_to_the_hello_counts_after_a_freeze() {
    check(false, Stage::Connecting);
}

#[test]
fn an_answer_to_the_hello_counts_after_a_freeze_under_one_machine() {
    check(true, Stage::Connecting);
}

#[test]
fn a_sign_of_life_counts_after_a_freeze() {
    check(false, Stage::Asking);
}

#[test]
fn a_sign_of_life_counts_after_a_freeze_under_one_machine() {
    check(true, Stage::Asking);
}

#[test]
fn what_came_counts_before_the_applications_word() {
    check_revived(false);
}

#[test]
fn what_came_counts_before_the_applications_word_under_one_machine() {
    check_revived(true);
}

/// There is always something to read, and time passes all the same.
#[test]
fn a_flood_does_not_stop_the_clock() {
    const COUNT: usize = 2;
    for is_shared in [false, true] {
        let servers = Servers::new(COUNT, true);
        in_a_runtime(async {
            let mut clients = Clients::new(is_shared, &servers.ports).await;
            assert_eq!(clients.alive().await, COUNT);
            tokio::time::sleep(Duration::from_millis(300)).await;
            servers.hold();
            let began = Instant::now();
            clients.revive();
            for stream in clients.streams.iter_mut().flatten() {
                let read = tokio::time::timeout(Duration::from_secs(20), stream.read_u8());
                let end = read.await.expect("it is given up").unwrap_err();
                assert_ne!(end.kind(), ErrorKind::UnexpectedEof);
            }
            // They are given 1 s.
            let took = began.elapsed();
            assert!(took >= Duration::from_millis(900), "{took:?}");
            assert!(took < Duration::from_secs(4), "{took:?}");
        });
    }
}

/// Linux ends the wait for the sockets without an answer when a stopped process goes on, and the timers go off
/// before the sockets are asked. Only a real stop shows that.
#[cfg(target_os = "linux")]
mod stopped {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Child, Command, Stdio};

    use super::*;

    const ASKED: &str = "ZRAY_TEST_FROZEN";
    const CONNECTED: &str = "all are connected";
    const ALIVE: &str = "alive after the stop: ";

    /// What runs in the process that is stopped.
    #[test]
    #[ignore = "the other tests run it in a process of its own"]
    fn child() {
        let Ok(asked) = std::env::var(ASKED) else {
            return;
        };
        let mut words = asked.split(' ');
        let is_shared = words.next() == Some("shared");
        let stage = if words.next() == Some("connecting") {
            Stage::Connecting
        } else {
            Stage::Asking
        };
        let ports: Vec<u16> = words.map(|port| port.parse().unwrap()).collect();
        let ask = || {
            println!("{CONNECTED}");
            std::io::stdin().read_line(&mut String::new()).unwrap();
        };
        let alive = in_a_runtime(survivors(is_shared, stage, &ports, ask));
        println!("{ALIVE}{alive}.");
    }

    /// When a check fails in between, no stopped process stays behind.
    struct Ends(Child);

    impl Drop for Ends {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn check(is_shared: bool, stage: Stage) {
        let servers = Servers::new(TIMES, false);
        if stage == Stage::Connecting {
            servers.hold();
        }
        let kind = if is_shared { "shared" } else { "own" };
        let what = if stage == Stage::Connecting {
            "connecting"
        } else {
            "asking"
        };
        let ports: Vec<_> = servers.ports.iter().map(u16::to_string).collect();
        let name = format!("{}::child", module_path!().split_once("::").unwrap().1);
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--ignored", "--nocapture"])
            .env(ASKED, format!("{kind} {what} {}", ports.join(" ")))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut child = Ends(child);
        let mut said = BufReader::new(child.0.stdout.take().unwrap());
        if stage != Stage::Connecting {
            let mut line = String::new();
            while !line.contains(CONNECTED) {
                line.clear();
                assert!(said.read_line(&mut line).unwrap() > 0, "it has ended");
            }
            servers.hold();
            let mut told = child.0.stdin.take().unwrap();
            told.write_all(b"\n").unwrap();
        }
        let began = Instant::now();
        while !servers.are_asked() {
            assert!(began.elapsed() < Duration::from_secs(4), "nobody asks");
            std::thread::sleep(Duration::from_millis(5));
        }
        // By then it has nothing to do but to wait.
        std::thread::sleep(Duration::from_millis(100));
        let id = child.0.id().to_string();
        let tell = |signal: &str| {
            let told = Command::new("kill").args([signal, &id]).status();
            assert!(told.unwrap().success(), "{signal}");
        };
        tell("-STOP");
        servers.release();
        std::thread::sleep(stage.freeze());
        tell("-CONT");
        let mut rest = String::new();
        said.read_to_string(&mut rest).unwrap();
        let alive = format!("{ALIVE}{TIMES}.");
        assert!(rest.contains(&alive), "{kind}, {what}: {rest}");
    }

    #[test]
    fn a_stopped_process_hears_the_answer_to_its_hello() {
        check(false, Stage::Connecting);
    }

    #[test]
    fn a_stopped_process_hears_the_answer_to_its_hello_under_one_machine() {
        check(true, Stage::Connecting);
    }

    #[test]
    fn a_stopped_process_hears_the_sign_of_life() {
        check(false, Stage::Asking);
    }

    #[test]
    fn a_stopped_process_hears_the_sign_of_life_under_one_machine() {
        check(true, Stage::Asking);
    }
}
