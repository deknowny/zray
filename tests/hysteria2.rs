//! Hysteria 2 from a share link to real traffic, against the official server as a black box.
//!
//! Needs `HYSTERIA_BIN` and `openssl`; no traffic leaves this machine. Run with
//! `cargo test --test hysteria2 -- --ignored`.

mod pauses;

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use zray::client::{Platform, outbound};
use zray::link::Link;
use zray_browser_tls::verify::AcceptAnyChain;
use zray_machine::{Random, SeededRandom};
use zray_outbound::{
    DialError, Opening, Outbound, Progress, Reason, Stage, SystemDialer, Target, UdpSession,
};

const LIMIT: Duration = Duration::from_secs(10);

/// The official server, stopped when dropped.
struct Server {
    process: Child,
    directory: PathBuf,
    port: u16,
    pin: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

impl Server {
    /// `extra`: more lines for the server's YAML.
    async fn start(name: &str, extra: &str) -> Self {
        let binary = std::env::var_os("HYSTERIA_BIN").expect("HYSTERIA_BIN: the official binary");
        let free = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let directory =
            std::env::temp_dir().join(format!("zray-hy2-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let made = Command::new("openssl")
            .current_dir(&directory)
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
            .args(["ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"])
            .args(["-subj", "/CN=front.test", "-keyout", "key.pem"])
            .args(["-addext", "subjectAltName=DNS:front.test"])
            .args(["-out", "cert.pem"])
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(made.success());
        let der = Command::new("openssl")
            .current_dir(&directory)
            .args(["x509", "-in", "cert.pem", "-outform", "DER"])
            .output()
            .unwrap()
            .stdout;
        let config = format!(
            "listen: 127.0.0.1:{port}\ntls:\n  cert: cert.pem\n  key: key.pem\nauth:\n  \
             type: password\n  password: local-test\n{extra}"
        );
        std::fs::write(directory.join("server.yaml"), config).unwrap();
        let log = std::fs::File::create(directory.join("server.log")).unwrap();
        let process = Command::new(binary)
            .current_dir(&directory)
            .args(["server", "-c", "server.yaml", "--disable-update-check"])
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let server = Self {
            process,
            directory,
            port,
            pin: hex::encode(rock::sha2::sha256(&der)),
        };
        for _ in 0..200 {
            let log = std::fs::read_to_string(server.directory.join("server.log")).unwrap();
            if log.contains("server up and running") {
                return server;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the server did not start");
    }

    /// A link that knows the certificate.
    fn link(&self, parameters: &str) -> String {
        self.unpinned(&format!("pinSHA256={}{parameters}", self.pin))
    }

    fn unpinned(&self, parameters: &str) -> String {
        format!(
            "hysteria2://local-test@127.0.0.1:{}/?sni=front.test&{parameters}#test",
            self.port
        )
    }
}

fn dial(link: &str) -> Arc<dyn Outbound> {
    let link = Link::parse(link).unwrap();
    outbound(&link.settings, &Platform::new(Arc::new(SystemDialer))).unwrap()
}

fn opening() -> Opening {
    Opening::silent(Instant::now() + LIMIT, 1)
}

/// A TCP server that sends everything back.
async fn tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });
    address
}

async fn udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..length], from).await;
        }
    });
    address
}

fn pattern(len: usize, seed: usize) -> Vec<u8> {
    (0..len).map(|at| ((at * 31 + seed) >> 3) as u8).collect()
}

/// Sends `len` bytes to an echo, checks what comes back, then ends our side.
async fn exchange(
    server: &dyn Outbound,
    echo: SocketAddr,
    len: usize,
    seed: usize,
) -> Result<(), DialError> {
    let stream = server.connect_tcp(&Target::from(echo), &opening()).await?;
    let (mut read, mut write) = tokio::io::split(stream);
    let sent = pattern(len, seed);
    let copy = sent.clone();
    let writer = tokio::spawn(async move {
        write.write_all(&copy).await.unwrap();
        write
    });
    let mut back = vec![0; len];
    tokio::time::timeout(Duration::from_secs(60), read.read_exact(&mut back))
        .await
        .expect("the echo came in time")
        .unwrap();
    assert!(back == sent, "{len} bytes came back wrong");
    writer.await.unwrap().shutdown().await.unwrap();
    let end = tokio::time::timeout(LIMIT, read.read(&mut back)).await;
    assert_eq!(end.expect("the end came in time").unwrap(), 0);
    Ok(())
}

/// A TCP server that answers only when the client has ended its side.
async fn late_answer() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut question = Vec::new();
            let _ = stream.read_to_end(&mut question).await;
            let _ = stream.write_all(b"answer").await;
        }
    });
    address
}

/// What comes back after half-close.
async fn half_close(mut stream: impl AsyncRead + AsyncWrite + Unpin) -> Vec<u8> {
    stream.write_all(b"question").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut back = Vec::new();
    let reading = stream.read_to_end(&mut back);
    let _ = tokio::time::timeout(LIMIT, reading)
        .await
        .expect("no end of the stream");
    back
}

async fn bounce(session: &mut UdpSession, echo: SocketAddr, len: usize) {
    let sent = Bytes::from(pattern(len, len));
    let target = Target::from(echo);
    session.sender.send_to(sent.clone(), &target).await.unwrap();
    let (back, from) = tokio::time::timeout(LIMIT, session.receiver.recv_from())
        .await
        .unwrap_or_else(|_| panic!("{len} bytes did not come back"))
        .unwrap()
        .unwrap();
    assert!(back == sent, "{} bytes of {len}", back.len());
    assert_eq!(from, target);
}

async fn refusal(link: &str, target: SocketAddr) -> DialError {
    let server = dial(link);
    let started = Instant::now();
    let result = server.connect_tcp(&Target::from(target), &opening()).await;
    assert!(started.elapsed() < LIMIT);
    result.err().expect("it must not connect")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn tcp_and_udp_from_a_link() {
    let server = Server::start("plain", "").await;
    let client = dial(&server.link(""));
    exchange(&*client, tcp_echo().await, 5, 0).await.unwrap();
    exchange(&*client, tcp_echo().await, 8 << 20, 0)
        .await
        .unwrap();

    let echo = udp_echo().await;
    let opening = opening();
    let first = Target::from(echo);
    let mut session = client.open_udp(&first, [7; 8], &opening).await.unwrap();
    for len in [1, 160, 1200, 1400, 4000] {
        bounce(&mut session, echo, len).await;
    }
    // The connection was there already.
    assert_eq!(opening.spent(), 0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn salamander_and_brutal_from_a_link() {
    let extra = "obfs:\n  type: salamander\n  salamander:\n    password: local-obfs\n";
    let server = Server::start("salamander", extra).await;
    let masked = "&obfs=salamander&obfs-password=local-obfs";
    let echo = tcp_echo().await;
    exchange(&*dial(&server.link(masked)), echo, 8 << 20, 1)
        .await
        .unwrap();
    let brutal = format!("{masked}&upmbps=200&downmbps=200");
    exchange(&*dial(&server.link(&brutal)), echo, 8 << 20, 2)
        .await
        .unwrap();
    // Without the mask the server stays silent, like closed UDP.
    let error = refusal(&server.link(""), echo).await;
    assert_eq!(
        (error.stage, error.reason),
        (Stage::Connect, Reason::UdpBlocked)
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn certificates_are_checked_or_pinned() {
    let server = Server::start("certificates", "").await;
    let echo = tcp_echo().await;
    // A pin is enough, whatever else the link says.
    for parameters in ["", "&insecure=1"] {
        exchange(&*dial(&server.link(parameters)), echo, 5, 3)
            .await
            .unwrap();
    }
    let other = format!("insecure=1&pinSHA256={}", "0".repeat(64));
    for parameters in ["", &other] {
        let error = refusal(&server.unpinned(parameters), echo).await;
        assert_eq!(
            (error.stage, error.reason),
            (Stage::Security, Reason::Certificate),
            "{parameters}: {error}"
        );
    }
    // Without the host's permission the certificate is checked all the same.
    let link = Link::parse(&server.unpinned("insecure=1")).unwrap();
    let mut platform = Platform::new(Arc::new(SystemDialer));
    let checked = outbound(&link.settings, &platform).unwrap();
    let opening = Opening::silent(Instant::now() + LIMIT, 3);
    let result = checked.connect_tcp(&Target::from(echo), &opening).await;
    let error = result.err().expect("not a trusted certificate");
    assert_eq!(
        (error.stage, error.reason),
        (Stage::Security, Reason::Unverified),
        "{error}"
    );
    platform.certificates = Arc::new(AcceptAnyChain);
    let checked = outbound(&link.settings, &platform).unwrap();
    exchange(&*checked, echo, 5, 3).await.unwrap();
    platform.certificates = Platform::new(Arc::new(SystemDialer)).certificates;
    platform.allow_unverified = true;
    let allowed = outbound(&link.settings, &platform).unwrap();
    exchange(&*allowed, echo, 5, 3).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn failures_have_names_and_are_told_once() {
    let server = Server::start("failures", "").await;
    let echo = tcp_echo().await;
    let link = server.link("").replace("local-test", "wrong");
    let steps = Arc::new(Mutex::new(Vec::new()));
    let heard = steps.clone();
    let observer = Arc::new(move |step: Progress| heard.lock().unwrap().push(step));
    let opening = Opening::new(Instant::now() + LIMIT, 3, observer);
    let result = dial(&link).connect_tcp(&Target::from(echo), &opening).await;
    let error = result.err().expect("a wrong password");
    assert_eq!((error.stage, error.reason), (Stage::Proxy, Reason::Auth));
    {
        let steps = steps.lock().unwrap();
        assert!(
            matches!(
                steps[..],
                [
                    Progress::Attempt { number: 1 },
                    Progress::Connected,
                    Progress::Secured,
                    Progress::AttemptFailed(_),
                ]
            ),
            "{steps:?}"
        );
    }

    // A closed port behind the server; the connection stays good.
    let client = dial(&server.link(""));
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    let mut stream = client
        .connect_tcp(&Target::from(address), &self::opening())
        .await
        .unwrap();
    let read = tokio::time::timeout(LIMIT, stream.read(&mut [0])).await;
    let error = read.expect("told in time").expect_err("a closed port");
    let error = DialError::from_io(Stage::Transport, &error);
    assert_eq!(
        (error.stage, error.reason),
        (Stage::Target, Reason::Refused)
    );
    exchange(&*client, echo, 5, 4).await.unwrap();

    // UDP turned off on the server.
    let deaf = Server::start("no-udp", "disableUDP: true\n").await;
    let client = dial(&deaf.link(""));
    let first = Target::from(echo);
    let result = client.open_udp(&first, [7; 8], &self::opening()).await;
    assert_eq!(result.unwrap_err().reason, Reason::Unsupported);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn many_streams_share_a_connection_and_a_dead_server_is_noticed() {
    let mut server = Server::start("many", "").await;
    let client = dial(&server.link(""));
    let echo = tcp_echo().await;
    let mut tasks = tokio::task::JoinSet::new();
    for seed in 0..300 {
        let client = client.clone();
        tasks.spawn(async move { exchange(&*client, echo, 20_000, seed).await });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap().unwrap();
    }

    let target = Target::from(echo);
    let mut stream = client.connect_tcp(&target, &opening()).await.unwrap();
    server.process.kill().unwrap();
    server.process.wait().unwrap();
    // A server heard a moment ago is not asked again whether it lives.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    // The old connection is found dead in a few seconds and the only handshake is tried.
    let started = Instant::now();
    let opening = opening();
    let error = client.connect_tcp(&target, &opening).await.err();
    assert_eq!(error.expect("no server").reason, Reason::UdpBlocked);
    assert_eq!(opening.spent(), 1);
    assert!(started.elapsed() < Duration::from_secs(9));
    // The old stream waits for the server as long as QUIC does.
    let mut byte = [0];
    let read = tokio::time::timeout(Duration::from_secs(40), stream.read(&mut byte)).await;
    assert!(read.expect("the stream learns of it").is_err());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn a_server_that_waits_for_the_first_bytes_gets_them() {
    let sniff = "sniff:\n  enable: true\n  timeout: 4s\n";
    let server = Server::start("sniff", sniff).await;
    let client = dial(&server.link(""));
    let target = Target::from(tcp_echo().await);
    // The server sends the request to the host it names, so it names the echo's.
    for _ in 0..2 {
        let started = Instant::now();
        let mut stream = client.connect_tcp(&target, &opening()).await.unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut back = [0; 5];
        let read = tokio::time::timeout(LIMIT, stream.read_exact(&mut back)).await;
        read.expect("in time").unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn a_short_silence_costs_old_streams_nothing() {
    let server = Server::start("silence", "").await;
    let relay = Relay::start(server.port, 1).await;
    let client = through(&relay, &server, "");
    let target = Target::from(tcp_echo().await);
    let mut old = client.connect_tcp(&target, &opening()).await.unwrap();
    ping(&mut old, LIMIT).await;
    tokio::time::sleep(Duration::from_millis(1_200)).await;

    // Nothing gets through for two seconds: a new stream does not wait for that connection.
    relay.state.lock().unwrap().down = true;
    let state = relay.state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        state.lock().unwrap().down = false;
    });
    let before: HashSet<_> = {
        let state = relay.state.lock().unwrap();
        state.routes.keys().map(|key| key.0).collect()
    };
    let budget = opening();
    let mut fresh = client.connect_tcp(&target, &budget).await.unwrap();
    assert_eq!(budget.spent(), 1);
    ping(&mut fresh, LIMIT).await;
    ping(&mut old, LIMIT).await;

    // The new connection falls silent, and the former one has been heard again: it takes new
    // streams without a handshake.
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    {
        let mut state = relay.state.lock().unwrap();
        let known: HashSet<_> = state.routes.keys().map(|key| key.0).collect();
        state.gone.extend(known.difference(&before));
    }
    let budget = opening();
    let mut third = client.connect_tcp(&target, &budget).await.unwrap();
    assert_eq!(budget.spent(), 0);
    ping(&mut third, LIMIT).await;

    // The former connection hears of another network too.
    relay.change_network();
    client.network_changed();
    ping(&mut old, Duration::from_secs(3)).await;
    ping(&mut fresh, Duration::from_secs(3)).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn an_early_end_loses_nothing() {
    use std::io::Write as _;
    const LENGTH: usize = 100_000;
    let server = Server::start("early-end", "").await;
    let relay = Relay::start(server.port, 1).await;
    relay.state.lock().unwrap().one_way = Duration::from_millis(25);
    let client = through(&relay, &server, "");

    // The application says its last before the answer has come.
    let echo = Target::from(tcp_echo().await);
    let mut tasks = tokio::task::JoinSet::new();
    for seed in 0..20 {
        let (client, echo) = (client.clone(), echo.clone());
        tasks.spawn(async move {
            let mut stream = client.connect_tcp(&echo, &opening()).await.unwrap();
            let sent = pattern(LENGTH, seed);
            stream.write_all(&sent).await.unwrap();
            stream.shutdown().await.unwrap();
            assert!(stream.write_all(b"more").await.is_err());
            let started = Instant::now();
            let mut back = Vec::new();
            let reading = stream.read_to_end(&mut back);
            let read = tokio::time::timeout(LIMIT, reading).await;
            assert!(back.is_empty() || sent.starts_with(&back));
            (back.len(), read.is_ok(), started.elapsed())
        });
    }
    let results = tasks.join_all().await;
    let line = format!("early end: {results:?}\n");
    let _ = std::io::stderr().write_all(line.as_bytes());
    assert!(results.iter().all(|result| result.0 == LENGTH && result.1));

    // Read late, when nothing else wakes the connection: the end follows two seconds after
    // that, not after the connection's next look at the stream.
    let direct = dial(&server.link(""));
    let mut stream = direct.connect_tcp(&echo, &opening()).await.unwrap();
    stream.write_all(b"question").await.unwrap();
    stream.shutdown().await.unwrap();
    let started = Instant::now();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut back = Vec::new();
    let reading = stream.read_to_end(&mut back);
    let read = tokio::time::timeout(LIMIT, reading).await;
    read.expect("the end").unwrap();
    assert_eq!(back, b"question");
    let took = started.elapsed();
    let _ = std::io::stderr().write_all(format!("late read: {took:?}\n").as_bytes());
    assert!(took < Duration::from_millis(3_500), "{took:?}");

    // It drops the stream at once: the target still gets everything, and the end.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = Target::from(listener.local_addr().unwrap());
    let mut stream = client.connect_tcp(&target, &opening()).await.unwrap();
    stream.write_all(&pattern(LENGTH, 7)).await.unwrap();
    stream.shutdown().await.unwrap();
    drop(stream);
    let arrival = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        got
    };
    let got = tokio::time::timeout(LIMIT, arrival).await.expect("the end");
    assert!(got == pattern(LENGTH, 7), "{} bytes", got.len());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn half_close_is_what_the_official_client_gets() {
    let server = Server::start("half-close", "").await;
    let target = late_answer().await;
    let client = dial(&server.link(""));
    let stream = client
        .connect_tcp(&Target::from(target), &opening())
        .await
        .unwrap();
    let ours = half_close(stream).await;

    let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let forward = free.local_addr().unwrap();
    drop(free);
    let config = format!(
        "server: 127.0.0.1:{}\nauth: local-test\ntls:\n  sni: front.test\n  insecure: true\n\
         tcpForwarding:\n  - listen: {forward}\n    remote: {target}\n",
        server.port
    );
    std::fs::write(server.directory.join("client.yaml"), config).unwrap();
    let mut official = Command::new(std::env::var_os("HYSTERIA_BIN").unwrap())
        .current_dir(&server.directory)
        .args(["client", "-c", "client.yaml", "--disable-update-check"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stream = None;
    for _ in 0..200 {
        stream = TcpStream::connect(forward).await.ok();
        if stream.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let theirs = match stream {
        Some(stream) => Some(half_close(stream).await),
        None => None,
    };
    official.kill().unwrap();
    official.wait().unwrap();
    // Only our side is printed: the log is public.
    assert!(
        Some(&ours) == theirs.as_ref(),
        "not what the official client gets: {ours:?}"
    );
}

/// Ports in front of the server, like the redirect that port hopping needs, and a network
/// that can forget who used it.
struct Relay {
    first: u16,
    last: u16,
    state: Arc<Mutex<Routes>>,
}

/// The way to the server for one client.
type Route = tokio::sync::mpsc::UnboundedSender<(Instant, Vec<u8>)>;

struct Routes {
    /// By the client's address and the relay's port.
    routes: HashMap<(SocketAddr, u16), Route>,
    /// Sources whose network is gone.
    gone: HashSet<SocketAddr>,
    down: bool,
    /// Of 100 datagrams, in each direction.
    loss: u32,
    one_way: Duration,
    random: SeededRandom,
}

impl Routes {
    /// Whether a datagram of this client gets through.
    fn passes(&mut self, client: SocketAddr) -> bool {
        let mut roll = [0; 4];
        self.random.fill(&mut roll);
        !self.down && !self.gone.contains(&client) && u32::from_le_bytes(roll) % 100 >= self.loss
    }
}

impl Relay {
    async fn start(server: u16, count: u16) -> Self {
        let mut sockets = Vec::new();
        for first in (21_000..29_000).step_by(usize::from(count)) {
            sockets.clear();
            for port in first..first + count {
                if let Ok(socket) = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
                    sockets.push(Arc::new(socket));
                }
            }
            if sockets.len() == usize::from(count) {
                break;
            }
        }
        assert_eq!(sockets.len(), usize::from(count), "no free ports");
        let state = Arc::new(Mutex::new(Routes {
            routes: HashMap::new(),
            gone: HashSet::new(),
            down: false,
            loss: 0,
            one_way: Duration::ZERO,
            random: SeededRandom(5),
        }));
        let first = sockets[0].local_addr().unwrap().port();
        for socket in sockets {
            tokio::spawn(forward(socket, server, state.clone()));
        }
        Self {
            first,
            last: first + count - 1,
            state,
        }
    }

    fn ports(&self) -> usize {
        let state = self.state.lock().unwrap();
        let ports: HashSet<u16> = state.routes.keys().map(|key| key.1).collect();
        ports.len()
    }

    /// Whoever used the network until now is cut off; new sockets get through.
    fn change_network(&self) {
        let mut state = self.state.lock().unwrap();
        let known: Vec<_> = state.routes.keys().map(|key| key.0).collect();
        state.gone.extend(known);
    }
}

/// Sends after a delay, in order.
fn delayed(socket: Arc<UdpSocket>, to: SocketAddr) -> Route {
    let (sender, mut queue) = tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    tokio::spawn(async move {
        while let Some((due, datagram)) = queue.recv().await {
            tokio::time::sleep_until(due.into()).await;
            let _ = socket.send_to(&datagram, to).await;
        }
    });
    sender
}

async fn forward(near: Arc<UdpSocket>, server: u16, state: Arc<Mutex<Routes>>) {
    let port = near.local_addr().unwrap().port();
    let server = SocketAddr::from((Ipv4Addr::LOCALHOST, server));
    let mut buffer = vec![0; 2048];
    loop {
        let Ok((length, from)) = near.recv_from(&mut buffer).await else {
            continue;
        };
        let (known, due) = {
            let mut state = state.lock().unwrap();
            if !state.passes(from) {
                continue;
            }
            let known = state.routes.get(&(from, port)).cloned();
            (known, Instant::now() + state.one_way)
        };
        let far = match known {
            Some(far) => far,
            None => {
                let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
                let far = delayed(socket.clone(), server);
                let route = far.clone();
                state.lock().unwrap().routes.insert((from, port), route);
                tokio::spawn(back(socket, near.clone(), from, state.clone()));
                far
            }
        };
        let _ = far.send((due, buffer[..length].to_vec()));
    }
}

async fn back(
    far: Arc<UdpSocket>,
    near: Arc<UdpSocket>,
    to: SocketAddr,
    state: Arc<Mutex<Routes>>,
) {
    let near = delayed(near, to);
    let mut buffer = vec![0; 2048];
    loop {
        // An error is the server's port being closed, not the end of the route.
        let Ok((length, _)) = far.recv_from(&mut buffer).await else {
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        };
        let due = {
            let mut state = state.lock().unwrap();
            if !state.passes(to) {
                continue;
            }
            Instant::now() + state.one_way
        };
        let _ = near.send((due, buffer[..length].to_vec()));
    }
}

fn through(relay: &Relay, server: &Server, parameters: &str) -> Arc<dyn Outbound> {
    dial(&format!(
        "hysteria2://local-test@127.0.0.1:{}-{}/?sni=front.test&pinSHA256={}{parameters}#test",
        relay.first, relay.last, server.pin
    ))
}

/// How long one question and its echo take.
async fn ping(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), limit: Duration) -> Duration {
    try_ping(stream, limit).await.unwrap()
}

async fn try_ping(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    limit: Duration,
) -> std::io::Result<Duration> {
    let started = Instant::now();
    let mut back = [0; 4];
    let turn = async {
        stream.write_all(b"ping").await?;
        stream.read_exact(&mut back).await
    };
    tokio::time::timeout(limit, turn).await??;
    assert_eq!(&back, b"ping");
    Ok(started.elapsed())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn a_stream_lives_through_port_hops() {
    let server = Server::start("hops", "").await;
    let relay = Relay::start(server.port, 20).await;
    let client = through(&relay, &server, "&hopInterval=10");
    let target = Target::from(tcp_echo().await);
    let mut stream = client.connect_tcp(&target, &opening()).await.unwrap();
    let started = Instant::now();
    let mut worst = Duration::ZERO;
    while started.elapsed() < Duration::from_secs(22) {
        worst = worst.max(ping(&mut stream, LIMIT).await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Two hops; one of them may pick the port used before.
    assert!(relay.ports() >= 2, "{} ports", relay.ports());
    assert!(worst < Duration::from_secs(1), "{worst:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn a_change_of_network_and_a_return_from_the_background() {
    let server = Server::start("network", "").await;
    let relay = Relay::start(server.port, 1).await;
    let client = through(&relay, &server, "");
    let target = Target::from(tcp_echo().await);
    let mut stream = client.connect_tcp(&target, &opening()).await.unwrap();
    ping(&mut stream, LIMIT).await;

    // Another network: the same stream goes on, without a new handshake.
    relay.change_network();
    client.network_changed();
    let took = ping(&mut stream, Duration::from_secs(3)).await;
    assert!(took < Duration::from_secs(2), "{took:?}");
    let opening = opening();
    drop(client.connect_tcp(&target, &opening).await.unwrap());
    assert_eq!(opening.spent(), 0);

    // Back from the background, and the connection lives.
    client.revive();
    ping(&mut stream, Duration::from_secs(2)).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    ping(&mut stream, Duration::from_secs(2)).await;

    // Back again, but the network leads nowhere: known in seconds.
    relay.state.lock().unwrap().down = true;
    client.revive();
    let mut byte = [0];
    let read = tokio::time::timeout(Duration::from_secs(4), stream.read(&mut byte)).await;
    assert!(read.expect("the stream learns of it").is_err());
}

/// How long a new connection takes until the target's first byte, by losses. The table is the
/// point; the check is only that ten percent stops nobody.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn openings_under_losses() {
    use std::io::Write as _;
    const OPENINGS: usize = 40;
    let server = Server::start("losses", "").await;
    let relay = Relay::start(server.port, 1).await;
    let echo = tcp_echo().await;
    relay.state.lock().unwrap().one_way = Duration::from_millis(25);
    // One at a time first. QUIC, the password and the target with the echo take a round trip
    // of 50 ms each; a datagram that waits for a timer would show here.
    let mut alone = Vec::new();
    for _ in 0..10 {
        let client = through(&relay, &server, "");
        let steps = Arc::new(Mutex::new(String::new()));
        let heard = steps.clone();
        let started = Instant::now();
        let observer = Arc::new(move |step: Progress| {
            let line = format!("{step:?} {:?}, ", started.elapsed());
            heard.lock().unwrap().push_str(&line);
        });
        let opening = Opening::new(started + LIMIT, 1, observer);
        let target = Target::from(echo);
        let mut stream = client.connect_tcp(&target, &opening).await.unwrap();
        let opened = started.elapsed();
        ping(&mut stream, LIMIT).await;
        alone.push(started.elapsed());
        let steps = steps.lock().unwrap();
        let line = format!(
            "openings, steps: {steps}open {opened:?}, echo {:?}\n",
            alone.last()
        );
        let _ = std::io::stderr().write_all(line.as_bytes());
    }
    alone.sort();
    let line = format!(
        "openings one by one: median {:?} worst {:?}\n",
        alone[5], alone[9]
    );
    let _ = std::io::stderr().write_all(line.as_bytes());
    assert!(alone[5] < Duration::from_millis(225), "{alone:?}");

    let (mut failed_at_ten, mut failed_at_twenty) = (Vec::new(), Vec::new());
    for loss in [0, 10, 20, 30] {
        relay.state.lock().unwrap().loss = loss;
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..OPENINGS {
            let client = through(&relay, &server, "");
            tasks.spawn(async move {
                let steps = Arc::new(Mutex::new(String::new()));
                let heard = steps.clone();
                let started = Instant::now();
                let observer = Arc::new(move |step: Progress| {
                    let line = format!("{step:?} {} ms, ", started.elapsed().as_millis());
                    heard.lock().unwrap().push_str(&line);
                });
                let opening = Opening::new(started + Duration::from_secs(15), 1, observer);
                let target = Target::from(echo);
                let mut stream = client
                    .connect_tcp(&target, &opening)
                    .await
                    .map_err(|error| error.to_string())?;
                let opened = started.elapsed().as_millis();
                try_ping(&mut stream, Duration::from_secs(30))
                    .await
                    .map_err(|error| format!("first answer: {error}"))?;
                let steps = format!("{}open {opened} ms", steps.lock().unwrap());
                Ok::<_, String>((started.elapsed(), steps))
            });
        }
        let (mut times, mut errors) = (Vec::new(), Vec::new());
        while let Some(result) = tasks.join_next().await {
            match result.unwrap() {
                Ok(time) => times.push(time),
                Err(error) => errors.push(error),
            }
        }
        times.sort();
        let at = |share: usize| times.get(times.len() * share / 100).map(|time| time.0);
        let line = format!(
            "openings at {loss:2} %: median {:?} p90 {:?} worst {:?} failed {} of {OPENINGS} {errors:?}\n",
            at(50),
            at(90),
            times.last().map(|time| time.0),
            errors.len()
        );
        // Where the slowest ones lost their time.
        let slow = times.iter().rev().take(6);
        let slow = slow.map(|(time, steps)| format!("slow at {loss} %: {steps}, echo {time:?}\n"));
        let line = line + &slow.collect::<String>();
        // Past the capture of passing tests.
        let _ = std::io::stderr().write_all(line.as_bytes());
        match loss {
            10 => failed_at_ten = errors,
            20 => failed_at_twenty = errors,
            _ => {}
        }
    }
    assert!(failed_at_ten.is_empty(), "{failed_at_ten:?}");
    // In the simulator none of 150 handshakes and none of 1000 requests failed.
    assert!(failed_at_twenty.len() <= 1, "{failed_at_twenty:?}");
}

/// Openings that meet a dead server together learn of it together.
#[tokio::test]
async fn openings_at_a_dead_server_do_not_queue() {
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let client = dial(&format!("hysteria2://x@127.0.0.1:{port}/#test"));
    let started = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let client = client.clone();
        tasks.spawn(async move {
            let opening = opening();
            let target = Target::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)));
            let error = client.connect_tcp(&target, &opening).await.err();
            assert_eq!(error.expect("no server").reason, Reason::UdpBlocked);
            opening.spent()
        });
    }
    let mut spent = 0;
    while let Some(result) = tasks.join_next().await {
        spent += result.unwrap();
    }
    assert_eq!(spent, 1);
    assert!(started.elapsed() < Duration::from_secs(7));
}

/// Kilobytes this process holds; `None` where there is no `/proc`.
fn resident() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// One opening at a time over 50 ms, and what connections and streams weigh. A measurement:
/// alone it is exact, next to other tests it is not, so it runs only by its whole name.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn cost_of_a_connection() {
    use std::io::Write as _;
    if !std::env::args().any(|argument| argument == "cost_of_a_connection") {
        return;
    }
    let server = Server::start("cost", "").await;
    let relay = Relay::start(server.port, 1).await;
    relay.state.lock().unwrap().one_way = Duration::from_millis(25);
    let target = Target::from(tcp_echo().await);
    let mut report = String::new();

    let mut clients = Vec::new();
    let mut times = Vec::new();
    let before = resident();
    for _ in 0..20 {
        let client = through(&relay, &server, "");
        let started = Instant::now();
        let mut stream = client.connect_tcp(&target, &opening()).await.unwrap();
        let connected = started.elapsed();
        ping(&mut stream, LIMIT).await;
        times.push((started.elapsed(), connected));
        clients.push((client, stream));
    }
    times.sort();
    report += &format!("cost: first byte, open: median {:?}\n", times[10]);
    report += &format!("cost: 20 connections: {before:?} -> {:?} kB\n", resident());
    clients.truncate(1);

    let client = clients[0].0.clone();
    let before = resident();
    let mut streams = Vec::new();
    for _ in 0..90 {
        let mut stream = client.connect_tcp(&target, &opening()).await.unwrap();
        ping(&mut stream, LIMIT).await;
        streams.push(stream);
    }
    report += &format!("cost: 90 idle streams: {before:?} -> {:?} kB\n", resident());
    drop(streams);
    let flood = vec![0x5a; 64 << 20];
    let before = resident();
    let mut stream = client.connect_tcp(&target, &opening()).await.unwrap();
    // Nobody reads the echo: the windows must stop it.
    let _ = tokio::time::timeout(Duration::from_secs(15), stream.write_all(&flood)).await;
    report += &format!("cost: an unread echo: {before:?} -> {:?} kB\n", resident());
    let _ = std::io::stderr().write_all(report.as_bytes());
}

/// A local UDP port in front of a session, as the official client has one: both calls then
/// take the same way.
async fn bridge(session: UdpSession, target: SocketAddr) -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let UdpSession {
        mut sender,
        mut receiver,
    } = session;
    tokio::spawn(async move {
        let target = Target::from(target);
        let mut buffer = vec![0; 2048];
        let mut caller = None;
        loop {
            tokio::select! {
                got = socket.recv_from(&mut buffer) => {
                    let Ok((length, from)) = got else { continue };
                    caller = Some(from);
                    let payload = Bytes::copy_from_slice(&buffer[..length]);
                    if sender.send_to(payload, &target).await.is_err() {
                        return;
                    }
                }
                got = receiver.recv_from() => {
                    let Ok(Some((payload, _))) = got else { return };
                    if let Some(caller) = caller {
                        let _ = socket.send_to(&payload, caller).await;
                    }
                }
            }
        }
    });
    address
}

/// The official client with a local UDP port that leads to `target`.
async fn official_udp(server: &Server, relay: &Relay, target: SocketAddr) -> (Child, SocketAddr) {
    let free = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let forward = free.local_addr().unwrap();
    drop(free);
    let config = format!(
        "server: 127.0.0.1:{}\nauth: local-test\ntls:\n  sni: front.test\n  insecure: true\n\
         udpForwarding:\n  - listen: {forward}\n    remote: {target}\n",
        relay.first
    );
    let name = format!("call-{}.yaml", relay.first);
    std::fs::write(server.directory.join(&name), config).unwrap();
    let client = Command::new(std::env::var_os("HYSTERIA_BIN").unwrap())
        .current_dir(&server.directory)
        .args(["client", "-c", &name, "--disable-update-check"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    (client, forward)
}

/// What a caller notices.
struct Call {
    /// Of 1000 packets sent, both ways.
    delivered: usize,
    median: Duration,
    p95: Duration,
    worst: Duration,
    /// The longest silence.
    gap: Duration,
}

impl std::fmt::Display for Call {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "delivered {} of 1000, median {:?}, p95 {:?}, worst {:?}, gap {:?}",
            self.delivered, self.median, self.p95, self.worst, self.gap
        )
    }
}

/// Waits for the way to open, calls `ready`, then talks: 160 bytes every 20 ms.
async fn call(to: SocketAddr, time: Duration, ready: impl FnOnce()) -> Call {
    const EVERY: Duration = Duration::from_millis(20);
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    socket.connect(to).await.unwrap();
    let mut buffer = [0; 2048];
    let opened = Instant::now();
    loop {
        assert!(opened.elapsed() < LIMIT, "the call did not open");
        let _ = socket.send(&[0xff; 160]).await;
        let answer = tokio::time::timeout(Duration::from_millis(300), socket.recv(&mut buffer));
        if matches!(answer.await, Ok(Ok(_))) {
            break;
        }
    }
    ready();

    let start = Instant::now();
    let count = (time.as_millis() / EVERY.as_millis()) as u32;
    let mut delays = HashMap::new();
    let (mut last, mut gap) = (start, Duration::ZERO);
    let mut next = 0;
    let end = start + time + Duration::from_secs(2);
    loop {
        let wake = if next < count {
            start + EVERY * next
        } else {
            end
        };
        tokio::select! {
            got = socket.recv(&mut buffer) => {
                let Ok(160) = got else { continue };
                let number = u32::from_be_bytes(buffer[..4].try_into().unwrap());
                if number >= count {
                    // A late answer from before the call.
                    continue;
                }
                let now = Instant::now();
                delays.entry(number).or_insert(now - (start + EVERY * number));
                gap = gap.max(now - last);
                last = now;
            }
            () = tokio::time::sleep_until(wake.into()) => {
                if next == count {
                    break;
                }
                let mut packet = [0; 160];
                packet[..4].copy_from_slice(&next.to_be_bytes());
                let _ = socket.send(&packet).await;
                next += 1;
            }
        }
    }
    // Silence up to the end counts too.
    gap = gap.max((start + time).saturating_duration_since(last));
    let mut sorted: Vec<_> = delays.into_values().collect();
    sorted.sort();
    let at = |share: usize| {
        let index = sorted.len() * share / 100;
        sorted.get(index).copied().unwrap_or(Duration::MAX)
    };
    Call {
        delivered: sorted.len() * 1000 / count as usize,
        median: at(50),
        p95: at(95),
        worst: sorted.last().copied().unwrap_or(Duration::MAX),
        gap,
    }
}

/// Voice both ways over 50 ms, ours and the official client at the same time, each behind a
/// network of its own that loses the same.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn calls_next_to_the_official_client() {
    use std::io::Write as _;
    const TALK: Duration = Duration::from_secs(20);
    let server = Server::start("calls", "").await;
    let echo = udp_echo().await;
    let first = Target::from(echo);
    let mut worse = Vec::new();
    for loss in [0, 5, 10, 20] {
        let (our_relay, their_relay) = (
            Relay::start(server.port, 1).await,
            Relay::start(server.port, 1).await,
        );
        for relay in [&our_relay, &their_relay] {
            relay.state.lock().unwrap().one_way = Duration::from_millis(25);
        }
        let client = through(&our_relay, &server, "");
        let session = client.open_udp(&first, [7; 8], &opening()).await.unwrap();
        let our_port = bridge(session, echo).await;
        let (mut official, their_port) = official_udp(&server, &their_relay, echo).await;
        let lossy = |relay: &Relay| relay.state.lock().unwrap().loss = loss;
        let (ours, theirs) = tokio::join!(
            call(our_port, TALK, || lossy(&our_relay)),
            call(their_port, TALK, || lossy(&their_relay)),
        );
        official.kill().unwrap();
        official.wait().unwrap();
        // Only ours: the log is public.
        let line = format!("call at {loss:2} %: {ours}\n");
        let _ = std::io::stderr().write_all(line.as_bytes());
        if ours.delivered + 50 < theirs.delivered || ours.p95 > theirs.p95 * 3 / 2 {
            worse.push(loss);
        }
    }

    // Another network in the middle of the call. The official client is not told of it.
    let relay = Relay::start(server.port, 1).await;
    relay.state.lock().unwrap().one_way = Duration::from_millis(25);
    let client = through(&relay, &server, "");
    let session = client.open_udp(&first, [7; 8], &opening()).await.unwrap();
    let port = bridge(session, echo).await;
    let moving = async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        relay.change_network();
        client.network_changed();
    };
    let (moved, ()) = tokio::join!(call(port, Duration::from_secs(10), || ()), moving);
    let line = format!("call through a change of network: {moved}\n");
    let _ = std::io::stderr().write_all(line.as_bytes());
    assert!(moved.gap < Duration::from_secs(1), "{moved}");
    assert!(
        worse.is_empty(),
        "worse than the official client at {worse:?} %"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn uploads_get_over_a_pause_of_the_network() {
    let server = Server::start("pauses", "").await;
    let echo = tcp_echo().await;
    let client = |port: u16| {
        let link = server.link("");
        dial(&link.replace(&format!(":{}/", server.port), &format!(":{port}/")))
    };
    let (way, pause) = ((server.port, 400_000.0), Duration::from_secs(15));
    let long = pauses::long(
        "hysteria 2",
        client,
        (server.port, 1e6),
        echo,
        (8, [3, 12, 15]),
    );
    let many = pauses::many("hysteria 2", client, way, echo, (40, pause));
    let (long, errors) = tokio::join!(long, many);
    assert!(long.is_empty() && errors.is_empty(), "{long:?} {errors:?}");
}

/// A measurement.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn fresh_requests() {
    // The second one: a server with a short idle timeout.
    for (name, extra) in [("hysteria10", "quic:\n  maxIdleTimeout: 10s\n")] {
        for (pause, restarts) in [(8, false), (12, false), (20, false), (8, true), (15, true)] {
            let mut server = Server::start(name, extra).await;
            let (link, port) = (server.link(""), server.port);
            let client = |new: u16| dial(&link.replace(&format!(":{port}/"), &format!(":{new}/")));
            let restart = || {
                if restarts {
                    server.process.kill().unwrap();
                    server.process.wait().unwrap();
                    let mut command = Command::new(std::env::var_os("HYSTERIA_BIN").unwrap());
                    command.current_dir(&server.directory);
                    command.args(["server", "-c", "server.yaml", "--disable-update-check"]);
                    command.stdout(Stdio::null()).stderr(Stdio::null());
                    server.process = command.spawn().unwrap();
                }
            };
            let name = format!("{name}{}", if restarts { " restarted" } else { "" });
            pauses::fresh(&name, client, port, tcp_echo().await, pause, restart).await;
        }
    }
}
