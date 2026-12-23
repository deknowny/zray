//! Hysteria 2 from a share link to real traffic, against the official server as a black box.
//!
//! Needs `HYSTERIA_BIN` and `openssl`; no traffic leaves this machine. Run with
//! `cargo test --test hysteria2 -- --ignored`.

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
    // Any certificate at all: not without the host's permission.
    let link = Link::parse(&server.unpinned("insecure=1")).unwrap();
    let mut platform = Platform::new(Arc::new(SystemDialer));
    let error = outbound(&link.settings, &platform).expect_err("refused");
    assert_eq!(error.reason, Reason::Unverified);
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
    let result = client
        .connect_tcp(&Target::from(address), &self::opening())
        .await;
    assert_eq!(result.err().expect("a closed port").stage, Stage::Target);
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
    // The old connection is found dead in a few seconds and the only handshake is tried.
    let started = Instant::now();
    let opening = opening();
    let error = client.connect_tcp(&target, &opening).await.err();
    assert_eq!(error.expect("no server").reason, Reason::UdpBlocked);
    assert_eq!(opening.spent(), 1);
    assert!(started.elapsed() < Duration::from_secs(9));
    let mut byte = [0];
    let read = tokio::time::timeout(LIMIT, stream.read(&mut byte)).await;
    assert!(read.expect("the stream learns of it").is_err());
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
    eprintln!("after half-close: ours {ours:?}, theirs {theirs:?}");
    assert_eq!(Some(ours), theirs);
}

/// Ports in front of the server, like the redirect that port hopping needs, and a network
/// that can forget who used it.
struct Relay {
    first: u16,
    last: u16,
    state: Arc<Mutex<Routes>>,
}

struct Routes {
    /// Client's address and the relay's port, with the socket towards the server.
    routes: HashMap<(SocketAddr, u16), Arc<UdpSocket>>,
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

async fn forward(near: Arc<UdpSocket>, server: u16, state: Arc<Mutex<Routes>>) {
    let port = near.local_addr().unwrap().port();
    let mut buffer = vec![0; 2048];
    loop {
        let Ok((length, from)) = near.recv_from(&mut buffer).await else {
            continue;
        };
        let (known, one_way) = {
            let mut state = state.lock().unwrap();
            if !state.passes(from) {
                continue;
            }
            (state.routes.get(&(from, port)).cloned(), state.one_way)
        };
        let far = match known {
            Some(far) => far,
            None => {
                let far = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
                far.connect((Ipv4Addr::LOCALHOST, server)).await.unwrap();
                let route = far.clone();
                state.lock().unwrap().routes.insert((from, port), route);
                tokio::spawn(back(far.clone(), near.clone(), from, state.clone()));
                far
            }
        };
        let datagram = buffer[..length].to_vec();
        tokio::spawn(async move {
            tokio::time::sleep(one_way).await;
            let _ = far.send(&datagram).await;
        });
    }
}

async fn back(
    far: Arc<UdpSocket>,
    near: Arc<UdpSocket>,
    to: SocketAddr,
    state: Arc<Mutex<Routes>>,
) {
    let mut buffer = vec![0; 2048];
    loop {
        // An error is the server's port being closed, not the end of the route.
        let Ok(length) = far.recv(&mut buffer).await else {
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        };
        let one_way = {
            let mut state = state.lock().unwrap();
            if !state.passes(to) {
                continue;
            }
            state.one_way
        };
        let (near, datagram) = (near.clone(), buffer[..length].to_vec());
        tokio::spawn(async move {
            tokio::time::sleep(one_way).await;
            let _ = near.send_to(&datagram, to).await;
        });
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
    let started = Instant::now();
    let mut back = [0; 4];
    let turn = async {
        stream.write_all(b"ping").await.unwrap();
        stream.read_exact(&mut back).await.unwrap();
    };
    tokio::time::timeout(limit, turn).await.expect("no echo");
    assert_eq!(&back, b"ping");
    started.elapsed()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn a_stream_lives_through_port_hops() {
    let server = Server::start("hops", "").await;
    let relay = Relay::start(server.port, 20).await;
    let client = through(&relay, &server, "&hopInterval=5");
    let target = Target::from(tcp_echo().await);
    let mut stream = client.connect_tcp(&target, &opening()).await.unwrap();
    let started = Instant::now();
    let mut worst = Duration::ZERO;
    while started.elapsed() < Duration::from_secs(17) {
        worst = worst.max(ping(&mut stream, LIMIT).await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Three hops; two of them may pick a port used before.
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
    let mut failed_at_ten = Vec::new();
    for loss in [0, 10, 20, 30] {
        relay.state.lock().unwrap().loss = loss;
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..OPENINGS {
            let client = through(&relay, &server, "");
            tasks.spawn(async move {
                let started = Instant::now();
                let opening = Opening::silent(started + Duration::from_secs(15), 1);
                let target = Target::from(echo);
                let mut stream = client
                    .connect_tcp(&target, &opening)
                    .await
                    .map_err(|error| error.to_string())?;
                ping(&mut stream, Duration::from_secs(30)).await;
                Ok::<_, String>(started.elapsed())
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
        let at = |share: usize| times.get(times.len() * share / 100).copied();
        let line = format!(
            "openings at {loss:2} %: median {:?} p90 {:?} worst {:?} failed {} of {OPENINGS} {errors:?}\n",
            at(50),
            at(90),
            times.last(),
            errors.len()
        );
        // Past the capture of passing tests.
        let _ = std::io::stderr().write_all(line.as_bytes());
        if loss == 10 {
            failed_at_ten = errors;
        }
    }
    assert!(failed_at_ten.is_empty(), "{failed_at_ten:?}");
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
