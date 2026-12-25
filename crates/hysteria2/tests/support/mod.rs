//! A driver for tests: the client on our QUIC machine over a real UDP socket, and the reference
//! server as a child process.

use std::collections::VecDeque;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use bytes::BytesMut;
use zray_browser_tls::verify::WebPkiVerifier;
use zray_hysteria2::brutal::{BrutalConfig, Rate, Tuning};
use zray_hysteria2::chrome::{self, ChromeHello};
use zray_hysteria2::client::{CLOSE_CODE, Client, Credentials};
use zray_hysteria2::flight::ChromeFlight;
use zray_hysteria2::salamander::{self, Salamander};
use zray_machine::{DialError, Env, PortRange, Random, SeededRandom, Streams};
use zray_quic::congestion::CubicConfig;
use zray_quic::{Config, Event, PacketMask, StreamId};

pub struct Driver {
    /// The socket of a path by its number; a new number means a new socket.
    sockets: Vec<(u64, UdpSocket)>,
    server: IpAddr,
    quic: zray_quic::Quic,
    random: SeededRandom,
    /// Our bandwidth, bytes per second; what came of it with the server.
    send_rate: Option<u64>,
    rate: Rate,
    connected: bool,
    pub client: Client<StreamId>,
    pub streams: Streams,
}

fn env(random: &mut SeededRandom) -> Env<'_> {
    Env {
        now: Instant::now(),
        unix_time: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap(),
        random,
    }
}

impl Driver {
    pub fn new(server: &Server, credentials: Credentials, salamander: Option<&str>) -> Self {
        Self::through(
            server,
            server.address,
            credentials,
            salamander,
            None,
            Tuning::default(),
        )
    }

    /// `address`: the server's, or that of something in between.
    pub fn through(
        server: &Server,
        address: SocketAddr,
        credentials: Credentials,
        salamander: Option<&str>,
        send_rate: Option<u64>,
        tuning: Tuning,
    ) -> Self {
        let (verifier, skipped) =
            WebPkiVerifier::from_der_certificates(std::slice::from_ref(&server.certificate));
        assert_eq!(skipped, 0);
        let rate = Rate::default();
        let overhead = salamander.map_or(0, |_| salamander::OVERHEAD as u16);
        let mut transport = chrome::transport_config(overhead);
        transport.congestion_controller_factory(Arc::new(BrutalConfig {
            rate: rate.clone(),
            ordinary: Arc::new(CubicConfig::default()),
            tuning,
        }));
        let mut random = SeededRandom(1);
        let hello = ChromeHello::new(&mut env(&mut random), Some("localhost"));
        let config = Config {
            verify_name: "localhost".to_owned(),
            verifier: Arc::new(verifier),
            hello: Box::new(hello),
            transport: Arc::new(transport),
            first_id_len: 8,
            mask: Some(match salamander {
                Some(password) => Box::new(Salamander::new(password.as_bytes())),
                None => Box::new(ChromeFlight::default()) as Box<dyn PacketMask>,
            }),
            ports: vec![PortRange {
                first: address.port(),
                last: address.port(),
            }],
            hop_interval: Duration::from_secs(30),
            insists: true,
            pace: rate.pace(),
            deadline: None,
        };
        let quic = zray_quic::Quic::new(config, &mut env(&mut random)).unwrap();
        Self {
            sockets: Vec::new(),
            server: address.ip(),
            quic,
            random,
            send_rate,
            rate,
            connected: false,
            client: Client::new(credentials),
            streams: Streams::default(),
        }
    }

    /// Runs until `done` says so; panics after `limit`.
    pub fn run_until(
        &mut self,
        limit: Duration,
        mut done: impl FnMut(&mut Client<StreamId>, &mut Streams) -> bool,
    ) -> Result<(), DialError> {
        let deadline = Instant::now() + limit;
        loop {
            self.turn()?;
            if done(&mut self.client, &mut self.streams) {
                // What the last call wrote still has to leave.
                return self.turn();
            }
            assert!(Instant::now() < deadline, "nothing for {limit:?}");
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    /// Closes the connection so that the server knows.
    pub fn close(mut self) {
        self.quic
            .close(&mut env(&mut self.random), CLOSE_CODE.into());
        self.transmit();
    }

    /// The connection without Hysteria on it: `step` runs after the handshake, until it says so;
    /// panics after `limit`.
    pub fn run_quic(
        &mut self,
        limit: Duration,
        mut step: impl FnMut(&mut zray_quic::Quic) -> bool,
    ) -> Result<(), DialError> {
        let deadline = Instant::now() + limit;
        loop {
            self.turn_quic()?;
            let is_done = self.connected && step(&mut self.quic);
            self.transmit();
            if is_done {
                return Ok(());
            }
            assert!(Instant::now() < deadline, "nothing for {limit:?}");
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    fn turn_quic(&mut self) -> Result<(), DialError> {
        self.receive();
        self.quic.advance(&mut env(&mut self.random));
        while let Some(event) = self.quic.poll_event() {
            match event {
                Event::Connected => self.connected = true,
                Event::Closed(error) => return Err(error),
                _ => {}
            }
        }
        Ok(())
    }

    fn turn(&mut self) -> Result<(), DialError> {
        self.turn_quic()?;
        if self.connected {
            let before = self.client.accepted();
            let result = self.client.advance(
                &mut env(&mut self.random),
                &mut self.quic,
                &mut self.streams,
            );
            if before.is_none()
                && let Some(accepted) = self.client.accepted()
            {
                self.rate.agree(accepted.send_rate(self.send_rate));
            }
            result?;
        }
        self.transmit();
        Ok(())
    }

    fn receive(&mut self) {
        let mut buffer = [0; 2048];
        for (_, socket) in &self.sockets {
            loop {
                match socket.recv(&mut buffer) {
                    Ok(length) => self.quic.receive(
                        &mut env(&mut self.random),
                        BytesMut::from(&buffer[..length]),
                    ),
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) => panic!("{error}"),
                }
            }
        }
    }

    fn transmit(&mut self) {
        while let Some(transmit) = self.quic.transmit(&mut env(&mut self.random)) {
            let number = transmit.path.socket;
            if self.sockets.iter().all(|(known, _)| *known != number) {
                let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                socket.set_nonblocking(true).unwrap();
                self.sockets.push((number, socket));
            }
            let (_, socket) = self
                .sockets
                .iter()
                .find(|(known, _)| *known == number)
                .unwrap();
            // A full socket buffer is a lost packet: QUIC copes.
            let _ = socket.send_to(&transmit.datagram, (self.server, transmit.path.port));
        }
    }
}

/// The reference server, stopped when dropped.
pub struct Server {
    process: Child,
    folder: PathBuf,
    pub address: SocketAddr,
    certificate: Vec<u8>,
}

/// The reference binary: the official release, never linked, only run.
fn reference() -> PathBuf {
    std::env::var_os("HYSTERIA_REF")
        .expect("HYSTERIA_REF: path to the official hysteria binary")
        .into()
}

impl Server {
    /// `extra`: more lines for the server's YAML.
    pub fn start(name: &str, extra: &str) -> Self {
        let folder =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        std::fs::write(folder.join("cert.pem"), made.cert.pem()).unwrap();
        std::fs::write(folder.join("key.pem"), made.key_pair.serialize_pem()).unwrap();
        // A port that was free a moment ago.
        let address = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let config = format!(
            "listen: {address}\ntls:\n  cert: cert.pem\n  key: key.pem\nauth:\n  type: password\n  \
             password: our-test-password\n{extra}"
        );
        std::fs::write(folder.join("server.yaml"), config).unwrap();
        let log = std::fs::File::create(folder.join("server.log")).unwrap();
        let process = Command::new(reference())
            .args(["server", "-c", "server.yaml", "-l", "debug"])
            .arg("--disable-update-check")
            .current_dir(&folder)
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut server = Self {
            process,
            folder,
            address,
            certificate: made.cert.der().to_vec(),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !server.log().contains("server up and running") {
            assert!(
                server.process.try_wait().unwrap().is_none() && Instant::now() < deadline,
                "the reference did not start:\n{}",
                server.log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        server
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.folder.join("server.log")).unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        if std::thread::panicking() {
            eprintln!("{}", self.log());
        }
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// A TCP server that answers one HTTP request per connection, on a thread of its own.
pub fn http_target(body: &'static [u8]) -> SocketAddr {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = VecDeque::new();
            let mut buffer = [0; 1024];
            while !request.make_contiguous().ends_with(b"\r\n\r\n") {
                let count = stream.read(&mut buffer).unwrap();
                if count == 0 {
                    break;
                }
                request.extend(&buffer[..count]);
            }
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
        }
    });
    address
}

/// A UDP server that sends everything back.
pub fn udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buffer = vec![0; 65536];
        while let Ok((length, from)) = socket.recv_from(&mut buffer) {
            let _ = socket.send_to(&buffer[..length], from);
        }
    });
    address
}

/// The reference client, forwarding a local TCP port to `target`; stopped when dropped.
pub struct ReferenceClient {
    process: Child,
    pub forward: SocketAddr,
}

impl ReferenceClient {
    /// `up`: megabits per second.
    pub fn start(server: &Server, address: SocketAddr, up: u64, target: SocketAddr) -> Self {
        let forward = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let name = format!("client-{}.yaml", address.port());
        let config = format!(
            "server: {address}\nauth: our-test-password\ntls:\n  sni: localhost\n  ca: cert.pem\n\
             bandwidth:\n  up: {up} mbps\n  down: {up} mbps\n\
             tcpForwarding:\n  - listen: {forward}\n    remote: {target}\n"
        );
        std::fs::write(server.folder.join(&name), config).unwrap();
        let process = Command::new(reference())
            .args(["client", "-c", &name, "--disable-update-check"])
            .current_dir(&server.folder)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self { process, forward }
    }
}

impl Drop for ReferenceClient {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// A path between a client and a server: delay and random loss, the same in both directions.
/// Repeatable from its seed as far as the packets are.
pub struct LossyPath {
    pub address: SocketAddr,
    /// Bytes the client put on the wire.
    pub sent: Arc<AtomicU64>,
    /// Percent of the packets lost from now on; none at first.
    pub loss: Arc<AtomicU32>,
    stop: Arc<AtomicBool>,
}

impl LossyPath {
    pub fn start(server: SocketAddr, one_way: Duration) -> Self {
        let near = UdpSocket::bind("127.0.0.1:0").unwrap();
        let far = UdpSocket::bind("127.0.0.1:0").unwrap();
        far.connect(server).unwrap();
        near.set_nonblocking(true).unwrap();
        far.set_nonblocking(true).unwrap();
        let address = near.local_addr().unwrap();
        let sent = Arc::new(AtomicU64::new(0));
        let loss = Arc::new(AtomicU32::new(0));
        let lost = Arc::clone(&loss);
        let stop = Arc::new(AtomicBool::new(false));
        let (counter, stopped) = (Arc::clone(&sent), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut random = SeededRandom(7);
            let mut client = None;
            let mut queue: VecDeque<(Instant, bool, Vec<u8>)> = VecDeque::new();
            let mut buffer = [0; 2048];
            while !stopped.load(Ordering::Relaxed) {
                let now = Instant::now();
                for up in [true, false] {
                    loop {
                        let length = if up {
                            near.recv_from(&mut buffer).map(|(length, from)| {
                                client = Some(from);
                                counter.fetch_add(length as u64, Ordering::Relaxed);
                                length
                            })
                        } else {
                            far.recv(&mut buffer)
                        };
                        let Ok(length) = length else { break };
                        let mut roll = [0; 4];
                        random.fill(&mut roll);
                        if u32::from_le_bytes(roll) % 100 >= lost.load(Ordering::Relaxed) {
                            queue.push_back((now + one_way, up, buffer[..length].to_vec()));
                        }
                    }
                }
                while queue
                    .front()
                    .is_some_and(|(due, ..)| *due <= Instant::now())
                {
                    let (_, up, datagram) = queue.pop_front().unwrap();
                    if up {
                        let _ = far.send(&datagram);
                    } else if let Some(client) = client {
                        let _ = near.send_to(&datagram, client);
                    }
                }
                std::thread::sleep(Duration::from_micros(200));
            }
        });
        Self {
            address,
            sent,
            loss,
            stop,
        }
    }
}

impl Drop for LossyPath {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// A TCP server that counts what it gets.
pub fn tcp_sink() -> (SocketAddr, Arc<AtomicU64>) {
    use std::io::Read as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let total = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&total);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (mut stream, counter) = (stream.unwrap(), Arc::clone(&counter));
            std::thread::spawn(move || {
                let mut buffer = vec![0; 65536];
                while let Ok(count @ 1..) = stream.read(&mut buffer) {
                    counter.fetch_add(count as u64, Ordering::Relaxed);
                }
            });
        }
    });
    (address, total)
}
