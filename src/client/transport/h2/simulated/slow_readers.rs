//! Not for merging: what answers keep in memory that an application reads slowly or not at all, and whether
//! small requests get through beside them. `CASE` is `h2` or `quic`, how it reads, and how many answers.
//!
//! The server is ours and has a thread of its own: what that allocates does not count, and nothing goes
//! from one to the other but through sockets.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{Instant, sleep, sleep_until, timeout};
use zray_machine::{CongestionControl, Transparent, TuicSettings, TuicUdpMode};
use zray_outbound::{BoxStream, Host, Opening, Outbound, QuicTls, SystemDialer, Target};
use zray_quic::testing::Server as QuicServer;
use zray_tuic_tokio::Tuic;

use super::{Encoder, frame, machine_with};
use crate::client::driver::{LayerStream, Shared};
use crate::client::security::{Alpn, Connector};
use crate::client::settings::Security;
use crate::client::{Limits, Platform};

const LASTS: Duration = Duration::from_secs(45);
/// At full speed nothing changes after the first seconds.
const FAST_LASTS: Duration = Duration::from_secs(12);
/// The size of a small answer.
const SMALL: usize = 1_000;

struct Counting;
static HELD: AtomicIsize = AtomicIsize::new(0);
static CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static IS_SERVER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn count(size: isize) {
    if !IS_SERVER.try_with(std::cell::Cell::get).unwrap_or(true) {
        HELD.fetch_add(size, Relaxed);
    }
}

#[allow(unsafe_code)]
// SAFETY: everything is passed on to the system's allocator as it came.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, place: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        unsafe { System.dealloc(place, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Runs a server on a thread of its own and tells where it listens.
fn serve<F: Future<Output = ()>>(
    server: impl FnOnce(mpsc::Sender<SocketAddr>) -> F + Send + 'static,
) -> SocketAddr {
    let (tell, address) = mpsc::channel();
    std::thread::spawn(move || {
        IS_SERVER.set(true);
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        let runtime = runtime.enable_all().build().unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, server(tell));
    });
    address.recv().unwrap()
}

async fn h2_server(tell: mpsc::Sender<SocketAddr>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    tell.send(listener.local_addr().unwrap()).unwrap();
    while let Ok((stream, _)) = listener.accept().await {
        CONNECTIONS.fetch_add(1, Relaxed);
        tokio::task::spawn_local(h2_connection(stream));
    }
}

/// An answer on its way.
struct Answer {
    window: i64,
    /// `None`: it has no end.
    left: Option<usize>,
}

/// Answers a request that begins with `F` for ever and any other with [`SMALL`] bytes, within the windows.
async fn h2_connection(mut stream: TcpStream) {
    let (mut reader, mut writer) = stream.split();
    let (mut input, mut out) = (BytesMut::new(), BytesMut::new());
    let mut encoder = Encoder::new();
    let (mut initial, mut window) = (65_535_i64, 65_535_i64);
    let mut windows = BTreeMap::<u32, i64>::new();
    let mut answers = BTreeMap::<u32, Answer>::new();
    let mut is_greeted = false;
    let mut last = 0;
    frame(&mut out, 4, 0, 0, &[]);
    loop {
        while out.len() < 64 * 1024 && window > 0 {
            // In turn.
            let is_ready = |answer: &Answer| answer.window > 0;
            let after = answers.range(last + 1..).find(|(_, one)| is_ready(one));
            let Some(id) = after
                .or_else(|| answers.iter().find(|(_, one)| is_ready(one)))
                .map(|(id, _)| *id)
            else {
                break;
            };
            last = id;
            let answer = answers.get_mut(&id).unwrap();
            let most = window.min(answer.window).min(16_384) as usize;
            let size = most.min(answer.left.unwrap_or(usize::MAX));
            window -= size as i64;
            answer.window -= size as i64;
            answer.left = answer.left.map(|left| left - size);
            let is_last = answer.left == Some(0);
            frame(&mut out, 0, u8::from(is_last), id, &[7; 16_384][..size]);
            if is_last {
                answers.remove(&id);
                windows.remove(&id);
            }
        }
        tokio::select! {
            read = reader.read_buf(&mut input) => if read.unwrap_or(0) == 0 { return },
            sent = writer.write(&out), if !out.is_empty() => match sent {
                Ok(sent) => out.advance(sent),
                Err(_) => return,
            },
        }
        if !is_greeted {
            if input.len() < 24 {
                continue;
            }
            input.advance(24);
            is_greeted = true;
        }
        while input.len() >= 9 {
            let length =
                usize::from(input[0]) << 16 | usize::from(input[1]) << 8 | usize::from(input[2]);
            if input.len() < 9 + length {
                break;
            }
            let whole = input.split_to(9 + length);
            let (kind, flags, payload) = (whole[3], whole[4], &whole[9..]);
            let number = |at: usize| u32::from_be_bytes(whole[at..at + 4].try_into().unwrap());
            let id = number(5);
            match kind {
                0 if !payload.is_empty() && !answers.contains_key(&id) => {
                    let Some(window) = windows.get(&id).copied() else {
                        continue;
                    };
                    let head = encoder.encode(&[(":status".to_owned(), "200".to_owned())]);
                    frame(&mut out, 1, 4, id, &head);
                    let left = (payload[0] != b'F').then_some(SMALL);
                    answers.insert(id, Answer { window, left });
                }
                1 => {
                    windows.insert(id, initial);
                }
                3 => {
                    answers.remove(&id);
                    windows.remove(&id);
                }
                4 if flags & 1 == 0 => {
                    for setting in payload.chunks(6).filter(|one| one[..2] == [0, 4]) {
                        initial = i64::from(u32::from_be_bytes(setting[2..].try_into().unwrap()));
                    }
                    frame(&mut out, 4, 1, 0, &[]);
                }
                6 if flags & 1 == 0 => frame(&mut out, 6, 1, 0, payload),
                8 if id == 0 => window += i64::from(number(9)),
                8 => {
                    let more = i64::from(number(9));
                    if let Some(answer) = answers.get_mut(&id) {
                        answer.window += more;
                    } else if let Some(window) = windows.get_mut(&id) {
                        *window += more;
                    }
                }
                _ => {}
            }
        }
    }
}

/// Answers every stream with more than is read here in all the time.
async fn quic_server(tell: mpsc::Sender<SocketAddr>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    tell.send(socket.local_addr().unwrap()).unwrap();
    // One for each connection: they come from ports of their own.
    let mut servers = BTreeMap::<SocketAddr, QuicServer>::new();
    let mut buffer = vec![0; 65_536];
    loop {
        let read = timeout(Duration::from_millis(1), socket.recv_from(&mut buffer)).await;
        let mut next = read.ok().map(Result::unwrap);
        while let Some((count, from)) = next {
            let server = servers.entry(from).or_insert_with(|| {
                CONNECTIONS.fetch_add(1, Relaxed);
                QuicServer::answering(vec![7; 16_000_000], 64 * 1024)
            });
            server.receive(std::time::Instant::now(), buffer[..count].into());
            next = socket.try_recv_from(&mut buffer).ok();
        }
        for (peer, server) in &mut servers {
            for datagram in server.run(std::time::Instant::now()) {
                let _ = socket.send_to(&datagram, *peer).await;
            }
        }
    }
}

enum Way {
    H2(Shared, Arc<Connector>),
    Quic(Tuic),
}

impl Way {
    fn new(kind: &str) -> Self {
        if kind == "quic" {
            let address = serve(quic_server);
            let settings = TuicSettings {
                server: Target::new(Host::Ip(address.ip()), address.port()),
                uuid: [1; 16],
                password: "test".into(),
                tls: QuicTls {
                    server_name: Some("front.test".into()),
                    disable_sni: false,
                    alpn: vec![QuicServer::ALPN.into()],
                    insecure: false,
                    pin_sha256: None,
                },
                congestion_control: CongestionControl::default(),
                udp_mode: TuicUdpMode::default(),
            };
            let verifier = QuicServer::verifier();
            return Self::Quic(
                Tuic::new(settings, Arc::new(SystemDialer), verifier, false).unwrap(),
            );
        }
        assert_eq!(kind, "h2");
        let platform = Platform::new(Arc::new(SystemDialer));
        let connector = Connector::new(serve(h2_server).into(), &Security::None, &platform);
        let machine = machine_with("type=xhttp&path=/p&mode=stream-one", &Limits::default());
        Self::H2(Shared::new(machine), Arc::new(connector.unwrap()))
    }

    /// Asks, and has the first byte of the answer.
    async fn ask(&self, what: &[u8]) -> Result<BoxStream, String> {
        let opening = Opening::silent(std::time::Instant::now() + Duration::from_secs(10), 1);
        let mut stream: BoxStream = match self {
            Self::H2(shared, connector) => {
                let stream = shared.open(connector, Alpn::Default, &opening).await;
                let stream = stream.map_err(|error| error.to_string())?;
                Box::new(LayerStream::new(Box::new(Transparent), stream))
            }
            Self::Quic(tuic) => {
                let target = Target::new(Host::parse("target.invalid"), 80);
                let stream = tuic.connect_tcp(&target, &opening).await;
                stream.map_err(|error| error.to_string())?
            }
        };
        let asked = async {
            stream.write_all(what).await?;
            stream.flush().await?;
            stream.read_u8().await
        };
        asked.await.map_err(|error| error.to_string())?;
        Ok(stream)
    }

    async fn small(&self) -> Result<(), String> {
        let mut stream = self.ask(b"S").await?;
        let mut rest = [0; SMALL - 1];
        let read = stream.read_exact(&mut rest).await;
        read.map(drop).map_err(|error| error.to_string())
    }
}

/// Reads as the case says until `end`; how much that was.
async fn read(mut stream: BoxStream, how: String, end: Instant) -> usize {
    let mut got = 0;
    let reading = async {
        let mut buffer = vec![0; 64 * 1024];
        match how.as_str() {
            "never" => sleep_until(end).await,
            "slow" => {
                let begun = Instant::now();
                loop {
                    got += stream.read_exact(&mut buffer[..10_000]).await.unwrap();
                    sleep_until(begun + Duration::from_micros(10 * got as u64)).await;
                }
            }
            "fast" => {
                loop {
                    let count = stream.read(&mut buffer).await.unwrap();
                    if count == 0 {
                        break;
                    }
                    got += count;
                }
                sleep_until(end).await;
            }
            // A film: its beginning, and then nobody watches.
            "pause" => {
                while got < 2_000_000 {
                    got += stream.read(&mut buffer).await.unwrap();
                }
                sleep_until(end).await;
            }
            other => panic!("{other}"),
        }
    };
    let _ = tokio::time::timeout_at(end, reading).await;
    got
}

fn resident() -> isize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find(|line| line.starts_with("VmRSS:"));
    line.and_then(|line| line.split_whitespace().nth(1)?.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
#[ignore = "a measurement"]
async fn what_a_slow_reader_holds() {
    let case = std::env::var("CASE").unwrap();
    let mut words = case.split(' ');
    let (kind, how) = (words.next().unwrap(), words.next().unwrap());
    let count = words.next().unwrap().parse::<usize>().unwrap();
    let way = Arc::new(Way::new(kind));
    way.small().await.unwrap();
    // A second connection opens only beside one that is older than a minute.
    let age: u64 = words.next().map_or(0, |age| age.parse().unwrap());
    for _ in 0..age / 10 {
        sleep(Duration::from_secs(10)).await;
        way.small().await.unwrap();
    }
    sleep(Duration::from_millis(300)).await;
    let (base, resident_before) = (HELD.load(Relaxed), resident());
    let lasts = if how == "fast" { FAST_LASTS } else { LASTS };
    let start = Instant::now();
    let end = start + lasts;
    let mut readers = Vec::new();
    for _ in 0..count {
        let (way, how) = (way.clone(), how.to_owned());
        readers.push(tokio::spawn(async move {
            // One that has not begun by then does not count.
            let stream = timeout(Duration::from_secs(10), way.ask(b"F"))
                .await
                .ok()?
                .ok()?;
            Some(read(stream, how, end).await)
        }));
    }
    // One small request after the other, each a quarter of a second after the last began.
    let beside = tokio::spawn({
        let way = way.clone();
        async move {
            let (mut took, mut failed) = (Vec::new(), Vec::new());
            // Answers that have not begun are given up after 10 s. Then: failures of later requests, and
            // when the first good one after the last failure began.
            let (mut failed_late, mut good_since) = (0, None);
            while Instant::now() + Duration::from_secs(6) < end {
                let begun = Instant::now();
                let failures = failed.len();
                match timeout(Duration::from_secs(5), way.small()).await {
                    Ok(Ok(())) => took.push(begun.elapsed().as_micros() as usize),
                    Ok(Err(error)) => failed.push(error),
                    Err(_) => failed.push("no answer in 5 s".to_owned()),
                }
                let at = begun.duration_since(start).as_millis();
                if failed.len() > failures {
                    failed_late += usize::from(at > 10_000);
                    good_since = None;
                } else {
                    good_since.get_or_insert(at);
                }
                sleep_until(begun + Duration::from_millis(250)).await;
            }
            took.sort_unstable();
            (took, failed, failed_late, good_since)
        }
    });
    let mut seen = Vec::with_capacity(2_000);
    let mut most_resident = 0;
    while Instant::now() + Duration::from_millis(100) < end {
        seen.push(HELD.load(Relaxed) - base);
        most_resident = most_resident.max(resident());
        sleep(Duration::from_millis(50)).await;
    }
    let most = seen.iter().max().unwrap() / 1024;
    // Only while small requests come and go, not in the last 6 s: does it grow with every one?
    let asked = seen.len() * (lasts.as_secs() as usize - 6) / lasts.as_secs() as usize;
    let grows: Vec<_> = (1..=8).map(|at| seen[asked * at / 8 - 1] / 1024).collect();
    let mut late = seen.split_off(seen.len() * 3 / 4);
    late.sort_unstable();
    let late = late[late.len() / 2] / 1024;
    let (took, failed, failed_late, good_since) = beside.await.unwrap();
    let (mut read, mut begun) = (0, 0);
    for reader in readers {
        if let Some(count) = reader.await.unwrap() {
            read += count;
            begun += 1;
        }
    }
    sleep(Duration::from_secs(2)).await;
    let after = (HELD.load(Relaxed) - base) / 1024;
    println!(
        "HELD {{\"way\": \"{kind}\", \"how\": \"{how}\", \"count\": {count}, \"begun\": {begun}, \"grows\": {grows:?}, \"most_kib\": {most}, \"late_kib\": {late}, \"after_kib\": {after}, \"rss_kib\": {}, \"connections\": {}, \"read_mb\": {}, \"beside\": {}, \"failed\": {}, \"failed_late\": {failed_late}, \"good_since_ms\": {}, \"median_us\": {}, \"worst_us\": {}}}",
        most_resident - resident_before,
        CONNECTIONS.load(Relaxed),
        read / 1_000_000,
        took.len(),
        failed.len(),
        good_since.map_or(-1, |at| at as i64),
        took.get(took.len() / 2).unwrap_or(&0),
        took.last().unwrap_or(&0),
    );
    if let Some(error) = failed.first() {
        println!("FAILED BESIDE {case}: {error}");
    }
}

/// Ten times: two answers that nobody reads, and then small requests until the connection is worn out and
/// takes no more. `CASE`: `kept`, or `dropped` if the application drops them after their first byte.
#[tokio::test]
#[ignore = "a measurement"]
async fn what_worn_connections_hold() {
    /// One connection carries 600 to 900.
    const WEAR: usize = 950;
    let case = std::env::var("CASE").unwrap();
    assert!(["kept", "dropped"].contains(&case.as_str()));
    let way = Arc::new(Way::new("h2"));
    way.small().await.unwrap();
    let base = HELD.load(Relaxed);
    let mut unread = Vec::new();
    for round in 1..=10 {
        let mut begun = 0;
        for _ in 0..2 {
            let asked = timeout(Duration::from_secs(5), way.ask(b"F")).await;
            if let Ok(Ok(stream)) = asked {
                begun += 1;
                if case == "kept" {
                    unread.push(stream);
                }
            }
        }
        // So that their windows are full before the next ones come.
        sleep(Duration::from_millis(500)).await;
        let mut failed = 0;
        for _ in 0..WEAR / 10 {
            let ten = (0..10).map(|_| {
                let way = way.clone();
                tokio::spawn(async move {
                    let small = timeout(Duration::from_secs(5), way.small()).await;
                    !matches!(small, Ok(Ok(())))
                })
            });
            for one in ten.collect::<Vec<_>>() {
                failed += usize::from(one.await.unwrap());
            }
        }
        let held = (HELD.load(Relaxed) - base) / 1024;
        let connections = CONNECTIONS.load(Relaxed);
        println!(
            "WORN {{\"case\": \"{case}\", \"round\": {round}, \"begun\": {begun}, \"failed\": {failed}, \"opened\": {connections}, \"held_kib\": {held}}}"
        );
    }
    drop(unread);
    sleep(Duration::from_secs(2)).await;
    let after = (HELD.load(Relaxed) - base) / 1024;
    println!("WORN {{\"case\": \"{case}\", \"after_kib\": {after}}}");
}
