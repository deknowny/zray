//! Not for merging: what the limit for unread answers does to downloads, and how much memory they take.
//!
//! The server is ours and has a thread of its own: what that allocates does not count, and nothing goes
//! from one to the other but through sockets. In front of it is a line with a delay and a rate.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use zray_machine::{DialError, Reason, Stage, Transparent};
use zray_outbound::{Opening, SystemDialer};

use super::{Encoder, Link, Plan, ServerSettings, frame, machine_with, plan};
use crate::client::driver::{Below, LayerStream, Shared, SharedStream};
use crate::client::security::{Alpn, Connector, Second};
use crate::client::settings::Security;
use crate::client::{Limits, Platform, Unread};

/// Bytes per second of one connection's line, unless a measurement says otherwise.
const RATE: f64 = 25_000_000.0;
const SMALL: usize = 1_000;
const MIDDLE: usize = 1_000_000;

struct Counting;
static HELD: AtomicIsize = AtomicIsize::new(0);
static MOST: AtomicIsize = AtomicIsize::new(0);
static CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
/// What is held, by the power of two that one allocation fits in.
static SIZES: [AtomicIsize; 64] = [const { AtomicIsize::new(0) }; 64];

thread_local! {
    static IS_SERVER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn count(size: isize) {
    if !IS_SERVER.try_with(std::cell::Cell::get).unwrap_or(true) {
        let class = size.unsigned_abs().next_power_of_two().trailing_zeros();
        SIZES[class as usize].fetch_add(size, Relaxed);
        let now = HELD.fetch_add(size, Relaxed) + size;
        MOST.fetch_max(now, Relaxed);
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

/// One direction of the line.
async fn carry(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    delay: Duration,
    rate: f64,
) {
    let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
    let reading = async move {
        loop {
            let mut chunk = BytesMut::with_capacity(16 * 1024);
            if from.read_buf(&mut chunk).await.unwrap_or(0) == 0 {
                break;
            }
            if send.send((Instant::now() + delay, chunk)).is_err() {
                break;
            }
        }
    };
    let writing = async move {
        let mut free = Instant::now();
        while let Some((at, chunk)) = receive.recv().await {
            let begins = free.max(at);
            sleep_until(begins).await;
            free = begins + Duration::from_secs_f64(chunk.len() as f64 / rate);
            if to.write_all(&chunk).await.is_err() {
                break;
            }
        }
    };
    tokio::join!(reading, writing);
}

/// How the server talks.
#[derive(Clone)]
struct Manner {
    /// There and back, and bytes per second. `None`: nothing is in front of the server.
    line: Option<(Duration, f64)>,
    tls: Option<tokio_rustls::TlsAcceptor>,
    /// The lengths of its TLS records, in turn.
    records: Vec<usize>,
}

async fn begin(stream: impl AsyncRead + AsyncWrite + Unpin, manner: Manner) {
    match manner.tls {
        Some(acceptor) => {
            let stream = acceptor.accept(stream).await.unwrap();
            connection(stream, manner.records).await;
        }
        None => connection(stream, manner.records).await,
    }
}

/// Runs a server on a thread of its own and tells where it listens.
fn serve(manner: Manner) -> SocketAddr {
    let (tell, address) = mpsc::channel();
    std::thread::spawn(move || {
        IS_SERVER.set(true);
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        let runtime = runtime.enable_all().build().unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            tell.send(listener.local_addr().unwrap()).unwrap();
            while let Ok((stream, _)) = listener.accept().await {
                CONNECTIONS.fetch_add(1, Relaxed);
                stream.set_nodelay(true).unwrap();
                let manner = manner.clone();
                let Some((trip, rate)) = manner.line else {
                    tokio::task::spawn_local(begin(stream, manner));
                    continue;
                };
                let (reader, writer) = stream.into_split();
                let (near, far) = tokio::io::duplex(256 * 1024);
                let (near_reader, near_writer) = tokio::io::split(near);
                tokio::task::spawn_local(carry(reader, near_writer, trip / 2, rate));
                tokio::task::spawn_local(carry(near_reader, writer, trip / 2, rate));
                tokio::task::spawn_local(begin(far, manner));
            }
        });
    });
    address.recv().unwrap()
}

/// An answer on its way.
struct Answer {
    window: i64,
    /// `None`: it has no end.
    left: Option<usize>,
}

/// Answers a request that begins with `F` for ever, with `M` by [`MIDDLE`] and any other by [`SMALL`]
/// bytes, within the windows.
async fn connection(stream: impl AsyncRead + AsyncWrite, records: Vec<usize>) {
    let mut records = records.iter().copied().cycle();
    let mut most = records.next().unwrap_or(usize::MAX);
    let mut is_flushed = true;
    let (mut reader, mut writer) = tokio::io::split(stream);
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
            sent = async {
                if out.is_empty() {
                    writer.flush().await.map(|()| 0)
                } else {
                    writer.write(&out[..most.min(out.len())]).await
                }
            }, if !(out.is_empty() && is_flushed) => match sent {
                Ok(sent) => {
                    is_flushed = out.is_empty();
                    out.advance(sent);
                    most = records.next().unwrap_or(usize::MAX);
                }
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
                    let left = match payload[0] {
                        b'F' => None,
                        b'M' => Some(MIDDLE),
                        _ => Some(SMALL),
                    };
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

type Stream = LayerStream<SharedStream>;

struct Way(Shared, Arc<Connector>, Alpn);

/// The answer was given up before its first byte was read.
const GIVEN_UP: &str = "given up";

fn told(error: &DialError) -> String {
    if error.reason == Reason::Unread {
        GIVEN_UP.to_owned()
    } else {
        error.to_string()
    }
}

impl Way {
    fn new(unread: &Unread, trip: Duration) -> Self {
        crate::client::driver::stand::begin();
        let platform = Platform::new(Arc::new(SystemDialer));
        let server = serve(Manner {
            line: Some((trip, RATE)),
            tls: None,
            records: Vec::new(),
        });
        let connector = Connector::new(server.into(), &Security::None, &platform);
        // Never another connection: how much comes and how much waits depends on how many there are.
        let limits = Limits {
            second: Second::Never,
            ..Limits::default()
        };
        let machine = machine_with("type=xhttp&path=/p&mode=stream-one", &limits);
        let shared = Shared::new(machine).under(unread.clone());
        Self(shared, Arc::new(connector.unwrap()), Alpn::Default)
    }

    /// Over TLS, as links are.
    fn secure(unread: &Unread, records: Vec<usize>, rate: Option<f64>) -> Self {
        let address = serve(Manner {
            line: rate.map(|rate| (Duration::from_millis(20), rate)),
            tls: Some(super::chooses("h2")),
            records,
        });
        let link = format!(
            "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@{address}?encryption=none&security=tls\
             &sni=front.test&insecure=1&type=xhttp&path=/p&mode=stream-one#x"
        );
        let ServerSettings::Stream(server) = Link::parse(&link).unwrap().settings else {
            panic!("not a stream server");
        };
        let platform = Platform::new(Arc::new(SystemDialer));
        let connector = Connector::new(server.server.clone(), &server.security, &platform);
        let limits = Limits {
            second: Second::Never,
            ..Limits::default()
        };
        let Plan::Multiplexer { alpn, machine } = plan(&server, &limits).unwrap() else {
            panic!("it does not share connections");
        };
        let shared = Shared::new(machine).under(unread.clone());
        Self(shared, Arc::new(connector.unwrap()), alpn)
    }

    /// Asks, and has the first byte of the answer.
    async fn ask(&self, what: &[u8]) -> Result<Stream, String> {
        let opening = Opening::silent(std::time::Instant::now() + Duration::from_secs(10), 1);
        let stream = self.0.open(&self.1, self.2, &opening).await;
        let stream = stream.map_err(|error| told(&error))?;
        let mut stream = LayerStream::new(Box::new(Transparent), stream);
        let asked = async {
            stream.write_all(what).await?;
            stream.flush().await?;
            stream.read_u8().await
        };
        let asked = timeout(Duration::from_secs(10), asked).await;
        let asked = asked.map_err(|_| "no answer in 10 s".to_owned())?;
        asked.map_err(|error| told(&DialError::from_io(Stage::Proxy, &error)))?;
        Ok(stream)
    }

    async fn small(&self) -> Result<(), String> {
        let mut stream = self.ask(b"S").await?;
        let read = stream.read_exact(&mut [0; SMALL - 1]).await;
        read.map(drop).map_err(|error| error.to_string())
    }
}

/// The limit in MiB, or none.
fn limit(word: &str) -> Unread {
    match word {
        "none" => Unread::new(usize::MAX),
        number => Unread::new(number.parse::<usize>().unwrap() << 20),
    }
}

fn is_unread(error: &std::io::Error) -> bool {
    DialError::from_io(Stage::Proxy, error).reason == Reason::Unread
}

/// What became of a download.
#[derive(Default)]
struct Seen {
    got: usize,
    /// It was given up, so long after the last byte that the application took.
    quiet: Option<Duration>,
    failed: Option<String>,
}

/// Reads `most` bytes at a time, not more than one time in `pause`, until `end` or the answer's end.
async fn read(mut stream: Stream, most: usize, pause: Duration, end: Instant) -> Seen {
    let mut seen = Seen::default();
    let mut buffer = vec![0; most];
    let mut next = Instant::now();
    let mut last = next;
    loop {
        match timeout_at(end, stream.read(&mut buffer)).await {
            Err(_) | Ok(Ok(0)) => break,
            Ok(Ok(count)) => {
                (seen.got, last) = (seen.got + count, Instant::now());
            }
            Ok(Err(error)) if is_unread(&error) => {
                seen.quiet = Some(last.elapsed());
                break;
            }
            Ok(Err(error)) => {
                seen.failed = Some(error.to_string());
                break;
            }
        }
        next += pause;
        if !pause.is_zero() {
            sleep_until(next.min(end)).await;
        }
    }
    seen
}

/// The classes that hold a MiB and more.
fn sizes() -> String {
    let held = SIZES.iter().map(|held| held.load(Relaxed));
    let large = held.enumerate().filter(|(_, held)| *held >= 1 << 20);
    let words: Vec<_> = large
        .map(|(class, held)| format!("\"{}\": {}", 1_u64 << class, mib(held)))
        .collect();
    words.join(", ")
}

fn mib(bytes: isize) -> f64 {
    (bytes as f64 / 1_048_576.0 * 10.0).round() / 10.0
}

/// `CASE`: how many downloads, the limit, the round trip in ms, `fast` or `slow` (100 KB/s each), on how
/// many other connections three answers each begin after 2 s that nobody reads, and for how many seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement"]
async fn what_the_limit_does_to_downloads() {
    let case = std::env::var("CASE").unwrap();
    let words: Vec<_> = case.split(' ').collect();
    let number = |at: usize| words[at].parse::<u64>().unwrap();
    let unread = limit(words[1]);
    let trip = Duration::from_millis(number(2));
    let (most, pause) = match words[3] {
        "fast" => (64 * 1024, Duration::ZERO),
        "slow" => (10_000, Duration::from_millis(100)),
        other => panic!("{other}"),
    };
    let base = HELD.load(Relaxed);
    let mut others = Vec::new();
    for _ in 0..number(4) {
        let way = Way::new(&unread, trip);
        way.small().await.unwrap();
        others.push(way);
    }
    // Half of the readers on each, so together they keep up to 30 MiB.
    let ways = [(); 2].map(|()| Arc::new(Way::new(&unread, trip)));
    for way in &ways {
        way.small().await.unwrap();
    }
    sleep(Duration::from_secs(2)).await;
    MOST.store(HELD.load(Relaxed), Relaxed);
    let end = Instant::now() + Duration::from_secs(number(5));
    let readers: Vec<_> = (0..number(0))
        .map(|reader| {
            let way = ways[reader as usize % 2].clone();
            tokio::spawn(async move {
                match way.ask(b"F").await {
                    Ok(stream) => read(stream, most, pause, end).await,
                    Err(error) if error == GIVEN_UP => Seen {
                        quiet: Some(Duration::ZERO),
                        ..Seen::default()
                    },
                    Err(error) => Seen {
                        failed: Some(error),
                        ..Seen::default()
                    },
                }
            })
        })
        .collect();
    // While all of them read, so the limit is reached under their eyes.
    let beside = tokio::spawn(async move {
        sleep(Duration::from_secs(2)).await;
        let (mut beside, mut refused) = (Vec::new(), 0);
        for way in &others {
            for _ in 0..3 {
                match way.ask(b"F").await {
                    Ok(stream) => beside.push(stream),
                    // Whoever comes last has no room if all are read.
                    Err(error) if error == GIVEN_UP => refused += 1,
                    Err(error) => panic!("{error}"),
                }
            }
        }
        sleep_until(end).await;
        refused + beside.iter().filter(|one| one.is_given_up()).count()
    });
    let (mut kept, mut largest, mut held) = (0, 0, String::new());
    while Instant::now() < end {
        kept = kept.max(unread.kept());
        let now = HELD.load(Relaxed);
        // Not at every little step: this allocates too.
        if now > largest + (1 << 20) {
            (largest, held) = (now, sizes());
        }
        sleep(Duration::from_millis(5)).await;
    }
    let heap = MOST.load(Relaxed) - base;
    let (mut got, mut closed, mut closed_read, mut failed) = (0, 0, 0, Vec::new());
    let mut least = usize::MAX;
    for reader in readers {
        let seen = reader.await.unwrap();
        got += seen.got;
        least = least.min(seen.got);
        closed += usize::from(seen.quiet.is_some());
        closed_read += usize::from(
            seen.quiet
                .is_some_and(|quiet| quiet < Duration::from_secs(1)),
        );
        failed.extend(seen.failed);
    }
    let gone = beside.await.unwrap();
    println!(
        "LIMIT {{\"case\": \"{case}\", \"got_mb\": {}, \"least_kb\": {}, \"closed\": {closed}, \"closed_read\": {closed_read}, \"failed\": {}, \"beside_closed\": {gone}, \"most_kept_mib\": {}, \"most_heap_mib\": {}, \"connections\": {}, \"sizes\": {{{held}}}}}",
        got / 1_000_000,
        least / 1_000,
        failed.len(),
        mib(kept as isize),
        mib(heap),
        CONNECTIONS.load(Relaxed),
    );
    if let Some(error) = failed.first() {
        println!("LIMIT FAILED {case}: {error}");
    }
}

/// What this thread has had of a processor so far.
fn cpu_time() -> Duration {
    let words = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap();
    let first = words.split(' ').next().unwrap();
    Duration::from_nanos(first.parse().unwrap())
}

/// One download over TLS that is read as fast as it comes. All of the client is on this thread, and the
/// server on another. `CASE`: the lengths of the server's TLS records, the line's MB per second or 0 for no
/// line, how many MB, and `at-once` or `late`: 64 KiB in every millisecond, which is less than comes.
#[tokio::test]
#[ignore = "a measurement"]
async fn what_a_fast_download_costs() {
    let case = std::env::var("CASE").unwrap();
    let words: Vec<_> = case.split(' ').collect();
    let records = words[0].split(',').map(|word| word.parse().unwrap());
    let rate = words[1].parse::<f64>().unwrap() * 1e6;
    let size = words[2].parse::<usize>().unwrap() * 1_000_000;
    let unread = Unread::new(64 << 20);
    let way = Way::secure(&unread, records.collect(), (rate > 0.0).then_some(rate));
    way.small().await.unwrap();
    let mut stream = way.ask(b"F").await.unwrap();
    let mut buffer = vec![0; 64 * 1024];
    let mut pace = (words[3] == "late").then(|| tokio::time::interval(Duration::from_millis(1)));
    let (mut most, mut spent) = (0, None);
    // The windows and the pace of the beginning do not count.
    for size in [100_000_000, size] {
        let (cpu, begun) = (cpu_time(), Instant::now());
        let mut got = 0;
        while got < size {
            if let Some(pace) = &mut pace {
                pace.tick().await;
                got += stream.read_exact(&mut buffer).await.unwrap();
            } else {
                let count = stream.read(&mut buffer).await.unwrap();
                assert!(count > 0, "an end");
                got += count;
            }
            most = most.max(unread.kept());
        }
        let gigabytes = got as f64 / 1e9;
        spent = Some((
            (cpu_time() - cpu).as_secs_f64() / gigabytes,
            gigabytes * 1e3 / begun.elapsed().as_secs_f64(),
        ));
    }
    let (cpu, speed) = spent.unwrap();
    println!(
        "COST {{\"case\": \"{case}\", \"before\": {}, \"cpu_s_per_gb\": {cpu:.4}, \"mb_per_s\": {speed:.1}, \"most_kept_kib\": {}}}",
        crate::client::driver::stand::is_on("BEFORE"),
        most / 1024,
    );
}

/// Ten times: two answers that nobody reads, and then small requests until the connection is worn out and
/// takes no more. `CASE`: the limit.
#[tokio::test]
#[ignore = "a measurement"]
async fn what_worn_connections_hold() {
    /// One connection carries 600 to 900.
    const WEAR: usize = 950;
    let case = std::env::var("CASE").unwrap();
    let unread = limit(&case);
    let way = Arc::new(Way::new(&unread, Duration::from_millis(2)));
    way.small().await.unwrap();
    let base = HELD.load(Relaxed);
    let mut answers = Vec::new();
    for round in 1..=10 {
        MOST.store(HELD.load(Relaxed), Relaxed);
        let mut begun = 0;
        for _ in 0..2 {
            if let Ok(stream) = way.ask(b"F").await {
                begun += 1;
                answers.push(stream);
            }
        }
        // So that their windows are full before the next ones come.
        sleep(Duration::from_secs(1)).await;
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
        // The oldest go first: none is given up behind one that is not.
        let gone: Vec<_> = answers.iter().map(Below::is_given_up).collect();
        let count = gone.iter().filter(|one| **one).count();
        let is_in_order = gone.iter().rev().skip_while(|one| !**one).all(|one| *one);
        println!(
            "WORN {{\"limit\": \"{case}\", \"round\": {round}, \"begun\": {begun}, \"failed\": {failed}, \"closed\": {count}, \"in_order\": {is_in_order}, \"opened\": {}, \"kept_mib\": {}, \"heap_mib\": {}, \"most_heap_mib\": {}}}",
            CONNECTIONS.load(Relaxed),
            mib(unread.kept() as isize),
            mib(HELD.load(Relaxed) - base),
            mib(MOST.load(Relaxed) - base),
        );
    }
    let closed: Vec<_> = answers.iter().map(Below::is_given_up).collect();
    let mut wrong = 0;
    for (stream, is_closed) in answers.into_iter().zip(closed) {
        if is_closed {
            // Whoever reads such a one hears why.
            let end = Instant::now() + Duration::from_secs(5);
            let seen = read(stream, 64 * 1024, Duration::ZERO, end).await;
            wrong += usize::from(seen.quiet.is_none());
        }
    }
    sleep(Duration::from_secs(2)).await;
    println!(
        "WORN {{\"limit\": \"{case}\", \"told_wrong\": {wrong}, \"after_mib\": {}}}",
        mib(HELD.load(Relaxed) - base),
    );
}

/// 8 MiB for all, as an extension of an application may have: one large answer waits that nobody reads,
/// and four of 1 MB come at once that are read as fast as they can be passed on, 64 KiB in 50 ms.
#[tokio::test]
#[ignore = "a measurement"]
async fn what_a_small_limit_does() {
    let unread = Unread::new(8 << 20);
    let way = Arc::new(Way::new(&unread, Duration::from_millis(50)));
    way.small().await.unwrap();
    let base = HELD.load(Relaxed);
    let large = way.ask(b"F").await.unwrap();
    sleep(Duration::from_secs(2)).await;
    let before = HELD.load(Relaxed) - base;
    MOST.store(HELD.load(Relaxed), Relaxed);
    let end = Instant::now() + Duration::from_secs(20);
    let four: Vec<_> = (0..4)
        .map(|_| {
            let way = way.clone();
            tokio::spawn(async move {
                let stream = way.ask(b"M").await.unwrap();
                read(stream, 64 * 1024, Duration::from_millis(50), end).await
            })
        })
        .collect();
    let (mut whole, mut closed) = (0, 0);
    for one in four {
        let seen = one.await.unwrap();
        // The first byte was read before.
        whole += usize::from(seen.got == MIDDLE - 1);
        closed += usize::from(seen.quiet.is_some());
    }
    let is_closed = large.is_given_up();
    let after = HELD.load(Relaxed) - base;
    println!(
        "SMALL {{\"whole\": {whole}, \"closed\": {closed}, \"large_closed\": {is_closed}, \"before_mib\": {}, \"most_heap_mib\": {}, \"after_mib\": {}}}",
        mib(before),
        mib(MOST.load(Relaxed) - base),
        mib(after),
    );
}
