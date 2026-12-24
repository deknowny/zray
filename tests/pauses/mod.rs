//! A network that goes away in the middle of an upload and comes back, on the way to a real server.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout};
use zray_outbound::{BoxStream, Opening, Outbound};

const ONE_WAY: Duration = Duration::from_millis(40);
/// The longest wait before the narrow place; a datagram that would wait longer is lost.
const QUEUE: Duration = Duration::from_millis(500);

struct State {
    is_away: bool,
    /// When the narrow place is free again, to the server and back.
    free_at: [Instant; 2],
}

impl State {
    /// When a datagram of `count` bytes arrives. `None`: it is lost.
    fn arrival(&mut self, way: usize, count: usize, rate: f64) -> Option<Instant> {
        let leaves = self.free_at[way].max(Instant::now());
        if self.is_away || leaves > Instant::now() + QUEUE {
            return None;
        }
        let leaves = leaves + Duration::from_secs_f64(count as f64 / rate);
        self.free_at[way] = leaves;
        Some(leaves + ONE_WAY)
    }
}

/// The way to a server on this machine, `rate` bytes per second wide.
pub struct Road {
    pub port: u16,
    flows: Arc<std::sync::atomic::AtomicUsize>,
    state: Arc<Mutex<State>>,
}

impl Road {
    pub async fn new(server: u16, rate: f64) -> Self {
        let near = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let port = near.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(State {
            is_away: false,
            free_at: [Instant::now(); 2],
        }));
        let shared = state.clone();
        let flows: Arc<std::sync::atomic::AtomicUsize> = Arc::default();
        let count_flows = flows.clone();
        tokio::spawn(async move {
            // Like a NAT: every connection of the client has an address of its own at the server, or the
            // answers to one would reach another.
            let mut flows: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
            let mut buffer = vec![0; 65_536];
            loop {
                let Ok((count, client)) = near.recv_from(&mut buffer).await else {
                    continue;
                };
                let far = if let Some(far) = flows.get(&client) {
                    far.clone()
                } else {
                    let far = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                    far.connect((Ipv4Addr::LOCALHOST, server)).await.unwrap();
                    let far = Arc::new(far);
                    flows.insert(client, far.clone());
                    count_flows.fetch_add(1, Ordering::Relaxed);
                    let back = answers(near.clone(), far.clone(), client, shared.clone(), rate);
                    tokio::spawn(back);
                    far
                };
                let at = shared.lock().unwrap().arrival(0, count, rate);
                if let Some(at) = at {
                    let datagram = buffer[..count].to_vec();
                    tokio::spawn(async move {
                        sleep_until(at).await;
                        let _ = far.send(&datagram).await;
                    });
                }
            }
        });
        Self { port, flows, state }
    }

    async fn pause(&self, time: Duration) {
        self.state.lock().unwrap().is_away = true;
        sleep(time).await;
        self.state.lock().unwrap().is_away = false;
    }
}

async fn answers(
    near: Arc<UdpSocket>,
    far: Arc<UdpSocket>,
    client: SocketAddr,
    state: Arc<Mutex<State>>,
    rate: f64,
) {
    let mut buffer = vec![0; 65_536];
    loop {
        // An error only says that the server is not there now.
        let Ok(count) = far.recv(&mut buffer).await else {
            sleep(Duration::from_millis(5)).await;
            continue;
        };
        let at = state.lock().unwrap().arrival(1, count, rate);
        if let Some(at) = at {
            let (near, datagram) = (near.clone(), buffer[..count].to_vec());
            tokio::spawn(async move {
                sleep_until(at).await;
                let _ = near.send_to(&datagram, client).await;
            });
        }
    }
}

/// Seen in the logs of passed tests, too.
fn tell(line: &str) {
    let line = format!("pauses: {line}\n");
    let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
}

fn opening() -> Opening {
    Opening::silent(std::time::Instant::now() + Duration::from_secs(10), 1)
}

/// All of it there and back.
async fn echo(stream: BoxStream, size: usize) -> Result<(), String> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let data = vec![7; size];
    let mut back = vec![0; size];
    let writing = async {
        writer.write_all(&data).await?;
        writer.flush().await
    };
    let reading = async { reader.read_exact(&mut back).await.map(|_| ()) };
    tokio::try_join!(writing, reading)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Eight uploads of 40 KB begin, `before` later the network is away for `pause`. How long after
/// its return everything has come back.
async fn one(
    client: Arc<dyn Outbound>,
    road: Road,
    target: SocketAddr,
    before: Duration,
    pause: Duration,
) -> Result<Duration, String> {
    let mut streams = Vec::new();
    for _ in 0..8 {
        let stream = client.connect_tcp(&target.into(), &opening()).await;
        streams.push(stream.map_err(|error| format!("no stream: {error}"))?);
    }
    sleep(Duration::from_secs(1)).await;
    let mut all = JoinSet::new();
    for stream in streams {
        all.spawn(echo(stream, 40_000));
    }
    sleep(before).await;
    road.pause(pause).await;
    let back = Instant::now();
    let done = async {
        while let Some(one) = all.join_next().await {
            one.unwrap()?;
        }
        Ok(())
    };
    match timeout(Duration::from_secs(45), done).await {
        Ok(result) => result.map(|()| back.elapsed()),
        Err(_) => Err("stuck".to_owned()),
    }
}

/// `count` connections of `client`, all at once, each broken off at another moment. The errors.
pub async fn many(
    name: &str,
    client: impl Fn(u16) -> Arc<dyn Outbound>,
    (server, rate): (u16, f64),
    target: SocketAddr,
    (count, pause): (u32, Duration),
) -> Vec<String> {
    let mut all = JoinSet::new();
    let mut flows = Vec::new();
    for number in 0..count {
        let road = Road::new(server, rate).await;
        flows.push(road.flows.clone());
        let client = client(road.port);
        let before = Duration::from_millis(5) * number;
        all.spawn(one(client, road, target, before, pause));
    }
    let flows = move || {
        flows
            .iter()
            .map(|flows| flows.load(Ordering::Relaxed))
            .max()
    };
    let (mut times, mut errors) = (Vec::new(), Vec::new());
    while let Some(result) = all.join_next().await {
        match result.unwrap() {
            Ok(time) => times.push(time.as_secs_f64()),
            Err(error) => errors.push(error),
        }
    }
    tell(&format!("FLOWS {name} many: {:?} at most", flows()));
    times.sort_by(f64::total_cmp);
    let middle = times.get(times.len() / 2);
    tell(&format!(
        "{name}, {pause:?} away: {} of {count} came back, the middle one after {middle:.1?} s, the last after {:.1?} s, errors {errors:?}",
        times.len(),
        times.last(),
    ));
    errors
}

/// Uploads for as long as `is_over` is not set; then waits for the rest of the echo.
async fn endless(stream: BoxStream, is_over: Arc<AtomicBool>) -> Result<usize, String> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let writing = async {
        let mut sent = 0;
        while !is_over.load(Ordering::Relaxed) {
            writer.write_all(&[7; 16 * 1024]).await?;
            sent += 16 * 1024;
        }
        writer.shutdown().await?;
        Ok(sent)
    };
    let reading = async {
        let mut buffer = vec![0; 64 * 1024];
        let mut back = 0;
        loop {
            let count = reader.read(&mut buffer).await?;
            if count == 0 {
                return Ok(back);
            }
            assert!(buffer[..count].iter().all(|byte| *byte == 7));
            back += count;
        }
    };
    let result: std::io::Result<(usize, usize)> = tokio::try_join!(writing, reading);
    let (sent, back) = result.map_err(|error| error.to_string())?;
    if sent == back {
        Ok(back)
    } else {
        Err(format!("{back} bytes of {sent}"))
    }
}

/// `count` uploads, each over its own connection, during which the network goes away three times.
/// Before the next pause it is there for longer than the last one took: the probes that find it
/// again come ever more rarely, and without them no client could know. The errors.
pub async fn long(
    name: &str,
    client: impl Fn(u16) -> Arc<dyn Outbound>,
    (server, rate): (u16, f64),
    target: SocketAddr,
    (count, pauses): (u32, [u64; 3]),
) -> Vec<String> {
    let mut all = JoinSet::new();
    let mut flows = Vec::new();
    for number in 0..count {
        let road = Road::new(server, rate).await;
        flows.push(road.flows.clone());
        let client = client(road.port);
        all.spawn(async move {
            let stream = client.connect_tcp(&target.into(), &opening()).await;
            let stream = stream.map_err(|error| error.to_string())?;
            let is_over = Arc::new(AtomicBool::new(false));
            let upload = tokio::spawn(endless(stream, is_over.clone()));
            sleep(Duration::from_millis(3000 + 130 * u64::from(number))).await;
            for pause in pauses {
                road.pause(Duration::from_secs(pause)).await;
                sleep(Duration::from_secs(pause + 3)).await;
            }
            is_over.store(true, Ordering::Relaxed);
            match timeout(Duration::from_secs(60), upload).await {
                Ok(result) => result.unwrap(),
                Err(_) => Err("stuck".to_owned()),
            }
        });
    }
    let results: Vec<_> = all.join_all().await;
    let most = flows
        .iter()
        .map(|flows| flows.load(Ordering::Relaxed))
        .max();
    tell(&format!("FLOWS {name} long: {most:?} at most"));
    tell(&format!(
        "{name}, long uploads with {pauses:?} s away: {results:?}"
    ));
    results.into_iter().filter_map(Result::err).collect()
}

/// A measurement: an upload is under way, the network goes away for `pause`, `stop` runs 2 s into that,
/// and at the return a new request begins on the same client. Another begins every second of the pause.
/// When the new request was answered after the return, and what became of the upload.
pub async fn fresh(
    name: &str,
    client: impl Fn(u16) -> Arc<dyn Outbound>,
    server: u16,
    target: SocketAddr,
    pause: u64,
    stop: impl FnOnce(),
) {
    let mut all = JoinSet::new();
    let mut roads = Vec::new();
    for number in 0..20_u64 {
        let road = Arc::new(Road::new(server, 1e6).await);
        roads.push(road.clone());
        let client = client(road.port);
        all.spawn(async move {
            let stream = client.connect_tcp(&target.into(), &opening()).await;
            let stream = stream.map_err(|error| error.to_string()).unwrap();
            let is_over = Arc::new(AtomicBool::new(false));
            let old = tokio::spawn({
                let is_over = is_over.clone();
                async move { (endless(stream, is_over).await, Instant::now()) }
            });
            sleep(Duration::from_millis(3000 + 50 * number)).await;
            // Half of the applications ask during the pause, too.
            let away = Duration::from_secs(pause);
            let meanwhile = client.clone();
            let asking = tokio::spawn(async move {
                for _ in 0..if number % 2 == 0 { 0 } else { pause - 1 } {
                    sleep(Duration::from_secs(1)).await;
                    let client = meanwhile.clone();
                    tokio::spawn(async move {
                        if let Ok(stream) = client.connect_tcp(&target.into(), &opening()).await {
                            let _ = echo(stream, 1000).await;
                        }
                    });
                }
            });
            road.pause(away).await;
            let back = Instant::now();
            // As an application does: again at once after an error.
            let (mut tries, mut answered) = (0, None);
            let mut story = Vec::new();
            while back.elapsed() < Duration::from_secs(40) {
                tries += 1;
                let request = async {
                    let stream = client.connect_tcp(&target.into(), &opening()).await;
                    let opened = back.elapsed().as_secs_f64();
                    (
                        opened,
                        match stream {
                            Ok(stream) => echo(stream, 1000).await,
                            Err(error) => Err(format!("no stream: {error}")),
                        },
                    )
                };
                let begun = back.elapsed().as_secs_f64();
                let result = timeout(Duration::from_secs(15), request).await;
                let ended = back.elapsed().as_secs_f64();
                story.push(format!(
                    "from {begun:.2}: opened at {:.2?}, {ended:.2} {:?}",
                    result.as_ref().ok().map(|result| result.0),
                    result.as_ref().map(|result| &result.1)
                ));
                if let Ok((_, Ok(()))) = result {
                    answered = Some(back.elapsed().as_secs_f64());
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
            if answered.is_none_or(|time| time > 3.0) {
                tell(&format!(
                    "SLOW {number}, flows {}: {story:?}",
                    road.flows.load(Ordering::Relaxed)
                ));
            }
            asking.abort();
            is_over.store(true, Ordering::Relaxed);
            let old = match timeout(Duration::from_secs(45), old).await {
                Ok(result) => {
                    let (result, at) = result.unwrap();
                    let after = at.duration_since(back).as_secs_f64();
                    let after = if at < back {
                        -back.duration_since(at).as_secs_f64()
                    } else {
                        after
                    };
                    (result.is_ok(), after)
                }
                Err(_) => (false, 99.0),
            };
            (number % 2, tries, answered, old)
        });
    }
    // The pauses begin 3 to 4 s after the start.
    sleep(Duration::from_millis(6500)).await;
    stop();
    let results = all.join_all().await;
    for busy in [0, 1] {
        let part: Vec<_> = results.iter().filter(|result| result.0 == busy).collect();
        let mut times: Vec<f64> = part.iter().filter_map(|result| result.2).collect();
        times.sort_by(f64::total_cmp);
        let tries = part.iter().map(|result| result.1).max();
        let lived = part.iter().filter(|result| result.3.0).count();
        let mut ends: Vec<f64> = part
            .iter()
            .filter(|result| !result.3.0)
            .map(|result| result.3.1)
            .collect();
        ends.sort_by(f64::total_cmp);
        tell(&format!(
            "FRESH {name}, {pause} s, asked meanwhile {}: answered {} of {}, later than 3 s {}, middle {:.2?}, last {:.2?}, tries {tries:?}; old uploads: {lived} finished, the others failed at {ends:.1?}",
            busy == 1,
            times.len(),
            part.len(),
            times.iter().filter(|time| **time > 3.0).count(),
            times.get(times.len() / 2),
            times.last(),
        ));
    }
}
