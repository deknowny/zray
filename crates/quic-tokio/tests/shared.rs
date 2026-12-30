//! Several connections under one machine: HTTP/3 requests to the official hysteria server, which
//! answers those without a password as an ordinary web server.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zray_browser_tls::verify::AcceptAnyChain;
use zray_http3::connection::{Connection, RequestId};
use zray_hysteria2::chrome::{self, ChromeHello};
use zray_machine::quic::{QuicLinks, QuicMultiplexer};
use zray_machine::{
    Env, LinkId, LinkState, Links, MAX_REPLAY, PortRange, StreamId, StreamState, Streams, Upload,
};
use zray_outbound::{DialError, Host, Opening, Reason, Stage, SystemDialer};
use zray_quic::{Config, Quic, Sockets};
use zray_quic_tokio::{Shared, with_env};

const LIMIT: Duration = Duration::from_secs(20);

struct Server {
    process: Child,
    directory: PathBuf,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn server() -> Server {
    let binary = std::env::var_os("HYSTERIA_BIN").expect("HYSTERIA_BIN is the official binary");
    let free = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let directory = std::env::temp_dir().join(format!("zray-shared-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let made = Command::new("openssl")
        .current_dir(&directory)
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
        .args(["ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"])
        .args(["-subj", "/CN=test.invalid", "-keyout", "key.pem"])
        .args(["-out", "cert.pem"])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(made.success());
    let config = format!(
        "listen: 127.0.0.1:{port}\ntls:\n  cert: cert.pem\n  key: key.pem\nauth:\n  type: password\n  password: local-test\nmasquerade:\n  type: string\n  string:\n    content: {CONTENT}\n    statusCode: 200\n"
    );
    std::fs::write(directory.join("server.yaml"), config).unwrap();
    let process = Command::new(binary)
        .current_dir(&directory)
        .args(["server", "-c", "server.yaml", "--disable-update-check"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    Server {
        process,
        directory,
        port,
    }
}

const CONTENT: &str = "ordinary-page";

/// What the test and the machine tell each other.
#[derive(Default)]
struct Seen {
    links: usize,
    signals: usize,
    /// The machine closes the connections that carry no request.
    wants_closed: bool,
    /// Of every open connection.
    heard_at: Vec<Option<Instant>>,
}

/// A request per stream, `share` of them on a connection.
struct Requests {
    share: usize,
    connections: BTreeMap<LinkId, Connection<zray_quic::StreamId>>,
    asked: BTreeMap<StreamId, (LinkId, Option<RequestId>)>,
    seen: Arc<Mutex<Seen>>,
}

impl Requests {
    fn users(&self, link: LinkId) -> usize {
        self.asked.values().filter(|asked| asked.0 == link).count()
    }

    fn place(&self, links: &mut QuicLinks<Quic>) -> LinkId {
        let mut free = links.iter_mut().filter(|(id, link)| {
            !matches!(link.state, LinkState::Failed(_)) && self.users(*id) < self.share
        });
        if let Some((id, _)) = free.next() {
            return id;
        }
        drop(free);
        self.seen.lock().unwrap().links += 1;
        links.open()
    }
}

fn fields() -> Vec<(String, String)> {
    let all = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "test.invalid"),
        (":path", "/"),
    ];
    let own = |(name, value): (&str, &str)| (name.to_owned(), value.to_owned());
    all.into_iter().map(own).collect()
}

impl QuicMultiplexer<Quic> for Requests {
    fn advance(&mut self, _: &mut Env<'_>, streams: &mut Streams, links: &mut QuicLinks<Quic>) {
        let mut gone = Vec::new();
        for (id, entry) in streams.iter_mut() {
            if entry.abandoned {
                gone.push(id);
                continue;
            }
            if matches!(entry.state, StreamState::Failed(_)) {
                continue;
            }
            if !self.asked.contains_key(&id) {
                let link = self.place(links);
                self.asked.insert(id, (link, None));
            }
            let Some((link_id, request)) = self.asked.get_mut(&id) else {
                continue;
            };
            let Some(link) = links.get_mut(*link_id) else {
                continue;
            };
            if let LinkState::Failed(error) = &link.state {
                entry.state = StreamState::Failed(error.clone());
                continue;
            }
            let (LinkState::Open { alpn }, Some(quic)) = (&link.state, &mut link.quic) else {
                continue;
            };
            assert_eq!(alpn.as_deref(), Some("h3"));
            let connection = self.connections.entry(*link_id).or_default();
            connection.advance(quic).unwrap();
            let request = *request.get_or_insert_with(|| connection.request(&fields(), true, quic));
            let exchange = connection.exchange(request).unwrap();
            if let Some(answer) = &exchange.answer {
                assert_eq!(answer.status, 200);
                entry.state = StreamState::Open;
            }
            exchange.body.forward(&mut entry.pipes.down);
        }
        for id in gone {
            streams.remove(id);
            self.asked.remove(&id);
        }
        let mut seen = self.seen.lock().unwrap();
        if seen.wants_closed {
            let mut unused: Vec<_> = links.iter_mut().map(|(id, _)| id).collect();
            unused.retain(|id| self.users(*id) == 0);
            for id in unused {
                links.close(id, 0x100);
                self.connections.remove(&id);
            }
        }
        seen.heard_at = links
            .iter_mut()
            .filter_map(|(_, link)| Some(link.quic.as_ref()?.heard_at()))
            .collect();
    }

    fn network_changed(&mut self, _: Instant) {
        self.seen.lock().unwrap().signals += 1;
    }

    fn revive(&mut self, _: Instant) {
        self.seen.lock().unwrap().signals += 1;
    }

    fn close_code(&self) -> u32 {
        0x100
    }
}

fn shared(port: u16, share: usize) -> (Shared, Arc<Mutex<Seen>>) {
    let seen = Arc::<Mutex<Seen>>::default();
    let machine = Requests {
        share,
        connections: BTreeMap::new(),
        asked: BTreeMap::new(),
        seen: seen.clone(),
    };
    let make = move |ip: IpAddr, deadline| {
        let quic = with_env(|env| {
            let hello = ChromeHello::new(env, Some("test.invalid"));
            let config = Config {
                verify_name: "test.invalid".into(),
                verifier: Arc::new(AcceptAnyChain),
                hello: Box::new(hello),
                transport: Arc::new(chrome::transport_config(0)),
                first_id_len: 8,
                mask: None,
                ports: vec![PortRange {
                    first: port,
                    last: port,
                }],
                hop_interval: Duration::from_secs(30),
                insists: false,
                deadline: Some(deadline),
                pace: Arc::new(AtomicU64::new(0)),
            };
            Quic::new(config, env)
        })?;
        let bind = |peer| zray_outbound::Dialer::bind_udp(&SystemDialer, peer);
        Ok((quic, Sockets::new(ip, Box::new(bind))))
    };
    let host = Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let shared = Shared::new(Box::new(machine), host, Arc::new(SystemDialer), make);
    (shared, seen)
}

fn opening(limit: Duration, handshakes: u32) -> Opening {
    Opening::silent(Instant::now() + limit, handshakes)
}

async fn page(shared: &Shared) -> Result<String, DialError> {
    let mut stream = shared.open(&opening(LIMIT, 1)).await?;
    let mut page = String::new();
    let reading = stream.read_to_string(&mut page);
    let read = tokio::time::timeout(LIMIT, reading).await;
    read.expect("the end of the page").unwrap();
    Ok(page)
}

async fn eventually(what: &str, done: impl Fn() -> bool) {
    let until = Instant::now() + LIMIT;
    while !done() {
        assert!(Instant::now() < until, "{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs HYSTERIA_BIN"]
async fn requests_share_connections_that_the_machine_chooses() {
    let server = server();
    let (shared, seen) = shared(server.port, 2);
    // The server may still be starting: the hello is sent again until it answers.
    let pages = tokio::join!(
        page(&shared),
        page(&shared),
        page(&shared),
        page(&shared),
        page(&shared),
        page(&shared),
    );
    let pages = <[_; 6]>::from(pages);
    assert!(pages.iter().all(|page| page.as_deref() == Ok(CONTENT)));
    assert_eq!(seen.lock().unwrap().links, 3);

    // Another network: the connections move, and are heard there.
    shared.network_changed();
    eventually("the signal", || seen.lock().unwrap().signals == 1).await;
    let changed = Instant::now();
    assert_eq!(page(&shared).await.as_deref(), Ok(CONTENT));
    eventually("every connection on the new network", || {
        let seen = seen.lock().unwrap();
        let mut heard = seen.heard_at.iter();
        heard.all(|at| at.is_some_and(|at| at + Duration::from_secs(1) > changed))
    })
    .await;
    shared.revive();
    eventually("the second signal", || seen.lock().unwrap().signals == 2).await;
    assert_eq!(page(&shared).await.as_deref(), Ok(CONTENT));
    assert_eq!(seen.lock().unwrap().links, 3);

    // The machine closes them; the next request gets a new one.
    seen.lock().unwrap().wants_closed = true;
    shared.revive();
    eventually("closed connections", || {
        seen.lock().unwrap().heard_at.is_empty()
    })
    .await;
    seen.lock().unwrap().wants_closed = false;
    assert_eq!(page(&shared).await.as_deref(), Ok(CONTENT));
    assert_eq!(seen.lock().unwrap().links, 4);
}

#[tokio::test]
async fn a_silent_server_and_an_empty_budget_are_told() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let (shared, seen) = shared(port, 1);
    let short = opening(Duration::from_millis(500), 1);
    let error = shared.open(&short).await.unwrap_err();
    assert_eq!(error.reason, Reason::Timeout);
    assert_eq!(short.spent(), 1);
    let error = shared.open(&opening(LIMIT, 0)).await.unwrap_err();
    assert_eq!(error.reason, Reason::BudgetSpent);
    assert_eq!(seen.lock().unwrap().links, 2);
}

/// What a stream keeps to be sent again, as the machine sees it.
type Kept = Arc<Mutex<Option<Vec<u8>>>>;

/// Opens every stream without a connection and takes what is written only when told to.
#[derive(Default)]
struct Idle {
    kept: Kept,
    takes: Arc<Mutex<bool>>,
    is_sending: Arc<Mutex<bool>>,
    moves: Arc<Mutex<u64>>,
    upload: Arc<Mutex<Upload>>,
}

impl QuicMultiplexer<Quic> for Idle {
    fn advance(&mut self, _: &mut Env<'_>, streams: &mut Streams, _: &mut QuicLinks<Quic>) {
        let mut gone = Vec::new();
        for (id, entry) in streams.iter_mut() {
            entry.state = StreamState::Open;
            entry.is_sending = *self.is_sending.lock().unwrap();
            entry.moves = *self.moves.lock().unwrap();
            entry.upload = *self.upload.lock().unwrap();
            if *self.takes.lock().unwrap() {
                entry.pipes.up.skip(entry.pipes.up.len());
            }
            *self.kept.lock().unwrap() = entry.replay.as_ref().map(|kept| kept.to_vec());
            if entry.abandoned {
                gone.push(id);
            }
        }
        for id in gone {
            streams.remove(id);
        }
    }

    fn close_code(&self) -> u32 {
        0
    }
}

/// Streams of a machine that needs no connection.
fn unconnected(machine: Idle) -> Shared {
    let host = Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let no_connections = |_: IpAddr, _: Instant| -> Result<(Quic, Sockets), DialError> {
        unreachable!("the machine asks for none")
    };
    Shared::new(
        Box::new(machine),
        host,
        Arc::new(SystemDialer),
        no_connections,
    )
}

/// The application's end waits for room no longer: the rest goes down whatever the queue holds, then the
/// end, and the stream tells when the machine has taken it.
#[tokio::test]
async fn a_stream_takes_the_rest_when_it_has_to() {
    let machine = Idle::default();
    let takes = machine.takes.clone();
    let shared = unconnected(machine);
    let mut stream = shared.open(&opening(LIMIT, 1)).await.unwrap();
    assert!(stream.is_drained());
    let rest = vec![7; 100_000];
    let mut sent = 0;
    let pause = Duration::from_millis(200);
    while let Ok(count) = tokio::time::timeout(pause, stream.write(&rest)).await {
        sent += count.unwrap();
        assert!(sent < 1_000_000, "everything finds room");
    }
    assert!(sent > 0 && !stream.is_drained());
    stream.take_all();
    let writing = tokio::time::timeout(LIMIT, stream.write(&rest)).await;
    assert_eq!(writing.expect("it waits for room").unwrap(), rest.len());
    stream.shutdown().await.unwrap();
    assert!(!stream.is_drained());
    *takes.lock().unwrap() = true;
    shared.revive();
    eventually("the machine has it all", || stream.is_drained()).await;
    // It was the end.
    assert!(stream.write(b"more").await.is_err());
}

#[tokio::test]
async fn a_stream_keeps_its_start_and_tells_what_has_arrived() {
    let (kept, takes, is_sending) = (Kept::default(), Arc::default(), Arc::default());
    let moves = Arc::<Mutex<u64>>::default();
    let upload = Arc::<Mutex<Upload>>::default();
    let machine = Idle {
        kept: kept.clone(),
        takes: Arc::clone(&takes),
        is_sending: Arc::clone(&is_sending),
        moves: Arc::clone(&moves),
        upload: Arc::clone(&upload),
    };
    let shared = unconnected(machine);
    let is_kept = |what: Option<Vec<u8>>| {
        let kept = kept.clone();
        move || *kept.lock().unwrap() == what
    };

    let mut stream = shared.open(&opening(LIMIT, 1)).await.unwrap().replayable();
    assert!(stream.has_arrived());
    stream.write_all(b"first ").await.unwrap();
    assert!(!stream.has_arrived());
    stream.write_all(b"words").await.unwrap();
    eventually("both writes", is_kept(Some(b"first words".to_vec()))).await;
    // The machine has them, but the server has not said that it does.
    *takes.lock().unwrap() = true;
    *is_sending.lock().unwrap() = true;
    shared.revive();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!stream.has_arrived());
    // Nothing moves, and then the server confirms a part.
    let before = stream.moves();
    shared.revive();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(stream.moves(), before);
    *moves.lock().unwrap() += 1;
    shared.revive();
    eventually("a part has arrived", || stream.moves() != before).await;
    assert!(!stream.has_arrived());
    *is_sending.lock().unwrap() = false;
    shared.revive();
    eventually("the server's word", || stream.has_arrived()).await;
    // Who asks what became of the upload is woken when the machine knows.
    let known = || std::future::poll_fn(|cx| stream.poll_upload(cx));
    assert_eq!(known().await, Upload::Untold);
    *upload.lock().unwrap() = Upload::Asked;
    shared.revive();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let later = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        *upload.lock().unwrap() = Upload::Cut;
        shared.revive();
    };
    let (told, ()) = tokio::join!(tokio::time::timeout(LIMIT, known()), later);
    assert_eq!(told, Ok(Upload::Cut));
    *upload.lock().unwrap() = Upload::Untold;
    // Allowing changes nothing, forbidding is final.
    stream.set_replayable(true);
    assert!(is_kept(Some(b"first words".to_vec()))());
    stream.set_replayable(false);
    stream.set_replayable(true);
    stream.write_all(b"more").await.unwrap();
    eventually("nothing kept", is_kept(None)).await;
    drop(stream);

    // Too much to keep, and a stream that was never asked to.
    let mut stream = shared.open(&opening(LIMIT, 1)).await.unwrap().replayable();
    stream.write_all(&[1; MAX_REPLAY]).await.unwrap();
    eventually("the most", is_kept(Some(vec![1; MAX_REPLAY]))).await;
    stream.write_all(&[1]).await.unwrap();
    eventually("too much", is_kept(None)).await;
    drop(stream);
    let mut stream = shared.open(&opening(LIMIT, 1)).await.unwrap();
    stream.write_all(b"plain").await.unwrap();
    eventually("all taken", || stream.has_arrived()).await;
    assert!(is_kept(None)());
}

/// Asks for one connection, in place of a worn-out one or not, and tells how it fails.
struct Asks {
    is_renewal: bool,
    link: Option<LinkId>,
}

impl QuicMultiplexer<Quic> for Asks {
    fn advance(&mut self, _: &mut Env<'_>, streams: &mut Streams, links: &mut QuicLinks<Quic>) {
        let is_renewal = self.is_renewal;
        let link = *self.link.get_or_insert_with(|| {
            if is_renewal {
                links.renew()
            } else {
                links.open()
            }
        });
        if let Some(LinkState::Failed(error)) = links.get_mut(link).map(|link| &link.state) {
            for (_, entry) in streams.iter_mut() {
                entry.state = StreamState::Failed(error.clone());
            }
        }
    }

    fn close_code(&self) -> u32 {
        0
    }
}

fn runtime() -> tokio::runtime::Runtime {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_all().build().unwrap()
}

/// The application goes on after the runtime that its first stream was opened in.
#[test]
fn the_end_of_a_runtime_is_the_end_of_its_streams_only() {
    const SOON: Duration = Duration::from_secs(5);
    let (world, first, second) = (runtime(), runtime(), runtime());
    let shared = unconnected(Idle::default());
    let opening = opening(LIMIT, 1);
    let mut old = first.block_on(shared.open(&opening)).unwrap();
    let reading = world.spawn(async move {
        let result = old.read(&mut [0]).await;
        (old, result)
    });
    world.block_on(tokio::task::yield_now());
    let gone = first.handle().clone();
    drop(first);
    let is_told = |error: &DialError| assert_eq!(error, &DialError::runtime_ended());
    let (mut old, result) = world
        .block_on(async { tokio::time::timeout(SOON, reading).await })
        .expect("the reader was not told")
        .unwrap();
    is_told(&DialError::from_io(Stage::Proxy, &result.unwrap_err()));
    // One that has ended already takes no task.
    is_told(&gone.block_on(shared.open(&opening)).unwrap_err());

    let open = async { tokio::time::timeout(SOON, shared.open(&opening)).await };
    let _new = second.block_on(open).expect("nobody opens it").unwrap();
    assert!(second.block_on(old.write(b"more")).is_err());
}

/// The machine may not have let go of a connection that ended with its runtime. The next task does not
/// make it again.
#[test]
fn a_connection_that_failed_in_another_runtime_stays_dead() {
    let begun = Arc::new(Mutex::new(0));
    let count = begun.clone();
    let make = move |_: IpAddr, _: Instant| -> Result<(Quic, Sockets), DialError> {
        *count.lock().unwrap() += 1;
        Err(DialError::new(Stage::Connect, Reason::Refused, "begun"))
    };
    let machine = Asks {
        is_renewal: false,
        link: None,
    };
    let host = Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let shared = Shared::new(Box::new(machine), host, Arc::new(SystemDialer), make);
    let opening = opening(LIMIT, 4);
    for _ in 0..2 {
        assert!(runtime().block_on(shared.open(&opening)).is_err());
        assert_eq!(*begun.lock().unwrap(), 1);
    }
}

/// A long upload needs it when the time and the handshakes of its opening are over.
#[tokio::test]
async fn no_opening_pays_for_a_renewal() {
    for is_renewal in [false, true] {
        let host = Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let (begun, until) = (Instant::now(), Arc::new(Mutex::new(None)));
        let told = until.clone();
        let make = move |_: IpAddr, deadline: Instant| -> Result<(Quic, Sockets), DialError> {
            *told.lock().unwrap() = Some(deadline);
            Err(DialError::new(Stage::Connect, Reason::Refused, "begun"))
        };
        let machine = Asks {
            is_renewal,
            link: None,
        };
        let shared = Shared::new(Box::new(machine), host, Arc::new(SystemDialer), make);
        let over = opening(Duration::ZERO, 0);
        let error = shared.open(&over).await.unwrap_err();
        let until = *until.lock().unwrap();
        if is_renewal {
            assert_eq!(error.reason, Reason::Refused, "{error}");
            let limit = until.unwrap().duration_since(begun);
            assert!(limit >= Links::RENEWAL_LIMIT && limit < Links::RENEWAL_LIMIT * 2);
        } else {
            assert_eq!(error.reason, Reason::BudgetSpent, "{error}");
            assert_eq!(until, None);
        }
        assert_eq!(over.spent(), 0);
    }
}
