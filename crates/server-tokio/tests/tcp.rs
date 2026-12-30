//! Connections through real sockets.
#![cfg(unix)]

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::slice;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};
use zray_server::connection::{End, Patience};
use zray_server::counters::{Counters, Kind};
use zray_server::egress::{Closed, Rules};
use zray_server::limits::Limits;
use zray_server::mux::end;
use zray_server::ports;
use zray_server::sessions;
use zray_server::users::{User, Users};
use zray_server_tokio::accept::accept;
use zray_server_tokio::inbound::{Inbound, Settings};
use zray_server_tokio::memory::Pool;
use zray_server_tokio::serve::{DialError, Over, serve};

const ID: &str = "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f358";
/// Nothing here takes so long unless it hangs.
const LONG: Duration = Duration::from_secs(20);

/// Outside sockets of a process.
const SOCKETS: usize = 1000;

/// More than anything here needs.
fn memory() -> Arc<Pool> {
    Arc::new(Pool::new(1 << 30, SOCKETS))
}

fn settings() -> Settings {
    Settings {
        name: "in".to_owned(),
        patience: Patience {
            request: LONG * 3,
            idle: LONG * 3,
            idle_udp: LONG * 3,
            after_client: LONG * 3,
            after_target: LONG * 3,
            last_bytes: LONG * 3,
        },
        limits: Limits {
            connections: 1000,
            unknown: 1000,
            unknown_from_address: None,
            from_user: 900,
        },
        dial_within: LONG * 3,
        rules: Rules {
            open_private: true,
            ..Rules::default()
        },
        names: 8,
        names_of_user: 4,
        sockets_of_user: SOCKETS - 1,
        mux: sessions::Limits {
            sessions: 16,
            from_session: 1 << 16,
            together: 1 << 18,
        },
        mux_patience: sessions::Patience {
            stuck: LONG * 2,
            idle: LONG * 3,
            idle_udp: LONG * 3,
            after_client: LONG * 3,
        },
        ports: ports::Limits {
            together: 4,
            of_user: 2,
            patience: LONG * 3,
        },
        source: None,
        http: None,
        outbound: "out".to_owned(),
    }
}

struct Bench {
    inbound: Arc<Inbound>,
    counters: Arc<Mutex<Counters>>,
    client: TcpStream,
    serving: JoinHandle<Over>,
}

impl Bench {
    async fn new(settings: Settings) -> Self {
        Self::with(settings, TcpSocket::new_v4().unwrap()).await
    }

    async fn with(settings: Settings, socket: TcpSocket) -> Self {
        let counters = Arc::<Mutex<Counters>>::default();
        let mut users = Users::default();
        users.add(vec![User::new("a", ID).unwrap()]).unwrap();
        let inbound =
            Arc::new(Inbound::new(settings, users, Arc::clone(&counters), memory()).unwrap());
        let (listener, address) = listen().await;
        let client = socket.connect(address).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        let pass = inbound.admit(address.ip()).unwrap();
        let serving = tokio::spawn(serve(accepted, pass));
        Self {
            inbound,
            counters,
            client,
            serving,
        }
    }

    async fn over(self) -> Over {
        timeout(LONG, self.serving).await.unwrap().unwrap()
    }
}

async fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

/// A socket, also of a listener, for which the system takes little before somebody reads.
fn narrow() -> TcpSocket {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(16 << 10).unwrap();
    socket
}

/// More than a narrow socket takes, and less than the system keeps for whoever sends it.
const WAITING: usize = 100_000;

/// A request for a TCP connection to a name.
fn request(host: &str, port: u16) -> Vec<u8> {
    let id = ID.replace('-', "");
    let mut out = vec![0];
    out.extend((0..16).map(|at| u8::from_str_radix(&id[2 * at..][..2], 16).unwrap()));
    out.extend_from_slice(&[0, 1]);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(&[2, u8::try_from(host.len()).unwrap()]);
    out.extend_from_slice(host.as_bytes());
    out
}

fn udp_request(host: &str, port: u16) -> Vec<u8> {
    let mut out = request(host, port);
    out[18] = 2;
    out
}

fn frame(datagram: &[u8]) -> Vec<u8> {
    let length = u16::try_from(datagram.len()).unwrap();
    [&length.to_be_bytes()[..], datagram].concat()
}

async fn next_frame(client: &mut TcpStream) -> Vec<u8> {
    let reading = async {
        let mut length = [0; 2];
        client.read_exact(&mut length).await.unwrap();
        let mut datagram = vec![0; usize::from(u16::from_be_bytes(length))];
        client.read_exact(&mut datagram).await.unwrap();
        datagram
    };
    timeout(LONG, reading).await.unwrap()
}

/// Sends back whatever it gets.
async fn echo() -> (SocketAddr, JoinHandle<()>) {
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let echoing = tokio::spawn(async move {
        let mut buffer = vec![0; 1 << 16];
        while let Ok((count, from)) = socket.recv_from(&mut buffer).await {
            socket.send_to(&buffer[..count], from).await.unwrap();
        }
    });
    (address, echoing)
}

#[tokio::test]
async fn datagrams_go_both_ways_and_end_with_silence() {
    let mut settings = settings();
    settings.patience.idle_udp = Duration::from_secs(3);
    let mut bench = Bench::new(settings).await;
    let (address, echoing) = echo().await;
    let mut hello = udp_request("127.0.0.1", address.port());
    // Too long for any network: it is lost, and the next ones are not.
    hello.extend(frame(&vec![0; 65_535]));
    bench.client.write_all(&hello).await.unwrap();
    let mut answer = [1; 2];
    bench.client.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer, [0, 0]);
    for size in [1, 1200, 8192, 9000] {
        let datagram = vec![7; size];
        let sent = frame(&datagram);
        let (head, tail) = sent.split_at(2);
        bench.client.write_all(head).await.unwrap();
        tokio::task::yield_now().await;
        bench.client.write_all(tail).await.unwrap();
        assert!(next_frame(&mut bench.client).await == datagram, "{size}");
    }
    assert_eq!(bench.inbound.lost(), 1);
    // A proper end, not a reset.
    let end = timeout(LONG, bench.client.read(&mut answer)).await.unwrap();
    assert_eq!(end.unwrap(), 0);
    assert!(matches!(bench.over().await, Over::End(End::Idle)));
    echoing.abort();
}

#[tokio::test]
async fn datagrams_of_a_removed_user_stop_at_once() {
    let mut bench = Bench::new(settings()).await;
    let (address, echoing) = echo().await;
    let mut hello = udp_request("127.0.0.1", address.port());
    hello.extend(frame(b"one"));
    bench.client.write_all(&hello).await.unwrap();
    bench.client.read_exact(&mut [0; 2]).await.unwrap();
    assert_eq!(next_frame(&mut bench.client).await, b"one");

    let change = bench.inbound.remove(["a"], |_| Ok(())).await.unwrap();
    assert_eq!(change.done.1, 1);
    let end = timeout(LONG, bench.client.read(&mut [0; 1])).await.unwrap();
    assert_eq!(end.unwrap_err().kind(), ErrorKind::ConnectionReset);
    assert!(matches!(bench.over().await, Over::End(End::Removed)));
    echoing.abort();
}

#[tokio::test]
async fn datagrams_obey_the_rules() {
    let (resolver, echoing) = echo().await;
    let mut settings = settings();
    settings.rules = Rules {
        resolver: Some(resolver),
        ..Rules::default()
    };
    // Whatever is asked at port 53, the resolver answers.
    let mut bench = Bench::new(settings.clone()).await;
    let mut hello = udp_request("192.0.2.1", 53);
    hello.extend(frame(b"query"));
    bench.client.write_all(&hello).await.unwrap();
    bench.client.read_exact(&mut [0; 2]).await.unwrap();
    assert_eq!(next_frame(&mut bench.client).await, b"query");

    // At its own port it is as closed as the rest of the machine.
    let mut bench = Bench::new(settings).await;
    let hello = udp_request("127.0.0.1", resolver.port());
    bench.client.write_all(&hello).await.unwrap();
    let over = bench.over().await;
    let is_closed = matches!(over, Over::Dial(DialError::Closed(Closed::Private)));
    assert!(is_closed, "{over:?}");
    echoing.abort();
}

#[tokio::test]
async fn a_slow_client_gets_all_of_a_target_that_has_left() {
    const SIZE: usize = 1 << 20;
    let mut bench = Bench::new(settings()).await;
    let (listener, address) = listen().await;
    let answer: Vec<u8> = (0..SIZE).map(|at| (at % 251) as u8).collect();
    let sent = answer.clone();
    let target = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut question = [0; 8];
        tcp.read_exact(&mut question).await.unwrap();
        tcp.write_all(&sent).await.unwrap();
        question
    });
    let mut hello = request("127.0.0.1", address.port());
    hello.extend_from_slice(b"question");
    bench.client.write_all(&hello).await.unwrap();
    bench.client.shutdown().await.unwrap();

    let mut came = Vec::new();
    let reading = async {
        let mut piece = vec![0; 32 * 1024];
        loop {
            let count = bench.client.read(&mut piece).await.unwrap();
            if count == 0 {
                break;
            }
            came.extend_from_slice(&piece[..count]);
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LONG, reading).await.unwrap();
    assert_eq!(&target.await.unwrap(), b"question");
    assert_eq!(came[..2], [0, 0]);
    assert!(came[2..] == answer, "{} bytes came", came.len());

    let counters = Arc::clone(&bench.counters);
    assert!(matches!(bench.over().await, Over::End(End::Done)));
    let mut counters = counters.lock().unwrap();
    for (kind, name) in [
        (Kind::User, "a"),
        (Kind::Inbound, "in"),
        (Kind::Outbound, "out"),
    ] {
        let meter = counters.meter(kind, name);
        let traffic = meter.traffic();
        assert_eq!((traffic.up, traffic.down), (8, SIZE as u64));
        assert_eq!(meter.open(), 0);
    }
}

#[tokio::test]
async fn an_upload_that_was_all_sent_is_not_lost_when_the_target_is_silent() {
    let mut settings = settings();
    settings.patience.after_client = Duration::from_secs(1);
    let mut bench = Bench::new(settings).await;
    let socket = narrow();
    socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let listener = socket.listen(1).unwrap();
    let mut hello = request("127.0.0.1", listener.local_addr().unwrap().port());
    hello.extend(vec![7; WAITING]);
    bench.client.write_all(&hello).await.unwrap();
    bench.client.shutdown().await.unwrap();
    let (mut target, _) = listener.accept().await.unwrap();
    let Bench {
        mut client,
        serving,
        ..
    } = bench;
    let over = timeout(LONG, serving).await.unwrap().unwrap();
    assert!(matches!(over, Over::End(End::Idle)), "{over:?}");

    // Only now it begins to read.
    let mut came = Vec::new();
    let read = timeout(LONG, target.read_to_end(&mut came)).await;
    assert!(read.unwrap().is_ok(), "cut after {}", came.len());
    assert_eq!(came.len(), WAITING);
    // The client was not told that this is the whole answer.
    let read = timeout(LONG, client.read_to_end(&mut came)).await;
    assert_eq!(
        read.unwrap().unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
}

#[tokio::test]
async fn an_answer_that_was_all_sent_is_not_lost_when_the_client_is_silent() {
    let mut settings = settings();
    settings.patience.after_target = Duration::from_secs(1);
    let mut bench = Bench::with(settings, narrow()).await;
    let (listener, address) = listen().await;
    let hello = request("127.0.0.1", address.port());
    bench.client.write_all(&hello).await.unwrap();
    let (mut target, _) = listener.accept().await.unwrap();
    target.write_all(&[7; WAITING]).await.unwrap();
    target.shutdown().await.unwrap();
    let Bench {
        mut client,
        serving,
        ..
    } = bench;
    let over = timeout(LONG, serving).await.unwrap().unwrap();
    assert!(matches!(over, Over::End(End::Idle)), "{over:?}");

    let mut came = Vec::new();
    let read = timeout(LONG, client.read_to_end(&mut came)).await;
    assert!(read.unwrap().is_ok(), "cut after {}", came.len());
    assert_eq!(came.len(), 2 + WAITING);
    let read = timeout(LONG, target.read(&mut [0])).await;
    assert_eq!(
        read.unwrap().unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
}

// macOS loses some of the resets that come with bytes still on their way, also without the server:
// seen on one Mac.
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn an_answer_that_was_cut_does_not_end_like_a_whole_one() {
    let mut bench = Bench::new(settings()).await;
    let (listener, address) = listen().await;
    let hello = request("127.0.0.1", address.port());
    bench.client.write_all(&hello).await.unwrap();
    let (mut target, _) = listener.accept().await.unwrap();
    target.write_all(&[7; 200_000]).await.unwrap();
    target.set_zero_linger().unwrap();
    drop(target);
    let mut came = Vec::new();
    let end = timeout(LONG, bench.client.read_to_end(&mut came)).await;
    assert_eq!(end.unwrap().unwrap_err().kind(), ErrorKind::ConnectionReset);
    // How much came is not known: a reset throws away what still waits in the buffers of the system.
    let (head, data) = came.split_at(came.len().min(2));
    assert_eq!(head, &[0, 0][..head.len()]);
    assert!(data.len() <= 200_000 && data.iter().all(|byte| *byte == 7));
    assert!(matches!(bench.over().await, Over::Target(_)));
}

/// Talks for as long as somebody takes it.
async fn talk_on(mut target: TcpStream) {
    let piece = vec![7; 1 << 16];
    while target.write_all(&piece).await.is_ok() {}
}

#[tokio::test]
async fn a_target_that_talks_on_is_heard_only_as_long_as_somebody_reads() {
    const SILENCE: Duration = Duration::from_secs(1);
    for has_gone in [false, true] {
        let mut settings = settings();
        if !has_gone {
            settings.patience.after_client = SILENCE;
        }
        let mut bench = Bench::new(settings).await;
        let (listener, address) = listen().await;
        let hello = request("127.0.0.1", address.port());
        bench.client.write_all(&hello).await.unwrap();
        bench.client.shutdown().await.unwrap();
        let (target, _) = listener.accept().await.unwrap();
        let talking = tokio::spawn(talk_on(target));
        let mut piece = vec![0; 1 << 16];
        let start = Instant::now();
        while start.elapsed() < SILENCE * 2 {
            let read = timeout(LONG, bench.client.read(&mut piece)).await;
            assert!(read.unwrap().unwrap() > 0);
        }
        if has_gone {
            let Bench {
                client, serving, ..
            } = bench;
            drop(client);
            let over = timeout(LONG, serving).await.unwrap().unwrap();
            assert!(matches!(over, Over::Client(_)), "{over:?}");
        } else {
            // Nothing says that it is not there any more.
            let over = bench.over().await;
            assert!(matches!(over, Over::End(End::Idle)), "{over:?}");
        }
        timeout(LONG, talking).await.unwrap().unwrap();
    }
}

// Only Linux tells a reset after a proper end from any other.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_target_may_answer_without_listening_to_the_end() {
    const REQUEST: usize = 4 << 20;
    let mut bench = Bench::new(settings()).await;
    let (listener, address) = listen().await;
    let hello = request("127.0.0.1", address.port());
    bench.client.write_all(&hello).await.unwrap();
    let (mut target, _) = listener.accept().await.unwrap();
    let (mut reader, mut writer) = bench.client.split();
    let writing = async {
        // Nobody wants all of it, but the client does not have to know.
        writer.write_all(&vec![1; REQUEST]).await.unwrap();
        writer.shutdown().await.unwrap();
    };
    let answering = async move {
        target.read_exact(&mut [0; 4]).await.unwrap();
        target.write_all(&[7; 10_000]).await.unwrap();
        target.shutdown().await.unwrap();
        // The rest of the request is unread, so this is a reset.
        drop(target);
    };
    let reading = async {
        let mut came = Vec::new();
        reader.read_to_end(&mut came).await.unwrap();
        came
    };
    let all = async { tokio::join!(writing, answering, reading) };
    let ((), (), came) = timeout(LONG, all).await.unwrap();
    assert_eq!(came.len(), 2 + 10_000);
    assert!(came[2..].iter().all(|byte| *byte == 7));
    assert!(matches!(bench.over().await, Over::End(End::Done)));
}

#[tokio::test]
async fn a_silent_connection_of_a_removed_user_closes_at_once() {
    let mut bench = Bench::new(settings()).await;
    let (listener, address) = listen().await;
    let hello = request("127.0.0.1", address.port());
    bench.client.write_all(&hello).await.unwrap();
    let (mut target, _) = listener.accept().await.unwrap();
    let mut answer = [1; 2];
    bench.client.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer, [0, 0]);

    let change = bench.inbound.remove(["a", "b"], |_| Ok(())).await;
    let (removed, closed) = change.unwrap().done;
    assert_eq!((removed.users.len(), removed.absent, closed), (1, 1, 1));
    // The limits are far longer than this waits.
    for side in [&mut target, &mut bench.client] {
        // Not an end: the answer was cut.
        let end = timeout(LONG, side.read(&mut answer)).await.unwrap();
        assert_eq!(end.unwrap_err().kind(), ErrorKind::ConnectionReset);
    }
    assert!(matches!(bench.over().await, Over::End(End::Removed)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_slips_in_while_being_removed() {
    // The removal hits another moment every time: before the user is found, between that and the
    // entry into the open connections, while the target is connected, after it.
    for round in 0..200 {
        let mut bench = Bench::new(settings()).await;
        let (_listener, address) = listen().await;
        let hello = request("127.0.0.1", address.port());
        bench.client.write_all(&hello).await.unwrap();
        sleep(Duration::from_micros(round * 5)).await;
        bench.inbound.remove(["a"], |_| Ok(())).await.unwrap();
        let over = bench.over().await;
        let is_out = matches!(over, Over::End(End::Removed | End::Stranger));
        assert!(is_out, "{round}: {over:?}");
    }
}

#[tokio::test]
async fn clients_are_served_side_by_side() {
    let mut users = Users::default();
    users.add(vec![User::new("a", ID).unwrap()]).unwrap();
    let inbound = Arc::new(Inbound::new(settings(), users, Arc::default(), memory()).unwrap());
    let (listener, address) = listen().await;
    let accepting = tokio::spawn(accept(listener, inbound));
    let (targets, target) = listen().await;
    let hello = request("127.0.0.1", target.port());
    let mut pairs = Vec::new();
    for _ in 0..3 {
        let mut client = TcpStream::connect(address).await.unwrap();
        client.write_all(&hello).await.unwrap();
        pairs.push((client, targets.accept().await.unwrap().0));
    }
    for (at, (client, target)) in pairs.iter_mut().enumerate().rev() {
        let sent = [u8::try_from(at).unwrap(); 5];
        target.write_all(&sent).await.unwrap();
        let mut came = [9; 7];
        client.read_exact(&mut came).await.unwrap();
        assert_eq!((&came[..2], &came[2..]), (&[0, 0][..], &sent[..]));
    }
    // With the server all connections end.
    accepting.abort();
    for (client, _) in &mut pairs {
        let end = timeout(LONG, client.read(&mut [0; 1])).await.unwrap();
        assert_eq!(end.unwrap_err().kind(), ErrorKind::ConnectionReset);
    }
}

/// A server of one inbound that takes in everybody who comes.
struct Server {
    inbound: Arc<Inbound>,
    address: SocketAddr,
    targets: TcpListener,
    accepting: JoinHandle<()>,
}

impl Server {
    async fn new(settings: Settings) -> Self {
        Self::with_memory(settings, memory()).await
    }

    async fn with_memory(settings: Settings, memory: Arc<Pool>) -> Self {
        let mut users = Users::default();
        users.add(vec![User::new("a", ID).unwrap()]).unwrap();
        let inbound = Arc::new(Inbound::new(settings, users, Arc::default(), memory).unwrap());
        let (listener, address) = listen().await;
        let accepting = tokio::spawn(accept(listener, Arc::clone(&inbound)));
        let (targets, _) = listen().await;
        Self {
            inbound,
            address,
            targets,
            accepting,
        }
    }

    async fn silent(&self) -> TcpStream {
        TcpStream::connect(self.address).await.unwrap()
    }

    /// A client that has sent its request.
    async fn client(&self) -> TcpStream {
        self.client_with(0x58).await
    }

    /// The same with another last byte of the ID.
    async fn client_with(&self, last: u8) -> TcpStream {
        let mut client = self.silent().await;
        let mut hello = request("127.0.0.1", self.targets.local_addr().unwrap().port());
        hello[16] = last;
        client.write_all(&hello).await.unwrap();
        client
    }

    /// How often each limit was hit.
    fn hits(&self) -> [u64; 4] {
        let usage = self.inbound.usage();
        [0, 1, 2, 3].map(|at| usage[at].hits)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

async fn is_answered(client: &mut TcpStream) -> bool {
    let read = async { client.read_exact(&mut [0; 2]).await };
    timeout(LONG, read).await.unwrap().is_ok()
}

fn limited(change: impl FnOnce(&mut Limits)) -> Settings {
    let mut settings = settings();
    change(&mut settings.limits);
    settings
}

#[tokio::test]
async fn a_full_server_takes_the_place_of_a_stranger_and_not_of_a_user() {
    let two = |limits: &mut Limits| (limits.connections, limits.from_user) = (2, 1);
    let server = Server::new(limited(two)).await;
    let others = [("b", "59"), ("c", "5a")]
        .map(|(email, last)| User::new(email, &format!("{}{last}", &ID[..34])).unwrap());
    server.inbound.add(others.into(), |_| Ok(())).await.unwrap();
    let mut stranger = server.silent().await;
    let mut first = server.client().await;
    assert!(is_answered(&mut first).await);
    let mut second = server.client_with(0x59).await;
    assert!(is_answered(&mut second).await);
    assert!(!is_answered(&mut stranger).await);
    assert_eq!(server.inbound.ended().get("pushed_out"), Some(&1));

    // Now it is full of users, and the next one waits for the first to leave.
    let mut third = server.client_with(0x5a).await;
    let early = timeout(Duration::from_millis(100), third.read(&mut [0; 1])).await;
    assert!(early.is_err());
    drop(first);
    // The target sees the first one gone and hangs up as well.
    drop(server.targets.accept().await.unwrap());
    assert!(is_answered(&mut third).await);
    assert!(server.hits()[0] >= 2);
}

#[tokio::test]
async fn unknown_connections_are_limited_together_and_by_address() {
    let server = Server::new(limited(|limits| limits.unknown = 1)).await;
    let mut old = server.silent().await;
    let mut new = server.client().await;
    assert!(!is_answered(&mut old).await && is_answered(&mut new).await);
    assert_eq!(server.hits(), [0, 1, 0, 0]);

    let one = |limits: &mut Limits| limits.unknown_from_address = Some(1);
    let server = Server::new(limited(one)).await;
    let _old = server.silent().await;
    let mut new = server.client().await;
    assert!(!is_answered(&mut new).await);
    assert_eq!(server.hits(), [0, 0, 1, 0]);
}

#[tokio::test]
async fn one_user_cannot_have_too_many_connections() {
    let server = Server::new(limited(|limits| limits.from_user = 1)).await;
    let mut first = server.client().await;
    assert!(is_answered(&mut first).await);
    let mut second = server.client().await;
    assert!(!is_answered(&mut second).await);
    assert_eq!(server.hits(), [0, 0, 0, 1]);
    assert_eq!(server.inbound.ended().get("limit"), Some(&1));
}

#[tokio::test]
async fn a_slow_request_is_not_waited_for() {
    let mut settings = settings();
    settings.patience.request = Duration::from_millis(50);
    let server = Server::new(settings).await;
    let mut client = server.silent().await;
    client.write_all(&[0]).await.unwrap();
    assert!(!is_answered(&mut client).await);
    assert_eq!(server.inbound.ended().get("slow_request"), Some(&1));
    assert_eq!(server.inbound.usage()[0].used, 0);
}

#[tokio::test]
async fn names_of_this_machine_lead_nowhere() {
    // Whatever the resolver makes of them, it is not a public address.
    for name in ["localhost", "localhost.", "127.1", "2130706433"] {
        let (listener, address) = listen().await;
        let mut closed = settings();
        closed.rules = Rules::default();
        let mut bench = Bench::new(closed).await;
        let hello = request(name, address.port());
        bench.client.write_all(&hello).await.unwrap();
        let over = bench.over().await;
        let is_refused = matches!(
            over,
            Over::Dial(DialError::Closed(Closed::Private) | DialError::Name(_))
        );
        assert!(is_refused, "{name}: {over:?}");
        let accepted = timeout(Duration::from_millis(50), listener.accept()).await;
        assert!(accepted.is_err(), "{name}");
    }
}

const OPENS: u8 = 1;
const GOES_ON: u8 = 2;
const ENDS: u8 = 3;
const TCP: u8 = 1;
const UDP: u8 = 2;

fn mux_request() -> Vec<u8> {
    let mut out = request("", 0);
    out.truncate(19);
    out[18] = 3;
    out
}

/// A frame of Mux; `at` is a network and an address.
fn mux_frame(session: u8, state: u8, at: Option<(u8, SocketAddr)>, data: &[u8]) -> Vec<u8> {
    let mut description = vec![0, session, state, 1];
    if let Some((network, address)) = at {
        let IpAddr::V4(ip) = address.ip() else {
            panic!("IPv4 only");
        };
        description.push(network);
        description.extend(address.port().to_be_bytes());
        description.push(1);
        description.extend(ip.octets());
    }
    [frame(&description), frame(data)].concat()
}

/// The session, the state, whether it failed, the peer as it stands there, and the data.
#[derive(Debug, Eq, PartialEq)]
struct Heard {
    session: u8,
    state: u8,
    failed: bool,
    peer: Vec<u8>,
    data: Vec<u8>,
}

async fn hear(client: &mut TcpStream) -> Heard {
    let description = next_frame(client).await;
    let has_data = description[3] & 1 != 0;
    Heard {
        session: description[1],
        state: description[2],
        failed: description[3] & 2 != 0,
        peer: description[4..].to_vec(),
        data: if has_data {
            next_frame(client).await
        } else {
            Vec::new()
        },
    }
}

fn said(session: u8, data: &[u8]) -> Heard {
    Heard {
        session,
        state: GOES_ON,
        failed: false,
        peer: Vec::new(),
        data: data.to_vec(),
    }
}

fn ended(session: u8, failed: bool) -> Heard {
    Heard {
        state: ENDS,
        failed,
        ..said(session, b"")
    }
}

async fn mux_client(server: &Server, frames: &[Vec<u8>]) -> TcpStream {
    let mut client = server.silent().await;
    let hello = [mux_request(), frames.concat()].concat();
    client.write_all(&hello).await.unwrap();
    assert!(is_answered(&mut client).await);
    client
}

#[tokio::test]
async fn sessions_of_one_connection_live_apart() {
    let server = Server::new(settings()).await;
    let at = server.targets.local_addr().unwrap();
    let (nobody, gone) = listen().await;
    drop(nobody);
    let mut client = mux_client(
        &server,
        &[
            mux_frame(1, OPENS, Some((TCP, at)), b"one"),
            mux_frame(2, OPENS, Some((TCP, gone)), b"nobody"),
        ],
    )
    .await;
    // One cannot be opened, and that ends nothing else.
    assert_eq!(hear(&mut client).await, ended(2, true));
    let (mut one, _) = server.targets.accept().await.unwrap();
    let mut came = [0; 3];
    one.read_exact(&mut came).await.unwrap();
    assert_eq!(&came, b"one");

    let opening = mux_frame(3, OPENS, Some((TCP, at)), b"two");
    client.write_all(&opening).await.unwrap();
    let (mut two, _) = server.targets.accept().await.unwrap();
    two.write_all(b"second").await.unwrap();
    assert_eq!(hear(&mut client).await, said(3, b"second"));
    two.read_exact(&mut came).await.unwrap();
    drop(two);
    assert_eq!(hear(&mut client).await, ended(3, false));

    one.write_all(b"first").await.unwrap();
    assert_eq!(hear(&mut client).await, said(1, b"first"));
    // The client's end is the end for its target, whose answer still comes.
    let last = mux_frame(1, ENDS, None, b"end");
    client.write_all(&last).await.unwrap();
    let mut rest = Vec::new();
    one.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"end");
    one.write_all(b"bye").await.unwrap();
    drop(one);
    assert_eq!(hear(&mut client).await, said(1, b"bye"));
    assert_eq!(hear(&mut client).await, ended(1, false));

    client.shutdown().await.unwrap();
    let end = timeout(LONG, client.read(&mut [0; 1])).await.unwrap();
    assert_eq!(end.unwrap(), 0);
    assert_eq!(server.inbound.ended().get("no_connection"), Some(&1));
}

#[tokio::test]
async fn a_stream_that_the_client_calls_cut_does_not_end_like_a_whole_one() {
    let server = Server::new(settings()).await;
    let at = server.targets.local_addr().unwrap();
    let opening = mux_frame(1, OPENS, Some((TCP, at)), b"half");
    let mut client = mux_client(&server, &[opening]).await;
    let (mut target, _) = server.targets.accept().await.unwrap();
    client.write_all(&end(1, true)).await.unwrap();
    let mut came = Vec::new();
    let error = timeout(LONG, target.read_to_end(&mut came)).await.unwrap();
    assert_eq!(error.unwrap_err().kind(), ErrorKind::ConnectionReset);
    // It had time to take all there was.
    assert_eq!(came, b"half");
    assert_eq!(hear(&mut client).await, ended(1, true));
}

#[tokio::test]
async fn a_connection_that_ends_without_a_word_about_its_session_has_cut_it() {
    let server = Server::new(settings()).await;
    let at = server.targets.local_addr().unwrap();
    for is_whole in [false, true] {
        let opening = mux_frame(1, OPENS, Some((TCP, at)), b"half");
        let mut client = mux_client(&server, &[opening]).await;
        let (mut target, _) = server.targets.accept().await.unwrap();
        if is_whole {
            client.write_all(&end(1, false)).await.unwrap();
        }
        client.shutdown().await.unwrap();
        let mut came = Vec::new();
        let read = timeout(LONG, target.read_to_end(&mut came)).await;
        assert_eq!(read.unwrap().is_ok(), is_whole);
        assert_eq!(came, b"half");
    }
}

#[tokio::test]
async fn whoever_cuts_a_session_does_not_get_its_answer_as_a_whole_one() {
    let server = Server::new(settings()).await;
    let at = server.targets.local_addr().unwrap();
    let opening = mux_frame(1, OPENS, Some((TCP, at)), b"half");
    let mut client = mux_client(&server, &[opening]).await;
    let (mut target, _) = server.targets.accept().await.unwrap();
    let talking = tokio::spawn(async move {
        while target.write_all(b"more").await.is_ok() {
            sleep(Duration::from_millis(10)).await;
        }
    });
    assert_eq!(hear(&mut client).await.state, GOES_ON);
    // It still listens, but has not said that the session is over.
    client.shutdown().await.unwrap();
    let listening = async {
        loop {
            let heard = hear(&mut client).await;
            if heard.state != GOES_ON {
                break heard;
            }
        }
    };
    assert_eq!(timeout(LONG, listening).await.unwrap(), ended(1, true));
    timeout(LONG, talking).await.unwrap().unwrap();
}

// macOS loses some resets, see above.
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn a_target_that_only_stopped_speaking_learns_whether_more_was_said() {
    let server = Server::new(settings()).await;
    let at = server.targets.local_addr().unwrap();
    for (more, is_whole) in [
        (mux_frame(1, GOES_ON, None, b"more"), false),
        (end(1, false).to_vec(), true),
        (Vec::new(), true),
    ] {
        let opening = mux_frame(1, OPENS, Some((TCP, at)), b"all?");
        let mut client = mux_client(&server, &[opening]).await;
        let (mut target, _) = server.targets.accept().await.unwrap();
        target.read_exact(&mut [0; 4]).await.unwrap();
        target.shutdown().await.unwrap();
        assert_eq!(hear(&mut client).await, ended(1, false));
        client.write_all(&more).await.unwrap();
        let mut came = Vec::new();
        let read = timeout(LONG, target.read_to_end(&mut came)).await;
        assert_eq!(read.unwrap().is_ok(), is_whole, "{more:?}");
        assert_eq!(came, b"");
        // The connection goes on.
        let opening = mux_frame(2, OPENS, Some((TCP, at)), b"");
        client.write_all(&opening).await.unwrap();
        server.targets.accept().await.unwrap();
    }
}

// macOS loses some resets, see above.
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn a_client_that_leaves_after_the_end_of_a_target_may_have_been_cut() {
    let server = Server::new(settings()).await;
    let at = server.targets.local_addr().unwrap();
    let more = mux_frame(1, GOES_ON, None, b"more");
    for (rest, is_reset, is_whole) in [
        (&more[..0], false, true),
        // Inside the description, before the data and inside them.
        (&more[..3], false, false),
        (&more[..6], false, false),
        (&more[..9], false, false),
        (&more[..0], true, false),
    ] {
        let opening = mux_frame(1, OPENS, Some((TCP, at)), b"");
        let mut client = mux_client(&server, &[opening]).await;
        let (mut target, _) = server.targets.accept().await.unwrap();
        target.shutdown().await.unwrap();
        assert_eq!(hear(&mut client).await, ended(1, false));
        client.write_all(rest).await.unwrap();
        if is_reset {
            client.set_zero_linger().unwrap();
        }
        drop(client);
        // Before the time is over in which the client may say more.
        let read = timeout(Duration::from_secs(1), target.read(&mut [0; 1])).await;
        let read = read.expect("it stays");
        assert_eq!(read.is_ok(), is_whole, "{} {is_reset}", rest.len());
    }
}

#[tokio::test]
async fn sockets_that_only_wait_for_a_last_word_leave_room_for_others() {
    let mut settings = settings();
    settings.sockets_of_user = 4;
    let server = Server::new(settings).await;
    let at = server.targets.local_addr().unwrap();
    let mut client = mux_client(&server, &[]).await;
    let mut targets = Vec::new();
    for number in 1..=4 {
        let opening = mux_frame(number, OPENS, Some((TCP, at)), b"");
        client.write_all(&opening).await.unwrap();
        targets.push(server.targets.accept().await.unwrap().0);
    }
    // There is no other socket for the user, so the first two do not stay.
    for target in &mut targets[..2] {
        target.shutdown().await.unwrap();
        let read = timeout(Duration::from_secs(1), target.read(&mut [0; 1])).await;
        assert_eq!(read.expect("it stays").unwrap(), 0);
    }
    assert_eq!(server.inbound.ended().get("mux_hurried"), Some(&2));
    // Now there is room again.
    let last = &mut targets[2];
    last.shutdown().await.unwrap();
    let read = timeout(Duration::from_secs(1), last.read(&mut [0; 1])).await;
    assert!(read.is_err());
}

#[tokio::test]
async fn outside_sockets_of_one_user_have_a_limit() {
    let mut settings = settings();
    settings.sockets_of_user = 2;
    let server = Server::new(settings).await;
    let used = || server.inbound.usage()[5].used;
    let mut first = server.client().await;
    assert!(is_answered(&mut first).await);
    // A port that waits for its client is a socket too.
    let target = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = target.local_addr().unwrap();
    let client = mux_client(&server, &[resuming(at, b"socket-1", b"one")]).await;
    heard_from(&target, b"one").await;
    cut(client);
    server.until_left(1).await;
    assert_eq!(used(), 2);

    let mut refused = server.client().await;
    assert!(!is_answered(&mut refused).await);
    let ended = server.inbound.ended();
    assert_eq!(ended.get("too_many_sockets"), Some(&1));
    let datagram = mux_frame(1, OPENS, Some((UDP, at)), b"lost");
    let mut others = mux_client(&server, &[datagram]).await;
    let losing = async {
        while server.inbound.lost() == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LONG, losing).await.unwrap();
    assert_eq!(server.inbound.usage()[5].hits, 2);

    cut(first);
    let freed = async {
        while used() > 1 {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LONG, freed).await.unwrap();
    let again = mux_frame(1, GOES_ON, None, b"two");
    others.write_all(&again).await.unwrap();
    heard_from(&target, b"two").await;
    // Of the process there are as many: nobody else is here.
    assert_eq!(server.inbound.usage()[7].used, 2);
}

#[tokio::test]
async fn what_came_before_a_broken_frame_is_counted() {
    let mut settings = settings();
    settings.mux.sessions = 1;
    let server = Server::new(settings).await;
    let (_listener, at) = listen().await;
    let [one, two] = [1, 2].map(|session| mux_frame(session, OPENS, Some((TCP, at)), b""));
    let _client = mux_client(&server, &[one, two, frame(&[0, 0, 1])]).await;
    let counting = async {
        while !server.inbound.ended().contains_key("bad_frames") {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LONG, counting).await.unwrap();
    assert_eq!(server.inbound.ended().get("mux_refused"), Some(&1));
}

#[tokio::test]
async fn an_answer_cut_by_silence_is_a_failure() {
    let mut settings = settings();
    settings.mux_patience = sessions::Patience {
        stuck: Duration::from_secs(1),
        idle: Duration::from_secs(3),
        idle_udp: Duration::from_secs(3),
        after_client: Duration::from_secs(3),
    };
    let server = Server::new(settings).await;
    let at = server.targets.local_addr().unwrap();
    let opening = mux_frame(1, OPENS, Some((TCP, at)), b"?");
    let mut client = mux_client(&server, &[opening]).await;
    let (mut target, _) = server.targets.accept().await.unwrap();
    target.write_all(b"half of").await.unwrap();
    assert_eq!(hear(&mut client).await, said(1, b"half of"));
    assert_eq!(hear(&mut client).await, ended(1, true));
    assert_eq!(server.inbound.ended().get("mux_idle"), Some(&1));
}

#[tokio::test]
async fn a_target_that_talks_on_does_not_keep_a_session_nobody_reads() {
    let mut settings = settings();
    settings.mux_patience.stuck = Duration::from_millis(500);
    settings.mux_patience.after_client = Duration::from_secs(1);
    let server = Server::new(settings).await;
    let at = server.targets.local_addr().unwrap();
    let opening = mux_frame(1, OPENS, Some((TCP, at)), b"?");
    let mut client = mux_client(&server, &[opening]).await;
    let (mut target, _) = server.targets.accept().await.unwrap();
    target.read_exact(&mut [0; 1]).await.unwrap();
    client.write_all(&end(1, false)).await.unwrap();
    timeout(LONG, talk_on(target)).await.unwrap();
    let counting = async {
        while !server.inbound.ended().contains_key("mux_idle") {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LONG, counting).await.unwrap();
    drop(client);
}

// macOS loses some resets, see above.
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn silence_is_no_proper_end_while_the_answer_waits() {
    for is_udp in [true, false] {
        let mut settings = settings();
        settings.patience.idle_udp = Duration::from_secs(1);
        settings.patience.idle = Duration::from_secs(2);
        settings.mux_patience.stuck = Duration::from_millis(500);
        settings.mux_patience.idle = Duration::from_secs(1);
        let mut bench = Bench::new(settings).await;
        // The client asks and does not read.
        let talking = if is_udp {
            let target = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
            let port = target.local_addr().unwrap().port();
            let hello = [udp_request("127.0.0.1", port), frame(b"?")].concat();
            bench.client.write_all(&hello).await.unwrap();
            let (_, from) = target.recv_from(&mut [0; 1]).await.unwrap();
            tokio::spawn(async move {
                while target.send_to(&[7; 8000], from).await.is_ok() {
                    tokio::task::yield_now().await;
                }
            })
        } else {
            let (listener, at) = listen().await;
            let opening = mux_frame(1, OPENS, Some((TCP, at)), b"");
            let hello = [mux_request(), opening].concat();
            bench.client.write_all(&hello).await.unwrap();
            let (target, _) = listener.accept().await.unwrap();
            tokio::spawn(talk_on(target))
        };
        let Bench {
            mut client,
            serving,
            ..
        } = bench;
        let over = timeout(LONG, serving).await.unwrap().unwrap();
        assert!(matches!(over, Over::End(End::Idle)), "{over:?}");
        talking.abort();
        let end = timeout(LONG, client.read_to_end(&mut Vec::new())).await;
        assert!(end.unwrap().is_err(), "{is_udp}");
    }
}

/// The end of a target may come together with its last bytes or alone, and is told of only once.
#[tokio::test]
async fn an_end_is_heard_with_the_last_bytes_and_after_them() {
    let server = Server::new(settings()).await;
    let at = server.targets.local_addr().unwrap();
    for turn in 0..40 {
        let say = async |mut target: TcpStream| {
            target.write_all(b"all of it").await.unwrap();
            if turn % 2 == 0 {
                sleep(Duration::from_millis(20)).await;
            }
        };
        let mut client = server.client().await;
        let (target, _) = server.targets.accept().await.unwrap();
        say(target).await;
        let mut came = Vec::new();
        let reading = client.read_to_end(&mut came);
        timeout(LONG, reading).await.unwrap().unwrap();
        assert_eq!(came, b"\0\0all of it");

        let opening = mux_frame(1, OPENS, Some((TCP, at)), b"?");
        let mut client = mux_client(&server, &[opening]).await;
        let (mut target, _) = server.targets.accept().await.unwrap();
        // Closed with bytes unread it would send a reset.
        target.read_exact(&mut [0; 1]).await.unwrap();
        say(target).await;
        assert_eq!(hear(&mut client).await, said(1, b"all of it"));
        assert_eq!(hear(&mut client).await, ended(1, false));
    }
}

#[tokio::test]
async fn a_target_that_takes_nothing_loses_only_its_session() {
    a_stuck_target_loses_only_its_session(memory()).await;
}

#[tokio::test]
async fn in_a_full_process_too() {
    a_stuck_target_loses_only_its_session(Arc::new(Pool::new(0, SOCKETS))).await;
}

async fn a_stuck_target_loses_only_its_session(memory: Arc<Pool>) {
    let mut settings = settings();
    settings.mux_patience.stuck = Duration::from_millis(200);
    let server = Server::with_memory(settings, memory).await;
    let at = server.targets.local_addr().unwrap();
    let opening = mux_frame(1, OPENS, Some((TCP, at)), b"");
    let client = mux_client(&server, &[opening]).await;
    let (_stuck, _) = server.targets.accept().await.unwrap();
    let (address, echoing) = echo().await;
    let (mut reader, mut writer) = client.into_split();
    // More than all buffers on the way hold, and behind it another session.
    let writing = tokio::spawn(async move {
        let piece = mux_frame(1, GOES_ON, None, &vec![7; 60_000]);
        for _ in 0..400 {
            writer.write_all(&piece).await.unwrap();
        }
        let call = mux_frame(2, OPENS, Some((UDP, address)), b"call");
        writer.write_all(&call).await.unwrap();
        writer
    });
    let mut end = [0; 6];
    let reading = reader.read_exact(&mut end);
    timeout(LONG, reading).await.unwrap().unwrap();
    assert_eq!(end, [0, 4, 0, 1, ENDS, 2]);
    let _writer = timeout(LONG, writing).await.unwrap().unwrap();
    let mut answer = [0; 4 + 10 + 2 + 4];
    let reading = reader.read_exact(&mut answer);
    timeout(LONG, reading).await.unwrap().unwrap();
    assert!(answer.ends_with(b"call"));
    assert_eq!(server.inbound.ended().get("mux_stuck"), Some(&1));
    assert!(server.inbound.stood() >= Duration::from_millis(200));
    echoing.abort();
}

#[tokio::test]
async fn every_datagram_is_checked_and_the_resolver_answers_for_others() {
    let (resolver, echoing) = echo().await;
    let mut closed = settings();
    closed.rules = Rules {
        resolver: Some(resolver),
        ..Rules::default()
    };
    let server = Server::new(closed).await;
    let asked: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let mut client = mux_client(
        &server,
        &[
            mux_frame(1, OPENS, Some((UDP, asked)), b"q1"),
            // In a session that is open, and as closed as anywhere.
            mux_frame(1, GOES_ON, Some((UDP, resolver)), b"no"),
            mux_frame(1, GOES_ON, None, b"q2"),
        ],
    )
    .await;
    for question in [b"q1", b"q2"] {
        let heard = hear(&mut client).await;
        // From whom the client asked, not from where the answer came.
        let expected = Heard {
            peer: vec![UDP, 0, 53, 1, 192, 0, 2, 1],
            ..said(1, question)
        };
        assert_eq!(heard, expected);
    }
    assert_eq!(server.inbound.lost(), 1);
    echoing.abort();
}

#[tokio::test]
async fn one_session_reaches_many_peers_also_by_name() {
    let server = Server::new(settings()).await;
    let ((one, first), (two, second)) = (echo().await, echo().await);
    let mut named = vec![0, 1, GOES_ON, 1, UDP];
    named.extend(two.port().to_be_bytes());
    named.push(2);
    named.push(9);
    named.extend(b"localhost");
    let named = [frame(&named), frame(b"by name")].concat();
    let opening = mux_frame(1, OPENS, Some((UDP, one)), b"by address");
    let mut client = mux_client(&server, &[opening, named]).await;
    let mut came = [hear(&mut client).await.data, hear(&mut client).await.data];
    came.sort();
    assert_eq!(came, [b"by address".to_vec(), b"by name".to_vec()]);
    first.abort();
    second.abort();
}

/// Opens a session of UDP whose socket has a name.
fn resuming(at: SocketAddr, resume: &[u8], data: &[u8]) -> Vec<u8> {
    let mut description = vec![0, 0, OPENS, 1, UDP];
    description.extend(at.port().to_be_bytes());
    description.extend([1, 127, 0, 0, 1]);
    description.extend(resume);
    [frame(&description), frame(data)].concat()
}

/// A connection that is lost, not closed.
fn cut(client: TcpStream) {
    client.set_zero_linger().unwrap();
}

/// A target of UDP that is asked by hand.
async fn heard_from(target: &UdpSocket, expected: &[u8]) -> SocketAddr {
    let mut buffer = [0; 100];
    let (count, from) = timeout(LONG, target.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..count], expected);
    from
}

impl Server {
    /// Outside ports without a connection.
    fn left(&self) -> usize {
        self.inbound.usage()[4].used
    }

    async fn until_left(&self, count: usize) {
        let waiting = async {
            while self.left() != count {
                sleep(Duration::from_millis(5)).await;
            }
        };
        timeout(LONG, waiting).await.unwrap();
    }
}

#[tokio::test]
async fn a_client_comes_back_to_its_port_after_a_break() {
    let server = Server::new(settings()).await;
    let target = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = target.local_addr().unwrap();
    let client = mux_client(&server, &[resuming(at, b"socket-1", b"one")]).await;
    let port = heard_from(&target, b"one").await;
    cut(client);
    server.until_left(1).await;
    // This comes while nobody is there.
    target.send_to(b"meanwhile", port).await.unwrap();

    let mut client = mux_client(&server, &[resuming(at, b"socket-1", b"two")]).await;
    assert_eq!(heard_from(&target, b"two").await, port);
    assert_eq!(server.left(), 0);
    assert_eq!(hear(&mut client).await.data, b"meanwhile");
    target.send_to(b"answer", port).await.unwrap();
    assert_eq!(hear(&mut client).await.data, b"answer");

    // Done, so nothing is kept.
    let bye = mux_frame(0, ENDS, None, b"bye");
    client.write_all(&bye).await.unwrap();
    assert_eq!(heard_from(&target, b"bye").await, port);
    // Nor for a socket without a name.
    let nameless = mux_client(&server, &[resuming(at, &[0; 8], b"three")]).await;
    assert_ne!(heard_from(&target, b"three").await, port);
    cut(client);
    cut(nameless);
    let empty = async {
        while server.inbound.usage()[0].used > 0 {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LONG, empty).await.unwrap();
    assert_eq!(server.left(), 0);
}

#[tokio::test]
async fn an_end_of_the_stream_or_a_broken_frame_is_a_break_too() {
    let short = Duration::from_millis(200);
    // The session or the whole connection may be the first to give up after the end.
    let patience = [(short, LONG * 3), (LONG * 3, short), (LONG * 3, LONG * 3)];
    for (round, (of_session, of_connection)) in patience.into_iter().enumerate() {
        let mut settings = settings();
        settings.mux_patience.after_client = of_session;
        settings.patience.after_client = of_connection;
        let server = Server::new(settings).await;
        let target = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let at = target.local_addr().unwrap();
        let mut client = mux_client(&server, &[resuming(at, b"socket-1", b"one")]).await;
        let port = heard_from(&target, b"one").await;
        if round < 2 {
            client.shutdown().await.unwrap();
        } else {
            // The number goes to another session, and in the same breath everything is over.
            let other = mux_frame(0, OPENS, Some((UDP, at)), b"other");
            let broken = frame(&[0, 0, 1]);
            client.write_all(&[other, broken].concat()).await.unwrap();
        }
        server.until_left(1).await;
        let _client = mux_client(&server, &[resuming(at, b"socket-1", b"two")]).await;
        assert_eq!(heard_from(&target, b"two").await, port, "{round}");
    }
}

#[tokio::test]
async fn who_comes_last_with_a_name_has_the_port_alone() {
    let server = Server::new(settings()).await;
    let target = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = target.local_addr().unwrap();
    let mut old = mux_client(&server, &[resuming(at, b"socket-1", b"one")]).await;
    let port = heard_from(&target, b"one").await;
    let mut new = mux_client(&server, &[resuming(at, b"socket-1", b"two")]).await;
    assert_eq!(heard_from(&target, b"two").await, port);
    target.send_to(b"answer", port).await.unwrap();
    assert_eq!(hear(&mut new).await.data, b"answer");
    // The old session is over and not its connection, and no answer comes there.
    assert_eq!(hear(&mut old).await, ended(0, false));
    let other = mux_frame(1, OPENS, Some((UDP, at)), b"other");
    old.write_all(&other).await.unwrap();
    assert_ne!(heard_from(&target, b"other").await, port);
    // Its end does not take the port away.
    cut(old);
    let more = mux_frame(0, GOES_ON, None, b"more");
    new.write_all(&more).await.unwrap();
    assert_eq!(heard_from(&target, b"more").await, port);
}

#[tokio::test]
async fn a_port_belongs_to_its_user_and_goes_with_that_user() {
    const OTHER: &str = "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f359";
    let server = Server::new(settings()).await;
    let other = vec![User::new("b", OTHER).unwrap()];
    server.inbound.add(other, |_| Ok(())).await.unwrap();
    let target = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = target.local_addr().unwrap();
    let opening = resuming(at, b"socket-1", b"one");
    let client = mux_client(&server, slice::from_ref(&opening)).await;
    let port = heard_from(&target, b"one").await;

    let mut hello = [mux_request(), opening].concat();
    // The last byte of the other ID.
    hello[16] = 0x59;
    let come = async || {
        let mut other = server.silent().await;
        other.write_all(&hello).await.unwrap();
        assert!(is_answered(&mut other).await);
        (heard_from(&target, b"one").await, other)
    };
    let (while_used, _first) = come().await;
    cut(client);
    server.until_left(1).await;
    let (while_left, _second) = come().await;
    assert!(while_used != port && while_left != port);
    assert_eq!(server.left(), 1);
    server.inbound.remove(["a"], |_| Ok(())).await.unwrap();
    assert_eq!(server.left(), 0);
}

#[tokio::test]
async fn ports_do_not_wait_for_ever() {
    let mut settings = settings();
    settings.ports.patience = Duration::from_secs(8);
    let memory = memory();
    let server = Server::with_memory(settings, Arc::clone(&memory)).await;
    let target = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = target.local_addr().unwrap();
    for name in [b"socket-1", b"socket-2", b"socket-3"] {
        let client = mux_client(&server, &[resuming(at, name, b"one")]).await;
        heard_from(&target, b"one").await;
        cut(client);
    }
    let full = async {
        while server.inbound.usage()[4].hits == 0 {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LONG, full).await.unwrap();
    assert_eq!(server.left(), 2);
    assert!(memory.usage().used > 0);
    server.until_left(0).await;
    assert_eq!(memory.usage().used, 0);
    assert_eq!(server.inbound.usage()[4].hits, 1);
}

#[tokio::test]
async fn a_slow_target_gets_the_rest_although_the_stream_is_silent() {
    let mut settings = settings();
    settings.patience.idle = Duration::from_secs(2);
    settings.mux.from_session = 4 << 20;
    settings.mux.together = 4 << 20;
    let server = Server::new(settings).await;
    let at = server.targets.local_addr().unwrap();
    let opening = mux_frame(1, OPENS, Some((TCP, at)), b"");
    let mut client = mux_client(&server, &[opening]).await;
    let (mut target, _) = server.targets.accept().await.unwrap();
    let sent = 160 * 60_000;
    let writing = tokio::spawn(async move {
        for _ in 0..160 {
            let piece = mux_frame(1, GOES_ON, None, &[7; 60_000]);
            client.write_all(&piece).await.unwrap();
        }
        client
            .write_all(&mux_frame(1, ENDS, None, b""))
            .await
            .unwrap();
        client
    });
    // The last 4 MiB wait in the session and take twice as long as silence may last.
    let mut piece = vec![0; 1 << 16];
    let mut came = 0;
    loop {
        let count = timeout(LONG, target.read(&mut piece))
            .await
            .unwrap()
            .unwrap();
        if count == 0 {
            break;
        }
        came += count;
        sleep(Duration::from_millis(70)).await;
    }
    assert_eq!(came, sent);
    let _client = writing.await.unwrap();
}

#[test]
fn settings_that_cannot_work_are_refused() {
    let changes: [fn(&mut Settings); 15] = [
        |settings| settings.names_of_user = 0,
        |settings| settings.names_of_user = settings.names,
        |settings| settings.names = 0,
        |settings| settings.names = usize::MAX,
        |settings| settings.sockets_of_user = 0,
        |settings| settings.sockets_of_user = SOCKETS,
        |settings| settings.limits.from_user = 0,
        |settings| settings.limits.from_user = settings.limits.connections,
        |settings| settings.limits.connections = 0,
        |settings| settings.ports.of_user = settings.ports.together,
        |settings| settings.mux.sessions = 0,
        |settings| settings.mux.from_session = 0,
        |settings| settings.mux.together = 0,
        |settings| settings.mux_patience.stuck = settings.mux_patience.idle,
        |settings| settings.mux_patience.stuck = settings.mux_patience.idle_udp,
    ];
    for change in changes {
        let mut settings = settings();
        change(&mut settings);
        assert!(Inbound::new(settings, Users::default(), Arc::default(), memory()).is_err());
    }
}

#[tokio::test]
async fn a_client_that_does_not_read_is_not_kept_by_datagrams() {
    let mut settings = settings();
    settings.patience.idle = Duration::from_millis(500);
    let server = Server::new(settings).await;
    let target = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = target.local_addr().unwrap();
    let opening = mux_frame(1, OPENS, Some((UDP, at)), b"?");
    let _client = mux_client(&server, &[opening]).await;
    let (_, from) = target.recv_from(&mut [0; 1]).await.unwrap();
    let ending = async {
        while server.inbound.ended().is_empty() {
            // It may fail when the socket on the other side is gone.
            let _ = target.send_to(&[7; 60_000], from).await;
            sleep(Duration::from_millis(1)).await;
        }
    };
    timeout(LONG, ending).await.unwrap();
    assert_eq!(server.inbound.ended().get("idle"), Some(&1));
}

#[tokio::test]
async fn a_full_process_slows_down_and_stops_nobody() {
    let memory = Arc::new(Pool::new(1 << 16, SOCKETS));
    let server = Server::with_memory(settings(), Arc::clone(&memory)).await;
    // Targets that take nothing, until their connections hold more than there may be.
    let mut stuck = Vec::new();
    for _ in 0..8 {
        let mut client = server.client().await;
        let (target, _) = server.targets.accept().await.unwrap();
        let filling = tokio::spawn(async move {
            // It ends when the client is dropped with its task.
            while client.write_all(&[7; 1 << 16]).await.is_ok() {}
        });
        stuck.push((target, filling));
    }
    let full = async {
        while memory.usage().hits < 4 {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LONG, full).await.unwrap();
    // Without the limit it would be up to 128 KiB for each of the eight.
    let pieces = stuck.len() * 2 * (16 << 10);
    assert!(memory.usage().used <= (1 << 16) + pieces);

    let mut client = server.client().await;
    let (mut target, _) = server.targets.accept().await.unwrap();
    let sent = 1 << 20;
    let sending = tokio::spawn(async move {
        target.write_all(&vec![7; sent]).await.unwrap();
    });
    let mut came = Vec::new();
    timeout(LONG, client.read_to_end(&mut came))
        .await
        .unwrap()
        .unwrap();
    // The two first bytes are the answer of the server.
    assert_eq!(came.len(), 2 + sent);
    sending.await.unwrap();

    // Those who waited go on, far beyond what the system keeps for them.
    let mut much = vec![0; 16 << 20];
    for (mut target, filling) in stuck {
        let reading = target.read_exact(&mut much);
        timeout(LONG, reading).await.unwrap().unwrap();
        filling.abort();
    }
    drop(client);
    let empty = async {
        while memory.usage().used > 0 {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LONG, empty).await.unwrap();
}

#[tokio::test]
async fn in_a_full_process_what_comes_in_parts_arrives() {
    // The others hold everything there is.
    let server = Server::with_memory(settings(), Arc::new(Pool::new(0, SOCKETS))).await;
    let in_parts = async |bytes: &[u8]| {
        let mut client = server.silent().await;
        for part in bytes.chunks(bytes.len().div_ceil(5)) {
            client.write_all(part).await.unwrap();
            sleep(Duration::from_millis(30)).await;
        }
        assert!(is_answered(&mut client).await);
        client
    };

    let at = server.targets.local_addr().unwrap();
    let hello = [&request("127.0.0.1", at.port())[..], b"hello"].concat();
    let _client = in_parts(&hello).await;
    let (mut target, _) = server.targets.accept().await.unwrap();
    let mut came = [0; 5];
    let reading = target.read_exact(&mut came);
    timeout(LONG, reading).await.unwrap().unwrap();
    assert_eq!(&came, b"hello");

    let (address, echoing) = echo().await;
    // Longer than what is read at once. macOS sends no datagram above 9216 bytes.
    let size = if cfg!(target_os = "macos") {
        9_000
    } else {
        40_000
    };
    let datagram = vec![7; size];
    let hello = udp_request("127.0.0.1", address.port());
    let mut client = in_parts(&[hello, frame(&datagram)].concat()).await;
    assert_eq!(next_frame(&mut client).await, datagram);

    let call = mux_frame(1, OPENS, Some((UDP, address)), &datagram);
    let mut client = in_parts(&[mux_request(), call].concat()).await;
    assert_eq!(hear(&mut client).await.data, datagram);
    echoing.abort();
}
