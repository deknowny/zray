//! XHTTP through real sockets, as it comes from a proxy.
#![cfg(unix)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use zray_server::connection::Patience;
use zray_server::egress::Rules;
use zray_server::limits::Limits;
use zray_server::ports;
use zray_server::sessions;
use zray_server::users::{User, Users};
use zray_server::xhttp::Mode;
use zray_server_tokio::accept::accept;
use zray_server_tokio::http;
use zray_server_tokio::inbound::{Inbound, Settings, StartError};
use zray_server_tokio::memory::{PIECE, Pool, Share};

const ID: &str = "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f358";
const OTHER: &str = "8c1e4f07-52ab-4d93-9e60-d7b3a51f2c84";
/// Nothing here takes so long unless it hangs.
const LONG: Duration = Duration::from_secs(20);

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
            connections: 100,
            unknown: 100,
            unknown_from_address: None,
            from_user: 90,
        },
        dial_within: LONG,
        rules: Rules {
            open_private: true,
            ..Rules::default()
        },
        names: 2,
        names_of_user: 1,
        sockets_of_user: 90,
        mux: sessions::Limits {
            sessions: 16,
            from_session: 1 << 16,
            together: 1 << 18,
        },
        mux_patience: sessions::Patience {
            stuck: LONG,
            idle: LONG * 3,
            idle_udp: LONG * 3,
            after_client: LONG * 3,
        },
        ports: ports::Limits {
            together: 4,
            of_user: 2,
            patience: LONG,
        },
        source: None,
        http: Some(http::Settings {
            path: "/some/way/".to_owned(),
            mode: Mode::Auto,
            early: 8,
            is_behind_proxy: true,
        }),
        outbound: "out".to_owned(),
    }
}

fn inbound(settings: Settings) -> Result<Inbound, StartError> {
    inbound_with(settings, Arc::new(Pool::new(1 << 30, 100)))
}

fn inbound_with(settings: Settings, memory: Arc<Pool>) -> Result<Inbound, StartError> {
    let mut users = Users::default();
    let list = [("a", ID), ("b", OTHER)].map(|(email, id)| User::new(email, id).unwrap());
    users.add(list.into()).unwrap();
    let counters = Arc::<Mutex<_>>::default();
    Inbound::new(settings, users, counters, memory)
}

struct Server {
    inbound: Arc<Inbound>,
    address: SocketAddr,
    targets: TcpListener,
    accepting: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl Server {
    async fn new() -> Self {
        Self::with_memory(Arc::new(Pool::new(1 << 30, 100))).await
    }

    async fn with_memory(memory: Arc<Pool>) -> Self {
        Self::with(settings(), memory).await
    }

    async fn with(settings: Settings, memory: Arc<Pool>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        Self::at(listener, settings, memory).await
    }

    /// One for whose answers the system has little room.
    async fn tight(settings: Settings) -> Self {
        let socket = TcpSocket::new_v4().unwrap();
        // Accepted sockets get it from the listener.
        socket.set_send_buffer_size(8 << 10).unwrap();
        socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let memory = Arc::new(Pool::new(1 << 30, 100));
        Self::at(socket.listen(1024).unwrap(), settings, memory).await
    }

    async fn at(listener: TcpListener, settings: Settings, memory: Arc<Pool>) -> Self {
        let address = listener.local_addr().unwrap();
        let inbound = Arc::new(inbound_with(settings, memory).unwrap());
        Self {
            accepting: tokio::spawn(accept(listener, Arc::clone(&inbound))),
            inbound,
            address,
            targets: TcpListener::bind(("127.0.0.1", 0)).await.unwrap(),
        }
    }

    async fn client(&self) -> Client {
        Client(TcpStream::connect(self.address).await.unwrap())
    }

    async fn target(&self) -> TcpStream {
        let accepted = timeout(LONG, self.targets.accept()).await;
        accepted.unwrap().unwrap().0
    }

    /// The beginning of a stream to the target, and then `rest`.
    fn stream(&self, rest: &[u8]) -> Vec<u8> {
        self.stream_of(ID, rest)
    }

    fn stream_of(&self, id: &str, rest: &[u8]) -> Vec<u8> {
        let id = id.replace('-', "");
        let mut out = vec![0];
        out.extend((0..16).map(|at| u8::from_str_radix(&id[2 * at..][..2], 16).unwrap()));
        out.extend_from_slice(&[0, 1]);
        let port = self.targets.local_addr().unwrap().port();
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(&[1, 127, 0, 0, 1]);
        out.extend_from_slice(rest);
        out
    }

    async fn counted(&self, reason: &str) {
        let counting = async {
            while !self.inbound.ended().contains_key(reason) {
                sleep(Duration::from_millis(5)).await;
            }
        };
        let is_counted = timeout(LONG, counting).await.is_ok();
        assert!(is_counted, "{reason}: {:?}", self.inbound.ended());
    }
}

/// One connection of the proxy.
struct Client(TcpStream);

impl Client {
    async fn ask(&mut self, method: &str, rest: &str, body: &str) {
        let padding = "X".repeat(100);
        let head = format!(
            "{method} /some/way/{rest} HTTP/1.1\r\nHost: example.com\r\n\
             Referer: https://example.com/some/way/?x_padding={padding}\r\n\
             X-Forwarded-For: 192.0.2.1\r\n{body}\r\n"
        );
        self.0.write_all(head.as_bytes()).await.unwrap();
    }

    async fn down(&mut self, session: &str) {
        self.ask("GET", session, "").await;
        assert!(self.head().await.starts_with("HTTP/1.1 200 "));
    }

    async fn send_piece(&mut self, at: &str, bytes: &[u8]) {
        let length = format!("Content-Length: {}\r\n", bytes.len());
        self.ask("POST", at, &length).await;
        self.0.write_all(bytes).await.unwrap();
    }

    async fn piece(&mut self, at: &str, bytes: &[u8]) {
        self.send_piece(at, bytes).await;
        assert!(self.head().await.starts_with("HTTP/1.1 200 "));
    }

    async fn chunk(&mut self, bytes: &[u8]) {
        let mut chunk = format!("{:x}\r\n", bytes.len()).into_bytes();
        chunk.extend_from_slice(bytes);
        chunk.extend_from_slice(b"\r\n");
        self.0.write_all(&chunk).await.unwrap();
    }

    async fn line(&mut self) -> String {
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") {
            let byte = timeout(LONG, self.0.read_u8()).await;
            line.push(byte.expect("silence").expect("the end"));
        }
        String::from_utf8(line).unwrap()
    }

    async fn head(&mut self) -> String {
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            head.push_str(&self.line().await);
        }
        head
    }

    /// So many bytes of the answer, or all of them until its proper end.
    async fn hear(&mut self, length: Option<usize>) -> Vec<u8> {
        let mut heard = Vec::new();
        while length.is_none_or(|length| heard.len() < length) {
            let line = self.line().await;
            let size = usize::from_str_radix(line.trim_end(), 16).unwrap();
            let mut chunk = vec![0; size + 2];
            let read = timeout(LONG, self.0.read_exact(&mut chunk)).await;
            read.expect("silence").unwrap();
            assert!(chunk.ends_with(b"\r\n"));
            if size == 0 {
                assert_eq!(length, None, "the end came too early");
                break;
            }
            heard.extend_from_slice(&chunk[..size]);
        }
        heard
    }

    /// Whatever comes until the connection is closed.
    async fn rest(mut self) -> Vec<u8> {
        let mut rest = Vec::new();
        let read = timeout(LONG, self.0.read_to_end(&mut rest)).await;
        read.expect("not closed").unwrap();
        rest
    }
}

/// A target whose queue is full, so whoever connects waits, and those that fill it.
async fn busy() -> (TcpListener, Vec<TcpStream>) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let targets = socket.listen(1).unwrap();
    let address = targets.local_addr().unwrap();
    let mut queue = Vec::new();
    while let Ok(connected) = timeout(Duration::from_millis(300), TcpStream::connect(address)).await
    {
        queue.push(connected.unwrap());
        assert!(queue.len() < 100);
    }
    (targets, queue)
}

async fn hear_exact(target: &mut TcpStream, expected: &[u8]) {
    let mut heard = vec![0; expected.len()];
    let read = timeout(LONG, target.read_exact(&mut heard)).await;
    read.expect("silence").unwrap();
    assert!(heard == expected);
}

fn bytes(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at % 251) as u8).collect()
}

#[tokio::test]
async fn pieces_reach_the_target_once_and_in_order() {
    let server = Server::new().await;
    let (mut down, mut early, mut up) = (
        server.client().await,
        server.client().await,
        server.client().await,
    );
    early.send_piece("s/1", b"second").await;
    down.down("s").await;
    up.piece("s/0", &server.stream(b"first")).await;
    assert!(early.head().await.starts_with("HTTP/1.1 200 "));
    // The proxy did not hear that it came.
    up.piece("s/0", &server.stream(b"first")).await;
    up.piece("s/2", b"third").await;
    let mut target = server.target().await;
    hear_exact(&mut target, b"firstsecondthird").await;
    target.write_all(b"answer").await.unwrap();
    assert_eq!(down.hear(Some(8)).await, b"\0\0answer");
    drop(target);
    assert_eq!(down.hear(None).await, b"");
    server.counted("done").await;

    // The connection is good for another, and what is over does not begin again.
    up.send_piece("s/0", &server.stream(b"first")).await;
    assert!(up.head().await.starts_with("HTTP/1.1 404 "));
    down.down("other").await;
    let again = timeout(Duration::from_millis(200), server.targets.accept()).await;
    assert!(again.is_err());
}

#[tokio::test]
async fn a_target_that_takes_by_fits_gets_everything() {
    const LENGTH: usize = 700_000;
    let server = Server::new().await;
    let (mut down, mut one, mut two) = (
        server.client().await,
        server.client().await,
        server.client().await,
    );
    down.down("s").await;
    let bytes = bytes(LENGTH);
    let first = server.stream(&bytes);
    let sending = async {
        tokio::join!(two.piece("s/1", &bytes), async {
            one.piece("s/0", &first).await;
            one.piece("s/2", &bytes).await;
        });
    };
    let hearing = async {
        let mut target = server.target().await;
        for _ in 0..3 {
            for part in bytes.chunks(50_000) {
                sleep(Duration::from_millis(3)).await;
                hear_exact(&mut target, part).await;
            }
        }
    };
    timeout(LONG, async { tokio::join!(sending, hearing) })
        .await
        .expect("all wait for each other");
}

#[tokio::test]
async fn an_answer_comes_whole_also_to_a_slow_client() {
    let server = Server::new().await;
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.piece("s/0", &server.stream(b"")).await;
    let mut target = server.target().await;
    let bytes = bytes(3_000_000);
    let sending = async {
        target.write_all(&bytes).await.unwrap();
        drop(target);
    };
    let hearing = async {
        assert_eq!(down.hear(Some(2)).await.first(), Some(&0));
        sleep(Duration::from_millis(300)).await;
        down.hear(None).await
    };
    let ((), heard) = tokio::join!(sending, hearing);
    assert!(bytes.ends_with(&heard) && heard.len() + (1 << 16) > bytes.len());
}

#[tokio::test]
async fn a_client_that_leaves_ends_its_upload() {
    let server = Server::new().await;
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.piece("s/0", &server.stream(b"last words")).await;
    let mut target = server.target().await;
    drop(down);
    let mut heard = Vec::new();
    let read = timeout(LONG, target.read_to_end(&mut heard)).await;
    read.unwrap().unwrap();
    assert_eq!(heard, b"last words");
}

/// The way down, the way up and the target of a tunnel whose target was done first. The client has heard
/// the end of the answer.
async fn told(server: &Server) -> (Client, Client, TcpStream) {
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.piece("s/0", &server.stream(b"one")).await;
    let mut target = server.target().await;
    hear_exact(&mut target, b"one").await;
    target.shutdown().await.unwrap();
    assert_eq!(down.hear(None).await, [0, 0]);
    (down, up, target)
}

/// What the target still hears, if there is a proper end behind it.
async fn hear_out(target: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut heard = Vec::new();
    let read = timeout(LONG, target.read_to_end(&mut heard)).await;
    read.expect("silence").map(|_| heard)
}

async fn refused(up: &mut Client, at: &str) {
    up.send_piece(at, b"late").await;
    assert!(up.head().await.starts_with("HTTP/1.1 404 "));
}

#[tokio::test]
async fn a_target_that_is_done_first_gets_the_rest_of_the_upload() {
    // It does not matter what becomes of the connection that had the answer.
    for stays in [true, false] {
        let server = Server::new().await;
        let (down, mut up, mut target) = told(&server).await;
        let _down = stays.then_some(down);
        up.piece("s/1", b"two").await;
        // Together it is longer than any silence may be.
        for (at, piece) in [("s/2", b"three"), ("s/3", b"seven")] {
            sleep(Duration::from_millis(1100)).await;
            up.piece(at, piece).await;
        }
        assert_eq!(hear_out(&mut target).await.unwrap(), b"twothreeseven");
        server.counted("done").await;
        refused(&mut up, "s/4").await;
    }
}

#[tokio::test]
async fn a_client_that_leaves_before_the_end_of_the_answer_brings_no_more() {
    let server = Server::new().await;
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.piece("s/0", &server.stream(b"one")).await;
    let mut target = server.target().await;
    drop(down);
    // Now the target knows, and so does the server.
    assert_eq!(hear_out(&mut target).await.unwrap(), b"one");
    target.shutdown().await.unwrap();
    refused(&mut up, "s/1").await;
}

#[tokio::test]
async fn a_piece_that_is_missing_after_the_answer_is_not_an_end() {
    // Whichever patience is shorter.
    for after_target in [LONG, Duration::from_secs(1)] {
        let mut settings = settings();
        settings.patience.after_target = after_target;
        let server = Server::with(settings, Arc::new(Pool::new(1 << 30, 100))).await;
        let (_down, mut up, mut target) = told(&server).await;
        up.piece("s/2", b"three").await;
        assert!(hear_out(&mut target).await.is_err());
        let is_silence = after_target == LONG;
        server
            .counted(if is_silence { "http_left" } else { "idle" })
            .await;
    }
}

#[tokio::test]
async fn silence_after_the_answer_is_an_end_also_for_a_short_patience() {
    let mut settings = settings();
    settings.patience.after_target = Duration::from_secs(1);
    let server = Server::with(settings, Arc::new(Pool::new(1 << 30, 100))).await;
    let (_down, mut up, mut target) = told(&server).await;
    up.piece("s/1", b"two").await;
    assert_eq!(hear_out(&mut target).await.unwrap(), b"two");
    server.counted("idle").await;
}

#[tokio::test]
async fn a_target_that_is_done_first_does_not_take_the_places_of_others() {
    let mut settings = settings();
    settings.limits.from_user = 1;
    let server = Server::with(settings, Arc::new(Pool::new(1 << 30, 100))).await;
    let (_down, mut up, mut target) = told(&server).await;
    refused(&mut up, "s/1").await;
    assert_eq!(hear_out(&mut target).await.unwrap(), b"");
    server.counted("http_hurried").await;
}

#[tokio::test]
async fn nothing_is_brought_to_a_target_that_has_gone() {
    let server = Server::new().await;
    let (_down, mut up, target) = told(&server).await;
    drop(target);
    // It takes the system a piece or two to find out. There is no silence between them.
    for number in 1.. {
        assert!(number < 100, "nobody has noticed");
        up.send_piece(&format!("s/{number}"), b"late").await;
        if up.head().await.starts_with("HTTP/1.1 404 ") {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    server.counted("done").await;
}

#[tokio::test]
async fn a_target_that_is_found_late_gets_what_the_client_has_left() {
    let mut settings = settings();
    settings.patience.last_bytes = Duration::from_millis(300);
    let mut server = Server::with(settings, Arc::new(Pool::new(1 << 30, 100))).await;
    let (targets, queue) = busy().await;
    server.targets = targets;
    for (session, said) in [("s", &b"question"[..]), ("t", b"")] {
        let (mut down, mut up) = (server.client().await, server.client().await);
        down.down(session).await;
        up.piece(&format!("{session}/0"), &server.stream(said))
            .await;
    }
    // For longer than a target may speak to nobody.
    sleep(Duration::from_millis(600)).await;
    let mut heard = Vec::new();
    while heard.len() < 2 {
        let accepted = timeout(LONG, server.targets.accept()).await;
        let (mut target, from) = accepted.unwrap().unwrap();
        if queue
            .iter()
            .any(|other| other.local_addr().unwrap() == from)
        {
            continue;
        }
        let mut said = Vec::new();
        let read = timeout(LONG, target.read_to_end(&mut said)).await;
        assert!(read.unwrap().is_ok(), "cut after {}", said.len());
        heard.push(said);
    }
    heard.sort();
    assert_eq!(heard, [&b""[..], b"question"]);
}

/// Such a target may take as long as it likes, so what waits for it has to count all the time.
#[tokio::test]
async fn a_slow_target_costs_its_user_a_place_also_after_the_client_has_left() {
    const LEFT: usize = 100_000;
    let mut settings = settings();
    settings.limits.from_user = 1;
    let memory = Arc::new(Pool::new(1 << 30, 100));
    let server = Server::with(settings, Arc::clone(&memory)).await;
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.piece("s/0", &server.stream(b"")).await;
    let mut target = server.target().await;
    // The system takes the first ones, however many that are, and then they stay here.
    let (mut number, mut is_full) = (0, false);
    while !is_full {
        number += 1;
        assert!(number < 2000, "the system takes everything");
        up.piece(&format!("s/{number}"), &[7; 20_000]).await;
        if memory.usage().used >= LEFT {
            // Some may be only on their way.
            sleep(Duration::from_millis(50)).await;
            is_full = memory.usage().used >= LEFT;
        }
    }
    drop(down);
    for _ in 0..5 {
        target.write_all(b"well").await.unwrap();
        assert!(target.read(&mut [0; 100]).await.unwrap() > 0);
        sleep(Duration::from_millis(50)).await;
        let used = memory.usage().used;
        assert!(used >= LEFT, "{used}");
    }
    let mut other = server.client().await;
    other
        .ask("POST", "t", "Transfer-Encoding: chunked\r\n")
        .await;
    other.chunk(&server.stream(b"")).await;
    server.counted("limit").await;

    drop(target);
    let empty = async {
        while memory.usage().used > 0 {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LONG, empty).await.expect("something stays");
    whole_upload(&server, "u").await;
}

#[tokio::test]
async fn a_cut_piece_is_not_an_end() {
    let server = Server::new().await;
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.piece("s/0", &server.stream(b"")).await;
    let mut target = server.target().await;
    up.ask("POST", "s/1", "Content-Length: 10\r\n").await;
    up.0.write_all(b"half").await.unwrap();
    hear_exact(&mut target, b"half").await;
    drop(up);
    let read = timeout(LONG, target.read(&mut [0])).await;
    assert!(read.unwrap().is_err());
    server.counted("http_cut").await;
    // Neither is it for the client: the last chunk does not come.
    assert!(!down.rest().await.ends_with(b"0\r\n\r\n"));
}

#[tokio::test]
async fn a_cut_stream_is_not_an_end() {
    // In two requests, and in one.
    for session in ["s", ""] {
        let server = Server::new().await;
        let (mut down, mut up) = (server.client().await, server.client().await);
        if !session.is_empty() {
            down.down(session).await;
        }
        up.ask("POST", session, "Transfer-Encoding: chunked\r\n")
            .await;
        assert!(up.head().await.starts_with("HTTP/1.1 200 "));
        up.chunk(&server.stream(b"half")).await;
        let mut target = server.target().await;
        hear_exact(&mut target, b"half").await;
        // Between two chunks, but the last one never came.
        drop(up);
        let read = timeout(LONG, target.read(&mut [0])).await;
        assert!(read.unwrap().is_err(), "{session:?}");
        server.counted("http_cut").await;
    }
}

#[tokio::test]
async fn silence_with_a_piece_missing_is_not_an_end() {
    let mut settings = settings();
    settings.patience.idle = Duration::from_secs(1);
    let server = Server::with(settings, Arc::new(Pool::new(1 << 30, 100))).await;
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.piece("s/0", &server.stream(b"one")).await;
    let mut target = server.target().await;
    hear_exact(&mut target, b"one").await;
    let mut late = server.client().await;
    late.send_piece("s/2", b"three").await;
    let read = timeout(LONG, target.read(&mut [0])).await;
    assert!(read.unwrap().is_err());
    assert!(!down.rest().await.ends_with(b"0\r\n\r\n"));
}

/// The client has said all and then neither reads nor closes, as one that lost its network.
#[tokio::test]
async fn a_target_that_talks_on_does_not_keep_a_tunnel_nobody_reads() {
    let mut settings = settings();
    settings.patience.after_client = Duration::from_secs(1);
    let server = Server::with(settings, Arc::new(Pool::new(1 << 30, 100))).await;
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.ask("POST", "s", "Transfer-Encoding: chunked\r\n").await;
    up.chunk(&server.stream(b"question")).await;
    up.0.write_all(b"0\r\n\r\n").await.unwrap();
    let mut target = server.target().await;
    hear_exact(&mut target, b"question").await;
    let piece = vec![7; 1 << 16];
    let talking = async { while target.write_all(&piece).await.is_ok() {} };
    timeout(LONG, talking).await.unwrap();
    server.counted("idle").await;
}

/// An upload in one request that has properly ended, and its target.
async fn whole_upload(server: &Server, session: &str) -> (Client, TcpStream) {
    let mut up = server.client().await;
    up.ask("POST", session, "Transfer-Encoding: chunked\r\n")
        .await;
    up.chunk(&server.stream(b"")).await;
    up.0.write_all(b"0\r\n\r\n").await.unwrap();
    let target = server.target().await;
    (up, target)
}

#[tokio::test]
async fn a_client_that_takes_little_at_a_time_is_not_silent() {
    let mut settings = settings();
    settings.patience.last_bytes = Duration::from_secs(1);
    let server = Server::tight(settings).await;
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4 << 10).unwrap();
    let mut down = Client(socket.connect(server.address).await.unwrap());
    down.down("s").await;
    let (_up, mut target) = whole_upload(&server, "s").await;
    let sending = tokio::spawn(async move {
        target.write_all(&[7; 200_000]).await.unwrap();
    });
    // What a request takes from the tunnel at once lasts for longer than the patience.
    let (mut heard, mut some) = (Vec::new(), [0; 1000]);
    while !heard.ends_with(b"\r\n0\r\n\r\n") {
        let count = timeout(LONG, down.0.read(&mut some)).await.unwrap();
        let count = count.unwrap_or(0);
        assert!(count > 0, "cut after {}", heard.len());
        heard.extend_from_slice(&some[..count]);
        sleep(Duration::from_millis(25)).await;
    }
    assert!(heard.len() > 200_000);
    sending.await.unwrap();
}

#[tokio::test]
async fn a_tunnel_keeps_its_place_until_its_answer_is_taken() {
    let mut settings = settings();
    settings.limits.from_user = 1;
    settings.patience.last_bytes = Duration::from_secs(3);
    let server = Server::tight(settings).await;
    let mut down = server.client().await;
    down.down("s").await;
    let (_up, mut target) = whole_upload(&server, "s").await;
    let sending = async {
        let piece = vec![7; 1 << 16];
        // More than all buffers on the way hold.
        while let Ok(written) = timeout(Duration::from_millis(300), target.write_all(&piece)).await
        {
            written.unwrap();
        }
    };
    sending.await;
    drop(target);
    let mut some = [0; 1 << 12];
    while !server.inbound.ended().contains_key("done") {
        let read = timeout(LONG, down.0.read(&mut some)).await;
        assert!(read.unwrap().unwrap() > 0);
        tokio::task::yield_now().await;
    }
    // The relay is done, and the request still has something to say.
    let mut other = server.client().await;
    other
        .ask("POST", "t", "Transfer-Encoding: chunked\r\n")
        .await;
    other.chunk(&server.stream(b"")).await;
    server.counted("limit").await;
    // Nobody waits without end for one that takes nothing.
    sleep(Duration::from_secs(5)).await;
    whole_upload(&server, "u").await;
}

#[tokio::test]
async fn a_question_for_the_answer_has_no_body() {
    let server = Server::new().await;
    let mut client = server.client().await;
    client.ask("GET", "s", "Content-Length: 5\r\n").await;
    client.0.write_all(b"hello").await.unwrap();
    let answer = client.rest().await;
    assert!(answer.starts_with(b"HTTP/1.1 404 "));
    let heads = answer.windows(9).filter(|part| part == b"HTTP/1.1 ");
    assert_eq!(heads.count(), 1);
    server.counted("http_body").await;
}

#[tokio::test]
async fn only_what_the_proxy_itself_has_seen_counts_as_an_address() {
    let mut settings = settings();
    settings.limits.unknown_from_address = Some(1);
    let server = Server::with(settings, Arc::new(Pool::new(1 << 30, 100))).await;
    let mut clients = Vec::new();
    // Whatever a client says of itself stands before that.
    for (session, addresses, is_served) in [
        ("a", "192.0.2.9, 192.0.2.7", true),
        ("b", "192.0.2.9, 192.0.2.8", true),
        ("c", "192.0.2.10, 192.0.2.7", false),
    ] {
        let mut client = server.client().await;
        let field = format!("X-Forwarded-For: {addresses}\r\n");
        client.ask("GET", session, &field).await;
        let head = client.head().await;
        assert_eq!(head.starts_with("HTTP/1.1 200 "), is_served, "{addresses}");
        clients.push(client);
    }
}

#[tokio::test]
async fn a_quiet_upload_says_that_it_is_alive() {
    let mut settings = settings();
    settings.patience.request = LONG * 100;
    let server = Server::with(settings, Arc::new(Pool::new(1 << 30, 100))).await;
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.ask("POST", "s", "Transfer-Encoding: chunked\r\n").await;
    assert!(up.head().await.starts_with("HTTP/1.1 200 "));
    // The clock is moved by hand: one that runs ahead by itself does not wait for sockets.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(19)).await;
    tokio::time::resume();
    let early = timeout(Duration::from_millis(200), up.0.peek(&mut [0])).await;
    assert!(early.is_err());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    assert!(up.hear(Some(100)).await.iter().all(|&byte| byte == b'X'));
}

/// The upload of a session, or without a name of a tunnel in one request.
async fn upload_in_parts(server: &Server, session: &str, parts: &[&[u8]]) {
    let (mut down, mut up) = (server.client().await, server.client().await);
    if !session.is_empty() {
        down.down(session).await;
    }
    up.ask("POST", session, "Transfer-Encoding: chunked\r\n")
        .await;
    assert!(up.head().await.starts_with("HTTP/1.1 200 "));
    for part in parts {
        up.0.write_all(part).await.unwrap();
        sleep(Duration::from_millis(5)).await;
    }
    let mut target = server.target().await;
    let mut heard = Vec::new();
    let read = timeout(LONG, target.read_to_end(&mut heard)).await;
    read.unwrap_or_else(|_| panic!("silence after {parts:?}"))
        .unwrap();
    assert_eq!(heard, b"0123456789abcdefend");
}

#[tokio::test]
async fn chunks_may_be_cut_anywhere() {
    let server = Server::new().await;
    let first = server.stream(b"");
    let body = [
        format!("{:x}\r\n", first.len()).as_bytes(),
        &first,
        b"\r\n10\r\n0123456789abcdef\r\n3\r\nend\r\n0\r\n\r\n",
    ]
    .concat();
    for at in 1..body.len() {
        let (one, two) = body.split_at(at);
        upload_in_parts(&server, &format!("s{at}"), &[one, two]).await;
        upload_in_parts(&server, "", &[one, two]).await;
    }
    let bytes: Vec<_> = body.chunks(1).collect();
    upload_in_parts(&server, "bytes", &bytes).await;
    upload_in_parts(&server, "", &bytes).await;
}

#[tokio::test]
async fn cut_lines_do_not_stop_an_upload_that_waited_for_room() {
    const CHUNK: usize = 100_000;
    const CHUNKS: usize = 150;
    let server = Server::new().await;
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.ask("POST", "s", "Transfer-Encoding: chunked\r\n").await;
    assert!(up.head().await.starts_with("HTTP/1.1 200 "));
    up.chunk(&server.stream(b"")).await;
    let mut target = server.target().await;
    let bytes = bytes(CHUNK);
    let sending = async {
        let line = format!("{CHUNK:x}\r\n");
        let (one, two) = line.split_at(3);
        let rest = [two.as_bytes(), &bytes, b"\r"].concat();
        for _ in 0..CHUNKS {
            up.0.write_all(one.as_bytes()).await.unwrap();
            sleep(Duration::from_millis(1)).await;
            up.0.write_all(&rest).await.unwrap();
            sleep(Duration::from_millis(1)).await;
            up.0.write_all(b"\n").await.unwrap();
        }
    };
    let hearing = async {
        sleep(Duration::from_secs(1)).await;
        for _ in 0..CHUNKS {
            hear_exact(&mut target, &bytes).await;
        }
    };
    timeout(LONG, async { tokio::join!(sending, hearing) })
        .await
        .expect("the rest of a line was not read");
}

/// A frame of Mux, with an address if it opens a session.
fn mux_frame(session: u8, state: u8, target: Option<SocketAddr>, data: &[u8]) -> Vec<u8> {
    let mut description = vec![0, session, state, 1];
    if let Some(target) = target {
        description.push(1);
        description.extend(target.port().to_be_bytes());
        description.extend([1, 127, 0, 0, 1]);
    }
    let mut out = Vec::new();
    for part in [&description[..], data] {
        out.extend(u16::try_from(part.len()).unwrap().to_be_bytes());
        out.extend(part);
    }
    out
}

#[tokio::test]
async fn a_slow_target_does_not_pay_for_memory_that_nobody_needs_any_more() {
    const LIMIT: usize = 1 << 30;
    const STUCK: Duration = Duration::from_millis(300);
    const LENGTH: usize = 60_000;
    let mut settings = settings();
    settings.mux_patience.stuck = STUCK;
    // The stream never stands still for the session itself.
    (settings.mux.from_session, settings.mux.together) = (LIMIT, LIMIT);
    let memory = Arc::new(Pool::new(LIMIT, 100));
    let server = Server::with(settings, Arc::clone(&memory)).await;
    let at = server.targets.local_addr().unwrap();
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.ask("POST", "s", "Transfer-Encoding: chunked\r\n").await;
    // The same without an address, and with the command of Mux.
    let mut hello = server.stream(b"");
    hello.truncate(19);
    hello[18] = 3;
    up.chunk(&hello).await;
    up.chunk(&mux_frame(1, 1, Some(at), b"")).await;
    let mut slow = server.target().await;
    // The system takes the first ones, and the others wait in the process.
    let mut sent = 0;
    while memory.usage().used < 1 << 20 {
        assert!(sent < 1000 * LENGTH, "the system takes everything");
        up.chunk(&mux_frame(1, 2, None, &[7; LENGTH])).await;
        sent += LENGTH;
        sleep(Duration::from_millis(1)).await;
    }
    // When this one is there, all before it was read.
    up.chunk(&mux_frame(2, 1, Some(at), b"")).await;
    let _other = server.target().await;

    // Somebody else takes the rest, and leaves room for one more piece.
    let mut full = Share::new(Arc::clone(&memory));
    full.settle(LIMIT - memory.usage().used - PIECE - PIECE / 2);
    let bye = mux_frame(1, 3, None, b"");
    let last = [
        format!("{:x}\r\n", bye.len()).as_bytes(),
        &bye,
        b"\r\n0\r\n\r\n",
    ]
    .concat();
    up.0.write_all(&last).await.unwrap();
    let is_refused = async {
        while memory.usage().hits == 0 {
            sleep(Duration::from_millis(1)).await;
        }
    };
    timeout(LONG, is_refused).await.expect("it had room");
    drop(full);

    sleep(4 * STUCK).await;
    let mut heard = Vec::new();
    let reading = timeout(LONG, slow.read_to_end(&mut heard)).await;
    let is_whole = reading.expect("silence").is_ok() && heard.len() == sent;
    assert!(
        is_whole,
        "{} of {sent}: {:?}",
        heard.len(),
        server.inbound.ended()
    );
}

#[tokio::test]
async fn a_piece_that_comes_again_may_be_cut_too() {
    let server = Server::new().await;
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.piece("s/0", &server.stream(b"first")).await;
    up.ask("POST", "s/0", "Transfer-Encoding: chunked\r\n")
        .await;
    for byte in b"5\r\nfirst\r\n0\r\n\r\n" {
        up.0.write_all(&[*byte]).await.unwrap();
        sleep(Duration::from_millis(2)).await;
    }
    assert!(up.head().await.starts_with("HTTP/1.1 200 "));
}

#[tokio::test]
async fn clients_that_do_not_read_fill_the_process_and_stop_nobody() {
    const LIMIT: usize = 1 << 16;
    const PIECE: usize = 16 << 10;
    let memory = Arc::new(Pool::new(LIMIT, 100));
    let server = Server::with_memory(Arc::clone(&memory)).await;
    let mut stuck = Vec::new();
    for number in 0..8 {
        let (mut down, mut up) = (server.client().await, server.client().await);
        let session = format!("stuck{number}");
        down.down(&session).await;
        up.piece(&format!("{session}/0"), &server.stream(b"")).await;
        let mut target = server.target().await;
        let filling =
            tokio::spawn(async move { while target.write_all(&[7; 1 << 16]).await.is_ok() {} });
        stuck.push((down, up, filling));
    }
    let full = async {
        while memory.usage().hits < 8 {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LONG, full).await.expect("the limit was not met");
    sleep(Duration::from_millis(200)).await;
    // One piece on its way to the socket, one behind it, and one that is just being read.
    let used = memory.usage().used;
    assert!(used <= LIMIT + stuck.len() * 3 * PIECE, "{used}");

    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.piece("s/0", &server.stream(b"question")).await;
    let mut target = server.target().await;
    hear_exact(&mut target, b"question").await;
    let answer = bytes(1 << 20);
    let sending = async {
        target.write_all(&answer).await.unwrap();
        drop(target);
    };
    let ((), heard) = timeout(LONG, async { tokio::join!(sending, down.hear(None)) })
        .await
        .expect("those that do not read stop the others");
    assert!(heard[2..] == answer);

    // Those who begin to read get far more than what the system keeps for them.
    for (mut down, up, filling) in stuck {
        down.hear(Some(16 << 20)).await;
        filling.abort();
        drop((down, up));
    }
    drop((down, up));
    let empty = async {
        while memory.usage().used > 0 {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LONG, empty).await.expect("something stays");
}

#[tokio::test]
async fn an_answer_of_a_broken_target_has_no_end() {
    let server = Server::new().await;
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.piece("s/0", &server.stream(b"")).await;
    let mut target = server.target().await;
    target.write_all(b"half").await.unwrap();
    assert_eq!(down.hear(Some(6)).await, b"\0\0half");
    target.set_zero_linger().unwrap();
    drop(target);
    assert_eq!(down.rest().await, b"");
    server.counted("target_broke").await;
}

#[tokio::test]
async fn an_answer_waits_for_whoever_takes_it() {
    let server = Server::new().await;
    let mut up = server.client().await;
    up.ask("POST", "s", "Transfer-Encoding: chunked\r\n").await;
    up.chunk(&server.stream(b"question")).await;
    up.0.write_all(b"0\r\n\r\n").await.unwrap();
    let mut target = server.target().await;
    hear_exact(&mut target, b"question").await;
    target.write_all(b"answer").await.unwrap();
    drop(target);
    sleep(Duration::from_millis(300)).await;
    let mut down = server.client().await;
    down.down("s").await;
    assert_eq!(down.hear(None).await, b"\0\0answer");
    server.counted("done").await;
}

#[tokio::test]
async fn an_answer_does_not_wait_for_a_user_who_was_removed() {
    let server = Server::new().await;
    let mut up = server.client().await;
    up.ask("POST", "s", "Transfer-Encoding: chunked\r\n").await;
    up.chunk(&server.stream(b"")).await;
    up.0.write_all(b"0\r\n\r\n").await.unwrap();
    let mut target = server.target().await;
    target.write_all(b"answer").await.unwrap();
    drop(target);
    sleep(Duration::from_millis(300)).await;
    let removing = server.inbound.remove(["a"], |_| Ok(()));
    assert_eq!(removing.await.unwrap().done.1, 1);
    server.counted("removed").await;
    let mut down = server.client().await;
    down.ask("GET", "s", "").await;
    assert!(down.head().await.starts_with("HTTP/1.1 404 "));
}

#[tokio::test]
async fn what_comes_early_counts_while_the_target_is_looked_for() {
    const LENGTH: usize = 900_000;
    let mut server = Server::new().await;
    let (targets, _queue) = busy().await;
    server.targets = targets;
    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.piece("s/0", &server.stream(b"")).await;
    up.piece("s/2", &bytes(LENGTH)).await;
    sleep(Duration::from_millis(100)).await;
    let usage = server.inbound.usage();
    let memory = usage.iter().find(|usage| usage.name == "memory").unwrap();
    assert!(memory.used >= LENGTH, "{}", memory.used);
    // It is still looked for.
    assert!(server.inbound.ended().is_empty());
}

#[tokio::test]
async fn strangers_do_not_take_the_places_of_users() {
    let server = Server::new().await;
    let half = "Content-Length: 10\r\n";
    // As many as they have.
    let mut strangers = Vec::new();
    for session in ["x/1", "y/1"] {
        let mut stranger = server.client().await;
        stranger.ask("POST", session, half).await;
        strangers.push(stranger);
    }
    sleep(Duration::from_millis(100)).await;
    let mut stranger = server.client().await;
    stranger.ask("POST", "z/1", half).await;
    assert!(stranger.head().await.starts_with("HTTP/1.1 404 "));
    server.counted("http_too_many_early").await;

    let (mut down, mut up) = (server.client().await, server.client().await);
    down.down("s").await;
    up.piece("s/0", &server.stream(b"")).await;
    let mut target = server.target().await;
    up.piece("s/2", b"second").await;

    // One that comes again has to have a place too, and without one only it is refused. A user may
    // have half of them.
    let mut again = Vec::new();
    for _ in 0..4 {
        let mut client = server.client().await;
        client.ask("POST", "s/0", half).await;
        again.push(client);
    }
    sleep(Duration::from_millis(100)).await;
    let mut last = server.client().await;
    last.ask("POST", "s/0", half).await;
    assert!(last.head().await.starts_with("HTTP/1.1 404 "));
    up.piece("s/1", b"first").await;
    hear_exact(&mut target, b"firstsecond").await;

    down = server.client().await;
    down.down("t").await;
    up.piece("t/0", &server.stream_of(OTHER, b"")).await;
    let mut target = server.target().await;
    up.piece("t/2", b"second").await;
    up.piece("t/1", b"first").await;
    hear_exact(&mut target, b"firstsecond").await;
}

#[tokio::test]
async fn streams_work_as_well() {
    let server = Server::new().await;
    let chunked = "Transfer-Encoding: chunked\r\n";

    // In two requests.
    let (mut down, mut up) = (server.client().await, server.client().await);
    up.ask("POST", "s", chunked).await;
    assert!(up.head().await.starts_with("HTTP/1.1 200 "));
    down.down("s").await;
    up.chunk(&server.stream(b"question")).await;
    let mut target = server.target().await;
    hear_exact(&mut target, b"question").await;
    target.write_all(b"answer").await.unwrap();
    assert_eq!(down.hear(Some(8)).await, b"\0\0answer");
    up.0.write_all(b"0\r\n\r\n").await.unwrap();
    let ended = timeout(LONG, target.read(&mut [0])).await;
    assert_eq!(ended.unwrap().unwrap(), 0);
    assert_eq!(up.hear(None).await, b"");
    target.write_all(b"more").await.unwrap();
    drop(target);
    assert_eq!(down.hear(None).await, b"more");

    // In one.
    let mut both = server.client().await;
    both.ask("POST", "", chunked).await;
    assert!(both.head().await.starts_with("HTTP/1.1 200 "));
    both.chunk(&server.stream(b"question")).await;
    let mut target = server.target().await;
    hear_exact(&mut target, b"question").await;
    target.write_all(b"answer").await.unwrap();
    assert_eq!(both.hear(Some(8)).await, b"\0\0answer");
    drop(target);
    assert_eq!(both.hear(None).await, b"");
}

#[tokio::test]
async fn all_that_is_refused_looks_the_same() {
    let server = Server::new().await;
    let mut answers = Vec::new();
    for ask in [
        "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "GET /some/way/s HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "PUT /some/way/s HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "nonsense\r\n\r\n",
    ] {
        let mut client = server.client().await;
        client.0.write_all(ask.as_bytes()).await.unwrap();
        answers.push(client.rest().await);
    }
    assert!(answers[0].starts_with(b"HTTP/1.1 404 "));
    assert!(answers.iter().all(|answer| answer == &answers[0]));
    let answer = String::from_utf8(answers[0].clone()).unwrap();
    assert!(answer.contains("\r\nConnection: close\r\n"), "{answer}");

    // Only the second one of two that want the same.
    let (mut one, mut two) = (server.client().await, server.client().await);
    one.down("s").await;
    two.ask("GET", "s", "").await;
    assert_eq!(two.rest().await, answers[0]);
    server.counted("http_twice").await;
}

#[tokio::test]
async fn the_last_answer_of_a_connection_says_so() {
    let server = Server::new().await;
    for (method, at, fields) in [
        ("GET", "s", ""),
        ("POST", "s/1", "Content-Length: 0\r\n"),
        ("POST", "t", "Content-Length: 0\r\n"),
    ] {
        for is_last in [false, true] {
            let close = "Connection: close\r\n";
            // Each has a tunnel of its own.
            let at = at.replacen(['s', 't'], &format!("{method}{is_last}{}", at.len()), 1);
            let fields = format!("{fields}{}", if is_last { close } else { "" });
            let mut client = server.client().await;
            client.ask(method, &at, &fields).await;
            let head = client.head().await;
            assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
            assert_eq!(head.contains(close), is_last, "{method} {at}: {head}");
        }
    }
}

#[test]
fn a_path_without_slashes_is_a_mistake_in_the_settings() {
    for (path, early) in [("/way", 1), ("way/", 1), ("/a?b/", 1), ("/way/", 0)] {
        let mut settings = settings();
        let http = settings.http.as_mut().unwrap();
        (http.path, http.early) = (path.to_owned(), early);
        assert!(matches!(inbound(settings), Err(StartError::Http)));
    }
}
