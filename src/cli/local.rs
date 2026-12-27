//! `zray run -links`: a local proxy in front of the links of a file. SOCKS5 (TCP and UDP) and HTTP share a
//! port, the first byte tells them apart.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use zray_opener::NetworkNotes;
use zray_outbound::{
    BoxStream, DialError, Host, Opening, Outbound, Reason, Stage, Target, UdpSender, UdpSession,
};

use super::network::WatchingDialer;
use super::servers::{Server, Servers};
use crate::client::driver::is_cut;
use crate::client::{HANDSHAKES, Platform, Protocol, ServerSettings, outbound};
use crate::error::{Result, ZrayError};
use crate::link::parse_subscription;

/// How long a client may take to say what it wants.
const REQUEST_LIMIT: Duration = Duration::from_secs(10);
/// How long opening a connection through the link may take. Applications wait about this long, and
/// on a phone the network is often away for 15 to 20 s.
const OPENING_LIMIT: Duration = Duration::from_secs(30);
/// When a TCP connection without an answer is replaced by a new one. The system repeats its first
/// packet after 1, 3, 7 and 15 s: later the wait would be longer than that of a new one. A shorter
/// limit opens more connections and saves almost nothing.
const CONNECT_LIMIT: Duration = Duration::from_secs(15);
/// How often the network is looked at while there are clients.
const NETWORK_INTERVAL: Duration = Duration::from_secs(1);
/// The longest HTTP request head.
const MAX_HEAD: usize = 64 * 1024;

/// Parsed options.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct LocalOptions {
    file: String,
    /// The only link to use; without it all of the file, beginning with the first.
    index: Option<usize>,
    listen: SocketAddr,
    user: Option<String>,
    password: Option<String>,
    allow_unverified: bool,
}

const fn usage(reason: &'static str) -> ZrayError {
    ZrayError::Protocol {
        protocol: "run",
        reason,
    }
}

impl LocalOptions {
    pub fn parse(args: Vec<String>) -> Result<Self> {
        let mut options = Self {
            file: String::new(),
            index: None,
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 1080)),
            user: None,
            password: None,
            allow_unverified: false,
        };
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            if arg.trim_start_matches('-') == "allow-unverified" {
                options.allow_unverified = true;
                continue;
            }
            let value = args.next().ok_or(usage("an option without a value"))?;
            match arg.trim_start_matches('-') {
                "links" => options.file = value,
                "index" => {
                    let index = value.parse().map_err(|_| usage("-index needs a number"))?;
                    options.index = Some(index);
                }
                "listen" => {
                    options.listen = value.parse().map_err(|_| usage("-listen needs ip:port"))?;
                }
                "user" => options.user = Some(value),
                "password" => options.password = Some(value),
                _ => return Err(usage("unknown option")),
            }
        }
        if options.file.is_empty() {
            return Err(usage("-links FILE is needed; see `zray help run`"));
        }
        if options.user.is_some() != options.password.is_some() {
            return Err(usage("-user and -password go together"));
        }
        if !options.listen.ip().is_loopback() && options.user.is_none() {
            return Err(usage("listening beyond this computer needs a password"));
        }
        Ok(options)
    }
}

/// The most that is copied at once. Downloads are what people wait for.
const MOST_UP: usize = 32 * 1024;
const MOST_DOWN: usize = 64 * 1024;

/// How long a client whose connection broke may still read what the system holds for it, before the reset
/// destroys that. After a silence of the server the client may be one that has not read for long.
const PARTING: Duration = Duration::from_secs(1);
const PARTING_AFTER_SILENCE: Duration = Duration::from_secs(10);
/// How often it is looked whether the client is still there.
const PARTING_LOOK: Duration = Duration::from_millis(200);
/// So many clients at once are given that time: a lost network breaks all connections together. The others are
/// reset at once.
const MOST_PARTING: usize = 256;

/// What every connection needs.
struct Local {
    /// A permit for each client of [`MOST_PARTING`].
    parting: Semaphore,
    outbound: Arc<dyn Outbound>,
    /// What the outbound learned about the present network.
    notes: Arc<Mutex<NetworkNotes>>,
    credentials: Option<(String, String)>,
}

pub(super) async fn run(options: LocalOptions) -> Result<()> {
    let text = std::fs::read_to_string(&options.file)
        .map_err(|source| ZrayError::io("links read", source))?;
    let dialer = WatchingDialer::new();
    let mut platform = Platform::new(Arc::new(dialer.clone()));
    // When the others do not answer either, there is nothing better to do than to wait.
    platform.limits.connect = CONNECT_LIMIT;
    platform.limits.knock = true;
    platform.allow_unverified = options.allow_unverified;
    let outbound = Arc::new(Servers::new(servers(&text, options.index, &platform)?));
    let listener = TcpListener::bind(options.listen)
        .await
        .map_err(|source| ZrayError::io("listen", source))?;
    let address = listener
        .local_addr()
        .map_err(|source| ZrayError::io("listen", source))?;
    eprintln!("zray: SOCKS5 and HTTP proxy on {address}");
    let local = Local {
        parting: Semaphore::new(MOST_PARTING),
        outbound,
        notes: platform.network,
        credentials: options.user.zip(options.password),
    };
    tokio::select! {
        () = serve(listener, Arc::new(local), dialer) => Ok(()),
        signal = tokio::signal::ctrl_c() => {
            signal.map_err(|source| ZrayError::io("signal", source))
        }
    }
}

/// The outbounds of the links to use. The first must be good: it is the one people expect. Of the
/// others the good ones are enough.
fn servers(text: &str, index: Option<usize>, platform: &Platform) -> Result<Vec<Server>> {
    let first = index.unwrap_or(0);
    let mut servers = Vec::new();
    for (number, (_, link)) in parse_subscription(text).into_iter().enumerate().skip(first) {
        let made = link.map_err(|error| error.to_string()).and_then(|link| {
            let made = outbound(&link.settings, platform);
            let outbound = made.map_err(|error| error.to_string())?;
            let is_shadowsocks = matches!(&link.settings, ServerSettings::Stream(server)
                    if matches!(server.protocol, Protocol::Shadowsocks(_)));
            Ok(Server {
                number,
                outbound,
                answers_udp: !is_shadowsocks,
            })
        });
        match made {
            Ok(server) => servers.push(server),
            Err(error) if number == first => {
                return Err(ZrayError::io("link", io::Error::other(error)));
            }
            Err(error) => eprintln!("zray: link {number} is left out: {error}"),
        }
        if index.is_some() {
            break;
        }
    }
    if servers.is_empty() {
        return Err(usage("no link with this index"));
    }
    Ok(servers)
}

async fn serve(listener: TcpListener, local: Arc<Local>, dialer: WatchingDialer) {
    loop {
        // Every client holds `local`: without clients nothing wakes the program.
        let has_clients = Arc::strong_count(&local) > 1;
        let accepted = tokio::select! {
            accepted = listener.accept() => Some(accepted),
            () = tokio::time::sleep(NETWORK_INTERVAL), if has_clients => None,
        };
        // Before the new client's request, so that it does not go to a dead connection.
        if dialer.take_change() {
            local.network_changed();
        }
        let Some(accepted) = accepted else {
            continue;
        };
        match accepted {
            Ok((stream, _)) => {
                let local = local.clone();
                tokio::spawn(async move {
                    // A client that hangs up or talks nonsense concerns nobody else.
                    let _ = local.client(stream).await;
                });
            }
            // Out of descriptors, most likely: wait for some to be freed.
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

fn malformed() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn same(given: &[u8], expected: &str) -> bool {
    given.ct_eq(expected.as_bytes()).into()
}

fn opening() -> Opening {
    Opening::silent(Instant::now() + OPENING_LIMIT, HANDSHAKES)
}

/// What a client asked for.
enum Request {
    /// Connect; `http` is what an HTTP client's target gets first (nothing for `CONNECT`),
    /// `None` for a SOCKS client.
    Connect {
        target: Target,
        http: Option<Vec<u8>>,
    },
    Udp,
}

impl Local {
    fn network_changed(&self) {
        // First, because connections that ask again may already learn about the new network.
        *self.notes.lock().unwrap_or_else(PoisonError::into_inner) = NetworkNotes::default();
        self.outbound.network_changed();
    }

    async fn client(&self, mut stream: TcpStream) -> io::Result<()> {
        stream.set_nodelay(true)?;
        let request = tokio::time::timeout(REQUEST_LIMIT, self.request(&mut stream)).await??;
        match request {
            Request::Udp => self.udp(stream).await,
            Request::Connect { target, http } => {
                match self.outbound.connect_tcp(&target, &opening()).await {
                    Ok(remote) => relay(stream, remote, http, &self.parting).await,
                    Err(error) => refuse(&mut stream, http.is_some(), &error).await,
                }
            }
        }
    }

    async fn request(&self, stream: &mut TcpStream) -> io::Result<Request> {
        let mut first = [0];
        stream.peek(&mut first).await?;
        if first[0] == 5 {
            self.socks(stream).await
        } else {
            self.http(stream).await
        }
    }

    /// RFC 1928 and RFC 1929.
    async fn socks(&self, stream: &mut TcpStream) -> io::Result<Request> {
        let _version = stream.read_u8().await?;
        let mut methods = vec![0; usize::from(stream.read_u8().await?)];
        stream.read_exact(&mut methods).await?;
        let method = if self.credentials.is_some() { 2 } else { 0 };
        if !methods.contains(&method) {
            stream.write_all(&[5, 0xff]).await?;
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        stream.write_all(&[5, method]).await?;
        if let Some((user, password)) = &self.credentials {
            if stream.read_u8().await? != 1 {
                return Err(malformed());
            }
            let mut given = [Vec::new(), Vec::new()];
            for part in &mut given {
                *part = vec![0; usize::from(stream.read_u8().await?)];
                stream.read_exact(part).await?;
            }
            let is_right = same(&given[0], user) & same(&given[1], password);
            stream.write_all(&[1, u8::from(!is_right)]).await?;
            if !is_right {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        let mut head = [0; 3];
        stream.read_exact(&mut head).await?;
        let mut address = vec![stream.read_u8().await?];
        let rest = match address[0] {
            1 => 4,
            4 => 16,
            3 => {
                let length = stream.read_u8().await?;
                address.push(length);
                usize::from(length)
            }
            _ => return Err(malformed()),
        };
        let start = address.len();
        address.resize(start + rest + 2, 0);
        stream.read_exact(&mut address[start..]).await?;
        match head[1] {
            1 => {
                let (target, _) = parse_address(&address).ok_or_else(malformed)?;
                Ok(Request::Connect { target, http: None })
            }
            3 => Ok(Request::Udp),
            _ => {
                socks_answer(stream, 7, None).await?;
                Err(io::ErrorKind::Unsupported.into())
            }
        }
    }

    /// `CONNECT` and requests with an absolute address, one per connection (RFC 9112 §3.2).
    async fn http(&self, stream: &mut TcpStream) -> io::Result<Request> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() == MAX_HEAD {
                return Err(malformed());
            }
            // Whatever follows the head must stay in the socket. Heads are short and rare.
            head.push(stream.read_u8().await?);
        }
        let head = String::from_utf8(head).map_err(|_| malformed())?;
        if let Some((user, password)) = &self.credentials {
            let expected = format!("Basic {}", STANDARD.encode(format!("{user}:{password}")));
            let given = header(&head, "proxy-authorization").unwrap_or_default();
            if !same(given.as_bytes(), &expected) {
                let answer = "HTTP/1.1 407 Proxy Authentication Required\r\n\
                    Proxy-Authenticate: Basic realm=\"zray\"\r\n\
                    Content-Length: 0\r\nConnection: close\r\n\r\n";
                stream.write_all(answer.as_bytes()).await?;
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        let request = parse_http(&head);
        if request.is_none() {
            let answer = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\
                Connection: close\r\n\r\n";
            stream.write_all(answer.as_bytes()).await?;
        }
        let (target, http) = request.ok_or_else(malformed)?;
        Ok(Request::Connect {
            target,
            http: Some(http),
        })
    }

    /// Relays datagrams for as long as the client keeps its TCP connection.
    async fn udp(&self, mut control: TcpStream) -> io::Result<()> {
        let client_ip = control.peer_addr()?.ip();
        let ip = control.local_addr()?.ip();
        let bound = UdpSocket::bind((ip, 0))
            .await
            .and_then(|socket| Ok((socket.local_addr()?, socket)));
        let (address, socket) = match bound {
            Ok((address, socket)) => (address, Arc::new(socket)),
            Err(error) => {
                // Out of ports or descriptors: an answer, not a connection that just ends.
                socks_answer(&mut control, 1, None).await?;
                return Err(error);
            }
        };
        socks_answer(&mut control, 0, Some(address)).await?;
        let mut byte = [0];
        tokio::select! {
            result = self.datagrams(socket, client_ip) => result,
            // Its end, or bytes that have no business here.
            _ = control.read(&mut byte) => Ok(()),
        }
    }

    async fn datagrams(&self, socket: Arc<UdpSocket>, client_ip: IpAddr) -> io::Result<()> {
        let resume = zray_browser_tls::rng::array().map_err(io::Error::other)?;
        let mut client = None;
        let mut session: Option<Running> = None;
        // Takes no more, but what has arrived still goes to the client. One is enough: the next to fail
        // takes its place.
        let mut leaving: Option<Running> = None;
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let (count, from) = socket.recv_from(&mut buffer).await?;
            if from.ip() != client_ip || *client.get_or_insert(from) != from {
                continue;
            }
            // `reserved(2) fragment(1) address port data`; fragments are not supported.
            let Some((target, data)) = buffer[..count]
                .strip_prefix(&[0, 0, 0])
                .and_then(parse_address)
            else {
                continue;
            };
            if session
                .as_ref()
                .is_none_or(|session| session.back.is_finished())
            {
                session = match self.outbound.open_udp(&target, resume, &opening()).await {
                    Ok(opened) => Some(Running::start(opened, socket.clone(), from)),
                    // The server relays no UDP at all: the client hears of it by the end of its TCP
                    // connection. What concerns one target or one connection has another stage.
                    Err(error)
                        if error.reason == Reason::Unsupported && error.stage == Stage::Proxy =>
                    {
                        eprintln!("zray: a client's UDP is given up: {error}");
                        return Err(error.into_io());
                    }
                    // UDP may lose datagrams; the next one tries again.
                    Err(_) => None,
                };
            }
            if let Some(running) = &mut session {
                let sent = running
                    .sender
                    .send_to(Bytes::copy_from_slice(data), &target)
                    .await;
                if sent.is_err_and(|error| error.reason != Reason::DatagramTooLarge) {
                    std::mem::swap(&mut leaving, &mut session);
                    session = None;
                }
            }
        }
    }
}

/// A UDP session and the task that returns its answers.
struct Running {
    sender: Box<dyn UdpSender>,
    back: tokio::task::JoinHandle<()>,
}

impl Running {
    fn start(session: UdpSession, socket: Arc<UdpSocket>, client: SocketAddr) -> Self {
        let mut receiver = session.receiver;
        let back = tokio::spawn(async move {
            while let Ok(Some((payload, from))) = receiver.recv_from().await {
                let mut datagram = vec![0, 0, 0];
                if put_address(&mut datagram, &from) {
                    datagram.extend_from_slice(&payload);
                    let _ = socket.send_to(&datagram, client).await;
                }
            }
        });
        Self {
            sender: session.sender,
            back,
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.back.abort();
    }
}

/// Tells the client that it is connected and copies both ways until both ends are done.
async fn relay(
    mut client: TcpStream,
    remote: BoxStream,
    http: Option<Vec<u8>>,
    parting: &Semaphore,
) -> io::Result<()> {
    let mut remote = Answering::new(remote);
    match http {
        None => socks_answer(&mut client, 0, None).await?,
        Some(request) if request.is_empty() => {
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?;
        }
        // Nobody reads yet, and a server that wants no request may have answered already.
        Some(request) => remote.write_all(&request).await?,
    }
    let copied = copy(&mut client, &mut remote).await;
    if let Some((failure, time)) = remote.failure.take() {
        // Nobody waits for the server any more.
        drop(remote);
        eprintln!("zray: a connection broke before its end: {failure}");
        part(client, time, parting).await;
    }
    copied
}

/// Resets the client's connection once it has had `time` to read what the system holds for it.
async fn part(client: TcpStream, time: Duration, parting: &Semaphore) {
    // From here on the socket is reset however it is closed, even with the whole program. An ordinary end would
    // say that the answer was whole.
    let _ = client.set_zero_linger();
    if let Ok(_permit) = parting.try_acquire() {
        wait_for(&client, time).await;
    }
}

/// For `time`, or until the client has reset the connection. Its end tells nothing: it may have ended its side
/// and still read. Returns how often it looked: by the clock and not by what the system tells of the socket, for
/// Windows tells again and again that there is room.
async fn wait_for(client: &TcpStream, time: Duration) -> u32 {
    let begun = Instant::now();
    let mut looks = 0;
    while begun.elapsed() < time {
        tokio::time::sleep(PARTING_LOOK).await;
        looks += 1;
        // Sends nothing, but fails after a reset. On Windows not if the client had ended its side before.
        if let Err(error) = client.try_write(&[])
            && error.kind() != io::ErrorKind::WouldBlock
        {
            break;
        }
    }
    looks
}

/// Both ways, until both have ended.
async fn copy<C>(client: &mut C, remote: &mut Answering) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let (mut up, mut down) = (Way::new(MOST_UP), Way::new(MOST_DOWN));
    std::future::poll_fn(|cx| {
        let up = up.advance(cx, client, remote, Answering::piece)?;
        let down = down.advance(cx, remote, client, |_| usize::MAX)?;
        if up.is_ready() && down.is_ready() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Copies one way. Unlike tokio's copy it holds a buffer only while there is something to copy: most
/// connections of a proxy are silent most of the time.
struct Way {
    buffer: BytesMut,
    most: usize,
    needs_flush: bool,
    is_ended: bool,
    is_shut: bool,
}

impl Way {
    fn new(most: usize) -> Self {
        Self {
            buffer: BytesMut::new(),
            most,
            needs_flush: false,
            is_ended: false,
            is_shut: false,
        }
    }

    /// Ready when `from` has ended and `to` knows it. `piece`: how much `to` puts into its next
    /// frame. No more than that is read: what is left of a longer read would travel in a tiny one.
    fn advance<A, B>(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut A,
        to: &mut B,
        piece: impl Fn(&B) -> usize,
    ) -> Poll<io::Result<()>>
    where
        A: AsyncRead + Unpin,
        B: AsyncWrite + Unpin,
    {
        while !self.is_shut {
            while !self.buffer.is_empty() {
                let Poll::Ready(count) = Pin::new(&mut *to).poll_write(cx, &self.buffer) else {
                    // What comes meanwhile goes into the same frame.
                    let piece = piece(to);
                    while piece != usize::MAX
                        && !self.is_ended
                        && self.buffer.len() < piece.min(self.most)
                        && self.read(cx, from, piece)?.is_ready()
                    {}
                    return Poll::Pending;
                };
                let count = count?;
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.buffer.advance(count);
                self.needs_flush = true;
            }
            if self.is_ended {
                self.buffer = BytesMut::new();
                if self.needs_flush {
                    ready!(Pin::new(&mut *to).poll_flush(cx))?;
                    self.needs_flush = false;
                }
                ready!(Pin::new(&mut *to).poll_shutdown(cx))?;
                self.is_shut = true;
                break;
            }
            self.buffer.clear();
            if self.read(cx, from, piece(to).max(1))?.is_pending() {
                self.buffer = BytesMut::new();
                if self.needs_flush {
                    ready!(Pin::new(&mut *to).poll_flush(cx))?;
                    self.needs_flush = false;
                }
                return Poll::Pending;
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Fills the buffer up to `piece`, or [`Self::most`].
    fn read<A: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut A,
        piece: usize,
    ) -> Poll<io::Result<()>> {
        let room = piece.min(self.most) - self.buffer.len();
        self.buffer.reserve(room);
        // The buffer may be larger than asked for.
        let mut space = (&mut self.buffer).limit(room);
        let count = ready!(pin!(from.read_buf(&mut space)).poll(cx))?;
        self.is_ended = count == 0;
        // Once more before the end, and only once: later the flush may wait for the server's word about
        // the upload, and the end does not wait for that as long.
        self.needs_flush |= self.is_ended;
        Poll::Ready(Ok(()))
    }
}

/// The server's side, of which only the answer counts: a server may refuse a long request with
/// a whole answer and take no more of it. What it does not take is dropped, and how the answer
/// ends tells how the connection does. Without a byte of an answer there is nothing to count: then
/// what the server does not take is a failure.
struct Answering {
    stream: BoxStream,
    /// It takes nothing any more.
    is_deaf: bool,
    has_answer: bool,
    /// The answer has ended.
    is_over: bool,
    /// Why it takes nothing.
    refusal: Option<String>,
    /// Why the answer has no end, and how long the client may still read what it was given.
    failure: Option<(String, Duration)>,
}

impl Answering {
    fn new(stream: BoxStream) -> Self {
        Self {
            stream,
            is_deaf: false,
            has_answer: false,
            is_over: false,
            refusal: None,
            failure: None,
        }
    }

    /// The answer is read to its end here whatever the writer hears, so an error need not wait for that.
    fn at_once<T>(&self, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if result.is_pending()
            && let Some(error) = self.stream.upload_error()
        {
            return Poll::Ready(Err(error));
        }
        result
    }

    /// How much of the next write goes into one frame, see
    /// [`Stream::max_piece`](zray_outbound::Stream::max_piece).
    fn piece(&self) -> usize {
        if self.is_deaf {
            usize::MAX
        } else {
            self.stream.max_piece()
        }
    }

    fn fail(&mut self, error: &io::Error) {
        let time = if error.kind() == io::ErrorKind::TimedOut {
            PARTING_AFTER_SILENCE
        } else {
            PARTING
        };
        self.failure = Some((error.to_string(), time));
    }

    fn sent<T>(&mut self, result: Poll<io::Result<T>>, dropped: T) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(error)) = &result {
            self.is_deaf = true;
            if self.is_over && !self.has_answer {
                self.fail(error);
                return result;
            }
            self.refusal = Some(error.to_string());
            return Poll::Ready(Ok(dropped));
        }
        result
    }
}

impl AsyncRead for Answering {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buffer);
        match &result {
            Poll::Pending => {}
            Poll::Ready(Err(error)) if self.has_answer && is_cut(error) => {
                self.is_over = true;
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Err(error)) => self.fail(error),
            Poll::Ready(Ok(())) if buffer.filled().len() > before => self.has_answer = true,
            Poll::Ready(Ok(())) => {
                self.is_over = true;
                if !self.has_answer
                    && let Some(refusal) = self.refusal.take()
                {
                    let error = io::Error::other(refusal);
                    self.fail(&error);
                    return Poll::Ready(Err(error));
                }
            }
        }
        result
    }
}

impl AsyncWrite for Answering {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.is_deaf {
            return Poll::Ready(Ok(bytes.len()));
        }
        let result = Pin::new(&mut self.stream).poll_write(cx, bytes);
        let result = self.at_once(result);
        self.sent(result, bytes.len())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.is_deaf {
            return Poll::Ready(Ok(()));
        }
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        self.sent(result, ())
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.is_deaf {
            return Poll::Ready(Ok(()));
        }
        let result = Pin::new(&mut self.stream).poll_shutdown(cx);
        let result = self.at_once(result);
        self.sent(result, ())
    }
}

async fn refuse(client: &mut TcpStream, is_http: bool, error: &DialError) -> io::Result<()> {
    if is_http {
        let body = format!("zray: {error}\n");
        let answer = format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        return client.write_all(answer.as_bytes()).await;
    }
    let code = match error.reason {
        Reason::Unreachable | Reason::Dns | Reason::Timeout => 4,
        Reason::Refused => 5,
        Reason::Unsupported => 7,
        _ => 1,
    };
    socks_answer(client, code, None).await
}

async fn socks_answer(
    client: &mut TcpStream,
    code: u8,
    bound: Option<SocketAddr>,
) -> io::Result<()> {
    let bound = bound.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
    let mut answer = vec![5, code, 0];
    put_address(&mut answer, &bound.into());
    client.write_all(&answer).await
}

/// Appends `type address port`; `false` for a name that does not fit.
fn put_address(out: &mut Vec<u8>, target: &Target) -> bool {
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        Host::Domain(name) => {
            let Ok(length) = u8::try_from(name.len()) else {
                return false;
            };
            out.extend_from_slice(&[3, length]);
            out.extend_from_slice(name.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    true
}

/// Reads `type address port`; returns the rest too.
fn parse_address(bytes: &[u8]) -> Option<(Target, &[u8])> {
    let (&kind, rest) = bytes.split_first()?;
    let (host, rest) = match kind {
        1 => {
            let (ip, rest) = rest.split_first_chunk::<4>()?;
            (Host::Ip(Ipv4Addr::from(*ip).into()), rest)
        }
        4 => {
            let (ip, rest) = rest.split_first_chunk::<16>()?;
            (Host::Ip(Ipv6Addr::from(*ip).into()), rest)
        }
        3 => {
            let (&length, rest) = rest.split_first()?;
            let (name, rest) = rest.split_at_checked(usize::from(length))?;
            let name = std::str::from_utf8(name)
                .ok()
                .filter(|name| !name.is_empty())?;
            // Some clients send addresses as names.
            (Host::parse(name), rest)
        }
        _ => return None,
    };
    let (port, rest) = rest.split_first_chunk::<2>()?;
    Some((Target::new(host, u16::from_be_bytes(*port)), rest))
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

/// The target of a proxy request and what to send it: nothing for `CONNECT`, else the head as
/// the target itself expects it.
fn parse_http(head: &str) -> Option<(Target, Vec<u8>)> {
    let (line, headers) = head.split_once("\r\n")?;
    let mut words = line.split(' ');
    let (method, address, version) = (words.next()?, words.next()?, words.next()?);
    if words.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    if method == "CONNECT" {
        return Some((parse_authority(address, None)?, Vec::new()));
    }
    let rest = address.strip_prefix("http://")?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let slash = if path.starts_with('/') { "" } else { "/" };
    let mut request = format!("{method} {slash}{path} {version}\r\n");
    for line in headers.lines().filter(|line| !line.is_empty()) {
        let name = line.split(':').next()?.to_ascii_lowercase();
        if !matches!(
            name.as_str(),
            "connection" | "proxy-connection" | "proxy-authorization" | "keep-alive"
        ) {
            request.push_str(line);
            request.push_str("\r\n");
        }
    }
    // The next request may be for another target, and this connection knows only one.
    request.push_str("Connection: close\r\n\r\n");
    Some((parse_authority(authority, Some(80))?, request.into_bytes()))
}

/// `host:port`, `[v6]:port`, or a host alone where there is a default port.
fn parse_authority(text: &str, default_port: Option<u16>) -> Option<Target> {
    let (host, port) = match text.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => (host, port.parse().ok()?),
        _ => (text, default_port?),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    (!host.is_empty()).then(|| Target::new(Host::parse(host), port))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::Waker;

    use tokio::net::TcpSocket;
    use tokio::sync::oneshot;
    use zray_machine::{CongestionControl, Transparent, TuicSettings, TuicUdpMode, Upload};
    use zray_opener::Lesson;
    use zray_outbound::{BoxFuture, QuicTls, Stream, SystemDialer, UdpReceiver};
    use zray_quic::testing::Server as QuicServer;
    use zray_tuic_tokio::Tuic;

    use super::*;
    use crate::client::driver::{Below, LayerStream, cut};
    use crate::client::parting::Parting;

    /// Takes everything and, once told of the end, never says what became of it.
    struct Mute {
        is_ended: bool,
        /// The application's end waits no longer.
        is_let_through: Arc<AtomicBool>,
    }

    impl AsyncRead for Mute {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Mute {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.is_ended = true;
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Mute {
        fn poll_upload(&self, _cx: &mut Context<'_>) -> Poll<Upload> {
            if self.is_ended {
                Poll::Pending
            } else {
                Poll::Ready(Upload::Open)
            }
        }

        fn take_all(&mut self) {
            self.is_let_through.store(true, Ordering::Relaxed);
        }
    }

    /// The server does not say whether it took the upload. The end does not wait for that for ever.
    #[tokio::test(start_paused = true)]
    async fn the_end_of_an_upload_does_not_wait_for_a_silent_server() {
        let (mut client, mut from) = tokio::io::duplex(100_000);
        let is_let_through = Arc::new(AtomicBool::new(false));
        let mute = Mute {
            is_ended: false,
            is_let_through: is_let_through.clone(),
        };
        let mut to = LayerStream::new(Box::new(Transparent), mute);
        client.write_all(&[7; 50_000]).await.unwrap();
        client.shutdown().await.unwrap();
        let mut way = Way::new(MOST_UP);
        let copying =
            std::future::poll_fn(|cx| way.advance(cx, &mut from, &mut to, |_| usize::MAX));
        let copied = tokio::time::timeout(Duration::from_secs(10), copying).await;
        copied.expect("the end still waits").unwrap();
        assert!(is_let_through.load(Ordering::Relaxed));
    }

    /// All of it arrives over a narrow way, then the end, and a silent way holds nothing. With frames
    /// more is read while a write waits.
    #[tokio::test]
    async fn a_way_copies_all_and_holds_nothing_when_silent() {
        for piece in [usize::MAX, 5_000, 700] {
            let (mut client, mut from) = tokio::io::duplex(100_000);
            let (mut to, mut server) = tokio::io::duplex(1_000);
            let copying = tokio::spawn(async move {
                let mut way = Way::new(MOST_DOWN);
                std::future::poll_fn(|cx| {
                    let copied = way.advance(cx, &mut from, &mut to, |_| piece);
                    assert!(!way.buffer.is_empty() || way.buffer.capacity() == 0);
                    copied
                })
                .await
            });
            let sent: Vec<u8> = (0..1_000_000_u32).map(|place| (place / 7) as u8).collect();
            let mut got = vec![0; sent.len()];
            // In parts, so that there is not always as much as could be read.
            let writing = async {
                for part in sent.chunks(3_001) {
                    client.write_all(part).await.unwrap();
                    tokio::task::yield_now().await;
                }
            };
            let (_, read) = tokio::join!(writing, server.read_exact(&mut got));
            read.unwrap();
            assert!(got == sent, "frames of {piece}");
            client.write_all(b"last").await.unwrap();
            client.shutdown().await.unwrap();
            let mut rest = Vec::new();
            server.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"last");
            copying.await.unwrap().unwrap();
        }
    }

    /// Says what the notes were when it was told.
    #[derive(Debug, Default)]
    struct Told {
        notes: Arc<Mutex<NetworkNotes>>,
        told: Mutex<Vec<NetworkNotes>>,
    }

    impl Outbound for Told {
        fn connect_tcp<'a>(
            &'a self,
            _target: &'a Target,
            _opening: &'a Opening,
        ) -> BoxFuture<'a, std::result::Result<BoxStream, DialError>> {
            unreachable!()
        }

        fn open_udp<'a>(
            &'a self,
            _first: &'a Target,
            _resume: [u8; 8],
            _opening: &'a Opening,
        ) -> BoxFuture<'a, std::result::Result<UdpSession, DialError>> {
            unreachable!()
        }

        fn network_changed(&self) {
            let notes = self.notes.lock().unwrap().clone();
            self.told.lock().unwrap().push(notes);
        }
    }

    #[test]
    fn another_network_starts_without_notes() {
        let outbound = Arc::new(Told::default());
        let notes = outbound.notes.clone();
        notes.lock().unwrap().learn(&Lesson::BigHellosCut, 1);
        assert_ne!(*notes.lock().unwrap(), NetworkNotes::default());
        let local = Local {
            parting: Semaphore::new(1),
            outbound: outbound.clone(),
            notes,
            credentials: None,
        };
        local.network_changed();
        assert_eq!(*outbound.told.lock().unwrap(), [NetworkNotes::default()]);
    }

    /// Opens no UDP session, and counts.
    #[derive(Debug)]
    struct NoUdp(Stage, Reason, AtomicUsize);

    impl Outbound for NoUdp {
        fn connect_tcp<'a>(
            &'a self,
            _target: &'a Target,
            _opening: &'a Opening,
        ) -> BoxFuture<'a, std::result::Result<BoxStream, DialError>> {
            unreachable!()
        }

        fn open_udp<'a>(
            &'a self,
            _first: &'a Target,
            _resume: [u8; 8],
            _opening: &'a Opening,
        ) -> BoxFuture<'a, std::result::Result<UdpSession, DialError>> {
            self.2.fetch_add(1, Ordering::Relaxed);
            let error = DialError::new(self.0, self.1, "no UDP");
            Box::pin(async move { Err(error) })
        }

        fn network_changed(&self) {}
    }

    /// Packets that nobody will ever take must not vanish without a word.
    #[tokio::test]
    async fn a_client_learns_that_the_server_relays_no_udp() {
        let limit = Duration::from_secs(10);
        for (stage, reason, is_final) in [
            (Stage::Proxy, Reason::Unsupported, true),
            // One target is not every target.
            (Stage::Target, Reason::Unsupported, false),
            (Stage::Proxy, Reason::Timeout, false),
        ] {
            let outbound = Arc::new(NoUdp(stage, reason, AtomicUsize::new(0)));
            let local = Local {
                parting: Semaphore::new(1),
                outbound: outbound.clone(),
                notes: Arc::default(),
                credentials: None,
            };
            let (mut application, client) = pair().await;
            let association = tokio::spawn(async move { local.udp(client).await });
            let mut answer = [0; 10];
            application.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer[..4], [5, 0, 0, 1]);
            let port = u16::from_be_bytes([answer[8], answer[9]]);
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let packet = [0, 0, 0, 1, 192, 0, 2, 1, 0, 53, 7];
            let send = || socket.send_to(&packet, (Ipv4Addr::LOCALHOST, port));
            send().await.unwrap();
            if is_final {
                // The end, whether it comes as one or as a reset.
                let end = tokio::time::timeout(limit, application.read(&mut answer)).await;
                assert_eq!(end.unwrap().unwrap_or(0), 0);
                assert!(association.await.unwrap().is_err());
                assert_eq!(outbound.2.load(Ordering::Relaxed), 1);
            } else {
                send().await.unwrap();
                let both = async {
                    while outbound.2.load(Ordering::Relaxed) < 2 {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                };
                tokio::time::timeout(limit, both).await.unwrap();
                assert!(!association.is_finished());
                association.abort();
            }
        }
    }

    /// The first session has answers for the client when it refuses the second datagram. The others take all.
    #[derive(Debug)]
    struct Leaving {
        /// The server ends the session behind the answers, or says no more.
        ends: bool,
        opened: AtomicUsize,
        /// Everything a session holds has a share in this.
        alive: Arc<()>,
    }

    const ANSWERS: u8 = 64;

    struct LeavingSender {
        is_first: bool,
        sent: usize,
        answers: Option<oneshot::Sender<()>>,
        _alive: Arc<()>,
    }

    struct LeavingReceiver {
        may_answer: Option<oneshot::Receiver<()>>,
        answers: std::ops::Range<u8>,
        ends: bool,
        _alive: Arc<()>,
    }

    impl UdpSender for LeavingSender {
        fn send_to<'a>(
            &'a mut self,
            _payload: Bytes,
            _target: &'a Target,
        ) -> BoxFuture<'a, std::result::Result<(), DialError>> {
            self.sent += 1;
            let result = if self.is_first && self.sent > 1 {
                self.answers.take().unwrap().send(()).unwrap();
                Err(DialError::new(Stage::Proxy, Reason::Closed, "the end"))
            } else {
                Ok(())
            };
            Box::pin(std::future::ready(result))
        }
    }

    impl UdpReceiver for LeavingReceiver {
        fn recv_from(
            &mut self,
        ) -> BoxFuture<'_, std::result::Result<Option<(Bytes, Target)>, DialError>> {
            Box::pin(async move {
                if let Some(may_answer) = &mut self.may_answer {
                    if may_answer.await.is_err() {
                        std::future::pending::<()>().await;
                    }
                    self.may_answer = None;
                }
                match self.answers.next() {
                    Some(number) => {
                        let from = Target::new(Host::parse("192.0.2.1"), 53);
                        Ok(Some((Bytes::copy_from_slice(&[number]), from)))
                    }
                    None if self.ends => Ok(None),
                    None => std::future::pending().await,
                }
            })
        }
    }

    impl Outbound for Leaving {
        fn connect_tcp<'a>(
            &'a self,
            _target: &'a Target,
            _opening: &'a Opening,
        ) -> BoxFuture<'a, std::result::Result<BoxStream, DialError>> {
            unreachable!()
        }

        fn open_udp<'a>(
            &'a self,
            _first: &'a Target,
            _resume: [u8; 8],
            _opening: &'a Opening,
        ) -> BoxFuture<'a, std::result::Result<UdpSession, DialError>> {
            let is_first = self.opened.fetch_add(1, Ordering::Relaxed) == 0;
            let (answers, may_answer) = oneshot::channel();
            let session = UdpSession {
                sender: Box::new(LeavingSender {
                    is_first,
                    sent: 0,
                    answers: Some(answers),
                    _alive: self.alive.clone(),
                }),
                receiver: Box::new(LeavingReceiver {
                    may_answer: Some(may_answer),
                    answers: 0..ANSWERS,
                    ends: self.ends,
                    _alive: self.alive.clone(),
                }),
            };
            Box::pin(async move { Ok(session) })
        }

        fn network_changed(&self) {}
    }

    /// The server has answered and ended the session, and the client sends one more: that one is lost, the
    /// answers are not, and the next opens another session. Nothing stays when the client goes.
    #[tokio::test]
    async fn answers_outlive_a_session_that_takes_no_more() {
        let limit = Duration::from_secs(10);
        for ends in [true, false] {
            let alive = Arc::new(());
            let outbound = Arc::new(Leaving {
                ends,
                opened: AtomicUsize::new(0),
                alive: alive.clone(),
            });
            let local = Local {
                parting: Semaphore::new(1),
                outbound: outbound.clone(),
                notes: Arc::default(),
                credentials: None,
            };
            let (mut application, client) = pair().await;
            let association = tokio::spawn(async move { local.udp(client).await });
            let mut answer = [0; 10];
            application.read_exact(&mut answer).await.unwrap();
            let port = u16::from_be_bytes([answer[8], answer[9]]);
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let packet = [0, 0, 0, 1, 192, 0, 2, 1, 0, 53, 7];
            for _ in 0..2 {
                let to = (Ipv4Addr::LOCALHOST, port);
                socket.send_to(&packet, to).await.unwrap();
            }
            for number in 0..ANSWERS {
                let mut got = [0; 64];
                let received = tokio::time::timeout(limit, socket.recv(&mut got)).await;
                let count = received.expect("an answer is lost").unwrap();
                assert_eq!(got[..count], [&packet[..10], &[number]].concat());
            }
            assert_eq!(outbound.opened.load(Ordering::Relaxed), 1);
            let to = (Ipv4Addr::LOCALHOST, port);
            socket.send_to(&packet, to).await.unwrap();
            let another = async {
                while outbound.opened.load(Ordering::Relaxed) < 2 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                drop(application);
                association.await.unwrap().unwrap();
                // This test and the outbound have one each.
                while Arc::strong_count(&alive) > 2 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            let done = tokio::time::timeout(limit, another).await;
            done.expect("no other session, or one that stays");
        }
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap());
        let (near, far) = tokio::join!(near, listener.accept());
        (near.unwrap(), far.unwrap().0)
    }

    /// An answer cut short must not look whole.
    #[tokio::test]
    async fn a_broken_connection_does_not_end_as_a_whole_one() {
        for is_broken in [false, true] {
            let (mut application, client) = pair().await;
            let (remote, mut server) = pair().await;
            let relay = tokio::spawn(relay(client, Box::new(remote), Some(Vec::new())));
            application.shutdown().await.unwrap();
            server.write_all(b"half").await.unwrap();
            let mut answer = vec![0; b"HTTP/1.1 200 Connection established\r\n\r\nhalf".len()];
            application.read_exact(&mut answer).await.unwrap();
            assert!(answer.ends_with(b"half"));
            if is_broken {
                server.set_zero_linger().unwrap();
            }
            drop(server);
            let end = application.read(&mut [0; 16]).await;
            assert_eq!(relay.await.unwrap().is_err(), is_broken);
            match end {
                Ok(count) => assert!(!is_broken && count == 0),
                Err(error) => {
                    assert!(is_broken);
                    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
                }
            }
        }
    }

    /// Answers, takes nothing, and ends once something was refused: an end before that is another
    /// case, of which the application hears at once.
    #[derive(Default)]
    struct Refusing {
        answer: &'static [u8],
        has_refused: bool,
        reader: Option<Waker>,
    }

    impl Refusing {
        fn new(answer: &'static [u8]) -> Box<Self> {
            Box::new(Self {
                answer,
                ..Self::default()
            })
        }

        fn refuse<T>(&mut self) -> Poll<io::Result<T>> {
            self.has_refused = true;
            if let Some(reader) = self.reader.take() {
                reader.wake();
            }
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
    }

    impl AsyncRead for Refusing {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.answer.is_empty() && !self.has_refused {
                self.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let count = self.answer.len().min(3);
            let (now, later) = self.answer.split_at(count);
            buffer.put_slice(now);
            self.answer = later;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Refusing {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.refuse()
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.refuse()
        }
    }

    impl Stream for Refusing {}

    /// Takes a frame at a time and notes the sizes.
    struct Framed(Arc<Mutex<Vec<usize>>>);

    impl AsyncRead for Framed {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Framed {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().unwrap().push(bytes.len());
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for Framed {
        fn max_piece(&self) -> usize {
            16_367
        }
    }

    #[tokio::test]
    async fn an_upload_is_read_a_frame_at_a_time() {
        let (mut application, client) = pair().await;
        application.write_all(&vec![7; 100_000]).await.unwrap();
        application.shutdown().await.unwrap();
        let sizes = Arc::new(Mutex::new(Vec::new()));
        let framed = Box::new(Framed(sizes.clone()));
        relay(client, framed, Some(Vec::new())).await.unwrap();
        let sizes = sizes.lock().unwrap();
        assert_eq!(sizes.iter().sum::<usize>(), 100_000);
        assert_eq!(sizes.iter().max(), Some(&16_367), "{sizes:?}");
    }

    /// Every frame carries another number of bytes, and a write has to wait several times.
    struct Uneven {
        /// What was offered for a frame, and what it carries.
        frames: Arc<Mutex<Vec<(usize, usize)>>>,
        /// How often each write waits, how long each time, and how often this one has.
        waits: usize,
        pause: Duration,
        waited: usize,
    }

    impl AsyncRead for Uneven {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Uneven {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.waited < self.waits {
                self.waited += 1;
                let (waker, pause) = (cx.waker().clone(), self.pause);
                tokio::spawn(async move {
                    tokio::time::sleep(pause).await;
                    waker.wake();
                });
                return Poll::Pending;
            }
            self.waited = 0;
            let piece = self.max_piece();
            self.frames.lock().unwrap().push((bytes.len(), piece));
            Poll::Ready(Ok(bytes.len().min(piece)))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for Uneven {
        fn max_piece(&self) -> usize {
            16_295 + self.frames.lock().unwrap().len() * 37 % 64
        }
    }

    /// Sends `total` bytes by `write` through [`relay`]; the frames they went in.
    async fn frames_of(
        total: usize,
        write: usize,
        waits: usize,
        pause: Duration,
    ) -> Vec<(usize, usize)> {
        let (mut application, client) = pair().await;
        let frames = Arc::new(Mutex::new(Vec::new()));
        let uneven = Box::new(Uneven {
            frames: frames.clone(),
            waits,
            pause,
            waited: 0,
        });
        let relay = tokio::spawn(relay(client, uneven, Some(Vec::new())));
        for part in vec![7; total].chunks(write) {
            application.write_all(part).await.unwrap();
            if write < total {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        application.shutdown().await.unwrap();
        relay.await.unwrap().unwrap();
        let frames = frames.lock().unwrap().clone();
        assert_eq!(
            frames.iter().map(|(offered, _)| offered).sum::<usize>(),
            total
        );
        assert!(
            frames.iter().all(|(offered, piece)| offered <= piece),
            "{frames:?}"
        );
        assert!(
            frames.iter().any(|(offered, piece)| offered == piece),
            "{frames:?}"
        );
        frames
    }

    #[tokio::test]
    async fn a_read_is_never_longer_than_the_next_frame() {
        for waits in [0, 1, 3] {
            frames_of(2_000_000, 2_000_000, waits, Duration::ZERO).await;
        }
    }

    /// While a write waits, more comes and is read, again and again: together no more than a frame.
    #[tokio::test]
    async fn reads_while_a_write_waits_stay_within_its_frame() {
        let frames = frames_of(600_000, 3_000, 12, Duration::from_millis(2)).await;
        assert!(
            frames.len() < 100,
            "nothing was read while a write waited: {frames:?}"
        );
    }

    /// The server's side goes deaf outside a write: the rest is still read, and dropped.
    #[tokio::test]
    async fn an_upload_ends_when_a_flush_was_refused() {
        /// Refuses a flush, after an answer.
        struct Deaf(&'static [u8]);

        impl AsyncRead for Deaf {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buffer: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                buffer.put_slice(std::mem::take(&mut self.0));
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for Deaf {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bytes: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(bytes.len().min(1_000)))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl Stream for Deaf {
            fn max_piece(&self) -> usize {
                1_000
            }
        }

        let (mut application, client) = pair().await;
        let relay = tokio::spawn(relay(client, Box::new(Deaf(b"answer")), Some(Vec::new())));
        for _ in 0..50 {
            application.write_all(&[7; 700]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        application.shutdown().await.unwrap();
        let done = tokio::time::timeout(Duration::from_secs(10), relay).await;
        done.expect("the copying hangs").unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_whole_answer_arrives_when_the_request_was_not_taken() {
        let (mut application, client) = pair().await;
        application.write_all(&[7; 5_000]).await.unwrap();
        let refusing = Refusing::new(b"too large, go away");
        let relay = tokio::spawn(relay(client, refusing, Some(Vec::new())));
        let mut answer = Vec::new();
        application.read_to_end(&mut answer).await.unwrap();
        assert!(answer.ends_with(b"\r\n\r\ntoo large, go away"));
        // Still sending when the answer has ended.
        application.write_all(&[7; 5_000]).await.unwrap();
        application.shutdown().await.unwrap();
        relay.await.unwrap().unwrap();
    }

    /// Without an answer a refused upload must not look delivered.
    #[tokio::test]
    async fn an_upload_that_was_not_taken_and_not_answered_is_a_failure() {
        let (mut application, client) = pair().await;
        application.write_all(&[7; 5_000]).await.unwrap();
        application.shutdown().await.unwrap();
        let relay = tokio::spawn(relay(client, Refusing::new(b""), Some(Vec::new())));
        let mut answer = Vec::new();
        let end = application.read_to_end(&mut answer).await;
        assert_eq!(end.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        assert!(relay.await.unwrap().is_err());
    }

    /// Says its answer and ends, takes everything, and has something to say about our end.
    struct Doubtful {
        answer: &'static [u8],
        taken: Arc<Mutex<usize>>,
    }

    impl AsyncRead for Doubtful {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            buffer.put_slice(std::mem::take(&mut self.answer));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Doubtful {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            *self.taken.lock().unwrap() += bytes.len();
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other("not all of it was taken")))
        }
    }

    impl Stream for Doubtful {}

    /// The application hears of the end at once, goes on sending, and its own end breaks.
    #[tokio::test]
    async fn an_upload_goes_on_after_an_empty_answer_and_ends_in_a_reset() {
        let (mut application, client) = pair().await;
        let taken = Arc::new(Mutex::new(0));
        let remote = Doubtful {
            answer: b"",
            taken: taken.clone(),
        };
        let relay = tokio::spawn(relay(client, Box::new(remote), Some(Vec::new())));
        let mut answer = Vec::new();
        application.read_to_end(&mut answer).await.unwrap();
        for _ in 0..3 {
            application.write_all(&[7; 5_000]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        application.shutdown().await.unwrap();
        assert!(relay.await.unwrap().is_err());
        assert_eq!(*taken.lock().unwrap(), 15_000);
    }

    /// Takes everything, says its answer, and then that the upload did not arrive.
    struct Losing(&'static [u8]);

    impl AsyncRead for Losing {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.0.is_empty() {
                return Poll::Ready(Err(cut().into_io()));
            }
            buffer.put_slice(std::mem::take(&mut self.0));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Losing {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for Losing {}

    /// The word about a lost upload comes after the whole answer, and a reset would destroy that.
    /// Without an answer the loss is a failure.
    #[tokio::test]
    async fn a_whole_answer_arrives_when_the_upload_was_lost() {
        for (answer, is_whole) in [(&b"the answer"[..], true), (b"", false)] {
            let (mut application, client) = pair().await;
            application.write_all(&[7; 5_000]).await.unwrap();
            application.shutdown().await.unwrap();
            let relay = tokio::spawn(relay(client, Box::new(Losing(answer)), Some(Vec::new())));
            let mut got = Vec::new();
            let end = application.read_to_end(&mut got).await;
            assert_eq!(end.is_ok(), is_whole, "{end:?}");
            assert!(!is_whole || got.ends_with(b"\r\n\r\nthe answer"));
            assert_eq!(relay.await.unwrap().is_ok(), is_whole);
        }
    }

    /// What a server says and a reader has not taken, and who waits for more.
    #[derive(Clone, Default)]
    struct Says(Arc<Mutex<(BytesMut, bool, Option<Waker>)>>);

    impl Says {
        fn with<T>(&self, act: impl FnOnce(&mut (BytesMut, bool, Option<Waker>)) -> T) -> T {
            act(&mut self.0.lock().unwrap())
        }

        fn say(&self, words: &[u8], is_end: bool) {
            let waker = self.with(|(said, is_over, waker)| {
                said.extend_from_slice(words);
                *is_over = is_end;
                waker.take()
            });
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }

    impl AsyncRead for Says {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.with(|(said, is_over, waker)| {
                if said.is_empty() && !*is_over {
                    *waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                buffer.put_slice(&said.split_to(said.len().min(buffer.remaining())));
                Poll::Ready(Ok(()))
            })
        }
    }

    impl AsyncWrite for Says {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Below for Says {}

    /// The client takes no more and then ends its side. What the server says next lies there for longer than it
    /// may be silent, and then the client reads again: it gets everything. No sockets here: a system may take more
    /// although nobody reads, and then the server has indeed been silent.
    #[tokio::test]
    async fn a_client_that_reads_again_gets_the_whole_answer() {
        const PATIENCE: Duration = Duration::from_secs(1);
        let (mut near, mut client) = tokio::io::duplex(1000);
        let says = Says::default();
        let parting = Parting::new(true, true).patient_for(PATIENCE);
        let remote = LayerStream::new(Box::new(Transparent), says.clone()).parting(parting);
        let mut remote = Answering::new(Box::new(remote));
        let relay = tokio::spawn(async move { copy(&mut client, &mut remote).await });
        let mut answer = vec![1; 1500];
        says.say(&answer, false);
        tokio::time::sleep(PATIENCE / 5).await;
        assert!(says.with(|(said, ..)| said.is_empty()));
        near.shutdown().await.unwrap();
        tokio::time::sleep(PATIENCE / 5).await;
        says.say(b"more", false);
        answer.extend(b"more");
        tokio::time::sleep(PATIENCE * 2).await;
        assert!(says.with(|(said, ..)| said[..] == *b"more"), "taken unread");
        let mut got = vec![0; answer.len()];
        near.read_exact(&mut got).await.unwrap();
        assert!(got == answer);
        // The server's silence begins only now.
        says.say(b" and the end", true);
        got.clear();
        near.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b" and the end");
        relay.await.unwrap().unwrap();
    }

    /// The same over sockets, with more waiting than a system takes from us, if it takes any.
    #[tokio::test]
    async fn a_client_that_reads_again_gets_more_than_the_system_takes() {
        const PATIENCE: Duration = Duration::from_secs(1);
        let (mut near, client) = narrow_pair().await;
        let says = Says::default();
        let parting = Parting::new(true, true).patient_for(PATIENCE);
        let remote = LayerStream::new(Box::new(Transparent), says.clone()).parting(parting);
        let relay = tokio::spawn(relay(client, Box::new(remote), None));
        // Until it stays: the relay has a piece that the client does not take.
        let mut answer = Vec::new();
        'said: loop {
            let piece = vec![(answer.len() / 1000) as u8; 1000];
            says.say(&piece, false);
            for _ in 0..200 {
                tokio::time::sleep(Duration::from_millis(1)).await;
                if says.with(|(said, ..)| said.is_empty()) {
                    answer.extend(piece);
                    continue 'said;
                }
            }
            says.with(|(said, ..)| said.clear());
            break;
        }
        near.shutdown().await.unwrap();
        // Some of it always waits for the client.
        let more = vec![7; 1_000_000];
        says.say(&more, false);
        tokio::time::sleep(PATIENCE * 2).await;
        let reading = tokio::spawn(async move {
            let mut got = Vec::new();
            near.read_to_end(&mut got).await.map(|_| got)
        });
        tokio::time::sleep(PATIENCE / 10).await;
        says.say(b"the end", true);
        answer.extend(more);
        answer.extend(b"the end");
        let got = reading.await.unwrap().unwrap();
        // The answer to the request for the connection is before it.
        assert!(got.ends_with(&answer), "{} of {}", got.len(), answer.len());
        relay.await.unwrap().unwrap();
    }

    async fn relay(client: TcpStream, remote: BoxStream, http: Option<Vec<u8>>) -> io::Result<()> {
        super::relay(client, remote, http, &Semaphore::new(1)).await
    }

    /// Says so many bytes, and then its connection breaks like this.
    struct Breaks(usize, io::ErrorKind);

    impl AsyncRead for Breaks {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.0 == 0 {
                return Poll::Ready(Err(self.1.into()));
            }
            let count = self.0.min(buffer.remaining());
            buffer.put_slice(&vec![7; count]);
            self.0 -= count;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Breaks {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for Breaks {}

    /// Most of what the system takes for a client of [`narrow_pair`] that does not read. More than fits on the
    /// client's side: the rest is what a reset destroys.
    async fn held() -> usize {
        let (_near, far) = narrow_pair().await;
        let (mut count, mut last) = (0, Instant::now());
        while last.elapsed() < Duration::from_millis(300) {
            match far.try_write(&[7; 1000]) {
                Ok(more) => (count, last) = (count + more, Instant::now()),
                Err(_) => tokio::time::sleep(Duration::from_millis(1)).await,
            }
        }
        count / 10 * 9
    }

    /// Reads until the connection ends, which has to be a reset. Without the answer to the request for it.
    async fn all_until_reset(near: &mut TcpStream) -> usize {
        let mut got = Vec::new();
        let end = near.read_to_end(&mut got).await;
        let kind = end.map_err(|error| error.kind());
        assert_eq!(kind, Err(io::ErrorKind::ConnectionReset), "{}", got.len());
        got.iter().filter(|byte| **byte == 7).count()
    }

    /// The server falls silent, and the system has taken all it said. The client reads only after that.
    #[tokio::test]
    async fn a_client_reads_all_that_the_system_holds_after_a_silence() {
        const PATIENCE: Duration = Duration::from_secs(1);
        let held = held().await;
        let (mut near, client) = narrow_pair().await;
        let says = Says::default();
        let parting = Parting::new(true, true).patient_for(PATIENCE);
        let remote = LayerStream::new(Box::new(Transparent), says.clone()).parting(parting);
        let relay = tokio::spawn(relay(client, Box::new(remote), None));
        near.shutdown().await.unwrap();
        says.say(&vec![7; held], false);
        tokio::time::sleep(PATIENCE * 3).await;
        // Nobody holds the server any more.
        assert_eq!(Arc::strong_count(&says.0), 1);
        assert_eq!(all_until_reset(&mut near).await, held);
        assert!(relay.await.unwrap().is_err());
    }

    /// The same when the connection breaks, and nothing says before the reset that the answer was whole.
    #[tokio::test]
    async fn a_client_reads_all_that_the_system_holds_after_a_break() {
        let held = held().await;
        let (mut near, client) = narrow_pair().await;
        near.shutdown().await.unwrap();
        let remote = Breaks(held, io::ErrorKind::ConnectionReset);
        let relay = tokio::spawn(relay(client, Box::new(remote), None));
        tokio::time::sleep(PARTING / 4).await;
        assert_eq!(all_until_reset(&mut near).await, held);
        assert!(relay.await.unwrap().is_err());
    }

    /// The silence is the longer wait, and neither of these waits so long.
    #[tokio::test]
    async fn a_reset_does_not_wait_for_a_client_that_left_or_is_one_too_many() {
        let held = held().await;
        for leaves in [true, false] {
            let begun = Instant::now();
            let (mut near, client) = narrow_pair().await;
            // Windows does not tell of a reset after an end.
            if !leaves || cfg!(not(windows)) {
                near.shutdown().await.unwrap();
            }
            let remote = Breaks(held, io::ErrorKind::TimedOut);
            let relay = tokio::spawn(async move {
                let parting = Semaphore::new(usize::from(leaves));
                super::relay(client, Box::new(remote), None, &parting).await
            });
            if leaves {
                tokio::time::sleep(Duration::from_millis(300)).await;
                assert!(!relay.is_finished());
                drop(near);
                assert!(relay.await.unwrap().is_err());
            } else {
                assert!(relay.await.unwrap().is_err());
                // macOS does not always tell a client that has just begun to read of a reset. But no end comes.
                let mut got = Vec::new();
                let end = tokio::time::timeout(PARTING, near.read_to_end(&mut got)).await;
                assert!(!matches!(end, Ok(Ok(_))), "{}", got.len());
            }
            assert!(begun.elapsed() < PARTING_AFTER_SILENCE / 2, "{leaves}");
        }
    }

    /// Whether there is room for more or not, and whether the client has ended its side.
    #[tokio::test]
    async fn waiting_for_a_client_costs_few_looks() {
        let held = held().await;
        for (much, is_half) in [(1000, true), (1000, false), (held * 2, true)] {
            let (mut near, client) = narrow_pair().await;
            if is_half {
                near.shutdown().await.unwrap();
            }
            client.writable().await.unwrap();
            let mut count = 0;
            while count < much
                && let Ok(more) = client.try_write(&[7; 1000])
            {
                count += more;
            }
            let begun = Instant::now();
            let looks = wait_for(&client, PARTING).await;
            assert!(begun.elapsed() >= PARTING);
            assert!(
                (1..=5).contains(&looks),
                "{looks}, {count} bytes, {is_half}"
            );
        }
    }

    /// The program stops while a client may still read: it does not wait, and no end says that the answer was whole.
    #[tokio::test]
    async fn a_client_is_reset_when_the_program_stops() {
        let (mut near, client) = pair().await;
        near.shutdown().await.unwrap();
        let remote = Breaks(1000, io::ErrorKind::TimedOut);
        let relay = tokio::spawn(relay(client, Box::new(remote), None));
        let mut answer = vec![0; 1010];
        near.read_exact(&mut answer).await.unwrap();
        let early = tokio::time::timeout(Duration::from_millis(300), near.read_u8()).await;
        assert!(early.is_err(), "{early:?}");
        relay.abort();
        assert_eq!(all_until_reset(&mut near).await, 0);
    }

    /// Like [`pair`], but the system holds little of what nobody reads.
    async fn narrow_pair() -> (TcpStream, TcpStream) {
        let listener = TcpSocket::new_v4().unwrap();
        listener.set_send_buffer_size(16 * 1024).unwrap();
        listener.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let listener = listener.listen(1).unwrap();
        let near = TcpSocket::new_v4().unwrap();
        near.set_recv_buffer_size(16 * 1024).unwrap();
        let near = near.connect(listener.local_addr().unwrap());
        let (near, far) = tokio::join!(near, listener.accept());
        (near.unwrap(), far.unwrap().0)
    }

    /// Runs the server until a stream has been answered and some time has passed, then closes the
    /// connection.
    async fn answer_and_close(
        socket: UdpSocket,
        mut server: QuicServer,
        closed: oneshot::Sender<()>,
    ) {
        let mut peer = None;
        let mut close_at = None;
        let mut buffer = vec![0; 65_536];
        loop {
            let read = socket.recv_from(&mut buffer);
            if let Ok(read) = tokio::time::timeout(Duration::from_millis(2), read).await {
                let (count, from) = read.unwrap();
                peer = Some(from);
                server.receive(Instant::now(), buffer[..count].into());
            }
            if server.delivered() > 0 {
                // By then the upload has come as far as it can.
                close_at.get_or_insert(Instant::now() + Duration::from_millis(300));
            }
            let is_over = close_at.is_some_and(|at| Instant::now() >= at);
            if is_over {
                server.close(Instant::now());
            }
            for datagram in server.run(Instant::now()) {
                socket.send_to(&datagram, peer.unwrap()).await.unwrap();
            }
            if is_over {
                closed.send(()).unwrap();
                return;
            }
        }
    }

    /// The way from a server over QUIC to the application. The server has answered all, takes only a
    /// part of the upload, and leaves before the answer has been read.
    #[tokio::test]
    async fn a_whole_answer_over_tuic_arrives_when_the_upload_was_lost() {
        const WINDOW: u32 = 64 * 1024;
        // More than the sockets and the stream's pipe hold: the rest waits in QUIC.
        let answer: Vec<u8> = (0..400_000).map(|at: u32| (at % 251) as u8).collect();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let server = QuicServer::answering(answer.clone(), WINDOW);
        let (closed, is_closed) = oneshot::channel();
        tokio::spawn(answer_and_close(socket, server, closed));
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
        let tuic = Tuic::new(settings, Arc::new(SystemDialer), verifier, false).unwrap();
        let target = Target::new(Host::parse("target.invalid"), 80);
        let opening = Opening::silent(Instant::now() + Duration::from_secs(10), 1);
        let remote = tuic.connect_tcp(&target, &opening).await.unwrap();

        let (mut application, client) = narrow_pair().await;
        let relay = tokio::spawn(relay(client, remote, Some(Vec::new())));
        // What does not get through fits into the stream's pipe, so the relay sees the end.
        let upload = vec![7; WINDOW as usize + 10_000];
        application.write_all(&upload).await.unwrap();
        application.shutdown().await.unwrap();
        is_closed.await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut got = Vec::new();
        application.read_to_end(&mut got).await.unwrap();
        assert!(got.ends_with(&answer), "{} bytes", got.len());
        relay.await.unwrap().unwrap();
    }

    /// Has answered and broken off, so a write waits for a reader.
    struct Early(&'static [u8]);

    impl AsyncRead for Early {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            buffer.put_slice(std::mem::take(&mut self.0));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Early {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl Stream for Early {
        fn upload_error(&self) -> Option<io::Error> {
            Some(cut().into_io())
        }
    }

    /// The first request of plain HTTP is written before anybody reads.
    #[tokio::test]
    async fn an_answer_before_the_request_does_not_wait_for_it() {
        for (answer, is_whole) in [(&b"the answer"[..], true), (b"", false)] {
            let (mut application, client) = pair().await;
            application.shutdown().await.unwrap();
            let request = b"GET / HTTP/1.1\r\n\r\n".to_vec();
            let relay = relay(client, Box::new(Early(answer)), Some(request));
            let relay = tokio::spawn(tokio::time::timeout(Duration::from_secs(10), relay));
            let mut got = Vec::new();
            let end = application.read_to_end(&mut got).await;
            let relayed = relay.await.unwrap().expect("it waits for the write");
            assert_eq!((end.is_ok(), relayed.is_ok()), (is_whole, is_whole));
            assert_eq!(got, answer);
        }
    }

    /// A browser says goodbye (`close_notify`) after the whole answer. The target has left by then, and
    /// that nobody takes it is no failure of the connection.
    #[tokio::test]
    async fn a_goodbye_after_the_answer_is_no_failure() {
        let (mut application, client) = pair().await;
        let remote = Doubtful {
            answer: b"the answer",
            taken: Arc::default(),
        };
        let relay = tokio::spawn(relay(client, Box::new(remote), Some(Vec::new())));
        let mut answer = Vec::new();
        application.read_to_end(&mut answer).await.unwrap();
        assert!(answer.ends_with(b"\r\n\r\nthe answer"));
        application.write_all(&[7; 24]).await.unwrap();
        application.shutdown().await.unwrap();
        relay.await.unwrap().unwrap();
        // An ordinary end, no reset.
        assert_eq!(application.read(&mut [0; 16]).await.unwrap(), 0);
    }

    /// Says its answer and takes nothing after it, as over a WebSocket that the server has closed.
    struct Closed(&'static [u8]);

    impl AsyncRead for Closed {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            buffer.put_slice(std::mem::take(&mut self.0));
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Closed {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::other("closed")))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for Closed {}

    /// The goodbye is refused then, and the application still gets the whole answer and an ordinary end.
    #[tokio::test]
    async fn a_goodbye_that_is_refused_resets_nothing() {
        let (mut application, client) = pair().await;
        let relay = tokio::spawn(relay(
            client,
            Box::new(Closed(b"the answer")),
            Some(Vec::new()),
        ));
        // Before the answer is read, so a reset would take it away.
        application.write_all(&[7; 24]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut answer = Vec::new();
        application.read_to_end(&mut answer).await.unwrap();
        assert!(answer.ends_with(b"\r\n\r\nthe answer"));
        application.write_all(&[7; 24]).await.unwrap();
        application.shutdown().await.unwrap();
        relay.await.unwrap().unwrap();
        assert_eq!(application.read(&mut [0; 16]).await.unwrap(), 0);
    }

    #[test]
    fn addresses_survive_the_round_trip() {
        for text in ["192.0.2.7", "2001:db8::7", "example.com"] {
            let target = Target::new(Host::parse(text), 8443);
            let mut bytes = Vec::new();
            assert!(put_address(&mut bytes, &target));
            for cut in 0..bytes.len() {
                assert_eq!(parse_address(&bytes[..cut]), None);
            }
            bytes.push(9);
            assert_eq!(parse_address(&bytes), Some((target, &[9][..])));
        }
    }

    #[test]
    fn http_requests_reach_the_target_in_its_own_form() {
        let (target, request) = parse_http(
            "GET http://example.com?a=1 HTTP/1.1\r\nHost: example.com\r\n\
             Proxy-Authorization: Basic eA==\r\nProxy-Connection: keep-alive\r\n\r\n",
        )
        .unwrap();
        assert_eq!(target.to_string(), "example.com:80");
        assert_eq!(
            String::from_utf8(request).unwrap(),
            "GET /?a=1 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        );
        let (target, request) = parse_http("CONNECT [2001:db8::1]:443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(target, Target::new(Host::parse("2001:db8::1"), 443));
        assert!(request.is_empty());
        for bad in [
            "GET / HTTP/1.1\r\n\r\n",
            "CONNECT host HTTP/1.1\r\n\r\n",
            "\r\n\r\n",
        ] {
            assert!(parse_http(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn an_open_port_needs_a_password() {
        let parse =
            |args: &[&str]| LocalOptions::parse(args.iter().map(|&arg| arg.to_owned()).collect());
        assert!(parse(&["-links", "x", "-listen", "0.0.0.0:1080"]).is_err());
        let args = [
            "-links",
            "x",
            "-listen",
            "0.0.0.0:1080",
            "-user",
            "u",
            "-password",
            "p",
        ];
        assert!(parse(&args).is_ok());
        assert!(parse(&args[..6]).is_err());
    }
}
