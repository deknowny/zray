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
use bytes::{Buf, Bytes, BytesMut};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use zray_opener::NetworkNotes;
use zray_outbound::{
    BoxStream, DialError, Host, Opening, Outbound, Reason, Target, UdpSender, UdpSession,
};

use super::network::WatchingDialer;
use super::servers::{Server, Servers};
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

/// What every connection needs.
struct Local {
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
                    Ok(remote) => relay(stream, remote, http).await,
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
                let opened = self.outbound.open_udp(&target, resume, &opening()).await;
                // UDP may lose datagrams; the next one tries again.
                session = opened
                    .ok()
                    .map(|opened| Running::start(opened, socket.clone(), from));
            }
            if let Some(running) = &mut session {
                let sent = running
                    .sender
                    .send_to(Bytes::copy_from_slice(data), &target)
                    .await;
                if sent.is_err_and(|error| error.reason != Reason::DatagramTooLarge) {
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
    mut remote: BoxStream,
    http: Option<Vec<u8>>,
) -> io::Result<()> {
    match http {
        None => socks_answer(&mut client, 0, None).await?,
        Some(request) if request.is_empty() => {
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?;
        }
        Some(request) => remote.write_all(&request).await?,
    }
    // Read by whole frames, an upload has none that is not full.
    let most_up = remote.max_piece().min(MOST_UP);
    let mut remote = Answering {
        stream: remote,
        is_deaf: false,
        has_answer: false,
        is_over: false,
        refusal: None,
        failure: None,
    };
    let (mut up, mut down) = (Way::new(most_up), Way::new(MOST_DOWN));
    let copied = std::future::poll_fn(|cx| {
        let up = up.advance(cx, &mut client, &mut remote)?;
        let down = down.advance(cx, &mut remote, &mut client)?;
        if up.is_ready() && down.is_ready() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await;
    if let Some(failure) = remote.failure {
        // Dropped as it is, the client's socket would say that the answer was whole.
        let _ = client.set_zero_linger();
        eprintln!("zray: a connection broke before its end: {failure}");
    }
    copied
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

    /// Ready when `from` has ended and `to` knows it.
    fn advance<A, B>(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut A,
        to: &mut B,
    ) -> Poll<io::Result<()>>
    where
        A: AsyncRead + Unpin,
        B: AsyncWrite + Unpin,
    {
        while !self.is_shut {
            while !self.buffer.is_empty() {
                let count = ready!(Pin::new(&mut *to).poll_write(cx, &self.buffer))?;
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.buffer.advance(count);
                self.needs_flush = true;
            }
            if self.is_ended {
                ready!(Pin::new(&mut *to).poll_shutdown(cx))?;
                self.is_shut = true;
                break;
            }
            self.buffer.clear();
            self.buffer.reserve(self.most);
            let reading = pin!(from.read_buf(&mut self.buffer)).poll(cx);
            let Poll::Ready(count) = reading else {
                self.buffer = BytesMut::new();
                if self.needs_flush {
                    ready!(Pin::new(&mut *to).poll_flush(cx))?;
                    self.needs_flush = false;
                }
                return Poll::Pending;
            };
            if count? == 0 {
                self.is_ended = true;
                self.buffer = BytesMut::new();
            }
        }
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
    /// Why the answer has no end.
    failure: Option<String>,
}

impl Answering {
    fn sent<T>(&mut self, result: Poll<io::Result<T>>, dropped: T) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(error)) = &result {
            self.is_deaf = true;
            if self.is_over && !self.has_answer {
                self.failure = Some(error.to_string());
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
            Poll::Ready(Err(error)) => self.failure = Some(error.to_string()),
            Poll::Ready(Ok(())) if buffer.filled().len() > before => self.has_answer = true,
            Poll::Ready(Ok(())) => {
                self.is_over = true;
                if !self.has_answer
                    && let Some(refusal) = self.refusal.take()
                {
                    self.failure = Some(refusal.clone());
                    return Poll::Ready(Err(io::Error::other(refusal)));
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
    use std::task::Waker;

    use zray_opener::Lesson;
    use zray_outbound::{BoxFuture, Stream};

    use super::*;

    /// All of it arrives over a narrow way, then the end, and a silent way holds nothing.
    #[tokio::test]
    async fn a_way_copies_all_and_holds_nothing_when_silent() {
        let (mut client, mut from) = tokio::io::duplex(100_000);
        let (mut to, mut server) = tokio::io::duplex(1_000);
        let copying = tokio::spawn(async move {
            let mut way = Way::new(MOST_DOWN);
            std::future::poll_fn(|cx| {
                let copied = way.advance(cx, &mut from, &mut to);
                assert!(!way.buffer.is_empty() || way.buffer.capacity() == 0);
                copied
            })
            .await
        });
        let sent: Vec<u8> = (0..1_000_000_u32).map(|place| place as u8).collect();
        let mut got = vec![0; sent.len()];
        let (written, read) = tokio::join!(client.write_all(&sent), server.read_exact(&mut got));
        written.unwrap();
        read.unwrap();
        assert!(got == sent);
        client.write_all(b"last").await.unwrap();
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"last");
        copying.await.unwrap().unwrap();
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
            outbound: outbound.clone(),
            notes,
            credentials: None,
        };
        local.network_changed();
        assert_eq!(*outbound.told.lock().unwrap(), [NetworkNotes::default()]);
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

    /// Ends at once without a word, takes everything, and has something to say about our end.
    struct Doubtful {
        taken: Arc<Mutex<usize>>,
    }

    impl AsyncRead for Doubtful {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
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
            Poll::Ready(Err(io::Error::other("closed after an empty answer")))
        }
    }

    impl Stream for Doubtful {}

    /// The application hears of the end at once, goes on sending, and its own end breaks.
    #[tokio::test]
    async fn an_upload_goes_on_after_an_empty_answer_and_ends_in_a_reset() {
        let (mut application, client) = pair().await;
        let taken = Arc::new(Mutex::new(0));
        let remote = Doubtful {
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
