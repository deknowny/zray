//! A small VLESS server over gRPC without TLS, for what no other program does on demand. It knows only what
//! our client sends: RFC 9113 frames, one message after another, and an IPv4 target.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const WINDOW_UPDATE: u8 = 8;
/// Of `DATA` and `HEADERS`. With `SETTINGS` and `PING` the same bit is `ACK`.
const END_STREAM: u8 = 1;
const ACK: u8 = 1;
const END_HEADERS: u8 = 4;

/// How much of a request's body gets room, all its messages' own bytes included. The rest stays with the client.
pub const TAKES: usize = 160_000;
/// So much of that a client may send unasked (RFC 9113, 6.9.2).
const FIRST_WINDOW: usize = 65_535;

type Frames = UnboundedSender<Vec<u8>>;

fn send(out: &Frames, kind: u8, flags: u8, id: u32, payload: &[u8]) {
    let mut frame = u32::try_from(payload.len()).unwrap().to_be_bytes()[1..].to_vec();
    frame.extend([kind, flags]);
    frame.extend(id.to_be_bytes());
    frame.extend(payload);
    // The connection may be over.
    let _ = out.send(frame);
}

fn give_room(out: &Frames, id: u32, size: usize) {
    if size > 0 {
        let size = u32::try_from(size).unwrap();
        send(out, WINDOW_UPDATE, 0, id, &size.to_be_bytes());
    }
}

/// Starts it. When a target ends, the answer ends. If the server `resets`, it refuses the rest of the upload
/// then, otherwise it says nothing.
pub async fn start(resets: bool) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let (out, mut frames) = unbounded_channel::<Vec<u8>>();
            tokio::spawn(async move {
                while let Some(frame) = frames.recv().await {
                    if writer.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            });
            tokio::spawn(async move {
                // An error is the client's end.
                let _ = serve(reader, &out, resets).await;
            });
        }
    });
    address
}

async fn serve(mut reader: OwnedReadHalf, out: &Frames, resets: bool) -> std::io::Result<()> {
    let mut preface = [0; 24];
    reader.read_exact(&mut preface).await?;
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    send(out, SETTINGS, 0, 0, b"");
    let mut uploads = HashMap::new();
    loop {
        let mut head = [0; 9];
        reader.read_exact(&mut head).await?;
        let size = u32::from_be_bytes([0, head[0], head[1], head[2]]);
        let (kind, flags) = (head[3], head[4]);
        let id = u32::from_be_bytes(head[5..].try_into().unwrap());
        let mut payload = vec![0; size as usize];
        reader.read_exact(&mut payload).await?;
        match kind {
            SETTINGS if flags & ACK == 0 => send(out, SETTINGS, ACK, 0, b""),
            PING if flags & ACK == 0 => send(out, PING, ACK, 0, &payload),
            HEADERS => {
                let (upload, parts) = unbounded_channel();
                uploads.insert(id, upload);
                tokio::spawn(relay(id, parts, out.clone(), resets));
            }
            DATA => {
                if let Some(upload) = uploads.get(&id) {
                    let _ = upload.send(payload);
                }
                if flags & END_STREAM != 0 {
                    uploads.remove(&id);
                }
            }
            RST_STREAM => {
                uploads.remove(&id);
            }
            _ => {}
        }
    }
}

/// What the messages of an upload carry.
#[derive(Default)]
struct Messages(Vec<u8>);

impl Messages {
    /// Takes a part of the body, and gives what is whole now.
    fn push(&mut self, part: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        self.0.extend(part);
        while let Some(size) = self.0.get(1..5) {
            let end = 5 + u32::from_be_bytes(size.try_into().unwrap()) as usize;
            if self.0.len() < end {
                break;
            }
            // One field with a length of some bytes: the last of them has no upper bit.
            let last = (6..end).find(|&at| self.0[at] & 0x80 == 0);
            data.extend(&self.0[last.map_or(end, |at| at + 1)..end]);
            self.0.drain(..end);
        }
        data
    }
}

/// A message with one field.
fn message(data: &[u8]) -> Vec<u8> {
    let mut field = vec![0x0a];
    let mut left = data.len();
    while left >= 0x80 {
        field.push(u8::try_from(left & 0x7f).unwrap() | 0x80);
        left >>= 7;
    }
    field.push(u8::try_from(left).unwrap());
    field.extend(data);
    let mut message = vec![0];
    message.extend(u32::try_from(field.len()).unwrap().to_be_bytes());
    message.extend(field);
    message
}

/// The target of a VLESS request, and where the application's data begins.
fn target(request: &[u8]) -> Option<(SocketAddr, usize)> {
    // The version, 16 bytes of the user, and the length of what may follow; then TCP, a port, IPv4.
    let at = 18 + usize::from(*request.get(17)?);
    let rest = request.get(at..at + 8)?;
    assert_eq!((rest[0], rest[3]), (1, 1), "TCP to IPv4 only");
    let port = u16::from_be_bytes([rest[1], rest[2]]);
    let ip = Ipv4Addr::new(rest[4], rest[5], rest[6], rest[7]);
    Some(((ip, port).into(), at + 8))
}

async fn relay(id: u32, mut parts: UnboundedReceiver<Vec<u8>>, out: Frames, resets: bool) {
    let mut messages = Messages::default();
    let mut request = Vec::new();
    // What came and was not given back as room yet.
    let owed = AtomicUsize::new(0);
    let (address, begin) = loop {
        let Some(part) = parts.recv().await else {
            return;
        };
        owed.fetch_add(part.len(), Ordering::Relaxed);
        request.extend(messages.push(&part));
        if let Some(target) = target(&request) {
            break target;
        }
    };
    let (reader, writer) = TcpStream::connect(address).await.unwrap().into_split();
    let first = request.split_off(begin);
    let up = async {
        upload(id, writer, first, &mut messages, &mut parts, &owed, &out).await;
        // The answer goes on without it.
        std::future::pending::<()>().await;
    };
    tokio::select! {
        () = up => {}
        () = download(id, reader, &out) => {}
    }
    if resets {
        send(&out, RST_STREAM, 0, id, &0_u32.to_be_bytes());
    }
    // The other streams need the room that this one has taken from all.
    give_room(&out, 0, owed.into_inner());
    while let Some(part) = parts.recv().await {
        give_room(&out, 0, part.len());
    }
}

async fn upload(
    id: u32,
    mut writer: OwnedWriteHalf,
    mut data: Vec<u8>,
    messages: &mut Messages,
    parts: &mut UnboundedReceiver<Vec<u8>>,
    owed: &AtomicUsize,
    out: &Frames,
) {
    let mut room = TAKES - FIRST_WINDOW;
    loop {
        if writer.write_all(&data).await.is_err() {
            return;
        }
        let size = owed.swap(0, Ordering::Relaxed);
        give_room(out, 0, size);
        let more = size.min(room);
        room -= more;
        give_room(out, id, more);
        let Some(part) = parts.recv().await else {
            let _ = writer.shutdown().await;
            return;
        };
        owed.store(part.len(), Ordering::Relaxed);
        data = messages.push(&part);
    }
}

async fn download(id: u32, mut reader: OwnedReadHalf, out: &Frames) {
    // `:status` 200 and `content-type`, by their numbers in the static table of RFC 7541.
    let headers = b"\x88\x5f\x10application/grpc";
    send(out, HEADERS, END_HEADERS, id, headers);
    // The version, and nothing more.
    send(out, DATA, 0, id, &message(&[0, 0]));
    let mut part = [0; 8 * 1024];
    while let Ok(size @ 1..) = reader.read(&mut part).await {
        send(out, DATA, 0, id, &message(&part[..size]));
    }
    let trailers = b"\x00\x0bgrpc-status\x010";
    send(out, HEADERS, END_HEADERS | END_STREAM, id, trailers);
}
