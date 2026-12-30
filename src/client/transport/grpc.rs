//! gRPC (`gun`): the `Tun` and `TunMulti` streams over HTTP/2.
//!
//! One proxied connection is one call with streams both ways. Its messages carry the bytes in
//! field 1: `bytes` once for `Tun`, any number of times for `TunMulti`. One reader understands
//! both, and one message with one field is right for both.

use std::time::{Duration, Instant};

use bytes::BytesMut;
use zray_machine::{DialError, LinkId, Pipe, Reason, Stage, StreamEntry, StreamState};

use super::h2::Field;
use super::h2::connection::{Connection, MAX_DATA, value};
use super::h2::pool::Sharing;
use super::h2::tunnels::{Following, Request, Scene, Tunnel, Tunnels};
use super::{Plan, browser, whole_piece};
use crate::client::protocol::late_end::LateEnd;
use crate::client::security::{Alpn, Limits};
use crate::client::settings::{GrpcSettings, StreamServer};

/// gRPC servers by default hang up on a client that asks more often than every five minutes
/// while no data goes (gRPC's keepalive guide).
const KEEP_ALIVE: Duration = Duration::from_secs(330);

/// A message's prefix (5), the field's tag (1) and its length (2 for anything that fits a frame).
const MAX_OVERHEAD: usize = 8;
/// A message that fills a frame.
const MAX_PIECE: usize = MAX_DATA - MAX_OVERHEAD;

pub(super) fn plan(
    settings: &GrpcSettings,
    server: &StreamServer,
    limits: &Limits,
) -> Result<Plan, DialError> {
    let authority = if settings.authority.is_empty() {
        browser::authority(server)
    } else {
        settings.authority.clone()
    };
    let fields: Vec<Field> = [
        (":method", "POST"),
        (":authority", &authority),
        (":scheme", browser::scheme(server)),
        (":path", &path(&settings.service_name, settings.multi)),
        ("content-type", "application/grpc"),
        ("user-agent", &browser::user_agent()),
        ("te", "trailers"),
    ]
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .into();
    let new = move |_: &mut zray_machine::Env<'_>| -> Box<dyn Tunnel<Connection>> {
        Box::new(Call {
            fields: fields.clone(),
            place: None,
            request: None,
            framed: Pipe::default(),
            end: LateEnd::default(),
            has_left: false,
            reader: Reader::Prefix,
            following: Following::default(),
        })
    };
    let sharing = Sharing {
        keep_alive: Some(KEEP_ALIVE),
        counts_pings: true,
        tries: limits.tries,
        knock: limits.knock,
        silence: limits.silence,
        ..Sharing::default()
    };
    Ok(Plan::Multiplexer {
        // gRPC runs over nothing else, whatever the link says; Xray's client ignores it as well.
        alpn: Alpn::Only(&["h2", "http/1.1"]),
        machine: Box::new(Tunnels::new(sharing, Box::new(new)).with_max_piece(MAX_PIECE)),
    })
}

/// `name` means `/name/Tun`. `/custom/path/A|B` is taken as written: `A` for one, `B` for
/// many; with one name both use it.
fn path(service: &str, multi: bool) -> String {
    if let Some(custom) = service.strip_prefix('/')
        && let Some((base, methods)) = custom.rsplit_once('/')
    {
        let (one, many) = methods.split_once('|').unwrap_or((methods, methods));
        let base: Vec<String> = base.split('/').map(escape).collect();
        let method = escape(if multi { many } else { one });
        return format!("/{}/{method}", base.join("/"));
    }
    let method = if multi { "TunMulti" } else { "Tun" };
    format!("/{}/{method}", escape(service))
}

/// Percent-encoding of one path segment.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~$&+=:@".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

struct Call {
    fields: Vec<Field>,
    place: Option<LinkId>,
    request: Option<Request>,
    /// A message on its way out.
    framed: Pipe,
    /// sing-box 1.8 takes the end of the request for the end of the call and drops the answer.
    /// Xray's client tells it after 2 s without data as well.
    end: LateEnd,
    /// Nobody waits for the answer: the end goes at once.
    has_left: bool,
    reader: Reader,
    following: Following,
}

impl Tunnel<Connection> for Call {
    fn advance(
        &mut self,
        scene: &mut Scene<'_, '_, Connection>,
        entry: &mut StreamEntry,
    ) -> Result<bool, DialError> {
        let request = match self.request {
            Some(request) => request,
            None => {
                let Some(link) = scene.ready(&mut self.place)? else {
                    return Ok(false);
                };
                // The server's headers may wait for the first message, and that waits for us.
                entry.state = StreamState::Open;
                *self
                    .request
                    .insert(scene.request(link, &self.fields, false))
            }
        };

        let mut has_sent = false;
        if self.framed.is_empty()
            && let Some(data) = whole_piece(&mut entry.pipes.up, MAX_PIECE)
        {
            if scene.takes_any_frame(request) {
                let (head, length) = message_head(data.len());
                scene.send_parts(request, &[&head[..length], &data[..]]);
                has_sent = true;
            } else {
                self.framed.push(message(&data));
            }
        }
        let (has_moved, is_lost) = scene.upload_from(request, &mut self.framed);
        has_sent |= has_moved;
        let mut moved = has_sent;

        let down = &mut entry.pipes.down;
        while down.room() > 0 && !down.is_ended() {
            if let Some(data) = scene.receive(request)? {
                self.reader.read(data, down)?;
                moved = true;
                continue;
            }
            if scene.is_received(request) {
                self.finish(scene, request)?;
                down.finish();
                moved = true;
            }
            break;
        }
        if entry.pipes.up.is_finished()
            && self.framed.is_empty()
            && !self.framed.is_ended()
            && (self.has_left
                || down.is_ended()
                || self
                    .end
                    .is_quiet(scene.env.now, down.version(), !down.is_empty()))
        {
            self.framed.finish();
            moved |= scene.send_from(request, &mut self.framed);
        }
        let has_left = entry.pipes.up.is_empty() && self.framed.is_empty();
        let rest = scene.rest(request, has_sent, has_left, entry);
        let now = scene.env.now;
        self.following.follow(now, entry, is_lost, has_left, rest);
        Ok(moved)
    }

    fn close(&mut self, scene: &mut Scene<'_, '_, Connection>) {
        if let Some(request) = self.request.take() {
            scene.forget(request);
        }
        scene.pool.leave(scene.env.now, &mut self.place);
    }

    fn wake_at(&self) -> Option<Instant> {
        let end = self.end.wake_at().filter(|_| !self.framed.is_ended());
        end.into_iter().chain(self.following.wake_at()).min()
    }

    fn is_restless(&self) -> bool {
        !self.framed.is_empty() || self.following.is_waiting()
    }

    fn request(&self) -> Option<Request> {
        self.request
    }

    fn waits_for(&self, _now: Instant) -> Option<LinkId> {
        self.place.filter(|_| self.request.is_none())
    }

    fn leave(&mut self) -> bool {
        self.has_left = true;
        true
    }

    fn upload(&self) -> Option<Request> {
        self.request
    }
}

impl Call {
    /// The call is over: with a reason, if it was not a good one.
    fn finish(
        &self,
        scene: &mut Scene<'_, '_, Connection>,
        request: Request,
    ) -> Result<(), DialError> {
        let status = scene.reply(request).and_then(|reply| {
            let find = |name| {
                value(reply.trailers, name)
                    .or_else(|| value(reply.fields, name))
                    .map(str::to_owned)
            };
            find("grpc-status").map(|status| (status, find("grpc-message").unwrap_or_default()))
        });
        if let Some((status, message)) = status
            && status != "0"
        {
            // 12: no such service or method. The rest is how the call ended.
            let (reason, hint) = match status.as_str() {
                "12" => (Reason::Protocol, ", is the service name right?"),
                "7" | "16" => (Reason::Auth, ""),
                _ => (Reason::Closed, ""),
            };
            return Err(DialError::new(
                Stage::Transport,
                reason,
                format!("grpc-status {status}: {message}{hint}"),
            ));
        }
        if !matches!(self.reader, Reader::Prefix) {
            return Err(DialError::new(
                Stage::Transport,
                Reason::Closed,
                "the call ended inside a message",
            ));
        }
        Ok(())
    }
}

/// One message with `data` in field 1.
pub(super) fn message(data: &[u8]) -> BytesMut {
    let (head, length) = message_head(data.len());
    let mut out = BytesMut::with_capacity(length + data.len());
    out.extend_from_slice(&head[..length]);
    out.extend_from_slice(data);
    out
}

/// What stands before `size` bytes in field 1 of one message, and how much of it is used.
fn message_head(size: usize) -> ([u8; 11], usize) {
    // Room for the longest length of a message, five bytes; ours take two.
    let mut head = [0; 11];
    head[5] = 0x0a;
    let mut length = 6;
    let mut rest = size;
    loop {
        let last = rest < 0x80;
        head[length] = rest as u8 & 0x7f | if last { 0 } else { 0x80 };
        length += 1;
        rest >>= 7;
        if last {
            break;
        }
    }
    head[1..5].copy_from_slice(&((length - 5 + size) as u32).to_be_bytes());
    (head, length)
}

/// Takes the bytes out of messages as they arrive, without waiting for whole ones.
#[derive(Clone, Copy, Debug)]
enum Reader {
    /// Before a message.
    Prefix,
    /// Inside the 5 bytes of its prefix: how many are there, and what they said.
    Length { seen: u8, length: u32 },
    /// Before a field, with this much of the message left.
    Field { left: u32 },
    /// Inside a number: the tag, or (`tag` is known) the length or the value.
    Number {
        left: u32,
        tag: Option<u64>,
        value: u64,
        shift: u8,
    },
    /// Inside a field's bytes: ours or a stranger's.
    Bytes { left: u32, field: u32, ours: bool },
}

impl Reader {
    fn read(&mut self, mut data: BytesMut, to: &mut Pipe) -> Result<(), DialError> {
        while !data.is_empty() {
            if let Self::Bytes { left, field, ours } = self {
                let size = data.len().min(*field as usize);
                let part = data.split_to(size);
                if *ours {
                    to.push(part);
                }
                *left -= size as u32;
                *field -= size as u32;
                if *field == 0 {
                    *self = Self::after(*left);
                }
                continue;
            }
            let byte = data.split_to(1)[0];
            *self = self.step(byte)?;
        }
        Ok(())
    }

    const fn after(left: u32) -> Self {
        if left == 0 {
            Self::Prefix
        } else {
            Self::Field { left }
        }
    }

    fn step(self, byte: u8) -> Result<Self, DialError> {
        let (left, tag, value, shift) = match self {
            Self::Prefix if byte == 0 => return Ok(Self::Length { seen: 1, length: 0 }),
            Self::Prefix => return Err(malformed("a compressed message")),
            Self::Length { seen, length } => {
                let length = length << 8 | u32::from(byte);
                return Ok(if seen < 4 {
                    Self::Length {
                        seen: seen + 1,
                        length,
                    }
                } else {
                    Self::after(length)
                });
            }
            Self::Field { left } => (left, None, 0, 0),
            Self::Number {
                left,
                tag,
                value,
                shift,
            } => (left, tag, value, shift),
            // `read` takes bytes whole.
            Self::Bytes { .. } => return Ok(self),
        };
        let left = left - 1;
        let value = value | u64::from(byte & 0x7f) << shift;
        if byte >= 0x80 {
            if left == 0 || shift >= 56 {
                return Err(malformed("a number without its end"));
            }
            return Ok(Self::Number {
                left,
                tag,
                value,
                shift: shift + 7,
            });
        }
        let skip = |field: u64, ours: bool| match u32::try_from(field) {
            Ok(field) if field > left => Err(malformed("a field longer than its message")),
            Err(_) => Err(malformed("a field longer than its message")),
            Ok(0) => Ok(Self::after(left)),
            Ok(field) => Ok(Self::Bytes { left, field, ours }),
        };
        match tag {
            // The wire type is in the low three bits.
            None => match value & 7 {
                0 | 2 if left == 0 => Err(malformed("a field without its value")),
                0 | 2 => Ok(Self::Number {
                    left,
                    tag: Some(value),
                    value: 0,
                    shift: 0,
                }),
                1 => skip(8, false),
                5 => skip(4, false),
                _ => Err(malformed("an unknown wire type")),
            },
            Some(tag) if tag & 7 == 2 => skip(value, tag >> 3 == 1),
            Some(_) => Ok(Self::after(left)),
        }
    }
}

fn malformed(detail: &str) -> DialError {
    DialError::new(
        Stage::Transport,
        Reason::Protocol,
        format!("gRPC: {detail}"),
    )
}

/// The application's data in the messages of one upload.
#[cfg(test)]
pub(super) struct Contents(Reader);

#[cfg(test)]
impl Default for Contents {
    fn default() -> Self {
        Self(Reader::Prefix)
    }
}

#[cfg(test)]
impl Contents {
    /// How much of it is in the next part.
    pub(super) fn count(&mut self, part: &[u8]) -> usize {
        let mut data = Pipe::default();
        self.0.read(BytesMut::from(part), &mut data).unwrap();
        data.len()
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::{Random, SeededRandom};

    use super::*;

    #[test]
    fn paths_as_the_reference_client_sends_them() {
        assert_eq!(path("a b/c", false), "/a%20b%2Fc/Tun");
        assert_eq!(path("name", true), "/name/TunMulti");
        assert_eq!(path("/my/x/One|Two", true), "/my/x/Two");
        assert_eq!(path("/my/x/One|Two", false), "/my/x/One");
        assert_eq!(path("/my/x/One", true), "/my/x/One");
    }

    fn read(stream: &[u8], piece: usize) -> Result<Vec<u8>, DialError> {
        let (mut reader, mut to) = (Reader::Prefix, Pipe::default());
        for part in stream.chunks(piece) {
            reader.read(BytesMut::from(part), &mut to)?;
        }
        assert!(matches!(reader, Reader::Prefix), "{reader:?}");
        Ok(to.take(to.len()).unwrap().to_vec())
    }

    #[test]
    fn the_largest_message_fills_a_frame() {
        assert_eq!(message(&[0; MAX_PIECE]).len(), MAX_DATA);
        assert_eq!(MAX_DATA + 9, 16_384);
    }

    #[test]
    fn messages_come_back_from_any_pieces() {
        let data: Vec<u8> = (0..20_000).map(|place| place as u8).collect();
        assert_eq!(message(b"SECOND")[..], *b"\0\0\0\0\x08\x0a\x06SECOND");
        let mut stream = message(&data);
        stream.extend_from_slice(&message(b"x"));
        // Many fields in one message, an empty one, and fields nobody knows.
        let many = b"\x0a\x01a\x0a\x00\x10\x96\x01\x1a\x02??\x0a\x01b";
        stream.extend_from_slice(&[0, 0, 0, 0, many.len() as u8]);
        stream.extend_from_slice(many);
        stream.extend_from_slice(&[0; 5]);
        let mut expected = data;
        expected.extend_from_slice(b"xab");
        for piece in [1, 3, 16_384, usize::MAX] {
            assert_eq!(read(&stream, piece).unwrap(), expected);
        }
    }

    #[test]
    fn nonsense_is_an_error_and_not_a_panic() {
        let bad: [&[u8]; 6] = [
            b"\x01\0\0\0\x02\x0a\0",
            b"\0\0\0\0\x02\x0a\x05",
            b"\0\0\0\0\x01\x0a",
            b"\0\0\0\0\x02\x0b\0",
            b"\0\0\0\0\x02\x80\x80",
            b"\0\0\0\0\x0c\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
        ];
        for stream in bad {
            assert!(read(stream, 1).is_err(), "{stream:x?}");
        }
        let mut random = SeededRandom(7);
        for _ in 0..50_000 {
            let mut noise = [0; 32];
            random.fill(&mut noise);
            noise[..4].fill(0);
            let (mut reader, mut to) = (Reader::Prefix, Pipe::default());
            let _ = reader.read(BytesMut::from(&noise[..]), &mut to);
            assert!(to.len() <= noise.len());
        }
    }
}
