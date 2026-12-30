//! XHTTP (SplitHTTP): a proxied connection as ordinary HTTP requests.
//!
//! - `packet-up`: the response to one `GET` is the download, every piece of the upload is a
//!   `POST` with a number. Passes through whatever waits for whole requests.
//! - `stream-up`: the same `GET`, and one endless `POST`.
//! - `stream-one`: one `POST`, its response is the download.
//!
//! A random session ID in the path ties the requests of one proxied connection together, and
//! every request carries padding of random length. Written from the protocol's public
//! description and from what the reference client sends to a listener.

mod request;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use serde_json::{Map, Value};
use zray_machine::{DialError, Env, LinkId, Pipe, Reason, Stage, StreamEntry, StreamState, Upload};

use self::request::{BASE62, Body, DataPlace, Disguise, PaddingPlace, Place, Shape};
use super::carrier::Carrier;
use super::h2::Field;
use super::h2::connection::Connection;
use super::h2::pool::{Pool, Sharing, Span};
use super::h2::tunnels::{self, Following, Request, Scene, Tunnel, Tunnels};
use super::http2::OneRequest;
use super::{Plan, browser, h3};
use crate::client::security::{Alpn, Limits, Second};
use crate::client::settings::{Security, StreamServer, Transport, XhttpMode, XhttpSettings};
use crate::client::unsupported;
use crate::link::shown_name;

/// What is kept while the next `POST` may not go out yet, so no `POST` is much larger. Servers hand
/// one on only when all of it is there: on a slow line a larger one is a silence that ends the
/// session.
const MAX_WAITING: usize = 352 * 1024;
/// While something leaves, no less than this is taken from the application at once: every time wakes
/// it, and that costs more than the bytes.
const STEP: usize = 64 * 1024;
/// From this size on the pause after a `POST` follows its size. Smaller ones have the whole pause: they
/// would be too many.
const LARGE: usize = 128 * 1024;
/// A tunnel that has sent everything counts as finished once nothing has come for so long. Until then
/// it may be a large download.
const QUIET_DOWNLOAD: Duration = Duration::from_millis(500);
/// So many `POST`s follow the oldest one without an answer, whether they have theirs or not: over
/// another connection they may overtake it. A server keeps 30 that came out of order, then hangs up.
const MAX_AHEAD: u64 = 16;
/// How much of an upload is kept until its `POST`s are answered, for those that the server refuses
/// because the connection has carried enough. Those are always the newest, so the oldest copies make
/// room. One without a copy is lost if it is refused.
const MAX_KEPT: usize = 200 * 1024;
/// How long an upload waits for a new connection after the server has said that the old one takes no
/// more. Long enough for the try that comes a minute after two that failed.
const MAX_STUCK: Duration = Duration::from_secs(90);

/// How long an upload with nothing to say keeps connections that have carried their share. Nobody else may
/// use them, and the next `POST` has a new one opened anyway. That `POST` may have to wait for the handshake.
const KEPT_WORN: Duration = Duration::from_secs(2);

/// How long the answers to the last `POST`s may come after the end of the download, where the target
/// may have got everything, answered and ended, and its end was faster. As long the application's own
/// end waits for them.
const LAST_ANSWERS: Duration = Duration::from_secs(2);
/// Upload data in one request's headers. In base64 and with everything else it stays under the
/// 8 KiB of headers that servers take by default.
const MAX_IN_HEADERS: usize = 3 * 1024;
/// The most padding of a request.
const MAX_REQUEST_PADDING: u32 = 64 * 1024;
/// The most seconds between `PING`s.
const MAX_KEEP_ALIVE: f64 = 24.0 * 3600.0;

pub(super) fn plan(
    settings: &XhttpSettings,
    server: &StreamServer,
    limits: &Limits,
) -> Result<Plan, DialError> {
    plan_with(settings, server, limits, true)
}

/// As if the server had shown that it has no early answers.
#[cfg(test)]
pub(super) fn plan_asking_first(
    settings: &XhttpSettings,
    server: &StreamServer,
    limits: &Limits,
) -> Result<Plan, DialError> {
    plan_with(settings, server, limits, false)
}

/// `has_early_answers`: see [`Sharing::has_early_answers`].
fn plan_with(
    settings: &XhttpSettings,
    server: &StreamServer,
    limits: &Limits,
    has_early_answers: bool,
) -> Result<Plan, DialError> {
    let mode = mode(settings.mode, &server.security)?;
    let options = Options::parse(settings.extra.as_ref())?;
    let disguise = &options.disguise;
    if mode != XhttpMode::PacketUp && (disguise.data.is_some() || disguise.upload_method == "GET") {
        return Err(unsupported(
            "xhttp extra uplinkDataPlacement or uplinkHTTPMethod=GET without mode=packet-up",
        ));
    }
    let (path, query) = settings
        .path
        .split_once('?')
        .unwrap_or((&settings.path, ""));
    let shape = Shape {
        scheme: browser::scheme(server),
        host: settings.host.clone(),
        base: path.strip_suffix('/').unwrap_or(path).to_owned(),
        query: query.to_owned(),
        padding: options.padding,
        headers: options.headers,
        upload_type: options.grpc_header.then_some("application/grpc"),
        disguise: options.disguise,
    };
    let mut sharing = options.sharing;
    sharing.second = sharing.second.min(limits.second);
    sharing.tries = limits.tries;
    sharing.knock = limits.knock;
    sharing.silence = limits.silence;
    // Of a `GET`. A single request has the application's data with it.
    sharing.has_early_answers = has_early_answers && mode != XhttpMode::StreamOne;
    let posts = (options.post_size, options.post_interval);
    if matches!(&server.security, Security::Tls(tls) if tls.alpn == ["h3"]) {
        let tunnels: Tunnels<h3::Connection> = tunnels(mode, shape, posts, sharing);
        return Ok(Plan::Quic {
            machine: Box::new(tunnels),
        });
    }
    if sharing.has_early_answers && !sharing.is_keep_alive_set {
        let longest = Duration::from_secs_f64(MAX_KEEP_ALIVE);
        let within = |period: Duration| period.clamp(Duration::from_secs(1), longest);
        sharing.keep_alive = limits.keep_alive.map(within);
    }
    let tunnels: Tunnels<Connection> = tunnels(mode, shape, posts, sharing);
    Ok(Plan::Multiplexer {
        alpn: Alpn::Only(&["h2", "http/1.1"]),
        machine: Box::new(tunnels),
    })
}

/// Whether the download has a request of its own.
pub(in crate::client) fn is_split(server: &StreamServer) -> bool {
    let Transport::Xhttp(settings) = &server.transport else {
        return false;
    };
    mode(settings.mode, &server.security).is_ok_and(|mode| mode != XhttpMode::StreamOne)
}

/// Over connections of either version. `posts`: the size of a `packet-up` request and the pause
/// after it.
fn tunnels<C: Carrier>(
    mode: XhttpMode,
    shape: Shape,
    posts: (Span, Span),
    sharing: Sharing,
) -> Tunnels<C> {
    let new = move |env: &mut Env<'_>| -> Box<dyn Tunnel<C>> {
        let upload_method = &shape.disguise.upload_method;
        if mode == XhttpMode::StreamOne {
            let fields = shape.fields(env, upload_method, None, None, Body::Stream);
            return Box::new(OneRequest::new(fields, tunnels::Body::ends_late()));
        }
        let session = shape.disguise.new_session(env);
        let download = shape.fields(env, "GET", Some(&session), None, Body::None);
        if mode == XhttpMode::StreamUp {
            Box::new(StreamUp {
                upload: shape.fields(env, upload_method, Some(&session), None, Body::Stream),
                body: tunnels::Body::ends_late(),
                download,
                place: None,
                requests: None,
                trial: None,
                following: Following::default(),
            })
        } else {
            Box::new(PacketUp {
                shape: shape.clone(),
                session,
                size: posts.0,
                interval: posts.1,
                headers: download,
                place: None,
                download: None,
                trial: None,
                upload_place: None,
                former_places: Vec::new(),
                awaits_next: false,
                quiet_since: None,
                stuck_since: None,
                is_resting: false,
                received_at: None,
                waiting: Pipe::new(MAX_WAITING),
                sending: None,
                unanswered: BTreeMap::new(),
                refused: BTreeMap::new(),
                lost: None,
                over_since: None,
                left_at: None,
                has_made_room: false,
                number: 0,
                next_at: None,
                part_at: None,
                wake_at: None,
            })
        }
    };
    Tunnels::new(sharing, Box::new(new))
}

/// With nothing out of the ordinary.
#[cfg(test)]
pub(super) fn plain_tunnels<C: Carrier>(mode: XhttpMode, sharing: Sharing) -> Tunnels<C> {
    let options = Options::default();
    let shape = Shape {
        scheme: "https",
        host: "server.invalid".to_owned(),
        base: "/path".to_owned(),
        query: String::new(),
        padding: options.padding,
        headers: options.headers,
        upload_type: None,
        disguise: options.disguise,
    };
    let posts = (options.post_size, options.post_interval);
    tunnels(mode, shape, posts, sharing)
}

/// `auto` is what Xray's client takes for it, because servers and CDNs are set up for that: some
/// let nothing but `packet-up` through.
pub(in crate::client) fn mode(
    mode: XhttpMode,
    security: &Security,
) -> Result<XhttpMode, DialError> {
    let auto = match security {
        Security::Reality(_) => XhttpMode::StreamOne,
        Security::Tls(_) => XhttpMode::PacketUp,
        Security::None => return Err(unsupported("xhttp without TLS (HTTP/1.1)")),
    };
    Ok(match mode {
        XhttpMode::Auto => auto,
        chosen => chosen,
    })
}

/// The link's `extra`, checked.
#[derive(Clone, Debug, PartialEq)]
struct Options {
    padding: Span,
    headers: Vec<Field>,
    grpc_header: bool,
    post_size: Span,
    /// Milliseconds.
    post_interval: Span,
    sharing: Sharing,
    disguise: Disguise,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            padding: Span::new(100, 1000),
            headers: Vec::new(),
            grpc_header: true,
            post_size: Span::new(1_000_000, 1_000_000),
            post_interval: Span::new(30, 30),
            // Only without `xmux`: whoever wrote it knows how many connections he wants.
            sharing: Sharing {
                second: Second::Crowded,
                ..Sharing::default()
            },
            disguise: Disguise::default(),
        }
    }
}

impl Options {
    fn parse(extra: Option<&Map<String, Value>>) -> Result<Self, DialError> {
        let mut options = Self::default();
        for (name, value) in extra.into_iter().flatten() {
            // Not the value: headers may hold a key.
            let refuse = || unsupported(&format!("xhttp extra {}", shown_name(name)));
            match name.as_str() {
                // Zero means the default here, and only here.
                "xPaddingBytes" => {
                    let padding = span(value).filter(|span| span.high <= MAX_REQUEST_PADDING);
                    set(&mut options.padding, padding.ok_or_else(refuse)?);
                }
                "scMaxEachPostBytes" => {
                    set(&mut options.post_size, span(value).ok_or_else(refuse)?);
                }
                "scMinPostsIntervalMs" => {
                    set(&mut options.post_interval, span(value).ok_or_else(refuse)?);
                }
                "noGRPCHeader" => {
                    options.grpc_header = !value.as_bool().ok_or_else(refuse)?;
                }
                "headers" => options.headers = headers(value).ok_or_else(refuse)?,
                "xmux" => {
                    if let Some(sharing) = sharing(value.as_object().ok_or_else(refuse)?)? {
                        options.sharing = sharing;
                    }
                }
                // The server's own business.
                "noSSEHeader"
                | "scMaxBufferedPosts"
                | "scStreamUpServerSecs"
                | "scMaxConcurrentPosts"
                | "serverMaxHeaderBytes" => {}
                // Out of place, and it only tells how long our own connections are kept.
                "hKeepAlivePeriod" | "concurrency" => {}
                // The link says these outside `extra`, and only that counts.
                "host" | "path" | "mode" => {}
                _ if DISGUISE.contains(&&**name) || is_nothing(value) => {}
                _ => return Err(refuse()),
            }
        }
        if let Some(extra) = extra {
            options.disguise = disguise(extra)?;
        }
        Ok(options)
    }
}

/// What [`disguise`] reads.
const DISGUISE: [&str; 17] = [
    "xPaddingObfsMode",
    "xPaddingKey",
    "xPaddingHeader",
    "xPaddingPlacement",
    "xPaddingMethod",
    "uplinkHTTPMethod",
    "sessionIDPlacement",
    "sessionPlacement",
    "sessionIDKey",
    "sessionKey",
    "sessionIDTable",
    "sessionIDLength",
    "seqPlacement",
    "seqKey",
    "uplinkDataPlacement",
    "uplinkDataKey",
    "uplinkChunkSize",
];

fn disguise(extra: &Map<String, Value>) -> Result<Disguise, DialError> {
    let refuse = |name: &str| unsupported(&format!("xhttp extra {name}"));
    // The first of these names that says anything.
    let text = |names: &[&'static str]| -> Result<Option<(&'static str, &str)>, DialError> {
        for name in names {
            match extra.get(*name) {
                None => {}
                Some(Value::String(text)) if !text.is_empty() => return Ok(Some((name, text))),
                Some(value) if is_nothing(value) => {}
                Some(_) => return Err(refuse(name)),
            }
        }
        Ok(None)
    };
    let key = |names: &[&'static str], default: &str| -> Result<String, DialError> {
        match text(names)? {
            Some((name, key)) if !is_plain_name(key) => Err(refuse(name)),
            Some((_, key)) => Ok(key.to_owned()),
            None => Ok(default.to_owned()),
        }
    };
    let place = |names: &[&'static str],
                 keys: &[&'static str],
                 header: &str,
                 other: &str|
     -> Result<Place, DialError> {
        Ok(match text(names)? {
            None | Some((_, "path")) => Place::Path,
            Some((_, "query")) => Place::Query(key(keys, other)?),
            Some((_, "header")) => Place::Header(key(keys, header)?.to_ascii_lowercase()),
            Some((_, "cookie")) => Place::Cookie(key(keys, other)?),
            Some((name, _)) => return Err(refuse(name)),
        })
    };
    // Older links leave the ID out of the names.
    let session = place(
        &["sessionIDPlacement", "sessionPlacement"],
        &["sessionIDKey", "sessionKey"],
        "x-session",
        "x_session",
    )?;
    let number = place(&["seqPlacement"], &["seqKey"], "x-seq", "x_seq")?;
    let mut disguise = Disguise {
        session,
        number,
        ..Disguise::default()
    };
    if let Some((name, method)) = text(&["uplinkHTTPMethod"])? {
        if !method.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(refuse(name));
        }
        disguise.upload_method = method.to_owned();
    }
    let is_on = match extra.get("xPaddingObfsMode") {
        Some(Value::Bool(is_on)) => *is_on,
        None | Some(Value::Null) => false,
        Some(_) => return Err(refuse("xPaddingObfsMode")),
    };
    // The other words about padding count only with this one.
    if is_on {
        let header = key(&["xPaddingHeader"], "x-padding")?.to_ascii_lowercase();
        let key = key(&["xPaddingKey"], "x_padding")?;
        disguise.padding = match text(&["xPaddingPlacement"])? {
            None | Some((_, "queryInHeader")) => PaddingPlace::HeaderUrl { header, key },
            Some((_, "header")) => PaddingPlace::At(Place::Header(header)),
            Some((_, "query")) => PaddingPlace::At(Place::Query(key)),
            Some((_, "cookie")) => PaddingPlace::At(Place::Cookie(key)),
            Some((name, _)) => return Err(refuse(name)),
        };
        disguise.random_padding = match text(&["xPaddingMethod"])? {
            None | Some((_, "repeat-x")) => false,
            Some((_, "tokenish")) => true,
            Some((name, _)) => return Err(refuse(name)),
        };
    }
    let in_cookies = match text(&["uplinkDataPlacement"])? {
        // Whichever suits the client: the body does.
        None | Some((_, "body" | "auto")) => None,
        Some((_, "header")) => Some(false),
        Some((_, "cookie")) => Some(true),
        Some((name, _)) => return Err(refuse(name)),
    };
    if let Some(in_cookies) = in_cookies {
        let (default, mut chunk) = if in_cookies {
            ("x_data", Span::new(2000, 3000))
        } else {
            ("x-data", Span::new(3000, 4000))
        };
        if let Some(value) = extra.get("uplinkChunkSize") {
            set(
                &mut chunk,
                span(value).ok_or_else(|| refuse("uplinkChunkSize"))?,
            );
        }
        let mut key = key(&["uplinkDataKey"], default)?;
        if !in_cookies {
            key.make_ascii_lowercase();
        }
        disguise.data = Some(DataPlace {
            in_cookies,
            key,
            chunk: Span::new(chunk.low.max(64), chunk.high.max(64)),
        });
    }
    if let Some((name, table)) = text(&["sessionIDTable"])? {
        let length = extra
            .get("sessionIDLength")
            .map_or(Some(Span::default()), span)
            .ok_or_else(|| refuse("sessionIDLength"))?;
        let table = table_of(table);
        // Anything shorter would meet another connection's ID.
        if !is_plain_name(table) || table.len() < 2 || length.low < 8 || length.high > 1024 {
            return Err(refuse(name));
        }
        disguise.session_id = Some((table.to_owned(), length));
    }
    Ok(disguise)
}

/// Characters that mean only themselves in a path, a query, a cookie and a header's name.
fn is_plain_name(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
}

/// Some tables have names; any other text is the table itself.
fn table_of(name: &str) -> &str {
    let (digits, letters) = BASE62.split_at(10);
    match name {
        "Base62" => BASE62,
        "number" => digits,
        "Alphabet" => letters,
        "ALPHABET" => &letters[..26],
        "alphabet" => &letters[26..],
        "BASE36" => &BASE62[..36],
        "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
        "HEX" => &BASE62[..16],
        "hex" => "0123456789abcdef",
        other => other,
    }
}

fn set(option: &mut Span, span: Span) {
    if span.high > 0 {
        *option = span;
    }
}

fn is_nothing(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => true,
        Value::Number(number) => number.as_f64() == Some(0.0),
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.values().all(is_nothing),
        Value::Bool(true) => false,
    }
}

/// `5`, `"5"` or `"5-10"`.
fn span(value: &Value) -> Option<Span> {
    let number = |text: &str| text.trim().parse::<u32>().ok();
    let span = match value {
        Value::Null => Span::default(),
        Value::Number(one) => {
            let one = u32::try_from(one.as_u64()?).ok()?;
            Span::new(one, one)
        }
        Value::String(text) if text.is_empty() => Span::default(),
        Value::String(text) => match text.split_once('-') {
            Some((low, high)) => Span::new(number(low)?, number(high)?),
            None => Span::new(number(text)?, number(text)?),
        },
        _ => return None,
    };
    // Written the other way round it still means the same range.
    Some(Span::new(span.low.min(span.high), span.low.max(span.high)))
}

fn headers(value: &Value) -> Option<Vec<Field>> {
    let mut fields = Vec::new();
    for (name, value) in value.as_object().into_iter().flatten() {
        let (name, value) = (name.to_ascii_lowercase(), value.as_str()?);
        let is_token = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
        let is_ours = matches!(
            name.as_str(),
            "host" | "connection" | "content-length" | "transfer-encoding" | "upgrade"
        );
        let is_plain = value.chars().all(|c| c == '\t' || !c.is_control());
        if name.is_empty() || !name.chars().all(is_token) || is_ours || !is_plain {
            return None;
        }
        fields.push((name, value.to_owned()));
    }
    Some(fields)
}

/// Limits in `xmux` that other clients have or had. Current Xray takes such a link and does nothing
/// about them; they concern the client's own connections, and the server never learns.
const UNUSED_LIMITS: [&str; 3] = ["cMaxLifetimeMs", "keepAlivePeriod", "xudpProxyUDP443"];

/// `xmux`. The defaults hold only while everything in it is zero: `None`.
fn sharing(xmux: &Map<String, Value>) -> Result<Option<Sharing>, DialError> {
    if xmux.iter().all(|(name, value)| {
        UNUSED_LIMITS.contains(&&**name) || span(value) == Some(Span::default())
    }) {
        return Ok(None);
    }
    let mut sharing = Sharing {
        concurrency: Span::default(),
        requests: Span::default(),
        seconds: Span::default(),
        ..Sharing::default()
    };
    for (name, value) in xmux {
        let refuse = || unsupported(&format!("xhttp extra xmux.{}", shown_name(name)));
        let field = match name.as_str() {
            "maxConcurrency" => &mut sharing.concurrency,
            "maxConnections" => &mut sharing.connections,
            "cMaxReuseTimes" => &mut sharing.reuses,
            "hMaxRequestTimes" => &mut sharing.requests,
            "hMaxReusableSecs" => &mut sharing.seconds,
            "hKeepAlivePeriod" => {
                let seconds = value.as_f64().ok_or_else(refuse)?;
                sharing.is_keep_alive_set = seconds < 0.0 || seconds >= 1.0;
                if seconds < 0.0 {
                    sharing.keep_alive = None;
                } else if seconds >= 1.0 {
                    sharing.keep_alive =
                        Some(Duration::from_secs(seconds.min(MAX_KEEP_ALIVE) as u64));
                }
                continue;
            }
            _ if UNUSED_LIMITS.contains(&&**name) || is_nothing(value) => continue,
            _ => return Err(refuse()),
        };
        *field = span(value).ok_or_else(refuse)?;
    }
    if sharing.concurrency.high > 0 && sharing.connections.high > 0 {
        return Err(unsupported(
            "xhttp extra xmux: maxConcurrency and maxConnections exclude each other",
        ));
    }
    Ok(Some(sharing))
}

struct StreamUp {
    upload: Vec<Field>,
    body: tunnels::Body,
    download: Vec<Field>,
    place: Option<LinkId>,
    /// The second goes out when the first is not on trial any more.
    requests: Option<(Request, Option<Request>)>,
    /// See [`Scene::begin_trial`].
    trial: Option<u64>,
    following: Following,
}

impl<C: Carrier> Tunnel<C> for StreamUp {
    fn advance(
        &mut self,
        scene: &mut Scene<'_, '_, C>,
        entry: &mut StreamEntry,
    ) -> Result<bool, DialError> {
        let (download, upload) = match self.requests {
            Some(requests) => requests,
            None => {
                let Some(link) = scene.ready(&mut self.place)? else {
                    return Ok(false);
                };
                entry.state = StreamState::Open;
                self.trial = scene.begin_trial(link);
                *self
                    .requests
                    .insert((scene.request(link, &self.download, true), None))
            }
        };
        if let Some(words) = self.trial {
            if scene.is_on_trial(download, words)? {
                return Ok(false);
            }
            self.trial = None;
        }
        let upload = match upload {
            Some(upload) => upload,
            None => {
                let upload = scene.request(download.link, &self.upload, false);
                self.requests = Some((download, Some(upload)));
                upload
            }
        };
        let (sent, is_lost) = self.body.send(scene, upload, &mut entry.pipes.up);
        let received = scene.receive_into(download, &mut entry.pipes.down)?;
        // After the connection's end only the rest of the download matters, and it tells the error.
        if !entry.pipes.down.is_ended() && scene.pool.failure(download.link).is_none() {
            // The answer to the upload is only something to keep the connection busy.
            while scene.receive(upload)?.is_some() {}
        }
        let has_left = entry.pipes.up.is_empty() && !scene.has_unsent(upload);
        let ended = self.body.end(scene, upload, &mut entry.pipes);
        let rest = scene.rest(upload, sent, has_left, entry);
        let now = scene.env.now;
        self.following.follow(now, entry, is_lost, has_left, rest);
        Ok(sent || received || ended)
    }

    fn wake_at(&self) -> Option<Instant> {
        let end = self.body.wake_at();
        end.into_iter().chain(self.following.wake_at()).min()
    }

    fn is_restless(&self) -> bool {
        self.following.is_waiting() || self.trial.is_some()
    }

    fn is_on_trial(&self) -> bool {
        self.trial.is_some()
    }

    fn close(&mut self, scene: &mut Scene<'_, '_, C>) {
        if let Some((download, upload)) = self.requests.take() {
            if let Some(upload) = upload {
                scene.forget(upload);
            }
            scene.forget(download);
        }
        scene.pool.leave(scene.env.now, &mut self.place);
    }

    fn request(&self) -> Option<Request> {
        self.requests.map(|(download, _)| download)
    }

    fn waits_for(&self, _now: Instant) -> Option<LinkId> {
        self.place.filter(|_| self.requests.is_none())
    }

    fn leave(&mut self) -> bool {
        self.body.leave();
        true
    }

    fn upload(&self) -> Option<Request> {
        self.requests.and_then(|(_, upload)| upload)
    }
}

/// The server may have answered all the same.
fn cut_short() -> DialError {
    DialError::new(
        Stage::Transport,
        Reason::Closed,
        "the server took only a part of a request",
    )
}

/// A `POST` without an answer.
struct Post {
    request: Request,
    /// What was in it, as long as it may be sent once more.
    kept: Option<Bytes>,
    /// Went out only to see if the server takes it, so its copy stays.
    is_probe: bool,
}

/// After a large `POST` one that could still grow goes no sooner than this: 15 s for the usual share of a
/// connection, which is 750 requests.
const PART: Duration = Duration::from_millis(20);

/// How much more may be kept.
fn room_to_keep(unanswered: &BTreeMap<u64, Post>) -> usize {
    let kept = unanswered.values().filter_map(|post| post.kept.as_ref());
    MAX_KEPT.saturating_sub(kept.map(Bytes::len).sum())
}

/// Whether a copy of so much fits. The oldest ones make room for it, if that is enough.
fn make_room(unanswered: &mut BTreeMap<u64, Post>, size: usize) -> bool {
    let probes = unanswered.values().filter(|post| post.is_probe);
    let probes = probes.filter_map(|post| post.kept.as_ref()).map(Bytes::len);
    if size + probes.sum::<usize>() > MAX_KEPT {
        return false;
    }
    let mut room = room_to_keep(unanswered);
    for post in unanswered.values_mut().filter(|post| !post.is_probe) {
        if size <= room {
            break;
        }
        room += post.kept.take().map_or(0, |kept| kept.len());
    }
    true
}

struct PacketUp {
    shape: Shape,
    session: String,
    size: Span,
    interval: Span,
    /// Of the `GET`.
    headers: Vec<Field>,
    place: Option<LinkId>,
    download: Option<Request>,
    /// See [`Scene::begin_trial`].
    trial: Option<u64>,
    /// Where the `POST`s go once the first connection has carried enough requests.
    upload_place: Option<LinkId>,
    /// Worn out ones that still owe answers to `POST`s, and the newest until there is another: given
    /// back, they would be closed.
    former_places: Vec<LinkId>,
    /// The newest of them is kept only until the next connection is open. That one has no request of
    /// this tunnel yet, so its opening gives the tunnel no turn.
    awaits_next: bool,
    /// Since when the upload has nothing to send and every answer.
    quiet_since: Option<Instant>,
    /// Since when no connection takes a `POST`.
    stuck_since: Option<Instant>,
    /// See [`Pool::rest`](super::h2::pool::Pool::rest).
    is_resting: bool,
    /// When the last data came.
    received_at: Option<Instant>,
    waiting: Pipe,
    /// A `POST` on its way out: the next one must not overtake it.
    sending: Option<(u64, Post, Pipe)>,
    /// By their numbers.
    unanswered: BTreeMap<u64, Post>,
    /// Those the server did nothing with, by their numbers. They go out before anything new.
    refused: BTreeMap<u64, Bytes>,
    /// Since when, and why, the server does not take the upload any more. Its answer may still be on the
    /// way over another connection.
    lost: Option<(Instant, DialError)>,
    /// Since when the download is over.
    over_since: Option<Instant>,
    /// Since when all of the application's data has left, its end included.
    left_at: Option<Instant>,
    /// See [`PacketUp::let_go`].
    has_made_room: bool,
    number: u64,
    next_at: Option<Instant>,
    /// One that could still grow waits until then, see [`PART`].
    part_at: Option<Instant>,
    wake_at: Option<Instant>,
}

impl<C: Carrier> Tunnel<C> for PacketUp {
    fn advance(
        &mut self,
        scene: &mut Scene<'_, '_, C>,
        entry: &mut StreamEntry,
    ) -> Result<bool, DialError> {
        let moved = self.exchange(scene, entry)?;
        // Whoever stands in line for that may have had its look in this round already.
        Ok(std::mem::take(&mut self.has_made_room) && scene.pool.has_line() || moved)
    }

    fn close(&mut self, scene: &mut Scene<'_, '_, C>) {
        self.forget_posts(scene);
        if let Some(download) = self.download.take() {
            scene.forget(download);
        }
        scene.pool.leave_line(scene.stream);
        for place in self.former_places.drain(..) {
            scene.pool.leave(scene.env.now, &mut Some(place));
        }
        scene.pool.leave(scene.env.now, &mut self.upload_place);
        if let Some(place) = self.place.filter(|_| self.is_resting) {
            scene.pool.rest(place, false);
        }
        scene.pool.leave(scene.env.now, &mut self.place);
    }

    fn wake_at(&self) -> Option<Instant> {
        self.wake_at
    }

    fn is_restless(&self) -> bool {
        self.has_unsent() || self.trial.is_some()
    }

    fn is_on_trial(&self) -> bool {
        self.trial.is_some()
    }

    fn awaits_connection(&self) -> bool {
        self.awaits_next
    }

    fn request(&self) -> Option<Request> {
        // With a part of the upload lost, headers alone do not make this the better of two tunnels.
        self.download.filter(|_| self.lost.is_none())
    }

    fn download(&self) -> Option<Request> {
        self.download
    }

    fn leave(&mut self) -> bool {
        true
    }

    fn upload(&self) -> Option<Request> {
        let is_over = !self.has_unsent() && self.unanswered.is_empty();
        self.download.filter(|_| is_over)
    }

    fn waits_for(&self, now: Instant) -> Option<LinkId> {
        if self.download.is_none() {
            return self.place;
        }
        let has_new = !self.waiting.is_empty() && self.ahead() < MAX_AHEAD;
        let has_next = !self.refused.is_empty() || has_new;
        let is_free = self.lost.is_none() && self.sending.is_none();
        let is_time = self.starts_at().is_none_or(|at| at <= now);
        self.upload_place.filter(|_| is_free && has_next && is_time)
    }

    fn any_upload(&self, is_so: &mut dyn FnMut(Request) -> bool) -> bool {
        let sending = self.sending.iter().map(|(_, post, _)| post);
        let mut posts = self.unanswered.values().chain(sending);
        posts.any(|post| is_so(post.request))
    }

    fn kept(&self) -> usize {
        let sending = self.sending.as_ref();
        let posts = self
            .unanswered
            .values()
            .chain(sending.map(|(_, post, _)| post));
        let copies = posts.filter_map(|post| post.kept.as_ref());
        self.waiting.len()
            + sending.map_or(0, |(_, _, body)| body.len())
            + copies
                .chain(self.refused.values())
                .map(Bytes::len)
                .sum::<usize>()
    }

    #[cfg(test)]
    fn copies(&self) -> usize {
        let sending = self.sending.as_ref().map(|(_, post, _)| post);
        let posts = self.unanswered.values().chain(sending);
        let kept = posts.filter_map(|post| post.kept.as_ref());
        kept.chain(self.refused.values()).map(Bytes::len).sum()
    }
}

impl PacketUp {
    /// Whether anything moved.
    fn exchange<C: Carrier>(
        &mut self,
        scene: &mut Scene<'_, '_, C>,
        entry: &mut StreamEntry,
    ) -> Result<bool, DialError> {
        let download = match self.download {
            Some(download) => download,
            None => {
                let Some(link) = scene.ready(&mut self.place)? else {
                    return Ok(false);
                };
                entry.state = StreamState::Open;
                self.trial = scene.begin_trial(link);
                *self
                    .download
                    .insert(scene.request(link, &self.headers, true))
            }
        };
        if let Some(words) = self.trial {
            if scene.is_on_trial(download, words)? {
                return Ok(false);
            }
            self.trial = None;
        }
        let received = scene.receive_into(download, &mut entry.pipes.down)?;
        self.wake_at = None;
        if received {
            self.received_at = Some(scene.env.now);
        }
        if entry.pipes.down.is_ended() {
            return Ok(self.end_upload(scene, entry) || received);
        }
        let owed = self.unanswered.len();
        // Without the download's connection nothing more goes out, and the application gets the error
        // once it has read the rest. If all had left and was answered before, nothing is lost.
        if self.lost.is_none()
            && let Err(error) = self.take_answers(scene).and_then(|()| {
                let broken = scene.pool.failure(download.link);
                let has_more = !entry.pipes.up.is_empty() || self.has_unsent();
                broken.filter(|_| has_more).map_or(Ok(()), Err)
            })
        {
            // Over several connections, and over HTTP/3 always, answers come in any order: even the
            // headers of the download may still be on their way.
            self.lost = Some((scene.env.now, error));
            self.awaits_next = false;
            self.forget_posts(scene);
            scene.pool.leave_line(scene.stream);
            entry.replay = None;
            entry.is_sending = false;
        }
        if self.lost.is_some() {
            if self.received_at.is_none() && scene.is_answered(download)? {
                self.received_at = Some(scene.env.now);
            }
            return Ok(self.await_answer(scene.env.now, entry)? || received);
        }
        // What waits and what leaves count together.
        let leaving = self.sending.as_ref().map_or(0, |(_, _, body)| body.len());
        self.waiting.limit(MAX_WAITING.saturating_sub(leaving));
        if leaving == 0 || self.waiting.is_empty() || self.waiting.room() >= STEP {
            entry.pipes.up.forward(&mut self.waiting);
        }
        let sent = self.upload(scene, download.link)?;
        entry.moves += u64::from(sent || self.unanswered.len() != owed);
        entry.is_sending = self.has_unsent() || !self.unanswered.is_empty();
        entry.upload = self.upload_so_far(scene.env.now, entry);
        // The server does not learn of the application's end, so this may last for seconds.
        if let Some(place) = self.place {
            let now = scene.env.now;
            let quiet_at = self.received_at.map_or(now, |at| at + QUIET_DOWNLOAD);
            // An application that reads slowly still downloads.
            let is_over =
                !entry.is_sending && entry.pipes.up.is_finished() && entry.pipes.down.is_empty();
            if is_over && now < quiet_at {
                self.wake_at = Some(self.wake_at.map_or(quiet_at, |at| at.min(quiet_at)));
            }
            let is_resting = is_over && now >= quiet_at;
            if is_resting != self.is_resting {
                scene.pool.rest(place, is_resting);
                self.is_resting = is_resting;
            }
        }
        Ok(sent || received)
    }

    /// Something that was taken from the application has yet to leave.
    fn has_unsent(&self) -> bool {
        !self.waiting.is_empty() || self.sending.is_some() || !self.refused.is_empty()
    }

    /// How many are out since the oldest one without an answer, with that one.
    fn ahead(&self) -> u64 {
        let oldest = self.unanswered.keys().chain(self.refused.keys()).min();
        oldest.map_or(0, |number| self.number - number)
    }

    fn forget_posts<C: Carrier>(&mut self, scene: &mut Scene<'_, '_, C>) {
        let sending = self.sending.take().map(|(_, post, _)| post);
        let unanswered = std::mem::take(&mut self.unanswered);
        for post in unanswered.into_values().chain(sending) {
            self.let_go(scene, post.request);
        }
        self.refused.clear();
    }

    /// Ends a `POST`. The next in line may have waited for that. Leaving the line is no such news: who
    /// stands in front of a free one has gone already.
    fn let_go<C: Carrier>(&mut self, scene: &mut Scene<'_, '_, C>, post: Request) {
        scene.forget(post);
        self.has_made_room = true;
    }

    /// While the server has not ended the download. The application's end waits until all has left,
    /// and then a while for the answers. Later the stream fails if the server refuses something.
    fn upload_so_far(&mut self, now: Instant, entry: &StreamEntry) -> Upload {
        if !entry.pipes.up.is_finished() {
            return Upload::Open;
        }
        if !entry.is_sending {
            return Upload::Taken;
        }
        if self.has_unsent() {
            self.left_at = None;
            return Upload::Asked;
        }
        let until = *self.left_at.get_or_insert(now) + LAST_ANSWERS;
        if now >= until {
            return Upload::Untold;
        }
        self.wake_at = Some(self.wake_at.map_or(until, |at| at.min(until)));
        Upload::Asked
    }

    /// The upload is lost. A server refuses the rest of it once the target has left, and what the
    /// target said before may come later than the refusal, so the stream fails only when the server
    /// falls silent. Whether anything moved.
    fn await_answer(&mut self, now: Instant, entry: &mut StreamEntry) -> Result<bool, DialError> {
        // Every time: beside a second tunnel for the same stream this one's word is put aside.
        entry.upload = Upload::Cut;
        let skipped = entry.pipes.up.skip(entry.pipes.up.len()) > 0;
        self.waiting.skip(self.waiting.len());
        if let Some((since, error)) = &self.lost {
            let until = self.received_at.map_or(*since, |at| at.max(*since)) + LAST_ANSWERS;
            // An application that reads slowly gets it all.
            if now >= until && entry.pipes.down.is_empty() {
                return Err(error.clone());
            }
            self.wake_at = Some(until).filter(|at| *at > now);
        }
        Ok(skipped)
    }

    /// The session is over: servers refuse further requests of it. What has not left is lost, and
    /// the `POST`s that have still get their answers. Whether anything moved.
    fn end_upload<C: Carrier>(
        &mut self,
        scene: &mut Scene<'_, '_, C>,
        entry: &mut StreamEntry,
    ) -> bool {
        let now = scene.env.now;
        let until = *self.over_since.get_or_insert(now) + LAST_ANSWERS;
        self.awaits_next = false;
        // Others may wait for its turn or for the answer to its last `POST`.
        scene.pool.leave_line(scene.stream);
        let skipped = entry.pipes.up.skip(entry.pipes.up.len()) > 0;
        let is_left = self.waiting.skip(self.waiting.len()) > 0;
        if entry.upload == Upload::Cut {
            return skipped;
        }
        let is_lost = self.lost.is_some()
            || skipped
            || is_left
            || self.take_answers(scene).is_err()
            || self.has_unsent()
            || !self.unanswered.is_empty() && now >= until;
        entry.upload = if is_lost {
            self.forget_posts(scene);
            Upload::Cut
        } else if self.unanswered.is_empty() {
            Upload::Taken
        } else {
            self.wake_at = Some(until);
            Upload::Asked
        };
        entry.is_sending = entry.upload == Upload::Asked;
        skipped
    }

    /// Takes the answers. What the server refused goes out once more, but not twice more, and only if
    /// it was kept; otherwise the upload ends with an error. So it does if a part of a `POST` will not
    /// go out any more, whatever the server says to the rest.
    fn take_answers<C: Carrier>(&mut self, scene: &mut Scene<'_, '_, C>) -> Result<(), DialError> {
        if let Some((number, post, _)) = &mut self.sending
            && scene.pool.is_refused(post.request.link, post.request.id)
            && let Some(kept) = post.kept.take()
        {
            let request = post.request;
            self.refused.insert(*number, kept);
            self.sending = None;
            self.let_go(scene, request);
        }
        // All of it is out, or nobody takes the rest.
        if let Some((number, post, rest)) = self
            .sending
            .take_if(|(_, post, _)| scene.is_sent(post.request))
        {
            let request = post.request;
            self.unanswered.insert(number, post);
            if !rest.is_empty() {
                while scene.receive(request)?.is_some() {}
                return Err(cut_short());
            }
        }
        let mut from = 0;
        while let Some((number, post)) = self.unanswered.range_mut(from..).next() {
            let (number, request) = (*number, post.request);
            from = number + 1;
            if scene.pool.is_refused(request.link, request.id)
                && let Some(kept) = post.kept.take()
            {
                self.refused.insert(number, kept);
            } else {
                while scene.receive(request)?.is_some() {}
                if scene.is_cut(request) {
                    return Err(cut_short());
                }
                if !scene.is_received(request) {
                    continue;
                }
            }
            self.unanswered.remove(&number);
            self.let_go(scene, request);
        }
        Ok(())
    }

    /// Leaves the worn-out connections, but not the only way on: where the first one takes no more, or the
    /// last replacement did not open, the newest that does stays.
    fn give_back<C: Carrier>(&mut self, pool: &mut Pool<C>, now: Instant, first: LinkId) {
        let carries = |pool: &Pool<C>, link| pool.has_spare(link) && !pool.is_doubtful(link);
        // One that failed stays, see `upload_link`.
        let is_failed = |link: &LinkId| pool.failure(*link).is_some();
        let has_failed = self.upload_place.as_ref().is_some_and(is_failed);
        let newest = self.upload_place.filter(|_| !has_failed);
        let kept = newest
            .into_iter()
            .chain(self.former_places.iter().rev().copied())
            .find(|link| carries(pool, *link))
            .filter(|_| has_failed || !carries(pool, first));
        if newest.is_some() && newest != kept {
            pool.leave(now, &mut self.upload_place);
        }
        self.former_places.retain(|place| {
            let is_kept = kept == Some(*place);
            if !is_kept {
                pool.leave(now, &mut Some(*place));
            }
            is_kept
        });
    }

    fn upload<C: Carrier>(
        &mut self,
        scene: &mut Scene<'_, '_, C>,
        first: LinkId,
    ) -> Result<bool, DialError> {
        let now = scene.env.now;
        if self.has_unsent() || !self.unanswered.is_empty() {
            self.quiet_since = None;
        } else {
            let until = *self.quiet_since.get_or_insert(now) + KEPT_WORN;
            let pool = &mut *scene.pool;
            let is_worn = self
                .upload_place
                .is_none_or(|link| pool.is_retired(now, link));
            if is_worn && now >= until {
                self.give_back(pool, now, first);
            } else if is_worn && (self.upload_place.is_some() || !self.former_places.is_empty()) {
                self.wake_at = Some(until);
            }
        }
        // One that has carried its share itself does as well as the one before it.
        let has_next = self.upload_place.is_some_and(|link| {
            let pool = &scene.pool;
            pool.takes(now, link) || pool.has_spare(link) && !pool.is_doubtful(link)
        });
        // The newest one carries on until there is another.
        let kept = self.former_places.last().copied().filter(|_| !has_next);
        self.awaits_next = kept.is_some()
            && self
                .upload_place
                .is_some_and(|link| scene.pool.failure(link).is_none());
        let sending = self.sending.as_ref().map(|(_, post, _)| post.request.link);
        let unanswered = &self.unanswered;
        self.former_places.retain(|place| {
            let is_needed = [kept, sending].contains(&Some(*place))
                || unanswered.values().any(|post| post.request.link == *place);
            if !is_needed {
                scene.pool.leave(now, &mut Some(*place));
            }
            is_needed
        });
        if let Some((number, post, mut body)) = self.sending.take() {
            let moved = scene.send_from(post.request, &mut body);
            let is_over = scene.is_sent(post.request);
            if is_over && body.is_empty() {
                self.unanswered.insert(number, post);
                return Ok(moved);
            }
            // Over with a rest: `take_answers` says what that means.
            self.sending = Some((number, post, body));
            return Ok(moved || is_over);
        }
        let has_new = !self.waiting.is_empty() && self.ahead() < MAX_AHEAD;
        if self.refused.is_empty() && !has_new {
            return Ok(false);
        }
        if let Some(next) = self.starts_at().filter(|next| *next > now) {
            self.wake_at = Some(next);
            return Ok(false);
        }
        // One that can go out again may find out if the server takes more over a worn-out connection.
        let most = self.waiting.len().min(self.size.high as usize);
        let is_kept = self.refused.is_empty() && most <= room_to_keep(&self.unanswered);
        let probed = self.former_places.iter().rev().copied().chain([first]);
        let probed = probed
            .filter(|_| is_kept)
            .find(|link| scene.pool.probes(now, *link));
        // The others still need the next connection.
        let usual = self.upload_link(scene, first)?;
        let Some(link) = probed.or(usual) else {
            return Ok(false);
        };
        let mut size = self.size.roll(scene.env).max(1) as usize;
        let is_in_headers = self.shape.disguise.data.is_some();
        if is_in_headers {
            size = size.min(MAX_IN_HEADERS);
        }
        let again = self.refused.pop_first();
        let is_new = again.is_none();
        let mut body = Pipe::new(MAX_WAITING);
        let (number, kept) = if let Some((number, data)) = again {
            body.push_slice(&data);
            (number, None)
        } else {
            let length = size.min(self.waiting.len());
            let mut kept =
                make_room(&mut self.unanswered, length).then(|| BytesMut::with_capacity(length));
            while let Some(part) = self.waiting.pop_up_to(size - body.len()) {
                if let Some(kept) = &mut kept {
                    kept.extend_from_slice(&part);
                }
                body.push(part);
            }
            self.number += 1;
            (self.number - 1, kept.map(BytesMut::freeze))
        };
        let length = body.len();
        let data = if is_in_headers {
            body.take(body.len()).unwrap_or_default()
        } else {
            BytesMut::new()
        };
        let kind = if is_in_headers {
            Body::InHeaders(&data)
        } else {
            Body::Whole(body.len())
        };
        let fields = self.shape.fields(
            scene.env,
            &self.shape.disguise.upload_method,
            Some(&self.session),
            Some(number),
            kind,
        );
        let request = scene.request(link, &fields, is_in_headers);
        scene.pool.note_post(link, request.id, scene.stream);
        let post = Post {
            request,
            kept,
            is_probe: probed.is_some(),
        };
        if is_in_headers {
            self.unanswered.insert(number, post);
        } else {
            body.finish();
            self.sending = Some((number, post, body));
        }
        let mut pause = u64::from(self.interval.roll(scene.env)) * 1_000;
        // It belongs to a `POST` of the size the link allows. After a large one that is still smaller it
        // is shorter by as much, or it would limit the speed: ours are smaller than most links allow,
        // and an application that shares the processor does not always fill them.
        // Links often spell out the defaults, so 30 ms in one mean the same as nothing.
        let is_usual = self.interval == Options::default().post_interval;
        let is_large = is_new && (LARGE..size).contains(&length);
        if is_large && is_usual && !scene.pool.is_short() {
            pause = pause * length as u64 / size as u64;
            self.part_at = Some(now + PART);
        }
        self.next_at = Some(now + Duration::from_micros(pause));
        Ok(true)
    }

    /// When the next `POST` may go. Each costs a part of its connection, however small it is, so one that could
    /// still grow waits a little longer. What was refused does not grow, nor does the end of the upload: there is no
    /// room behind it.
    fn starts_at(&self) -> Option<Instant> {
        let is_part = self.refused.is_empty() && self.waiting.room() >= STEP;
        self.next_at.max(self.part_at.filter(|_| is_part))
    }

    /// The download's connection while it takes requests, then others. How many requests a
    /// connection carries is only our wish: an upload does not wait for the next one as long as a
    /// usual server takes more over the old one, unless the first connection fell silent. Then it
    /// waits, but not for ever.
    fn upload_link<C: Carrier>(
        &mut self,
        scene: &mut Scene<'_, '_, C>,
        first: LinkId,
    ) -> Result<Option<LinkId>, DialError> {
        let now = scene.env.now;
        if scene.pool.takes(now, first) {
            return Ok(Some(first));
        }
        // One that failed stays until `ready` has said why: without the reason another would be
        // begun, and where that fails at once, another, without end.
        if self.upload_place.is_some_and(|link| {
            scene.pool.is_retired(now, link) && scene.pool.failure(link).is_none()
        }) {
            self.former_places.extend(self.upload_place.take());
        }
        // Until there is another one, worn-out connections carry on.
        let pool = &mut *scene.pool;
        let mut former = self.former_places.iter().rev().copied().chain([first]);
        let mut old = former
            .find(|link| pool.has_spare(*link) && !pool.is_doubtful(*link))
            .or_else(|| pool.has_spare(first).then_some(first));
        // Two worn-out ones at once: a third would add up. The newest carries a few requests more until
        // the oldest has its last answers.
        if self.upload_place.is_none()
            && self.former_places.len() > 1
            && old.is_some_and(|link| !pool.is_doubtful(link))
        {
            self.stuck_since = None;
            return Ok(old);
        }
        // Close to what servers usually take, one `POST` at a time.
        let mut is_open = old.is_some();
        for link in self.former_places.iter().rev().copied().chain([first]) {
            is_open |= pool.has_room(link);
            if old.is_none() && pool.may_follow(link, scene.stream) {
                old = Some(link);
            }
        }
        if is_open {
            self.stuck_since = None;
        }
        let stuck_until = self.stuck_since.unwrap_or(now) + MAX_STUCK;
        let failed = self
            .upload_place
            .filter(|link| pool.failure(*link).is_some());
        if self.upload_place == failed
            && let Some(at) = pool.renews_at(now)
            && (is_open || now < stuck_until)
        {
            pool.leave(now, &mut self.upload_place);
            if !is_open {
                self.stuck_since.get_or_insert(now);
                self.wake_at = Some(at.min(stuck_until));
            } else if old.is_none() {
                // Its turn may come much later than another connection.
                self.wake_at = Some(at);
            }
            return Ok(old);
        }
        let other = pool.renewed(scene.env, scene.links, first, &mut self.upload_place);
        match other {
            Ok(None) => Ok(old.filter(|link| !scene.pool.is_doubtful(*link))),
            Ok(found) => {
                self.stuck_since = None;
                Ok(old.filter(|link| scene.pool.has_rest(now, *link)).or(found))
            }
            Err(_) if is_open => {
                if old.is_none() {
                    self.wake_at = scene.pool.renews_at(now);
                }
                Ok(old)
            }
            Err(_) if now < stuck_until => {
                self.stuck_since.get_or_insert(now);
                let next = scene.pool.renews_at(now);
                self.wake_at = Some(next.map_or(stuck_until, |at| at.min(stuck_until)));
                Ok(None)
            }
            error => error,
        }
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::SeededRandom;

    use super::*;

    /// Copies by number: the size of each, and whether it is a probe.
    fn copies(sizes: &[(u64, usize, bool)]) -> BTreeMap<u64, Post> {
        let link = zray_machine::Links::default().open();
        let post = |size: usize, is_probe| Post {
            request: Request { link, id: 1 },
            kept: Some(Bytes::from(vec![0; size])),
            is_probe,
        };
        let posts = sizes.iter();
        posts
            .map(|(number, size, is_probe)| (*number, post(*size, *is_probe)))
            .collect()
    }

    #[test]
    fn the_oldest_copies_make_room() {
        const KB: usize = 1024;
        let left = |posts: &BTreeMap<u64, Post>| -> Vec<u64> {
            let kept = posts.iter().filter(|(_, post)| post.kept.is_some());
            kept.map(|(number, _)| *number).collect()
        };
        // Whatever the order they went out in.
        let full = [
            (9, 50 * KB, false),
            (7, 50 * KB, false),
            (8, 100 * KB, false),
        ];
        for (size, is_kept, wanted) in [
            (0, true, vec![7, 8, 9]),
            (1, true, vec![8, 9]),
            (51 * KB, true, vec![9]),
            (200 * KB, true, vec![]),
            // It is not protected in any case, so the others keep theirs.
            (201 * KB, false, vec![7, 8, 9]),
        ] {
            let mut posts = copies(&full);
            assert_eq!(make_room(&mut posts, size), is_kept, "{size}");
            assert_eq!(left(&posts), wanted, "{size}");
        }
        // Those that find something out keep theirs.
        let mut posts = copies(&[(1, 150 * KB, true), (2, 50 * KB, false)]);
        assert!(!make_room(&mut posts, 51 * KB));
        assert_eq!(left(&posts), [1, 2]);
        assert!(make_room(&mut posts, 50 * KB));
        assert_eq!(left(&posts), [1]);
    }

    fn parse(extra: &str) -> Result<Options, DialError> {
        Options::parse(Some(&serde_json::from_str(extra).unwrap()))
    }

    #[test]
    fn auto_is_what_servers_are_set_up_for() {
        let security = |parameters: &str| {
            let link = format!("vless://hello@192.0.2.1:443?sni=site.example&{parameters}");
            match crate::link::Link::parse(&link).unwrap().settings {
                crate::client::ServerSettings::Stream(server) => server.security,
                other => panic!("{other:?}"),
            }
        };
        let key = "A".repeat(43);
        for (parameters, expected) in [
            ("security=tls".to_owned(), XhttpMode::PacketUp),
            ("security=tls&alpn=h2".to_owned(), XhttpMode::PacketUp),
            (format!("security=reality&pbk={key}"), XhttpMode::StreamOne),
        ] {
            let security = security(&parameters);
            assert_eq!(mode(XhttpMode::Auto, &security).unwrap(), expected);
            assert_eq!(
                mode(XhttpMode::StreamUp, &security).unwrap(),
                XhttpMode::StreamUp
            );
        }
    }

    #[test]
    fn extra_says_what_it_means_or_is_refused() {
        let options = parse(
            r#"{"xPaddingBytes":"200-1000","scMaxEachPostBytes":500000,"noSSEHeader":true,
            "scMinPostsIntervalMs":"40-20","noGRPCHeader":true,"mode":"auto","xPaddingKey":"",
            "headers":{"X-One":"1"},"xmux":{"maxConcurrency":0,"maxConnections":"0"}}"#,
        )
        .unwrap();
        let expected = Options {
            padding: Span::new(200, 1000),
            headers: vec![("x-one".to_owned(), "1".to_owned())],
            grpc_header: false,
            post_size: Span::new(500_000, 500_000),
            post_interval: Span::new(20, 40),
            ..Options::default()
        };
        assert_eq!(options, expected);
        // One limit set: the others are none, not the defaults.
        let sharing = parse(r#"{"xmux":{"maxConnections":3,"hKeepAlivePeriod":-1}}"#)
            .unwrap()
            .sharing;
        assert_eq!(sharing.connections, Span::new(3, 3));
        assert_eq!(sharing.concurrency, Span::default());
        assert_eq!(sharing.requests, Span::default());
        assert_eq!(sharing.keep_alive, None);
        let sharing = parse(r#"{"xmux":{"hKeepAlivePeriod":1e300}}"#)
            .unwrap()
            .sharing;
        let period = sharing.keep_alive.unwrap();
        assert!(Instant::now().checked_add(period).is_some(), "{period:?}");
        // Limits nobody uses change nothing, not even whether the defaults hold.
        let unused = r#"{"hKeepAlivePeriod":30,"xmux":{"cMaxLifetimeMs":"180000-300000"}}"#;
        assert_eq!(parse(unused).unwrap(), Options::default());
        for (extra, name) in [
            (r#"{"xPaddingObfsMode":"maybe"}"#, "xPaddingObfsMode"),
            (
                r#"{"xPaddingObfsMode":true,"xPaddingMethod":"new"}"#,
                "xPaddingMethod",
            ),
            (r#"{"seqKey":"a=b","seqPlacement":"query"}"#, "seqKey"),
            (r#"{"sessionIDTable":"hex"}"#, "sessionIDTable"),
            (
                r#"{"downloadSettings":{"address":"a"}}"#,
                "downloadSettings",
            ),
            (r#"{"seqPlacement":"footer"}"#, "seqPlacement"),
            (r#"{"xPaddingBytes":"many"}"#, "xPaddingBytes"),
            (r#"{"xPaddingBytes":"100-4000000000"}"#, "xPaddingBytes"),
            (r#"{"headers":{"Host":"x"}}"#, "headers"),
            (r#"{"headers":{"a":"b\r\nc: d"}}"#, "headers"),
            (r#"{"xmux":{"somethingNew":1}}"#, "somethingNew"),
            (
                r#"{"xmux":{"maxConnections":1,"maxConcurrency":1}}"#,
                "exclude",
            ),
        ] {
            let error = parse(extra).unwrap_err();
            assert_eq!(error.reason, Reason::Unsupported);
            assert_eq!(error.stage, Stage::Proxy);
            assert!(error.detail.contains(name), "{extra}: {error}");
        }
        for extra in [
            r#"{"headers":{"X-Key":"SECRET","Host":"x"}}"#,
            r#"{"seqKey":"SECRET=","seqPlacement":"query"}"#,
            r#"{"xmux":{"somethingNew":"SECRET"}}"#,
            // No name is so long, or has such letters.
            r#"{"SECRETSECRETSECRETSECRETSECRETSECRET":1}"#,
            r#"{"SECRET!":1}"#,
            r#"{"xmux":{"SECRET!":1}}"#,
        ] {
            let error = parse(extra).unwrap_err();
            assert!(!format!("{error} {error:?}").contains("SECRET"), "{error}");
        }
    }

    fn shape(extra: &str) -> Shape {
        let options = parse(extra).unwrap();
        Shape {
            scheme: "https",
            host: "h.test".to_owned(),
            base: "/p".to_owned(),
            query: "a=1".to_owned(),
            padding: Span::new(20, 20),
            headers: vec![("referer".to_owned(), "x".to_owned())],
            upload_type: Some("application/grpc"),
            disguise: options.disguise,
        }
    }

    /// The names and values of a request with number 7 that carries `data`.
    fn request(shape: &Shape, body: Body<'_>) -> Vec<Field> {
        let env = &mut Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        let method = &shape.disguise.upload_method;
        shape.fields(env, method, Some("id"), Some(7), body)
    }

    fn value<'a>(fields: &'a [Field], name: &str) -> &'a str {
        let found = fields.iter().find(|(known, _)| known == name);
        found.map_or("", |(_, value)| value)
    }

    /// The expected values are what the reference client sent for the same `extra`.
    #[test]
    fn requests_look_as_the_reference_clients_do() {
        let padding = "X".repeat(20);
        let plain = request(&shape("{}"), Body::Whole(38));
        assert_eq!(value(&plain, ":path"), "/p/id/7?a=1");
        assert_eq!(value(&plain, "content-length"), "38");
        assert_eq!(value(&plain, "content-type"), "");
        let referer = format!("https://h.test/p/?x_padding={padding}");
        assert_eq!(value(&plain, "referer"), referer);
        let stream = request(&shape("{}"), Body::Stream);
        assert_eq!(value(&stream, "content-type"), "application/grpc");

        let hidden = request(
            &shape(
                r#"{"xPaddingObfsMode":true,"sessionIDPlacement":"cookie","sessionIDKey":"auth",
                "seqPlacement":"query","seqKey":"id"}"#,
            ),
            Body::Whole(38),
        );
        assert_eq!(value(&hidden, ":path"), "/p?a=1&id=7");
        assert_eq!(value(&hidden, "cookie"), "auth=id");
        let url = format!("https://h.test/p?x_padding={padding}");
        assert_eq!(value(&hidden, "x-padding"), url);
        // The padding is elsewhere: the link's own header is free.
        assert_eq!(value(&hidden, "referer"), "x");

        let moved = request(
            &shape(
                r#"{"xPaddingObfsMode":true,"xPaddingPlacement":"query","xPaddingKey":"_t",
                "uplinkHTTPMethod":"GET","uplinkDataPlacement":"header","uplinkDataKey":"X-D",
                "sessionPlacement":"header","seqPlacement":"cookie","uplinkChunkSize":64}"#,
            ),
            Body::InHeaders(&[0xff; 60]),
        );
        assert_eq!(value(&moved, ":method"), "GET");
        assert_eq!(value(&moved, ":path"), format!("/p?a=1&_t={padding}"));
        assert_eq!(value(&moved, "x-session"), "id");
        assert_eq!(value(&moved, "cookie"), "x_seq=7");
        assert_eq!(value(&moved, "content-length"), "");
        assert_eq!(value(&moved, "x-d-0"), "_".repeat(64));
        assert_eq!(value(&moved, "x-d-1"), "_".repeat(16));

        let cookies = request(
            &shape(r#"{"uplinkDataPlacement":"cookie"}"#),
            Body::InHeaders(b"SECOND"),
        );
        assert_eq!(value(&cookies, "content-length"), "0");
        assert_eq!(value(&cookies, "cookie"), "x_data_0=U0VDT05E");
    }

    /// Some CDNs refuse long paths and a Referer with a query: everything can go to headers.
    #[test]
    fn nothing_but_the_path_is_left_for_strict_servers() {
        let mut shape = shape(
            r#"{"xPaddingObfsMode":true,"xPaddingPlacement":"header","xPaddingMethod":"tokenish",
            "sessionIDPlacement":"header","seqPlacement":"header"}"#,
        );
        shape.query.clear();
        shape.headers.clear();
        let piece = request(&shape, Body::Whole(38));
        assert_eq!(value(&piece, ":path"), "/p");
        assert_eq!(value(&piece, "x-session"), "id");
        assert_eq!(value(&piece, "x-seq"), "7");
        assert!(!value(&piece, "x-padding").is_empty());
        for name in ["referer", "cookie", "upgrade"] {
            assert_eq!(value(&piece, name), "");
        }
    }

    #[test]
    fn random_padding_is_as_long_as_it_says() {
        let mut shape = shape(
            r#"{"xPaddingObfsMode":true,"xPaddingPlacement":"header","xPaddingHeader":"X-T",
            "xPaddingMethod":"tokenish"}"#,
        );
        for size in [1, 20, 300, 1000] {
            shape.padding = Span::new(size, size);
            let fields = request(&shape, Body::None);
            let size = size as usize;
            assert_eq!(
                super::super::h2::hpack::packed_size(value(&fields, "x-t")),
                size
            );
        }
    }

    #[test]
    fn session_ids_follow_their_table() {
        let env = &mut Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        for (table, characters) in [("hex", "0123456789abcdef"), ("xyz", "xyz")] {
            let extra = format!(r#"{{"sessionIDTable":"{table}","sessionIDLength":"16-32"}}"#);
            let id = parse(&extra).unwrap().disguise.new_session(env);
            assert!((16..=32).contains(&id.len()), "{id}");
            assert!(id.chars().all(|c| characters.contains(c)), "{id}");
        }
        assert_eq!(Disguise::default().new_session(env).len(), 36);
    }
}
