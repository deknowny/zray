//! What one XHTTP request looks like: where the session, the number of a piece, the padding and
//! the data of the upload are. The link's `extra` may move each of them, so that a server's
//! traffic has nothing in common with another's.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zray_machine::Env;

use super::super::browser;
use super::super::h2::Field;
use super::super::h2::hpack::packed_size;
use super::super::h2::pool::Span;

/// Digits, then letters of both cases.
pub(super) const BASE62: &str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Where a value travels, and under what name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Place {
    Path,
    Query(String),
    /// The name is in lower case.
    Header(String),
    Cookie(String),
}

/// Where the padding is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PaddingPlace {
    At(Place),
    /// In the query of a URL that is the value of this header.
    HeaderUrl {
        header: String,
        key: String,
    },
}

/// Upload data outside the body, in base64url, cut into numbered values of `chunk` characters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DataPlace {
    pub in_cookies: bool,
    pub key: String,
    pub chunk: Span,
}

/// The parts of a request that `extra` decides about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Disguise {
    pub padding: PaddingPlace,
    /// The padding is random letters and digits instead of `XXX`.
    pub random_padding: bool,
    pub session: Place,
    pub number: Place,
    /// `None`: the body.
    pub data: Option<DataPlace>,
    pub upload_method: String,
    /// Characters and length of a session ID; `None`: a UUID.
    pub session_id: Option<(String, Span)>,
}

impl Default for Disguise {
    fn default() -> Self {
        Self {
            padding: PaddingPlace::HeaderUrl {
                header: "referer".to_owned(),
                key: "x_padding".to_owned(),
            },
            random_padding: false,
            session: Place::Path,
            number: Place::Path,
            data: None,
            upload_method: "POST".to_owned(),
            session_id: None,
        }
    }
}

impl Disguise {
    pub(super) fn new_session(&self, env: &mut Env<'_>) -> String {
        match &self.session_id {
            None => uuid::Builder::from_random_bytes(env.bytes())
                .into_uuid()
                .to_string(),
            Some((table, length)) => {
                let length = length.roll(env);
                (0..length).map(|_| pick(table, env)).collect()
            }
        }
    }
}

/// One of the characters of an ASCII `table`.
fn pick(table: &str, env: &mut Env<'_>) -> char {
    char::from(table.as_bytes()[env.range(0, table.len() as u32 - 1) as usize])
}

/// Padding that takes `size` bytes in an HPACK block: servers measure it so.
fn padding(size: usize, is_random: bool, env: &mut Env<'_>) -> String {
    // An X takes a whole byte.
    if !is_random {
        return "X".repeat(size);
    }
    let mut text = String::with_capacity(size * 4 / 3);
    while packed_size(&text) < size {
        // At most 8 bits each: this many cannot be too many.
        for _ in 0..size - packed_size(&text) {
            text.push(pick(BASE62, env));
        }
    }
    text
}

/// What a request carries.
#[derive(Clone, Copy, Debug)]
pub(super) enum Body<'a> {
    None,
    Whole(usize),
    /// No body: the data is in the headers.
    InHeaders(&'a [u8]),
    Stream,
}

/// What all requests of a server have in common.
#[derive(Clone, Debug)]
pub(super) struct Shape {
    pub scheme: &'static str,
    pub host: String,
    /// Without a slash at the end.
    pub base: String,
    pub query: String,
    pub padding: Span,
    pub headers: Vec<Field>,
    /// `content-type` of an endless upload.
    pub upload_type: Option<&'static str>,
    pub disguise: Disguise,
}

/// The pieces of a request while it is put together.
#[derive(Default)]
struct Parts {
    path: String,
    query: Vec<String>,
    cookies: Vec<String>,
    headers: Vec<Field>,
}

impl Parts {
    fn put(&mut self, place: &Place, value: &str) {
        match place {
            Place::Path => {
                if !self.path.ends_with('/') {
                    self.path.push('/');
                }
                self.path.push_str(value);
            }
            Place::Query(key) => self.query.push(format!("{key}={value}")),
            Place::Header(name) => self.headers.push((name.clone(), value.to_owned())),
            Place::Cookie(key) => self.cookies.push(format!("{key}={value}")),
        }
    }
}

impl Shape {
    /// A request of `session`; `number` is that of a piece of the upload.
    pub(super) fn fields(
        &self,
        env: &mut Env<'_>,
        method: &str,
        session: Option<&str>,
        number: Option<u64>,
        body: Body<'_>,
    ) -> Vec<Field> {
        let Self {
            scheme,
            host,
            disguise,
            ..
        } = self;
        // The slash is there for what may follow it, whether this request has it or not.
        let has_slash = disguise.session == Place::Path || disguise.number == Place::Path;
        let base = format!("{}{}", self.base, if has_slash { "/" } else { "" });
        let mut parts = Parts {
            path: base.clone(),
            ..Parts::default()
        };
        if !self.query.is_empty() {
            parts.query.push(self.query.clone());
        }
        if let Some(session) = session {
            parts.put(&disguise.session, session);
        }
        if let Some(number) = number {
            parts.put(&disguise.number, &number.to_string());
        }
        if let (Body::InHeaders(data), Some(place)) = (body, &disguise.data) {
            put_data(&mut parts, place, data, env);
        }
        let size = self.padding.roll(env) as usize;
        let padding = padding(size, disguise.random_padding, env);
        match &disguise.padding {
            PaddingPlace::At(place) => parts.put(place, &padding),
            PaddingPlace::HeaderUrl { header, key } => {
                let url = format!("{scheme}://{host}{base}?{key}={padding}");
                parts.put(&Place::Header(header.clone()), &url);
            }
        }
        let path = if parts.query.is_empty() {
            parts.path
        } else {
            format!("{}?{}", parts.path, parts.query.join("&"))
        };
        let mut fields: Vec<Field> = [
            (":method", method),
            (":authority", host),
            (":scheme", scheme),
            (":path", &path),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .into();
        match body {
            Body::Whole(size) => fields.push(("content-length".to_owned(), size.to_string())),
            Body::InHeaders(_) if method != "GET" => {
                fields.push(("content-length".to_owned(), "0".to_owned()));
            }
            _ => {}
        }
        let kind = self.upload_type.filter(|_| matches!(body, Body::Stream));
        let is_referer = |(name, _): &Field| name == "referer";
        let referer = parts.headers.iter().position(is_referer);
        let referer = referer.map(|place| parts.headers.remove(place).1);
        fields.extend(browser::fetch(kind, referer.as_deref()));
        if !parts.cookies.is_empty() {
            fields.push(("cookie".to_owned(), parts.cookies.join("; ")));
        }
        fields.append(&mut parts.headers);
        self.add_custom(&mut fields, referer.is_some());
        fields
    }

    /// The link's own headers. What the server checks stays as it is.
    fn add_custom(&self, fields: &mut Vec<Field>, has_padding_referer: bool) {
        let is_checked = |name: &str| {
            let places = [&self.disguise.session, &self.disguise.number];
            let is_place = |place: &Place| matches!(place, Place::Header(ours) if ours == name);
            (name == "referer" && has_padding_referer)
                || places.into_iter().any(is_place)
                || match &self.disguise.padding {
                    PaddingPlace::At(place) => is_place(place),
                    PaddingPlace::HeaderUrl { header, .. } => header == name,
                }
        };
        for (name, value) in &self.headers {
            match fields.iter_mut().find(|(known, _)| known == name) {
                Some(_) if is_checked(name) => {}
                Some(field) if name == "cookie" => {
                    field.1.push_str("; ");
                    field.1.push_str(value);
                }
                Some(field) => field.1.clone_from(value),
                None => fields.push((name.clone(), value.clone())),
            }
        }
    }
}

fn put_data(parts: &mut Parts, place: &DataPlace, data: &[u8], env: &mut Env<'_>) {
    let text = URL_SAFE_NO_PAD.encode(data);
    let (mut rest, mut number) = (&*text, 0);
    while !rest.is_empty() {
        let size = (place.chunk.roll(env).max(1) as usize).min(rest.len());
        let (chunk, after) = rest.split_at(size);
        let key = &place.key;
        let to = if place.in_cookies {
            Place::Cookie(format!("{key}_{number}"))
        } else {
            Place::Header(format!("{key}-{number}"))
        };
        parts.put(&to, chunk);
        rest = after;
        number += 1;
    }
}
