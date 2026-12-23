//! Links of the stream protocols: VLESS, Trojan, VMess, Shadowsocks and AnyTLS. They share the
//! transport and security parameters.

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde_json::Value;
use uuid::Uuid;
use zray_outbound::{Host, Target};

use super::fragments::fragments;
use super::parameters::Parameters;
use super::uri::{Uri, parse_host, parse_port, split_name};
use super::{Link, LinkError};
use crate::client::settings::{
    AnyTlsSettings, GrpcSettings, Protocol, RealitySettings, Security, ServerSettings,
    ShadowsocksMethod, ShadowsocksSettings, StreamServer, TlsSettings, Transport, TrojanSettings,
    Vision, VlessSettings, VmessCipher, VmessSettings, WebSocketSettings, XhttpMode, XhttpSettings,
};
use crate::named_id::id_from_text;
use crate::reality::{BrowserChoice, PublicKeyBytes, ShortId};

/// Base64 as found in links: either alphabet, padding or not, stray whitespace.
pub(super) fn decode_base64(text: &str) -> Option<Vec<u8>> {
    const LENIENT: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let text: String = text
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    LENIENT.decode(text.trim_end_matches('=')).ok()
}

const USER_ID: &str = "user: neither a uuid nor a name of 1 to 30 bytes";

/// Servers let people write a short name for the user instead of a UUID; both sides derive the
/// same UUID from it.
fn user_id(text: &str) -> Option<Uuid> {
    Uuid::parse_str(text.trim()).ok().or_else(|| {
        let name = Some(text).filter(|text| !text.is_empty())?;
        id_from_text(name).ok()
    })
}

pub(super) fn vless(uri: &Uri) -> Result<Link, LinkError> {
    let mut parameters = Parameters::from_query(&uri.query)?;
    let user = user_id(&uri.user).ok_or(LinkError::Malformed(USER_ID))?;
    let vision = match parameters.take("flow").as_deref() {
        None | Some("none") => None,
        Some("xtls-rprx-vision") => Some(Vision {
            allow_udp443: false,
        }),
        Some("xtls-rprx-vision-udp443") => Some(Vision { allow_udp443: true }),
        Some(other) => return Err(LinkError::bad("flow", other)),
    };
    // Absent means `none`: clients that write links without it mean that.
    let encryption = parameters
        .take("encryption")
        .filter(|value| value != "none");
    if let Some(encoding) = parameters.take("packetEncoding")
        && !matches!(encoding.as_str(), "xudp" | "none")
    {
        return Err(LinkError::unsupported("packetEncoding", &encoding));
    }
    let protocol = Protocol::Vless(VlessSettings {
        user,
        vision,
        encryption,
    });
    stream_link(uri, protocol, "none", parameters)
}

pub(super) fn trojan(uri: &Uri) -> Result<Link, LinkError> {
    let mut parameters = Parameters::from_query(&uri.query)?;
    if uri.user.is_empty() {
        return Err(LinkError::Malformed("user: no password"));
    }
    if let Some(flow) = parameters.take("flow")
        && flow != "none"
    {
        return Err(LinkError::unsupported("flow", &flow));
    }
    if let Some(encryption) = parameters.take("encryption")
        && encryption != "none"
    {
        return Err(LinkError::unsupported("encryption", &encryption));
    }
    let protocol = Protocol::Trojan(TrojanSettings {
        password: uri.user.clone(),
    });
    stream_link(uri, protocol, "tls", parameters)
}

/// `anytls://password@server:443/?sni=...&insecure=0`; the port may be missing.
pub(super) fn anytls(uri: &Uri) -> Result<Link, LinkError> {
    let mut parameters = Parameters::from_query(&uri.query)?;
    if uri.user.is_empty() {
        return Err(LinkError::Malformed("user: no password"));
    }
    // UDP always goes through the server.
    parameters.ignore("udp");
    let port = uri.port.as_deref().map_or(Ok(443), parse_port)?;
    let protocol = Protocol::AnyTls(AnyTlsSettings {
        password: uri.user.clone(),
    });
    let server = Target::new(uri.host.clone(), port);
    let link = finish(uri.name.clone(), server, protocol, "tls", parameters)?;
    if let ServerSettings::Stream(server) = &link.settings {
        // The password's hash would be there for all to read.
        if server.security == Security::None {
            return Err(LinkError::unsupported("security", "none"));
        }
        if server.transport != Transport::Raw {
            return Err(LinkError::unsupported("type", "not tcp"));
        }
    }
    Ok(link)
}

/// Two forms: base64 of a JSON object, and a URI like VLESS's.
pub(super) fn vmess(rest: &str) -> Result<Link, LinkError> {
    let (body, name) = split_name(rest);
    if body.contains('@') {
        let uri = Uri::parse(rest)?;
        let mut parameters = Parameters::from_query(&uri.query)?;
        let user = user_id(&uri.user).ok_or(LinkError::Malformed(USER_ID))?;
        let cipher = vmess_cipher("encryption", parameters.take("encryption"))?;
        let protocol = Protocol::Vmess(VmessSettings { user, cipher });
        return stream_link(&uri, protocol, "none", parameters);
    }
    let json = decode_base64(body).ok_or(LinkError::Malformed("vmess base64"))?;
    let object: serde_json::Map<String, Value> =
        serde_json::from_slice(&json).map_err(|_| LinkError::Malformed("vmess json"))?;
    let mut parameters = Parameters::default();
    for (name, value) in &object {
        // The JSON's own names for what the URI form calls otherwise.
        let name = match name.as_str() {
            "net" => "type",
            "type" => "headerType",
            "tls" => "security",
            "scy" | "security" => "encryption",
            other => other,
        };
        let value = match value {
            Value::String(text) => text.clone(),
            Value::Null => String::new(),
            Value::Bool(false) if name == "security" => String::new(),
            Value::Array(items) => items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(","),
            other => other.to_string(),
        };
        parameters.insert(name, &value)?;
    }
    let mut required = |name: &'static str| parameters.take(name).ok_or(LinkError::Missing(name));
    let server = Target::new(
        parse_host(&required("add")?)?,
        parse_port(&required("port")?)?,
    );
    let user = user_id(&required("id")?).ok_or(LinkError::Malformed(USER_ID))?;
    let name = parameters.take("ps").unwrap_or(name);
    let cipher = vmess_cipher("scy", parameters.take("encryption"))?;
    // Servers that still list alterId accept AEAD headers for the same id.
    parameters.ignore("aid");
    parameters.ignore("v");
    if parameters.take("skip-cert-verify").as_deref() == Some("true") {
        parameters.insert("insecure", "1")?;
    }
    finish(
        name,
        server,
        Protocol::Vmess(VmessSettings { user, cipher }),
        "none",
        parameters,
    )
}

fn vmess_cipher(name: &str, value: Option<String>) -> Result<VmessCipher, LinkError> {
    match value.as_deref() {
        None | Some("auto") => Ok(VmessCipher::Auto),
        Some("aes-128-gcm") => Ok(VmessCipher::Aes128Gcm),
        Some("chacha20-poly1305" | "chacha20-ietf-poly1305") => Ok(VmessCipher::Chacha20Poly1305),
        Some("none") => Ok(VmessCipher::None),
        Some("zero") => Ok(VmessCipher::Zero),
        Some(other) => Err(LinkError::bad(name, other)),
    }
}

/// `method:password@server` with the user part in base64 or percent-encoded, or everything
/// before `#` in base64.
pub(super) fn shadowsocks(rest: &str) -> Result<Link, LinkError> {
    let (body, name) = split_name(rest);
    let (authority, query) = body.split_once('?').unwrap_or((body, ""));
    let decoded;
    let authority = if authority.contains('@') {
        authority
    } else {
        decoded = decode_base64(authority.trim_end_matches('/'))
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or(LinkError::Malformed("ss base64"))?;
        &decoded
    };
    let (user, address) = authority
        .rsplit_once('@')
        .ok_or(LinkError::Malformed("ss address"))?;
    let mut uri = Uri::parse(address)?;
    uri.name = name;
    let mut user = super::uri::percent_decode(user)?;
    if !user.contains(':') {
        user = decode_base64(&user)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or(LinkError::Malformed("ss user base64"))?;
    }
    let (method, password) = user
        .split_once(':')
        .ok_or(LinkError::Malformed("ss user: expected method:password"))?;
    let method = match method.to_ascii_lowercase().as_str() {
        "none" | "plain" => ShadowsocksMethod::None,
        "aes-128-gcm" => ShadowsocksMethod::Aes128Gcm,
        "aes-256-gcm" => ShadowsocksMethod::Aes256Gcm,
        "chacha20-poly1305" | "chacha20-ietf-poly1305" => ShadowsocksMethod::Chacha20IetfPoly1305,
        "xchacha20-poly1305" | "xchacha20-ietf-poly1305" => {
            ShadowsocksMethod::Xchacha20IetfPoly1305
        }
        "2022-blake3-aes-128-gcm" => ShadowsocksMethod::Blake3Aes128Gcm2022,
        "2022-blake3-aes-256-gcm" => ShadowsocksMethod::Blake3Aes256Gcm2022,
        "2022-blake3-chacha20-poly1305" => ShadowsocksMethod::Blake3Chacha20Poly1305_2022,
        other => return Err(LinkError::unsupported("method", other)),
    };
    let mut parameters = Parameters::from_query(query)?;
    if let Some(plugin) = parameters.take("plugin") {
        return Err(LinkError::unsupported("plugin", &plugin));
    }
    // UDP always goes natively.
    parameters.ignore("udp");
    let protocol = Protocol::Shadowsocks(ShadowsocksSettings {
        method,
        password: password.to_owned(),
    });
    stream_link(&uri, protocol, "none", parameters)
}

fn stream_link(
    uri: &Uri,
    protocol: Protocol,
    default_security: &str,
    parameters: Parameters,
) -> Result<Link, LinkError> {
    let server = Target::new(uri.host.clone(), uri.required_port()?);
    finish(
        uri.name.clone(),
        server,
        protocol,
        default_security,
        parameters,
    )
}

/// Transport and security, common to every stream protocol.
fn finish(
    name: String,
    server: Target,
    protocol: Protocol,
    default_security: &str,
    mut parameters: Parameters,
) -> Result<Link, LinkError> {
    let fragments = fragments(&mut parameters)?;
    // Wishes to the client's own multiplexer; one connection per stream needs none.
    for name in ["mux", "concurrency", "muxConcurrency"] {
        parameters.ignore(name);
    }
    let hosts = parameters.list("host");
    let security = security(&mut parameters, default_security, &server, &hosts)?;
    let transport = transport(&mut parameters, &server, &security, hosts)?;
    let settings = ServerSettings::Stream(Box::new(StreamServer {
        server,
        protocol,
        transport,
        security,
        fragments,
    }));
    Ok(Link::new(name, settings, parameters.finish()?))
}

/// `fm` and `fragment` disguise the outer packets, which nothing does here for UDP. Empty ones
/// ask for nothing.
pub(super) fn no_masks(parameters: &mut Parameters) -> Result<(), LinkError> {
    if let Some(masks) = parameters.take("fm") {
        let empty = match serde_json::from_str::<Value>(&masks) {
            Ok(Value::Null) => true,
            Ok(Value::Object(object)) => object.values().all(is_empty),
            _ => return Err(LinkError::bad("fm", &masks)),
        };
        if !empty {
            return Err(LinkError::unsupported("fm", &masks));
        }
    }
    no_old_fragment(parameters)
}

/// The older parameter for the same as `fm`, in a form of its own.
pub(super) fn no_old_fragment(parameters: &mut Parameters) -> Result<(), LinkError> {
    match parameters.take("fragment") {
        Some(fragment) => Err(LinkError::unsupported("fragment", &fragment)),
        None => Ok(()),
    }
}

pub(super) fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(flag) => !flag,
        Value::Number(number) => number.as_f64() == Some(0.0),
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.iter().all(is_empty),
        Value::Object(object) => object.values().all(is_empty),
    }
}

/// One value under several names, some of which may repeat it: in other case, and hashes with colons.
fn same(parameters: &mut Parameters, names: &[&str]) -> Result<Option<String>, LinkError> {
    let plain = |value: &str| value.replace(':', "").to_ascii_lowercase();
    let mut value: Option<String> = None;
    for name in names {
        let other = parameters.take(name);
        if let (Some(value), Some(other)) = (&value, &other)
            && plain(value) != plain(other)
        {
            return Err(LinkError::bad(name, other));
        }
        value = value.or(other);
    }
    Ok(value)
}

fn security(
    parameters: &mut Parameters,
    default: &str,
    server: &Target,
    hosts: &[String],
) -> Result<Security, LinkError> {
    let kind = parameters
        .take("security")
        .unwrap_or_else(|| default.to_owned());
    let server_name = same(parameters, &["sni", "peer", "servername"])?
        .or_else(|| hosts.first().cloned())
        .unwrap_or_else(|| match &server.host {
            Host::Ip(ip) => ip.to_string(),
            Host::Domain(name) => name.clone(),
        });
    let fingerprint = parameters
        .take("fp")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if fingerprint != "unsafe" && BrowserChoice::from_setting("fp", Some(&fingerprint)).is_err() {
        return Err(LinkError::bad("fp", &fingerprint));
    }
    let insecure = ["allowInsecure", "insecure", "verify_cert_off"]
        .into_iter()
        .try_fold(false, |any, name| Ok(any | parameters.flag(name)?))?;
    let alpn = parameters.list("alpn");
    // Go's cipher list and curve switches: the browser's hello has its own.
    for name in ["cs", "support-x25519mlkem768"] {
        parameters.ignore(name);
    }
    match kind.as_str() {
        "none" => {
            // Links keep TLS leftovers after security=none; there is no TLS to apply them to.
            for name in [
                "pbk",
                "sid",
                "spx",
                "pqv",
                "pcs",
                "pinSHA256",
                "vcn",
                "ech",
                "echfq",
            ] {
                parameters.ignore(name);
            }
            Ok(Security::None)
        }
        "tls" => {
            if let Some(ech) = parameters.take("ech") {
                return Err(LinkError::unsupported("ech", &ech));
            }
            if let Some(other) = alpn
                .iter()
                .find(|name| !matches!(name.as_str(), "h2" | "http/1.1" | "h3"))
            {
                return Err(LinkError::bad("alpn", other));
            }
            for name in ["pbk", "sid", "spx", "pqv", "echfq"] {
                parameters.ignore(name);
            }
            // Hysteria's name for the same hash.
            let pins = same(parameters, &["pcs", "pinSHA256"])?.unwrap_or_default();
            Ok(Security::Tls(TlsSettings {
                server_name,
                alpn,
                fingerprint,
                post_quantum: true,
                insecure,
                pinned_sha256: pins
                    .split(',')
                    .map(str::trim)
                    .filter(|pin| !pin.is_empty())
                    .map(|pin| sha256_pin("pcs", pin))
                    .collect::<Result<_, _>>()?,
                verify_names: parameters.list("vcn"),
            }))
        }
        "reality" => {
            // REALITY has its own proof of the server and its own ALPN.
            for name in ["pcs", "pinSHA256", "vcn", "ech", "echfq"] {
                parameters.ignore(name);
            }
            if fingerprint == "unsafe" {
                return Err(LinkError::bad("fp", &fingerprint));
            }
            // Where Xray's client goes browsing when it meets the website instead of the server.
            // zray hangs up, but refuses what Xray refuses.
            let path = parameters.take("spx").unwrap_or_default();
            if !path.is_empty() && !path.starts_with('/') {
                return Err(LinkError::bad("spx", &path));
            }
            let key = parameters.take("pbk").ok_or(LinkError::Missing("pbk"))?;
            let public_key = decode_base64(&key)
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .map(PublicKeyBytes::from_bytes)
                .ok_or_else(|| LinkError::bad("pbk", &key))?;
            let short_id = parameters.take("sid").unwrap_or_default();
            let mldsa65_verify = parameters
                .take("pqv")
                .map(|key| decode_base64(&key).ok_or_else(|| LinkError::bad("pqv", &key)))
                .transpose()?;
            Ok(Security::Reality(RealitySettings {
                server_name,
                public_key,
                short_id: ShortId::from_hex(&short_id)
                    .map_err(|_| LinkError::bad("sid", &short_id))?,
                fingerprint,
                post_quantum: true,
                mldsa65_verify,
            }))
        }
        other => Err(LinkError::bad("security", other)),
    }
}

/// A SHA-256 in hex, with or without colons.
pub(super) fn sha256_pin(name: &str, text: &str) -> Result<[u8; 32], LinkError> {
    hex::decode(text.replace(':', ""))
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| LinkError::bad(name, text))
}

fn transport(
    parameters: &mut Parameters,
    server: &Target,
    security: &Security,
    hosts: Vec<String>,
) -> Result<Transport, LinkError> {
    let kind = parameters
        .take("type")
        .unwrap_or_else(|| "tcp".to_owned())
        .to_ascii_lowercase();
    let header = parameters.take("headerType");
    let path = parameters.take("path");
    let mode = parameters.take("mode");
    let authority = parameters.take("authority");
    let service_name = parameters.take("serviceName");
    let extra = parameters.take("extra");
    let padding = parameters.take("x_padding_bytes");
    if let Some(quic) = parameters.take("quicSecurity")
        && quic != "none"
    {
        return Err(LinkError::unsupported("quicSecurity", &quic));
    }
    // The name HTTP asks for: the link's, else TLS's, else the server's.
    let host = || {
        hosts.first().cloned().unwrap_or_else(|| {
            security
                .server_name()
                .map_or_else(|| server.host.to_string(), str::to_owned)
        })
    };
    // The same in a browser's request for a WebSocket: with the port, unless it is the scheme's own.
    // What the link says stays as it is.
    let web_host = || {
        let usual = match security {
            Security::None => 80,
            Security::Tls(_) | Security::Reality(_) => 443,
        };
        let mut name = host();
        if hosts.is_empty() {
            if name.parse::<std::net::Ipv6Addr>().is_ok() {
                name = format!("[{name}]");
            }
            if server.port != usual {
                name = format!("{name}:{}", server.port);
            }
        }
        name
    };
    let slash_path = || match &path {
        Some(path) if path.starts_with('/') => path.clone(),
        Some(path) => format!("/{path}"),
        None => "/".to_owned(),
    };
    if !matches!(kind.as_str(), "ws")
        && let Some(headers) = parameters.take("headers")
    {
        check_headers(&headers)?;
    }
    Ok(match kind.as_str() {
        "tcp" | "raw" => match header.as_deref() {
            None | Some("none" | "auto" | "---" | "vmess") => Transport::Raw,
            Some("http") => Transport::RawHttp {
                hosts: if hosts.is_empty() {
                    vec![host()]
                } else {
                    hosts
                },
                paths: vec![slash_path()],
            },
            Some(other) => return Err(LinkError::bad("headerType", other)),
        },
        "ws" => {
            let (path, early_data) = early_data(&slash_path());
            let early_data = parameters.number("ed")?.unwrap_or(early_data);
            if let Some(name) = parameters.take("eh")
                && !name.eq_ignore_ascii_case("Sec-WebSocket-Protocol")
            {
                return Err(LinkError::unsupported("eh", &name));
            }
            let mut host = web_host();
            if let Some(headers) = parameters.take("headers")
                && let Some(name) = check_headers(&headers)?
            {
                host = name;
            }
            Transport::WebSocket(WebSocketSettings {
                host,
                path,
                early_data,
            })
        }
        // Without the port: sing-box compares the name letter by letter and answers 400.
        "httpupgrade" => Transport::HttpUpgrade {
            host: host(),
            path: early_data(&slash_path()).0,
        },
        "grpc" | "gun" => Transport::Grpc(GrpcSettings {
            // VMess links put the name into `path`.
            service_name: service_name.or(path).unwrap_or_default(),
            authority: authority.unwrap_or_default(),
            multi: match mode.as_deref().or(header.as_deref()) {
                None | Some("gun" | "none" | "auto") => false,
                Some("multi") => true,
                Some(other) => return Err(LinkError::bad("mode", other)),
            },
        }),
        "xhttp" | "splithttp" => Transport::Xhttp(XhttpSettings {
            host: host(),
            path: slash_path(),
            mode: match mode.as_deref() {
                None | Some("auto") => XhttpMode::Auto,
                Some("packet-up") => XhttpMode::PacketUp,
                Some("stream-up") => XhttpMode::StreamUp,
                Some("stream-one") => XhttpMode::StreamOne,
                Some(other) => return Err(LinkError::bad("mode", other)),
            },
            extra: xhttp_extra(extra, padding)?,
        }),
        "http" | "h2" => Transport::Http2 {
            hosts: if hosts.is_empty() {
                vec![host()]
            } else {
                hosts
            },
            path: slash_path(),
        },
        other => return Err(LinkError::unsupported("type", other)),
    })
}

/// `headers` as a JSON object: only `Host` can be there. Returns it when it says something.
fn check_headers(text: &str) -> Result<Option<String>, LinkError> {
    let object: serde_json::Map<String, Value> =
        serde_json::from_str(text).map_err(|_| LinkError::bad("headers", text))?;
    let mut host = None;
    for (name, value) in &object {
        match value.as_str() {
            Some(value) if name.eq_ignore_ascii_case("host") => {
                host = Some(value.to_owned()).filter(|value| !value.is_empty());
            }
            _ => return Err(LinkError::unsupported("headers", name)),
        }
    }
    Ok(host)
}

/// Splits `ed=<bytes>` out of a WebSocket path's query. A value that is not a number goes too, as
/// with Xray, and there is no early data: links glue the next parameter to it (`ed=2560fp=chrome`),
/// and all it costs is a round trip.
fn early_data(path: &str) -> (String, usize) {
    let Some((base, query)) = path.split_once('?') else {
        return (path.to_owned(), 0);
    };
    let mut early = 0;
    let mut rest = Vec::new();
    for pair in query.split('&') {
        if let Some(value) = pair.strip_prefix("ed=") {
            early = value.parse().unwrap_or(0);
        } else if !pair.is_empty() {
            rest.push(pair);
        }
    }
    let path = if rest.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", rest.join("&"))
    };
    (path, early)
}

fn xhttp_extra(
    extra: Option<String>,
    padding: Option<String>,
) -> Result<Option<serde_json::Map<String, Value>>, LinkError> {
    let mut object = match extra.as_deref().map(str::trim) {
        None | Some("null") => serde_json::Map::new(),
        Some(text) => match serde_json::from_str(text) {
            Ok(Value::Object(object)) => object,
            _ => return Err(LinkError::bad("extra", text)),
        },
    };
    if let Some(padding) = padding {
        object
            .entry("xPaddingBytes")
            .or_insert(Value::String(padding));
    }
    object.retain(|_, value| !is_empty(value));
    Ok(Some(object).filter(|object| !object.is_empty()))
}
