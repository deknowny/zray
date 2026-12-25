//! The headers a browser's own script would send: the TLS below introduces itself as Chrome,
//! so do the requests inside.

use zray_browser_tls::profile::CHROME_VERSION as VERSION;
use zray_machine::{Host, Target};

use super::super::settings::{Security, StreamServer};

// The brands below cannot be computed: look at what the new Chrome sends, then change this too.
const _: () = assert!(VERSION == 159, "sec-ch-ua is that of another Chrome");

pub(super) fn user_agent() -> String {
    format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
         Chrome/{VERSION}.0.0.0 Safari/537.36"
    )
}

/// `sec-ch-ua`. Chromium shuffles the list and invents a brand by its version number; this is
/// what 159 sends, seen on macOS with a local listener.
fn brands() -> String {
    format!(
        "\"Google Chrome\";v=\"{VERSION}\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"{VERSION}\""
    )
}

/// What `fetch()` adds to a request, in Chrome's order. Names are in lower case, as HTTP/2
/// wants them. `accept-encoding` is missing on purpose: a compressed stream is useless here.
pub(super) fn fetch(content_type: Option<&str>, referer: Option<&str>) -> Vec<(String, String)> {
    let mut fields = vec![
        ("pragma", "no-cache".to_owned()),
        ("cache-control", "no-cache".to_owned()),
        ("sec-ch-ua-platform", "\"Windows\"".to_owned()),
        ("user-agent", user_agent()),
        ("sec-ch-ua", brands()),
    ];
    if let Some(kind) = content_type {
        fields.push(("content-type", kind.to_owned()));
    }
    fields.extend([
        ("sec-ch-ua-mobile", "?0".to_owned()),
        ("accept", "*/*".to_owned()),
        ("sec-fetch-site", "same-origin".to_owned()),
        ("sec-fetch-mode", "cors".to_owned()),
        ("sec-fetch-dest", "empty".to_owned()),
    ]);
    if let Some(referer) = referer {
        fields.push(("referer", referer.to_owned()));
    }
    fields.extend([
        ("accept-language", "en-US,en;q=0.9".to_owned()),
        ("priority", "u=1, i".to_owned()),
    ]);
    fields
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
}

/// `https`, or `http` without TLS.
pub(super) const fn scheme(server: &StreamServer) -> &'static str {
    match server.security {
        Security::None => "http",
        Security::Tls(_) | Security::Reality(_) => "https",
    }
}

/// The name to ask for when the link has none: TLS's, else the server's address.
pub(super) fn authority(server: &StreamServer) -> String {
    match server.security.server_name() {
        Some(name) if !name.is_empty() => name.to_owned(),
        _ => address(&server.server),
    }
}

fn address(server: &Target) -> String {
    let host = match &server.host {
        Host::Ip(std::net::IpAddr::V6(ip)) => format!("[{ip}]"),
        other => other.to_string(),
    };
    match server.port {
        80 | 443 => host,
        port => format!("{host}:{port}"),
    }
}
