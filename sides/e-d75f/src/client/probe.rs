//! Checks a server the way it will be used: a real request through the whole path.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zray_browser_tls::verify::WebPkiVerifier;
use zray_browser_tls::{ClientConfig, Profile};
use zray_outbound::{DialError, Host, Opening, Outbound, Reason, Stage, Target};

use super::HANDSHAKES;
use super::driver::within;

/// The proxied connection, or TLS on it.
trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

/// An HTTP(S) address to ask for.
#[derive(Clone, Debug)]
pub struct Probe {
    target: Target,
    path: String,
    tls: Option<ClientConfig>,
    limit: Duration,
}

/// What came back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeAnswer {
    /// From the start to the answer's first byte, connecting included.
    pub first_byte: Duration,
    pub total: Duration,
    pub status: u16,
    /// Bytes received, headers included.
    pub bytes: usize,
}

/// Answers longer than this are cut off.
const MAX_ANSWER: usize = 64 * 1024 * 1024;

impl Probe {
    /// `http://name[:port]/path` or `https://...`; `limit` bounds the whole request.
    #[must_use]
    pub fn new(url: &str, limit: Duration) -> Option<Self> {
        let (scheme, rest) = url.split_once("://")?;
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port.parse().ok()?)),
            None => (authority, None),
        };
        let tls = match scheme {
            "http" => None,
            "https" => {
                let mut config =
                    ClientConfig::new(Profile::Chrome, Arc::new(WebPkiVerifier::mozilla()));
                config.alpn = Some(vec!["http/1.1".to_owned()]);
                Some(config)
            }
            _ => return None,
        };
        let port = port.unwrap_or(if tls.is_some() { 443 } else { 80 });
        Some(Self {
            target: Target::new(Host::parse(host), port),
            path: format!("/{path}"),
            tls,
            limit,
        })
    }

    /// One request on a fresh proxied connection.
    pub async fn run(&self, outbound: &dyn Outbound) -> Result<ProbeAnswer, DialError> {
        within(self.limit, Stage::Proxy, "request", self.request(outbound)).await
    }

    async fn request(&self, outbound: &dyn Outbound) -> Result<ProbeAnswer, DialError> {
        let start = Instant::now();
        let opening = Opening::silent(start + self.limit, HANDSHAKES);
        let connected = outbound.connect_tcp(&self.target, &opening).await?;
        let host = self.target.host.to_string();
        let mut stream: Box<dyn Duplex> = if let Some(config) = &self.tls {
            // An error of the proxy itself comes up here, wrapped as IO.
            let secured = zray_browser_tls::connect(connected, &host, config)
                .await
                .map_err(|error| match &error {
                    zray_browser_tls::Error::Io(io) => DialError::from_io(Stage::Proxy, io),
                    other => {
                        DialError::new(Stage::Proxy, Reason::Protocol, format!("inner {other}"))
                    }
                })?;
            Box::new(secured)
        } else {
            Box::new(connected)
        };
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            self.path
        );
        let io = |error: std::io::Error| DialError::from_io(Stage::Proxy, &error);
        stream.write_all(request.as_bytes()).await.map_err(io)?;
        stream.flush().await.map_err(io)?;

        let mut buffer = vec![0; 32 * 1024];
        let mut head = Vec::new();
        let mut bytes = 0;
        let mut first_byte = None;
        let mut expected = None;
        while expected.is_none_or(|expected| bytes < expected) && bytes < MAX_ANSWER {
            let count = stream.read(&mut buffer).await.map_err(io)?;
            if count == 0 {
                break;
            }
            first_byte.get_or_insert_with(|| start.elapsed());
            bytes += count;
            if expected.is_none() && head.len() < 64 * 1024 {
                head.extend_from_slice(&buffer[..count]);
                expected = answer_length(&head);
            }
        }
        let status = head
            .strip_prefix(b"HTTP/1.")
            .and_then(|rest| rest.get(2..5))
            .and_then(|digits| std::str::from_utf8(digits).ok()?.parse().ok());
        match (status, first_byte) {
            (Some(_), _) if expected.is_some_and(|expected| bytes < expected) => {
                Err(DialError::new(
                    Stage::Proxy,
                    Reason::Closed,
                    format!("cut off after {bytes} bytes"),
                ))
            }
            (Some(status), Some(first_byte)) => Ok(ProbeAnswer {
                first_byte,
                total: start.elapsed(),
                status,
                bytes,
            }),
            (_, None) => Err(DialError::new(
                Stage::Proxy,
                Reason::Closed,
                "closed without an answer",
            )),
            _ => Err(DialError::new(
                Stage::Proxy,
                Reason::Protocol,
                "the answer is not HTTP",
            )),
        }
    }
}

/// The whole answer's length, once its headers are here and say so.
fn answer_length(head: &[u8]) -> Option<usize> {
    let end = head.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
    let text = String::from_utf8_lossy(&head[..end]);
    if text.get(9..12) == Some("204") {
        return Some(end);
    }
    text.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok()?.checked_add(end))
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_ends_where_its_headers_say() {
        let answer = b"HTTP/1.1 200 OK\r\ncontent-Length: 5\r\n\r\nhe";
        assert_eq!(answer_length(answer), Some(answer.len() + 3));
        assert_eq!(answer_length(&answer[..20]), None);
        let empty = b"HTTP/1.1 204 No Content\r\n\r\n";
        assert_eq!(answer_length(empty), Some(empty.len()));
        assert_eq!(answer_length(b"HTTP/1.1 200 OK\r\n\r\nx"), None);
    }
}
