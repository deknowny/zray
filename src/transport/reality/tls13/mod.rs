//! TLS 1.3 server side of REALITY (the client is the shared browser TLS,
//! `zray-browser-tls`, through `reality::client_tls`).

mod asn1;
mod crypto;
mod record;
mod server;
mod stream;

pub(crate) use asn1::parse_reality_certificate;
pub(crate) use stream::{RealityTlsStream, accept};
