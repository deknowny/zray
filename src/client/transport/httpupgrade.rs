//! HTTPUpgrade: a WebSocket-like upgrade without WebSocket frames.

use zray_machine::DialError;

use super::h1::{self, Preamble};
use super::{Plan, browser};
use crate::client::security::Alpn;
use crate::client::settings::StreamServer;

pub(super) fn plan(host: &str, path: &str, server: &StreamServer) -> Result<Plan, DialError> {
    h1::check("host", host)?;
    h1::check("path", path)?;
    let request = h1::upgrade(browser::scheme(server), host, path, "", "");
    Ok(Plan::Layer {
        alpn: Alpn::Only(&["http/1.1"]),
        new: Box::new(move || Box::new(Preamble::new(request.clone(), 101, true))),
    })
}
