//! `headerType=http`: one HTTP/1.1 request and response in front of the raw bytes.

use std::sync::atomic::{AtomicUsize, Ordering};

use zray_machine::DialError;

use super::h1::{self, Preamble};
use super::{Plan, browser};
use crate::client::security::Alpn;

pub(super) fn plan(hosts: &[String], paths: &[String]) -> Result<Plan, DialError> {
    for host in hosts {
        h1::check("host", host)?;
    }
    for path in paths {
        h1::check("path", path)?;
    }
    let agent = browser::user_agent();
    let requests: Vec<String> = paths
        .iter()
        .flat_map(|path| hosts.iter().map(move |host| (path, host)))
        .map(|(path, host)| {
            format!(
                "GET {path} HTTP/1.1\r\n\
                 Host: {host}\r\n\
                 User-Agent: {agent}\r\n\
                 Accept-Encoding: gzip, deflate\r\n\
                 Connection: keep-alive\r\n\
                 Pragma: no-cache\r\n\r\n"
            )
        })
        .collect();
    if requests.is_empty() {
        return Err(crate::client::unsupported("raw http header without a host"));
    }
    let turn = AtomicUsize::new(0);
    Ok(Plan::Layer {
        alpn: Alpn::Default,
        repeat_on: &[],
        new: Box::new(move || {
            let turn = turn.fetch_add(1, Ordering::Relaxed);
            let request = requests[turn % requests.len()].clone();
            Box::new(Preamble::new(request, 200, false))
        }),
    })
}
