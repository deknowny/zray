//! The simplest hello, for the unit tests and for `tests/reference.rs`.

use zray_browser_tls::codec::{handshake_message, push_block8, push_block16, push_u16};
use zray_browser_tls::keyshare::Share;
use zray_browser_tls::profile::ext;

use super::Hello;

const TRANSPORT_PARAMETERS: u16 = 0x39;

/// A bare hello that offers just enough.
pub struct PlainHello {
    pub alpn: Vec<String>,
    pub suites: Vec<u16>,
    pub groups: Vec<u16>,
    pub share: Vec<u16>,
    pub schemes: Vec<u16>,
}

impl Hello for PlainHello {
    fn suites(&self) -> &[u16] {
        &self.suites
    }
    fn groups(&self) -> &[u16] {
        &self.groups
    }
    fn share_groups(&self) -> &[u16] {
        &self.share
    }
    fn schemes(&self) -> &[u16] {
        &self.schemes
    }
    fn certificate_compression(&self) -> &[u16] {
        &[]
    }
    fn alpn(&self) -> &[String] {
        &self.alpn
    }
    fn encode(&self, shares: &[Share], cookie: Option<&[u8]>, parameters: &[u8]) -> Vec<u8> {
        let mut list = Vec::new();
        for share in shares {
            push_u16(&mut list, share.group);
            push_block16(&mut list, &share.public);
        }
        let mut key_share = Vec::new();
        push_block16(&mut key_share, &list);
        let mut alpn = Vec::new();
        for name in &self.alpn {
            push_block8(&mut alpn, name.as_bytes());
        }
        let mut names = Vec::new();
        push_block16(&mut names, &alpn);
        let mut all = vec![
            (ext::SUPPORTED_VERSIONS, vec![2, 3, 4]),
            (ext::KEY_SHARE, key_share),
            (ext::SUPPORTED_GROUPS, block(&self.groups)),
            (ext::SIGNATURE_ALGORITHMS, block(&self.schemes)),
            (ext::ALPN, names),
            (TRANSPORT_PARAMETERS, parameters.to_vec()),
        ];
        if let Some(cookie) = cookie {
            let mut data = Vec::new();
            push_block16(&mut data, cookie);
            all.push((ext::COOKIE, data));
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&[9; 32]);
        push_block8(&mut body, &[]);
        body.extend(block(&self.suites));
        body.extend_from_slice(&[1, 0]);
        push_block16(&mut body, &encode_extensions(&all));
        handshake_message(1, &body)
    }
}

/// Numbers behind the length of the list.
fn block(values: &[u16]) -> Vec<u8> {
    let list: Vec<u8> = values
        .iter()
        .flat_map(|value| value.to_be_bytes())
        .collect();
    let mut out = Vec::new();
    push_block16(&mut out, &list);
    out
}

pub fn encode_extensions(all: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, data) in all {
        push_u16(&mut out, *kind);
        push_block16(&mut out, data);
    }
    out
}
