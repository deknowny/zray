//! The ClientHello Chrome sends over QUIC, from our own capture of Chrome 159
//! (`tools/chrome_initial.py`, `tests/fixtures/chrome-159-quic-hello.hex`).
//!
//! Unlike over TCP there is no GREASE among suites, groups and extensions; it hides in the
//! transport parameters. Extensions and transport parameters come in a random order.

use std::net::IpAddr;

use quinn_proto::{MtuDiscoveryConfig, TransportConfig, VarInt};
use zray_browser_tls::keyshare::Share;
use zray_machine::{Env, varint};
use zray_quic::{Hello, Quic};

pub const SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];
/// X25519MLKEM768, X25519, P-256, P-384.
pub const GROUPS: [u16; 4] = [0x11ec, 0x001d, 0x0017, 0x0018];
/// Groups with a key share in the first hello.
pub const SHARE_GROUPS: [u16; 2] = [0x11ec, 0x001d];
pub const SCHEMES: [u16; 9] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
];
/// Brotli.
pub const CERTIFICATE_COMPRESSION: [u16; 1] = [2];

const ALPN: &[u8] = b"\x02h3";

/// Trust anchor IDs, the same in every run: they come with Chrome's root store.
const TRUST_ANCHORS: &[u8] = b"\x00\xb8\
    \x05\x82\xdf\x13\x02\x01\x05\x82\xdf\x13\x02\x06\x05\x82\xdf\x13\x02\x0d\
    \x05\x82\xdf\x13\x02\x0e\x05\x82\xdf\x13\x02\x0f\x05\x82\xdf\x13\x02\x12\
    \x05\x82\xdf\x13\x02\x13\x05\x82\xdf\x13\x02\x14\
    \x08\x83\x9a\x64\x8c\x9b\x2d\x01\x07\x08\x83\x9a\x64\x8c\x9b\x2d\x01\x08\
    \x08\x83\x9a\x64\x8c\x9b\x2d\x01\x09\x08\x83\x9a\x64\x8c\x9b\x2d\x01\x0a\
    \x08\x83\x9a\x64\x8c\x9b\x2d\x01\x0b\x08\x83\x9a\x64\x8c\x9b\x2d\x01\x0c\
    \x08\x83\x9a\x64\x8c\x9b\x2d\x01\x0d\x08\x83\x9a\x64\x8c\x9b\x2d\x01\x12\
    \x08\x83\x9a\x64\x8c\x9b\x2d\x01\x13\
    \x04\xd6\x79\x09\x01\x04\xd6\x79\x09\x04\x04\xd6\x79\x09\x05\x04\xd6\x79\x09\x06\
    \x04\xd6\x79\x09\x07\x04\xd6\x79\x09\x08\x04\xd6\x79\x09\x0a\x04\xd6\x79\x09\x0b\
    \x04\xd6\x79\x09\x0c\x04\xd6\x79\x09\x0d\x04\xd6\x79\x09\x0f";

/// Limits Chrome announces. The QUIC machine must really grant them: its transport
/// configuration takes them from here.
pub mod limits {
    pub const IDLE_MS: u32 = 30_000;
    pub const UDP_PAYLOAD: u32 = 1472;
    pub const CONNECTION_WINDOW: u32 = 15 * 1024 * 1024;
    pub const STREAM_WINDOW: u32 = 6 * 1024 * 1024;
    pub const BIDI_STREAMS: u32 = 100;
    pub const UNI_STREAMS: u32 = 103;
    pub const DATAGRAM: u32 = 65_536;
}

/// The server is never allowed more bytes than this that nobody has read: the window above, and
/// room beside it for two and a half unread answers.
pub const MOST_UNREAD: u32 = 30 * 1024 * 1024;

/// Answers that lie unread leave the others their room, see [`Quic::lend_room`].
pub const fn lend_room(quic: &mut Quic) {
    quic.lend_room(
        limits::CONNECTION_WINDOW,
        limits::STREAM_WINDOW,
        MOST_UNREAD,
    );
}

/// quinn's settings that keep what the hello promises. `overhead`: bytes a mask adds to every
/// packet.
#[must_use]
pub fn transport_config(overhead: u16) -> TransportConfig {
    // The least QUIC allows: `flight` needs room to make Chrome's 1250 of it. An IPv6 path of
    // 1500 carries 1452.
    const FIRST: u16 = 1200;
    const LARGEST: u16 = 1452;
    let mut discovery = MtuDiscoveryConfig::default();
    discovery.upper_bound(LARGEST - overhead);
    let mut config = TransportConfig::default();
    config
        .max_idle_timeout(Some(VarInt::from_u32(limits::IDLE_MS).into()))
        .receive_window(limits::CONNECTION_WINDOW.into())
        .stream_receive_window(limits::STREAM_WINDOW.into())
        .max_concurrent_bidi_streams(limits::BIDI_STREAMS.into())
        .max_concurrent_uni_streams(limits::UNI_STREAMS.into())
        .datagram_receive_buffer_size(Some(limits::DATAGRAM as usize))
        .initial_mtu(FIRST)
        .mtu_discovery_config(Some(discovery))
        .enable_segmentation_offload(false);
    config
}

const SERVER_NAME: u16 = 0;
const ALPN_EXTENSION: u16 = 0x10;
const APPLICATION_SETTINGS: u16 = 0x44cd;
const KEY_SHARE: u16 = 0x33;
const COOKIE: u16 = 0x2c;
const TRANSPORT_PARAMETERS: u16 = 0x39;

/// One connection's hello. Everything random is chosen once, so that the second hello after a
/// HelloRetryRequest repeats the first one (RFC 8446, 4.1.2).
#[derive(Clone, Debug)]
pub struct ChromeHello {
    random: [u8; 32],
    /// In the order they are sent; the bodies of key shares and transport parameters come later.
    extensions: Vec<(u16, Vec<u8>)>,
    /// Transport parameters but for the source connection ID, which the QUIC machine knows.
    parameters: Vec<(u64, Vec<u8>)>,
    protocols: Vec<String>,
}

const SOURCE_CONNECTION_ID: u64 = 0x0f;
/// `max_datagram_frame_size` (RFC 9221, section 3).
const MOST_DATAGRAM: u64 = 0x20;

impl ChromeHello {
    /// `server_name`: an IP address is not sent (RFC 6066, 3), nor is an absent name.
    #[must_use]
    pub fn new(env: &mut Env<'_>, server_name: Option<&str>) -> Self {
        let mut extensions = vec![
            (ALPN_EXTENSION, listed(ALPN)),
            (0x2b, vec![2, 3, 4]),
            (0x1b, vec![2, 0, 2]),
            (0xfe0d, ech_grease(env)),
            (APPLICATION_SETTINGS, listed(ALPN)),
            (0x2d, vec![1, 1]),
            (TRANSPORT_PARAMETERS, Vec::new()),
            (KEY_SHARE, Vec::new()),
            (0x0a, listed(&numbers(&GROUPS))),
            (0xca34, TRUST_ANCHORS.to_vec()),
            (0x0d, listed(&numbers(&SCHEMES))),
        ];
        if let Some(name) = server_name.filter(|name| name.parse::<IpAddr>().is_err()) {
            let mut entry = vec![0];
            entry.extend(listed(name.as_bytes()));
            extensions.push((SERVER_NAME, listed(&entry)));
        }
        shuffle(env, &mut extensions);

        let number = |value: u32| {
            let mut out = Vec::new();
            varint::put(&mut out, u64::from(value));
            out
        };
        let mut parameters = vec![
            (0x01, number(limits::IDLE_MS)),
            (0x03, number(limits::UDP_PAYLOAD)),
            (0x04, number(limits::CONNECTION_WINDOW)),
            (0x05, number(limits::STREAM_WINDOW)),
            (0x06, number(limits::STREAM_WINDOW)),
            (0x07, number(limits::STREAM_WINDOW)),
            (0x08, number(limits::BIDI_STREAMS)),
            (0x09, number(limits::UNI_STREAMS)),
            (SOURCE_CONNECTION_ID, Vec::new()),
            (0x11, version_information(env)),
            (MOST_DATAGRAM, number(limits::DATAGRAM)),
            // Google's connection options.
            (0x3128, b"ORIG".to_vec()),
            grease_parameter(env),
        ];
        shuffle(env, &mut parameters);
        Self {
            random: env.bytes(),
            extensions,
            parameters,
            protocols: vec!["h3".to_owned()],
        }
    }

    /// Offers other protocols than HTTP/3, for servers that insist on theirs. Chrome's settings
    /// for HTTP/3 go only with that. Names have 1 to 255 bytes.
    #[must_use]
    pub fn offering(mut self, protocols: &[String]) -> Self {
        let mut names = Vec::new();
        for name in protocols {
            names.push(name.len() as u8);
            names.extend_from_slice(name.as_bytes());
        }
        self.extensions.retain_mut(|(id, body)| {
            if *id == ALPN_EXTENSION {
                *body = listed(&names);
            }
            *id != APPLICATION_SETTINGS || protocols.iter().any(|name| name == "h3")
        });
        self.protocols = protocols.to_vec();
        self
    }

    /// Asks for smaller datagrams than Chrome does, for servers that take the limit for the size
    /// a packet has room for.
    #[must_use]
    pub fn datagrams_up_to(mut self, limit: u32) -> Self {
        for (id, value) in &mut self.parameters {
            if *id == MOST_DATAGRAM {
                value.clear();
                varint::put(value, u64::from(limit));
            }
        }
        self
    }

    /// ALPN as names, to compare the server's choice with.
    #[must_use]
    pub fn protocols(&self) -> &[String] {
        &self.protocols
    }

    /// The handshake message. `shares`: group and public key, in the order of
    /// [`SHARE_GROUPS`] (or the one the server asked for). `transport_parameters`: as the QUIC
    /// machine encoded them; only its connection ID is used, the rest is Chrome's.
    #[must_use]
    pub fn encode(
        &self,
        shares: &[(u16, &[u8])],
        cookie: Option<&[u8]>,
        transport_parameters: &[u8],
    ) -> Vec<u8> {
        let mut key_shares = Vec::new();
        for (group, key) in shares {
            key_shares.extend_from_slice(&group.to_be_bytes());
            key_shares.extend(listed(key));
        }
        let mut parameters = Vec::new();
        for (id, value) in &self.parameters {
            let value = match *id {
                SOURCE_CONNECTION_ID => {
                    parameter(transport_parameters, SOURCE_CONNECTION_ID).unwrap_or_default()
                }
                _ => value,
            };
            varint::put(&mut parameters, *id);
            varint::put(&mut parameters, value.len() as u64);
            parameters.extend_from_slice(value);
        }

        let mut extensions = Vec::new();
        let mut add = |id: u16, body: &[u8]| {
            extensions.extend_from_slice(&id.to_be_bytes());
            extensions.extend(listed(body));
        };
        for (id, body) in &self.extensions {
            match *id {
                KEY_SHARE => add(KEY_SHARE, &listed(&key_shares)),
                TRANSPORT_PARAMETERS => add(TRANSPORT_PARAMETERS, &parameters),
                id => add(id, body),
            }
        }
        if let Some(cookie) = cookie {
            add(COOKIE, &listed(cookie));
        }

        let mut body = vec![3, 3];
        body.extend_from_slice(&self.random);
        body.push(0);
        body.extend(listed(&numbers(&SUITES)));
        body.extend_from_slice(&[1, 0]);
        body.extend(listed(&extensions));
        let mut message = vec![1];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend(body);
        message
    }
}

/// `body` behind its length in two bytes. Nothing in a hello comes near 64 KiB.
fn listed(body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(body);
    out
}

fn numbers(values: &[u16]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_be_bytes())
        .collect()
}

/// The value of a transport parameter.
fn parameter(mut encoded: &[u8], wanted: u64) -> Option<&[u8]> {
    while !encoded.is_empty() {
        let id = varint::take(&mut encoded)?;
        let length = usize::try_from(varint::take(&mut encoded)?).ok()?;
        let (value, rest) = encoded.split_at_checked(length)?;
        if id == wanted {
            return Some(value);
        }
        encoded = rest;
    }
    None
}

/// An outer ECH extension with nothing inside: HKDF-SHA256, AES-128-GCM, a random key and
/// payload. Captured payloads were 144 and 208 bytes: 144 plus a multiple of 32.
fn ech_grease(env: &mut Env<'_>) -> Vec<u8> {
    let mut out = vec![0, 0, 1, 0, 1];
    out.extend(env.bytes::<1>());
    out.extend(listed(&env.bytes::<32>()));
    let mut payload = vec![0; 144 + 32 * env.range(0, 3) as usize];
    env.random.fill(&mut payload);
    out.extend(listed(&payload));
    out
}

/// The chosen version 1, then version 1 and a reserved one (`?a?a?a?a`) in any order.
fn version_information(env: &mut Env<'_>) -> Vec<u8> {
    let one = [0, 0, 0, 1];
    let reserved = env.bytes::<4>().map(|byte| byte & 0xf0 | 0x0a);
    let mut out = one.to_vec();
    if env.range(0, 1) == 0 {
        out.extend([one, reserved].concat());
    } else {
        out.extend([reserved, one].concat());
    }
    out
}

/// A reserved transport parameter (RFC 9000, 18.1): 31 * N + 27, up to 15 random bytes.
fn grease_parameter(env: &mut Env<'_>) -> (u64, Vec<u8>) {
    let id = u64::from_be_bytes(env.bytes()) % ((varint::MAX - 27) / 31) * 31 + 27;
    let mut value = vec![0; env.range(0, 15) as usize];
    env.random.fill(&mut value);
    (id, value)
}

pub(crate) fn shuffle<T>(env: &mut Env<'_>, items: &mut [T]) {
    for last in (1..items.len()).rev() {
        items.swap(last, env.range(0, last as u32) as usize);
    }
}

impl Hello for ChromeHello {
    fn suites(&self) -> &[u16] {
        &SUITES
    }

    fn groups(&self) -> &[u16] {
        &GROUPS
    }

    fn share_groups(&self) -> &[u16] {
        &SHARE_GROUPS
    }

    fn schemes(&self) -> &[u16] {
        &SCHEMES
    }

    fn certificate_compression(&self) -> &[u16] {
        &CERTIFICATE_COMPRESSION
    }

    fn alpn(&self) -> &[String] {
        self.protocols()
    }

    fn encode(
        &self,
        shares: &[Share],
        cookie: Option<&[u8]>,
        transport_parameters: &[u8],
    ) -> Vec<u8> {
        let shares: Vec<_> = shares
            .iter()
            .map(|share| (share.group, &share.public[..]))
            .collect();
        ChromeHello::encode(self, &shares, cookie, transport_parameters)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};
    use zray_machine::SeededRandom;

    /// A hello without what is random: extensions by ID, transport parameters by ID.
    #[derive(Debug, PartialEq)]
    struct Shape {
        suites: Vec<u8>,
        extensions: BTreeMap<u16, Vec<u8>>,
        parameters: BTreeMap<u64, Vec<u8>>,
    }

    fn take<'a>(input: &mut &'a [u8], count: usize) -> &'a [u8] {
        let (taken, rest) = input.split_at(count);
        *input = rest;
        taken
    }

    fn take_list<'a>(input: &mut &'a [u8]) -> &'a [u8] {
        let length = u16::from_be_bytes(take(input, 2).try_into().unwrap());
        take(input, length.into())
    }

    fn shape(mut hello: &[u8]) -> (Shape, Vec<u16>) {
        let input = &mut hello;
        assert_eq!(take(input, 1), [1]);
        let length = u32::from_be_bytes([&[0], take(input, 3)].concat().try_into().unwrap());
        assert_eq!(input.len(), length as usize);
        assert_eq!(take(input, 2), [3, 3]);
        take(input, 32);
        assert_eq!(take(input, 1), [0]);
        let suites = take_list(input).to_vec();
        assert_eq!(take(input, 2), [1, 0]);
        let mut rest = take_list(input);
        assert!(input.is_empty());
        let mut order = Vec::new();
        let mut extensions = BTreeMap::new();
        let mut parameters = BTreeMap::new();
        while !rest.is_empty() {
            let id = u16::from_be_bytes(take(&mut rest, 2).try_into().unwrap());
            let mut body = take_list(&mut rest);
            order.push(id);
            let body = match id {
                KEY_SHARE => {
                    let mut shares = take_list(&mut body);
                    let mut groups = Vec::new();
                    while !shares.is_empty() {
                        groups.extend_from_slice(take(&mut shares, 2));
                        groups.extend_from_slice(&(take_list(&mut shares).len()).to_be_bytes());
                    }
                    groups
                }
                0xfe0d => {
                    let head = [take(&mut body, 5), &take(&mut body, 1)[..0]].concat();
                    assert_eq!(take_list(&mut body).len(), 32);
                    assert_eq!((take_list(&mut body).len() - 144) % 32, 0);
                    head
                }
                TRANSPORT_PARAMETERS => {
                    while !body.is_empty() {
                        let id = varint::take(&mut body).unwrap();
                        let length = varint::take(&mut body).unwrap() as usize;
                        let value = take(&mut body, length);
                        match id {
                            0x11 => {
                                let mut versions: Vec<_> = value
                                    .chunks(4)
                                    .map(|version| match version {
                                        [0, 0, 0, 1] => 1,
                                        _ => {
                                            assert!(version.iter().all(|b| b & 15 == 10));
                                            2
                                        }
                                    })
                                    .collect();
                                versions[1..].sort_unstable();
                                parameters.insert(id, versions);
                            }
                            _ if id % 31 == 27 => {
                                assert!(length < 16);
                                parameters.insert(27, Vec::new());
                            }
                            _ => {
                                parameters.insert(id, value.to_vec());
                            }
                        }
                    }
                    Vec::new()
                }
                _ => body.to_vec(),
            };
            assert!(extensions.insert(id, body).is_none());
        }
        let shape = Shape {
            suites,
            extensions,
            parameters,
        };
        (shape, order)
    }

    fn captured() -> Vec<Vec<u8>> {
        include_str!("../tests/fixtures/chrome-159-quic-hello.hex")
            .lines()
            .map(|line| {
                (0..line.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap())
                    .collect()
            })
            .collect()
    }

    fn ours(seed: u64, name: Option<&str>) -> ChromeHello {
        let mut random = SeededRandom(seed);
        ChromeHello::new(
            &mut Env {
                now: Instant::now(),
                unix_time: Duration::ZERO,
                random: &mut random,
            },
            name,
        )
    }

    const SHARES: [(u16, &[u8]); 2] = [(0x11ec, &[7; 1216]), (0x001d, &[8; 32])];

    #[test]
    fn the_same_as_captured_but_for_the_random_parts() {
        let captured = captured();
        assert_eq!(captured.len(), 3);
        for (seed, theirs) in captured.iter().enumerate() {
            let hello = ours(seed as u64, Some("example.test")).encode(&SHARES, None, &[0x0f, 0]);
            assert_eq!(shape(&hello).0, shape(theirs).0);
        }
    }

    #[test]
    fn the_order_differs_between_connections_and_stays_within_one() {
        let (one, two) = (ours(1, Some("a.b")), ours(2, Some("a.b")));
        let order = |hello: &ChromeHello| shape(&hello.encode(&SHARES, None, &[])).1;
        assert_ne!(order(&one), order(&two));
        let again = shape(&one.encode(&SHARES[1..], Some(b"cookie"), &[])).1;
        assert_eq!(again, [order(&one), vec![COOKIE]].concat());
    }

    #[test]
    fn addresses_are_not_names_and_the_connection_id_is_kept() {
        let hello = ours(1, Some("192.0.2.1")).encode(&SHARES, None, &[1, 1, 5, 0x0f, 2, 6, 7]);
        let (shape, _) = shape(&hello);
        assert!(!shape.extensions.contains_key(&SERVER_NAME));
        assert_eq!(shape.parameters[&SOURCE_CONNECTION_ID], [6, 7]);
    }

    #[test]
    fn other_protocols_take_the_place_of_http3() {
        let hello = |protocols: &[&str]| {
            let env = &mut Env {
                now: Instant::now(),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            let protocols: Vec<String> = protocols.iter().map(ToString::to_string).collect();
            let hello = ChromeHello::new(env, Some("front.test"));
            (hello.clone(), hello.offering(&protocols))
        };
        let shape = |hello: &ChromeHello| shape(&hello.encode(&[], None, &[])).0;
        let (chrome, same) = hello(&["h3"]);
        assert_eq!(shape(&chrome), shape(&same));
        let (_, other) = hello(&["one", "h2"]);
        assert_eq!(other.protocols(), ["one", "h2"]);
        let other = shape(&other).extensions;
        assert_eq!(other[&ALPN_EXTENSION], b"\x00\x07\x03one\x02h2");
        assert!(!other.contains_key(&APPLICATION_SETTINGS));
    }

    #[test]
    fn the_limit_of_datagrams_can_be_lowered() {
        use zray_machine::SeededRandom;
        let mut random = SeededRandom(1);
        let mut env = Env {
            now: std::time::Instant::now(),
            unix_time: std::time::Duration::ZERO,
            random: &mut random,
        };
        let hello = ChromeHello::new(&mut env, None).datagrams_up_to(1200);
        let limits = hello.parameters.iter().filter(|one| one.0 == MOST_DATAGRAM);
        assert_eq!(
            limits.collect::<Vec<_>>(),
            [&(MOST_DATAGRAM, vec![0x44, 0xb0])]
        );
    }
}
