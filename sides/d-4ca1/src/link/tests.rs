use zray_outbound::Host;

use super::*;
use crate::client::settings::{Protocol, Security, Transport, VmessCipher, XhttpMode};
use crate::client::{ServerSettings, StreamServer};

const USER: &str = "6f1d3b52-0000-4000-8000-0123456789ab";
const KEY: &str = "fHk5KUVZ-PeaREBdetGQJIwPsEpaiiuR-zSMhUFnjAQ";

fn stream(text: &str) -> StreamServer {
    match Link::parse(text).unwrap().settings {
        ServerSettings::Stream(server) => *server,
        other => panic!("not a stream server: {other:?}"),
    }
}

#[test]
fn reality_with_vision() {
    let link = Link::parse(&format!(
        "vless://{USER}@192.0.2.1:443/?type=raw&encryption=none&flow=xtls-rprx-vision\
         &sni=example.com&fp=firefox&security=reality&pbk={KEY}&sid=0a1b&spx=%2F#Name%20%F0%9F%87%AA"
    ))
    .unwrap();
    assert_eq!(link.name, "Name 🇪");
    let ServerSettings::Stream(server) = link.settings else {
        panic!("stream");
    };
    assert_eq!(server.server.to_string(), "192.0.2.1:443");
    assert_eq!(server.transport, Transport::Raw);
    let Security::Reality(reality) = &server.security else {
        panic!("reality");
    };
    assert_eq!(reality.server_name, "example.com");
    assert_eq!(reality.fingerprint, "firefox");
    assert_eq!(reality.short_id.to_hex(), "0a1b");
    let Protocol::Vless(vless) = &server.protocol else {
        panic!("vless");
    };
    assert!(vless.vision.is_some_and(|vision| !vision.allow_udp443));
}

/// Expected values: `xray uuid -i`, version 26.11.9.
#[test]
fn a_short_name_stands_for_a_uuid() {
    let user = |id: &str| {
        let link = format!("vless://{id}@192.0.2.1:443");
        Link::parse(&link).map(|link| match link.settings {
            ServerSettings::Stream(server) => match server.protocol {
                Protocol::Vless(vless) => vless.user.to_string(),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        })
    };
    assert_eq!(
        user("hello").unwrap(),
        "b7502f40-1152-59f2-ba10-69aeed522cdf"
    );
    assert_eq!(
        user("telegram%2Dx").unwrap(),
        "91316dfe-b609-5c0e-8f4b-940d96d4fe28"
    );
    // 32 hexadecimal digits are a UUID without its dashes, not a name.
    let digits = "0123456789abcdef0123456789abcdef";
    assert_eq!(user(digits).unwrap().replace('-', ""), digits);
    assert!(user(&"z".repeat(30)).is_ok());
    let error = user(&"z".repeat(31)).unwrap_err();
    assert!(matches!(error, LinkError::Malformed(_)), "{error}");
}

#[test]
fn a_spider_path_starts_with_a_slash() {
    let link = |path: &str| {
        Link::parse(&format!(
            "vless://{USER}@192.0.2.1:443?security=reality&sni=example.com&pbk={KEY}&spx={path}"
        ))
    };
    for path in ["", "/", "%2Fnews%3Fpage%3D2"] {
        assert!(link(path).is_ok(), "{path}");
    }
    assert_eq!(link("news").unwrap_err(), LinkError::bad("spx", "news"));
}

#[test]
fn websocket_takes_early_data_out_of_the_path() {
    let server = stream(&format!(
        "vless://{USER}@cdn.example:443?type=ws&security=tls&host=site.example\
         &path=%2Fchat%3Fed%3D2560%26a%3D1"
    ));
    let Transport::WebSocket(ws) = &server.transport else {
        panic!("ws");
    };
    assert_eq!(
        (ws.path.as_str(), ws.early_data, ws.host.as_str()),
        ("/chat?a=1", 2560, "site.example")
    );
    // A broken number is no early data, and the server does not see it.
    let glued = stream(&format!(
        "vless://{USER}@cdn.example:443?type=ws&security=tls&path=%2Fchat%3Fed%3D2560fp%3Dchrome%26a%3D1"
    ));
    let Transport::WebSocket(glued) = &glued.transport else {
        panic!("ws");
    };
    assert_eq!((glued.path.as_str(), glued.early_data), ("/chat?a=1", 0));
    // Without sni the HTTP host is the name.
    assert_eq!(server.security.server_name(), Some("site.example"));
}

#[test]
fn alpn_matters_only_with_tls() {
    let link = |security: &str| {
        Link::parse(&format!(
            "vless://{USER}@192.0.2.1:443?security={security}&alpn=some-channel"
        ))
    };
    assert_eq!(link("tls"), Err(LinkError::bad("alpn", "some-channel")));
    // REALITY has its own ALPN, and without TLS there is none.
    assert!(link(&format!("reality&pbk={KEY}")).is_ok());
    assert!(link("none").is_ok());
}

#[test]
fn unknown_parameters_are_named() {
    let link = |query: &str| Link::parse(&format!("vless://{USER}@192.0.2.1:443?{query}"));
    assert_eq!(
        link("type=tcp&quantum=1"),
        Err(LinkError::UnknownParameter("quantum".to_owned()))
    );
    assert_eq!(
        link("security=false"),
        Err(LinkError::bad("security", "false"))
    );
    assert_eq!(link("security=reality"), Err(LinkError::Missing("pbk")));
    assert!(matches!(
        link("security=tls&ech=abc"),
        Err(LinkError::Unsupported { name, .. }) if name == "ech"
    ));
    // Two different answers to one question.
    assert!(link("security=tls&allowInsecure=0&allow_insecure=1").is_err());
}

#[test]
fn decoration_is_listed_not_refused() {
    let link = Link::parse(&format!(
        "vless://{USER}@192.0.2.1:443?type=tcp&_t=5&Telegram=x&https://t.me/x=&sni=&foo="
    ))
    .unwrap();
    let mut ignored = link.ignored;
    ignored.sort();
    assert_eq!(ignored, ["(hidden)", "Telegram", "_t", "foo"]);
}

#[test]
fn certificate_checks_are_off_only_when_the_link_says_so() {
    let insecure = |query: &str| {
        let server = stream(&format!("trojan://pw@192.0.2.1:443?{query}"));
        let Security::Tls(tls) = server.security else {
            panic!("trojan is TLS by default");
        };
        tls.insecure
    };
    assert!(!insecure(""));
    assert!(!insecure("allowInsecure=0&insecure=0"));
    assert!(insecure("allowInsecure=1"));
}

/// A link that says both yes and no gives no permission.
#[test]
fn links_over_quic_do_not_contradict_themselves_about_the_certificate() {
    for link in [
        "hysteria://example.com:443?auth=a&upmbps=1&downmbps=1".to_owned(),
        "hy2://a@example.com:443?sni=a.example".to_owned(),
        format!("tuic://{USER}:a@example.com:443?sni=a.example"),
    ] {
        let unverified = |query: &str| {
            let link = Link::parse(&format!("{link}{query}"));
            link.map(|link| link.unverified)
        };
        for query in ["", "&insecure=0&allowInsecure=false", "&insecure="] {
            assert_eq!(unverified(query), Ok(false), "{query}");
        }
        for query in ["&allowInsecure=1", "&insecure=1&allowInsecure=true"] {
            assert_eq!(unverified(query), Ok(true), "{query}");
        }
        for query in ["&insecure=0&allowInsecure=1", "&insecure=1&allowInsecure=0"] {
            let error = LinkError::bad("allowInsecure", "");
            assert_eq!(unverified(query), Err(error), "{query}");
        }
    }
}

#[test]
fn vmess_json_with_tls_false_has_no_tls() {
    use base64::Engine;
    let json = format!(
        r#"{{"add":"192.0.2.1","port":80,"id":"{USER}","net":"ws","path":"/p","tls":false}}"#
    );
    let encoded = base64::engine::general_purpose::STANDARD.encode(json);
    assert_eq!(
        stream(&format!("vmess://{encoded}")).security,
        Security::None
    );
}

#[test]
fn one_value_under_two_names() {
    let tls = |query: &str| {
        let link = Link::parse(&format!("trojan://pw@192.0.2.1:443?{query}"))?;
        let ServerSettings::Stream(server) = link.settings else {
            panic!("a stream server");
        };
        let Security::Tls(tls) = server.security else {
            panic!("trojan is TLS by default");
        };
        Ok::<_, LinkError>(tls)
    };
    let hash = "ab".repeat(32);
    let same = tls(&format!(
        "sni=a.example&peer=a.example&pcs={hash}&pinSHA256={hash}"
    ))
    .unwrap();
    assert_eq!(same.server_name, "a.example");
    assert_eq!(same.pinned_sha256, [[0xab; 32]]);
    let colons = ["AB"; 32].join(":");
    let written = tls(&format!(
        "sni=a.example&peer=A.Example&pcs={hash}&pinSHA256={colons}"
    ))
    .unwrap();
    assert_eq!(written, same);
    let alone = tls(&format!("peer=b.example&pinSHA256={hash}")).unwrap();
    assert_eq!(alone.server_name, "b.example");
    assert_eq!(alone.pinned_sha256, [[0xab; 32]]);
    assert!(tls("sni=a.example&peer=b.example").is_err());
    let other = "cd".repeat(32);
    assert!(tls(&format!("pcs={hash}&pinSHA256={other}")).is_err());
}

#[test]
fn vmess_json() {
    let json = format!(
        r#"{{"v":"2","ps":"n","add":"cdn.example","port":443,"id":"{USER}","aid":"0","scy":"auto",
        "net":"ws","type":"none","host":"h.example","path":"/p","tls":"tls","sni":"","alpn":"","fp":"",
        "serverPort":0,"nation":""}}"#
    );
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(json);
    let link = Link::parse(&format!("vmess://{encoded}")).unwrap();
    assert_eq!(link.name, "n");
    let ServerSettings::Stream(server) = link.settings else {
        panic!("stream");
    };
    assert!(
        matches!(&server.protocol, Protocol::Vmess(vmess) if vmess.cipher == VmessCipher::Auto)
    );
    assert!(matches!(&server.transport, Transport::WebSocket(ws) if ws.path == "/p"));
    assert_eq!(server.security.server_name(), Some("h.example"));
}

#[test]
fn shadowsocks_in_all_three_spellings() {
    use base64::Engine;
    let base64 = |text: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text);
    let expected = stream("ss://aes-256-gcm:p%40ss@192.0.2.1:8388#x");
    for text in [
        format!("ss://{}@192.0.2.1:8388#x", base64("aes-256-gcm:p@ss")),
        format!("ss://{}#x", base64("aes-256-gcm:p@ss@192.0.2.1:8388")),
        "ss://aes-256-gcm:p%40ss@192.0.2.1:8388/?type=tcp#x".to_owned(),
    ] {
        assert_eq!(stream(&text), expected, "{text}");
    }
    assert!(Link::parse("ss://rc4-md5:x@192.0.2.1:1").is_err());
}

#[test]
fn xhttp_extra_keeps_only_what_says_something() {
    let server = stream(&format!(
        "vless://{USER}@192.0.2.1:443?type=xhttp&mode=packet-up&path=p\
         &extra=%7B%22headers%22%3Anull%2C%22xPaddingBytes%22%3A%22100-1000%22%7D"
    ));
    let Transport::Xhttp(xhttp) = &server.transport else {
        panic!("xhttp");
    };
    assert_eq!(xhttp.mode, XhttpMode::PacketUp);
    assert_eq!(xhttp.path, "/p");
    let extra = xhttp.extra.as_ref().unwrap();
    assert_eq!(extra.len(), 1);
    assert_eq!(extra["xPaddingBytes"], "100-1000");
}

#[test]
fn hysteria2_ports_and_obfuscation() {
    let link = Link::parse(
        "hy2://name:user@example.com:443,5000-6000/?obfs=salamander&obfs-password=x&insecure=1#n",
    )
    .unwrap();
    let ServerSettings::Hysteria2(settings) = link.settings else {
        panic!("hysteria2");
    };
    assert_eq!(settings.auth, "name:user");
    assert_eq!(settings.ports.len(), 2);
    assert_eq!(
        (settings.ports[1].first, settings.ports[1].last),
        (5000, 6000)
    );
    assert_eq!(settings.salamander.as_deref(), Some("x"));
    assert!(settings.tls.insecure);
}

#[test]
fn anytls_links() {
    let server = stream("anytls://p%40ss:w@example.com/?sni=front.test&insecure=0#n");
    assert_eq!(server.server.port, 443);
    assert_eq!(server.security.server_name(), Some("front.test"));
    let Protocol::AnyTls(settings) = &server.protocol else {
        panic!("anytls");
    };
    assert_eq!(settings.password, "p@ss:w");
    assert!(!format!("{server:?}").contains("ss:w"));

    let link = Link::parse("anytls://pw@[2001:db8::1]:8964/?insecure=1").unwrap();
    assert!(link.unverified);
    for (text, error) in [
        (
            "anytls://example.com:443",
            LinkError::Malformed("user: no password"),
        ),
        (
            "anytls://pw@example.com?what=1",
            LinkError::UnknownParameter("what".to_owned()),
        ),
        (
            "anytls://pw@example.com?security=reality",
            LinkError::unsupported("security", "not tls"),
        ),
        (
            "anytls://pw@example.com?type=ws&path=%2F",
            LinkError::unsupported("type", "not tcp"),
        ),
        (
            "anytls://pw@example.com?type=tcp&headerType=http",
            LinkError::unsupported("type", "not tcp"),
        ),
    ] {
        assert_eq!(Link::parse(text), Err(error), "{text}");
    }
}

/// Errors are printed and logged.
#[test]
fn errors_do_not_repeat_secrets() {
    for link in [
        "hysteria://example.com:1?upmbps=1&downmbps=1&auth=SECRET1&auth=SECRET2".to_owned(),
        "hysteria2://example.com:1?obfs=salamander&obfs-password=SECRET1&obfs-password=SECRET2"
            .to_owned(),
        format!("tuic://{USER}:SECRET"),
        "trojan://a?SECRET=!b@example.com:443".to_owned(),
        "trojan://a@example.com:443?SECRET!=b".to_owned(),
        "trojan://a@example.com:443?type=tcp&fm=SECRET".to_owned(),
        "trojan://a@example.com:443?type=tcp&fm={\"udp\":[{\"password\":\"SECRET\"}]}".to_owned(),
        "trojan://a@example.com:443?type=ws&headers={\"SECRET".to_owned(),
        "trojan:SECRET@example.com:443?path=https://example.com/".to_owned(),
        "trojan://a@example.com:443?SECRET%20tail=1&SECRET%20tail=2".to_owned(),
        "trojan://a@example.com:443?type=xhttp&extra={\"SECRET".to_owned(),
        "ss://YWVzLTEyOC1nY206YQ@example.com:1?plugin=shadow-tls%3Bhost%3Dh%3Bpassword%3DSECRET"
            .to_owned(),
    ] {
        let error = Link::parse(&link).unwrap_err();
        let text = format!("{error} {error:?}");
        assert!(!text.to_lowercase().contains("secret"), "{text}");
    }
    let error =
        Link::parse("ss://YWVzLTEyOC1nY206YQ@example.com:1?plugin=shadow-tls%3Bpassword%3DSECRET");
    assert!(error.unwrap_err().to_string().contains("\"shadow-tls\""));
}

/// `pqv` is a key of 1952 bytes. Another length must not turn into a link without the check.
#[test]
fn the_key_of_the_second_reality_signature() {
    let link = |key: &str| {
        Link::parse(&format!(
            "vless://{USER}@192.0.2.1:443?security=reality&sni=example.com&pbk={KEY}&pqv={key}"
        ))
    };
    let of = |length: usize| "A".repeat(length.div_ceil(3) * 4 - (3 - length % 3) % 3);
    assert!(link(&of(1952)).is_ok());
    for key in [of(32), of(1951), of(1953), "not*base64".to_owned()] {
        assert_eq!(link(&key), Err(LinkError::bad("pqv", &key)));
    }
}

#[test]
fn hysteria1_link() {
    let link = Link::parse(
        "hysteria://example.com:443,5000-6000?protocol=udp&auth=a%3Ab&peer=front.test&insecure=1&\
         upmbps=20&downmbps=100&alpn=own&obfs=xplus&obfsParam=mask#Name",
    )
    .unwrap();
    assert!(link.unverified && link.ignored.is_empty());
    let ServerSettings::Hysteria1(settings) = link.settings else {
        panic!("hysteria");
    };
    assert_eq!(settings.ports.len(), 2);
    assert_eq!(settings.auth, "a:b");
    assert_eq!(settings.tls.server_name.as_deref(), Some("front.test"));
    assert_eq!(settings.tls.alpn, ["own"]);
    assert_eq!(settings.xplus.as_deref(), Some("mask"));
    assert_eq!(
        (settings.upload_bps, settings.download_bps),
        (20_000_000, 100_000_000)
    );
    let shown = format!("{settings:?}");
    assert!(!shown.contains("a:b") && !shown.contains("mask"), "{shown}");
    for (query, name) in [
        ("downmbps=1", "upmbps"),
        ("upmbps=1&downmbps=0", "downmbps"),
        ("upmbps=1&downmbps=1&protocol=faketcp", "protocol"),
        ("upmbps=1&downmbps=1&obfs=xplus", "obfsParam"),
        ("upmbps=1&downmbps=1&obfs=other", "obfs"),
        ("upmbps=1&downmbps=1&more=1", "more"),
    ] {
        let error = Link::parse(&format!("hysteria://192.0.2.1:443?{query}")).unwrap_err();
        assert!(error.to_string().contains(name), "{query}: {error}");
    }
}

/// How links in the wild differ from the formats' descriptions.
#[test]
fn other_spellings_of_hysteria_1_tuic_and_anytls() {
    let rest = "upmbps=1&downmbps=1&security=tls&udp=true&sub_tag=a&x_some-client=b";
    for (user, query) in [
        ("p%3Aw@", ""),
        ("", "&auth=p%3Aw"),
        ("", "&password=p%3Aw"),
        ("", "&auth_str=p%3Aw"),
        (
            "p%3Aw@",
            "&auth=p%3Aw&sni=a.test&peer=a.test&servername=a.test",
        ),
    ] {
        let text = format!("hysteria://{user}192.0.2.1:443?{rest}{query}");
        let ServerSettings::Hysteria1(settings) = Link::parse(&text).unwrap().settings else {
            panic!("hysteria");
        };
        assert_eq!(settings.auth, "p:w", "{text}");
    }
    for (speed, expected) in [
        ("20%20Mbps", Some(20)),
        ("20mbps", Some(20)),
        ("20 Gbps", None),
    ] {
        let link = Link::parse(&format!(
            "hysteria://pw@192.0.2.1:443?upmbps=1&downmbps={speed}"
        ));
        let found = link.ok().map(|link| match link.settings {
            ServerSettings::Hysteria1(settings) => settings.download_bps / 1_000_000,
            _ => panic!("hysteria"),
        });
        assert_eq!(found, expected, "{speed}");
    }
    for query in ["&auth=other", "&sni=a.test&peer=b.test", "&security=none"] {
        let text = format!("hysteria://pw@192.0.2.1:443?upmbps=1&downmbps=1{query}");
        assert!(Link::parse(&text).is_err(), "{text}");
    }

    let tuic = format!("tuic://{USER}:pw@192.0.2.1:443?");
    let link = Link::parse(&format!(
        "{tuic}version=5&congestion_controller=bbr&servername=a.test&udp=true&sub_tag=a"
    ));
    let ServerSettings::Tuic(settings) = link.unwrap().settings else {
        panic!("tuic");
    };
    assert_eq!(settings.congestion_control, CongestionControl::Bbr);
    assert_eq!(settings.tls.server_name.as_deref(), Some("a.test"));
    for query in [
        "version=4",
        "congestion_control=cubic&congestion_controller=bbr",
    ] {
        assert!(Link::parse(&format!("{tuic}{query}")).is_err(), "{query}");
    }
    // A certificate's fingerprint is a check asked for: followed, or refused aloud.
    for name in ["fingerprint", "tls_fingerprint", "pinSHA256"] {
        let pin = "ab".repeat(32);
        let link = Link::parse(&format!("{tuic}{name}={pin}")).unwrap();
        let ServerSettings::Tuic(settings) = link.settings else {
            panic!("tuic");
        };
        assert!(settings.tls.pin_sha256.is_some(), "{name}");
        assert!(Link::parse(&format!("{tuic}{name}=chrome")).is_err());
    }

    // Never without TLS, whatever the link says: the password's hash would be there to read.
    for security in ["none", "tls"] {
        let server = stream(&format!("anytls://pw@example.com?security={security}"));
        assert_eq!(server.security.server_name(), Some("example.com"));
    }
}

#[test]
fn tuic_link() {
    let link = Link::parse(&format!(
        "tuic://{USER}:p%3Aw@[2001:db8::1]:443?congestion_control=bbr&udp_relay_mode=quic&alpn=h3"
    ))
    .unwrap();
    let ServerSettings::Tuic(settings) = link.settings else {
        panic!("tuic");
    };
    assert_eq!(settings.password, "p:w");
    assert_eq!(settings.server.host, Host::parse("2001:db8::1"));
    assert_eq!(settings.congestion_control, CongestionControl::Bbr);
}

#[test]
fn a_base64_subscription_keeps_order_and_errors() {
    use base64::Engine;
    let text = format!("vless://{USER}@192.0.2.1:443\n\n# note\nfoo://x\n");
    let encoded = base64::engine::general_purpose::STANDARD.encode(&text);
    for text in [text, encoded] {
        let links = parse_subscription(&text);
        assert_eq!(links.len(), 2);
        assert!(links[0].1.is_ok());
        assert_eq!(links[1].1, Err(LinkError::UnknownScheme("foo".to_owned())));
    }
}

/// Damaged links end in an error, never in a panic.
#[test]
fn damaged_links_do_not_panic() {
    let samples = [
        format!(
            "vless://{USER}@[2001:db8::1]:443?type=ws&security=reality&pbk={KEY}&path=%2F%3Fed%3D1#é"
        ),
        "ss://YWVzLTI1Ni1nY206cA@h:1?plugin=x#%F0%9F".to_owned(),
        "hy2://a@h:1-2,3?obfs=salamander".to_owned(),
        format!("tuic://{USER}:p@h:1?alpn=h3"),
        "anytls://p%40@h:1/?sni=x&insecure=1#n".to_owned(),
        "vmess://eyJhZGQiOiJoIiwicG9ydCI6MX0=".to_owned(),
    ];
    let mut state = 1u32;
    for sample in samples {
        for _ in 0..4000 {
            let mut bytes = sample.clone().into_bytes();
            for _ in 0..3 {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let at = (state >> 8) as usize % bytes.len();
                match state >> 30 {
                    0 => bytes.truncate(at.max(1)),
                    1 => bytes[at] = b"%:@/?#[]&= \xff"[(state >> 4) as usize % 12],
                    _ => bytes[at] = (state >> 16) as u8,
                }
            }
            let _ = Link::parse(&String::from_utf8_lossy(&bytes));
        }
    }
}

#[test]
fn unverified_links_are_marked_and_checked_without_permission() {
    use crate::client::{Platform, outbound};
    use zray_outbound::SystemDialer;

    const USER: &str = "5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a";
    let pin = "ab".repeat(32);
    let vless = |query: &str| format!("vless://{USER}@example.com:443?security=tls&{query}");
    let cases = [
        (vless("sni=example.com"), false),
        (vless("allowInsecure=1"), true),
        // A pin or a name of its own keeps the check.
        (vless(&format!("allowInsecure=1&pcs={pin}")), false),
        (vless("allowInsecure=1&vcn=example.com"), false),
        ("hy2://user@example.com:443/?insecure=1".to_owned(), true),
        (
            format!("hy2://user@example.com:443/?insecure=1&pinSHA256={pin}"),
            false,
        ),
        (
            format!("tuic://{USER}:user@example.com:443?insecure=1"),
            true,
        ),
    ];
    let mut platform = Platform::new(std::sync::Arc::new(SystemDialer));
    for (text, unverified) in cases {
        let link = Link::parse(&text).unwrap();
        assert_eq!(link.unverified, unverified, "{text}");
        let checked = link.settings.with_certificate_check();
        assert!(!checked.is_unverified(), "{text}");
        platform.allow_unverified = false;
        let outbound = |platform: &Platform| format!("{:?}", outbound(&link.settings, platform));
        assert_eq!(
            outbound(&platform).starts_with("Ok(Checked"),
            unverified,
            "{text}"
        );
        platform.allow_unverified = true;
        assert!(!outbound(&platform).contains("Checked"), "{text}");
    }
}

/// A VLESS link over TLS with this `fm`.
fn with_masks(masks: &str) -> Result<Link, LinkError> {
    let masks = masks.replace('"', "%22");
    Link::parse(&format!(
        "vless://{USER}@192.0.2.1:443?security=tls&sni=front.test&fm={masks}"
    ))
}

#[test]
fn fragments_are_read_in_order() {
    use crate::client::settings::{Fragment, Packets, Span};

    let link = with_masks(
        r#"{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["0","70-90",5],"delays":["0"],"maxSplit":"0"}},{"type":"fragment","settings":{"packets":"1-3","lengths":["200"],"maxSplit":"4-6"}}],"udp":[]}"#,
    );
    let ServerSettings::Stream(server) = link.unwrap().settings else {
        panic!("stream");
    };
    let span = |low, high| Span { low, high };
    assert_eq!(
        server.fragments,
        [
            Fragment {
                packets: Packets::Hello { in_one_write: true },
                lengths: vec![span(0, 0), span(70, 89), span(5, 5)],
                delays: vec![span(0, 0)],
                max_split: span(0, 0),
            },
            Fragment {
                packets: Packets::Writes { first: 1, last: 3 },
                lengths: vec![span(200, 200)],
                delays: vec![],
                max_split: span(4, 5),
            },
        ]
    );
    for (delays, expected) in [
        ("[]", true),
        ("[0]", true),
        (r#"["0-0"]"#, true),
        (r#"["0","0"]"#, false),
        (r#"["0-1"]"#, false),
        ("[7]", false),
    ] {
        let link = with_masks(&format!(
            r#"{{"tcp":[{{"type":"fragment","settings":{{"packets":"tlshello","lengths":[9],"delays":{delays}}}}}]}}"#
        ));
        let ServerSettings::Stream(server) = link.unwrap().settings else {
            panic!("stream");
        };
        let in_one_write = expected;
        assert_eq!(
            server.fragments[0].packets,
            Packets::Hello { in_one_write },
            "{delays}"
        );
    }
    for nothing in ["null", "{}", r#"{"tcp":[]}"#, r#"{"tcp":null,"udp":[]}"#] {
        let ServerSettings::Stream(server) = with_masks(nothing).unwrap().settings else {
            panic!("stream");
        };
        assert_eq!(server.fragments, []);
    }
}

#[test]
fn masks_that_are_not_understood_are_refused_by_name() {
    let settings =
        |rest: &str| format!(r#"{{"tcp":[{{"type":"fragment","settings":{{{rest}}}}}]}}"#);
    for (masks, kind, name) in [
        ("[1".to_owned(), "bad_value", "fm"),
        (
            r#"{"udp":[{"type":"salamander"}]}"#.to_owned(),
            "unsupported",
            "fm udp",
        ),
        (
            r#"{"tcp":[{"type":"sudoku"}]}"#.to_owned(),
            "unsupported",
            "fm type",
        ),
        (
            r#"{"tcp":[{"type":"fragment"}]}"#.to_owned(),
            "bad_value",
            "fm settings",
        ),
        (
            settings(r#""packets":"1-1","lengths":["9"],"other":1"#),
            "unsupported",
            "fm other",
        ),
        (settings(r#""packets":"1-1""#), "bad_value", "fm lengths"),
        (
            settings(r#""packets":"1-1","lengths":["9","0"]"#),
            "bad_value",
            "fm lengths",
        ),
        (
            settings(r#""packets":"1-1","lengths":["0-5"]"#),
            "bad_value",
            "fm lengths",
        ),
        (
            settings(r#""packets":"1-1","lengths":["9-5"]"#),
            "bad_value",
            "fm lengths",
        ),
        (
            settings(r#""packets":"1-1","lengths":"9""#),
            "bad_value",
            "fm lengths",
        ),
        (
            settings(r#""packets":"1-1","lengths":["9"],"delays":["-1"]"#),
            "bad_value",
            "fm delays",
        ),
        (
            settings(r#""packets":"1-1","lengths":["9"],"maxSplit":"x""#),
            "bad_value",
            "fm maxSplit",
        ),
        (settings(r#""lengths":["9"]"#), "bad_value", "fm packets"),
        (
            settings(r#""packets":"0-1","lengths":["9"]"#),
            "bad_value",
            "fm packets",
        ),
        (
            settings(r#""packets":"3-1","lengths":["9"]"#),
            "bad_value",
            "fm packets",
        ),
    ] {
        let error = with_masks(&masks).unwrap_err();
        assert!(error.kind().starts_with(kind), "{masks}: {}", error.kind());
        assert!(
            error.to_string().contains(&format!("{name:?}")),
            "{masks}: {error}"
        );
    }
    // Not over QUIC.
    let masks = settings(r#""packets":"1-1","lengths":["9"]"#).replace('"', "%22");
    let link = format!("hysteria2://a@192.0.2.1:443?sni=front.test&fm={masks}");
    assert_eq!(
        Link::parse(&link).unwrap_err().kind(),
        "unsupported_parameter"
    );
}
