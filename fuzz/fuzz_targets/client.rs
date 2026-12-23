//! A server's bytes against every client protocol and transport: the first byte chooses which.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zray::client::protocol::{Udp, protocol};
use zray::client::transport::{Plan, plan};
use zray::client::{Limits, Second, ServerSettings, StreamServer};
use zray::link::Link;
use zray_machine::{Host, Target};
use zray_simnet::hostile::{play, play_packets, play_shared};

const PROTOCOLS: [&str; 8] = [
    "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@192.0.2.1:443?encryption=none&security=none",
    "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@192.0.2.1:443?encryption=none&security=tls\
     &sni=front.test&flow=xtls-rprx-vision",
    "trojan://password@192.0.2.1:443?sni=front.test",
    "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@192.0.2.1:8388",
    "ss://bm9uZTpwYXNzd29yZA@192.0.2.1:8388",
    "vmess://eyJ2IjoiMiIsImFkZCI6IjE5Mi4wLjIuMSIsInBvcnQiOiI0NDMiLCJpZCI6IjViMGM0YThlLTkzZjEt\
     NGQyNy04YzZhLTFmMmUzZDRjNWI2YSIsImFpZCI6IjAiLCJuZXQiOiJ0Y3AifQ==",
    "ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@192.0.2.1:8388",
    "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@192.0.2.1:443?security=none\
     &encryption=mlkem768x25519plus.native.0rtt.CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
];

const TRANSPORTS: [&str; 6] = [
    "type=ws&path=%2Fchat",
    "type=httpupgrade&path=%2Fchat",
    "type=tcp&headerType=http&path=%2F",
    "type=grpc&serviceName=chat",
    "type=http&path=%2Fchat",
    "type=xhttp&path=%2Fchat&mode=stream-one",
];

/// Brings a multiplexer of its own.
const ANYTLS: &str = "anytls://password@192.0.2.1:443?sni=front.test";

fn server(link: &str) -> Option<StreamServer> {
    match Link::parse(link).ok()?.settings {
        ServerSettings::Stream(server) => Some(*server),
        _ => None,
    }
}

fuzz_target!(|data: &[u8]| {
    let [kind, answer @ ..] = data else {
        return;
    };
    // Seed 0 everywhere: it leaves the answer whole, the fuzzer damages it better.
    let kind = usize::from(*kind) % (2 * PROTOCOLS.len() + TRANSPORTS.len() + 1);
    let target = Target::new(Host::parse("chat.example"), 443);
    if let Some(link) = PROTOCOLS.get(kind / 2) {
        let server = server(link).expect("a good link");
        let protocol = protocol(&server).expect("a protocol");
        if kind % 2 == 0 {
            play(
                0,
                &mut *protocol.tcp(&target).expect("a layer"),
                b"question",
                answer,
            );
        } else if let Ok(Udp::Stream(mut layer)) = protocol.udp(&target, [7; 8]) {
            play_packets(0, &mut *layer, &target, b"question", answer);
        }
        return;
    }
    let link = match TRANSPORTS.get(kind - 2 * PROTOCOLS.len()) {
        Some(query) => format!(
            "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@192.0.2.1:443?encryption=none&security=tls&sni=front.test&{query}"
        ),
        None => ANYTLS.to_owned(),
    };
    let server = server(&link).expect("a good link");
    let limits = Limits {
        second: Second::Crowded,
        ..Limits::default()
    };
    match plan(&server, &limits).expect("a transport") {
        Plan::Direct => {}
        Plan::Layer { new, .. } => drop(play(0, &mut *new(), b"question", answer)),
        Plan::Multiplexer { mut machine, .. } => {
            play_shared(0, &mut *machine, Some("h2"), b"question", answer);
        }
        // Its frames have a target of their own (`http3`).
        Plan::Quic { .. } => {}
    }
});
