//! Subscriptions and links from strangers, up to the machines made from them.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zray::client::protocol::protocol;
use zray::client::transport::plan;
use zray::client::{Limits, ServerSettings};
use zray::link::{Link, parse_subscription};
use zray_machine::{Host, Target};

fuzz_target!(|data: &str| {
    let _ = parse_subscription(data);
    let Ok(link) = Link::parse(data) else {
        return;
    };
    let ServerSettings::Stream(server) = link.settings else {
        return;
    };
    let _ = plan(&server, &Limits::default());
    if let Ok(protocol) = protocol(&server) {
        let target = Target::new(Host::parse("chat.example"), 443);
        let _ = protocol.tcp(&target);
        let _ = protocol.udp(&target, [7; 8]);
    }
});
