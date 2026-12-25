"""Puts the measurement into a copy of zray: clock-side.py DIRECTORY old|new [bare]. old: the congestion control HTTP/3 has in
the public main, new: the one of the change. All else is the same for both. new also counts why its
window does not grow, unless it is bare: that is for counting instructions.
"""
import pathlib
import sys

CONGESTION = {
    "old": "Arc::new(zray_quic::congestion::Recovering(Arc::new(\n        zray_quic::congestion::CubicConfig::default(),\n    )))",
    "new": "zray_quic::congestion::cubic()",
}
SERVER = """
    /// For the lab: takes everything and answers only with the end of the stream.
    #[must_use]
    pub fn silent() -> Self {
        let mut transport = transport();
        transport.stream_receive_window(VarInt::from_u32(8 * 1024 * 1024));
        let mut server = EchoServer::with(false, SEED, transport);
        server.mute = true;
        Self(server)
    }

    /// For the lab: with what HTTP/3 lets wait.
    pub fn client_with(
        env: &mut Env<'_>,
        port: u16,
        congestion: Arc<dyn ControllerFactory + Send + Sync>,
    ) -> Quic {
        const MOST: u64 = 4 * 1024 * 1024;
        let setup = Setup {
            ports: PortRange { first: port, last: port },
            congestion: Some(congestion),
            ..Setup::default()
        };
        let mut config = config(&setup, env.now);
        Arc::get_mut(&mut config.transport).unwrap().send_window(MOST);
        let mut quic = Quic::new(config, env).unwrap();
        quic.keep_queue_short(MOST);
        quic
    }
"""
STATE = """
    /// For the lab.
    #[must_use]
    pub fn lab_state(&self) -> String {
        let stats = self.connection.stats();
        let path = &stats.path;
        format!(
            "window {}, threshold {:?}, rtt {} us, lost {}, events {}, black holes {}, mtu {}, sent {}, got {}{}",
            path.cwnd, self.connection.congestion_state().metrics().ssthresh, path.rtt.as_micros(), path.lost_packets, path.congestion_events,
            path.black_holes_detected, path.current_mtu, stats.udp_tx.datagrams, stats.udp_rx.datagrams,
            LAB_USED
        )
    }

"""
# Only the new side has it: what the window is let grow by.
USED = """
pub(crate) static LAB: [std::sync::atomic::AtomicU64; 4] = [const { std::sync::atomic::AtomicU64::new(0) }; 4];

/// For the lab.
pub(crate) fn lab_used(controller: Box<dyn Controller>) -> String {
    let watched = crate::recovery::lab_inner(controller).into_any().downcast::<Watched>().unwrap();
    let (usage, bucket) = (&watched.usage, &watched.bucket);
    let [by_ack, by_silence, missed, unused] = LAB.each_ref().map(|one| one.load(Ordering::Relaxed));
    format!(
        ", idle {}, in flight {}, most {}, wished {:?}, dry by ack {by_ack}, by silence {by_silence}, missed in all {missed}, acks that could not grow it {unused}, capacity {}",
        watched.queue.is_idle.load(Ordering::Relaxed), usage.in_flight, usage.most(), usage.wished, bucket.capacity,
    )
}

"""
INNER = """
/// For the lab.
pub(crate) fn lab_inner(controller: Box<dyn Controller>) -> Box<dyn Controller> {
    controller.into_any().downcast::<Guarded>().unwrap().inner
}

"""
COUNTS = [
    ("            // Nothing waited when quinn looked last: what leaves next was not held back.\n", "            LAB[0].fetch_add(1, Ordering::Relaxed);\n"),
    ("            if self.bucket.was_dry {\n", "                LAB[1].fetch_add(1, Ordering::Relaxed);\n"),
    ("            let missed = self.bucket.spend(now, bytes, window, was_idle);\n", "            LAB[2].fetch_add(missed, Ordering::Relaxed);\n"),
    ("        let is_unused = !is_small && !self.usage.fills(window);\n", "        LAB[3].fetch_add(u64::from(is_unused), Ordering::Relaxed);\n"),
]
STATE_PLACE = "    /// A new stream only we send on.\n"
PLACE = "    pub const ALPN: &str = ALPN;\n"

side, which = pathlib.Path(sys.argv[1]), sys.argv[2]
dial = (side / "src/client/transport/h3/dial.rs").read_text()
if ("congestion::cubic" in dial) != (which == "new"):
    sys.exit(f"{side} is not {which}")
path = side / "crates/quic/src/testing.rs"
text = path.read_text()
if text.count(PLACE) != 1:
    sys.exit(f"{path} is not as expected")
path.write_text(text.replace(PLACE, PLACE + SERVER))
path = side / "crates/quic/src/machine.rs"
text = path.read_text()
if text.count(STATE_PLACE) != 1:
    sys.exit(f"{path} is not as expected")
used = "crate::used::lab_used(self.connection.congestion_state().clone_box())" if which == "new" else '""'
path.write_text(text.replace(STATE_PLACE, STATE.replace("LAB_USED", used) + STATE_PLACE))
if which == "new":
    path = side / "crates/quic/src/used.rs"
    text = path.read_text()
    for place, count in [] if "bare" in sys.argv else COUNTS:
        if text.count(place) != 1:
            sys.exit(f"{path} is not as expected: {place}")
        text = text.replace(place, place + count)
    tests = "#[cfg(test)]\nmod tests {"
    if text.count(tests) != 1:
        sys.exit(f"{path} has no tests")
    path.write_text(text.replace(tests, USED + tests))
    path = side / "crates/quic/src/recovery.rs"
    path.write_text(path.read_text() + INNER)
test = (pathlib.Path(__file__).parent / "clock.rs").read_text()
test += f"""
fn congestion() -> Arc<dyn zray_quic::congestion::ControllerFactory + Send + Sync> {{
    {CONGESTION[which]}
}}
"""
(side / "crates/quic-tokio/tests/clock.rs").write_text(test)
