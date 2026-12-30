//! HTTP/3 answers that the server breaks off, over our QUIC in virtual time.

use std::time::{Duration, Instant};

use zray_http3::connection::Connection;
use zray_http3::message;
use zray_http3::qpack::NeverIndex;
use zray_machine::{Env, SeededRandom, varint};
use zray_quic::testing::Server;
use zray_quic::{Event, Quic, Read, StreamId, VarInt};

const KIB: u32 = 1024;
/// One connection, and one stream of it.
const WINDOWS: [u32; 2] = [150 * KIB, 60 * KIB];

struct World {
    now: Instant,
    random: SeededRandom,
    quic: Quic,
    http: Connection<StreamId>,
    server: Server,
    is_connected: bool,
}

impl World {
    /// Every answer has more than HTTP/3 takes ahead of its reader and QUIC holds behind it.
    fn new() -> Self {
        let mut answer = message::request(&[(":status", b"200", NeverIndex(false))]);
        varint::put(&mut answer, 0);
        varint::put(&mut answer, 1_000_000);
        answer.resize(answer.len() + 1_000_000, 7);
        let now = Instant::now();
        let mut random = SeededRandom(1);
        let mut env = Env {
            now,
            unix_time: Duration::ZERO,
            random: &mut random,
        };
        let quic = Server::client_holding(WINDOWS, &mut env);
        Self {
            now,
            random,
            quic,
            http: Connection::new(),
            server: Server::answering(answer, u32::MAX),
            is_connected: false,
        }
    }

    /// A line without losses that takes a millisecond.
    fn run(&mut self, turns: usize) {
        for _ in 0..turns {
            self.now += Duration::from_millis(1);
            let mut env = Env {
                now: self.now,
                unix_time: Duration::ZERO,
                random: &mut self.random,
            };
            for datagram in self.server.run(self.now) {
                self.quic.receive(&mut env, datagram);
            }
            self.quic.advance(&mut env);
            while let Some(event) = self.quic.poll_event() {
                self.is_connected |= matches!(event, Event::Connected);
            }
            if self.is_connected {
                self.http.advance(&mut self.quic).unwrap();
            }
            while let Some(transmit) = self.quic.transmit(&mut env) {
                self.server.receive(self.now, transmit.datagram);
            }
        }
    }

    /// Asks `rounds` times for an answer that is broken off before anybody reads it, then for eight at once.
    /// How much of these lies in QUIC.
    fn may_come(mut self, rounds: u32) -> usize {
        self.run(100);
        let fields = [(":method", "GET"), (":path", "/")];
        let fields = fields.map(|(name, value)| (name.to_owned(), value.to_owned()));
        for _ in 0..rounds {
            let id = self.http.request(&fields, true, &mut self.quic);
            self.run(200);
            self.server.break_off();
            self.run(20);
            self.http.forget(id, &mut self.quic);
        }
        for _ in 0..8 {
            self.http.request(&fields, true, &mut self.quic);
        }
        self.run(2000);
        let mut count = 0;
        for index in rounds..rounds + 8 {
            let stream = VarInt::from_u32(index * 4).into();
            while let Read::Data(data) = self.quic.read(stream, usize::MAX) {
                count += data.len();
            }
        }
        count
    }
}

#[test]
fn answers_broken_off_do_not_widen_the_window() {
    let (fresh, later) = (World::new().may_come(0), World::new().may_come(100));
    println!("{fresh} bytes may come, after 100 answers {later}");
    // The server hears of new room only when it is an eighth of the window.
    let window = WINDOWS[0] as usize;
    for count in [fresh, later] {
        assert!((window * 7 / 8..=window).contains(&count), "{count}");
    }
}
