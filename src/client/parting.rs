//! The end of a connection whose server does not end it.
//!
//! WebSocket, HTTPUpgrade and XHTTP's `packet-up` cannot tell the server that our side is done,
//! and Xray before 26.7.28 leaves Shadowsocks 2022 open when told. The application, done and with
//! the whole answer in its hands, would wait for the end forever. So the end is made here, once
//! the answer has been silent long enough. A target that is only slow must not be cut: how long
//! is enough depends on what it has said, and the count begins when all of ours has arrived.
//!
//! Where the end travels both ways a silent server may still be waiting for its target. But the
//! path may also have died, with a change of network for one, and then the server's end never
//! comes: such a connection is given up as well, later, and as a failure. Nobody can say that the
//! answer was whole.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Waker;
use std::time::{Duration, Instant};

use zray_machine::{DialError, Duplex, Reason, Stage};

use super::settings::{Protocol, ShadowsocksMethod, StreamServer, Transport, XhttpMode};
use super::transport::xhttp;

/// Silence after an answer that went on after our end.
const AFTER_ANSWER: Duration = Duration::from_secs(7);

/// Silence when all that came was before our end. It may have been about something else
/// (`100 Continue`), and the target may still be working on what it was sent.
const AFTER_EARLIER_ANSWER: Duration = Duration::from_secs(30);

/// Silence after our end that nobody waits out, answer or not: a forgotten connection costs a
/// socket. It is a failure, not an end: nobody has seen the whole answer.
const FORGOTTEN: Duration = Duration::from_secs(300);

/// The same when the network has changed since the server was heard: most likely nobody is there.
const AFTER_CHANGE: Duration = Duration::from_secs(30);

/// How often to look whether everything has arrived.
const LOOK: Duration = Duration::from_secs(1);

/// Whether the server learns of our end and answers it with its own.
pub fn is_end_answered(server: &StreamServer) -> bool {
    let is_2022 = matches!(&server.protocol, Protocol::Shadowsocks(settings) if matches!(
        settings.method,
        ShadowsocksMethod::Blake3Aes128Gcm2022
            | ShadowsocksMethod::Blake3Aes256Gcm2022
            | ShadowsocksMethod::Blake3Chacha20Poly1305_2022
    ));
    let is_carried = match &server.transport {
        Transport::WebSocket(_) | Transport::HttpUpgrade { .. } => false,
        Transport::Xhttp(settings) => xhttp::mode(settings.mode, &server.security)
            .is_ok_and(|mode| mode != XhttpMode::PacketUp),
        Transport::Raw
        | Transport::RawHttp { .. }
        | Transport::Grpc(_)
        | Transport::Http2 { .. } => true,
    };
    is_carried && !is_2022
}

/// What the connections of one server hear about the network.
#[derive(Debug, Default)]
pub struct Network {
    changes: AtomicU64,
    /// Those who wait for a server's end.
    waiting: Mutex<Waiting>,
}

#[derive(Debug, Default)]
struct Waiting {
    next: u64,
    wakers: BTreeMap<u64, Waker>,
}

impl Network {
    /// Connections made before may be dead, or not.
    pub fn changed(&self) {
        self.changes.fetch_add(1, Ordering::Relaxed);
        let wakers: Vec<Waker> = self.waiting().wakers.values().cloned().collect();
        wakers.into_iter().for_each(Waker::wake);
    }

    fn changes(&self) -> u64 {
        self.changes.load(Ordering::Relaxed)
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A place among those who wait; given back when dropped.
#[derive(Debug)]
struct Place {
    network: Arc<Network>,
    number: u64,
}

impl Place {
    fn take(network: &Arc<Network>, waker: &Waker) -> Self {
        let mut waiting = network.waiting();
        let number = waiting.next;
        waiting.next += 1;
        waiting.wakers.insert(number, waker.clone());
        drop(waiting);
        Self {
            network: network.clone(),
            number,
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.network.waiting().wakers.remove(&self.number);
    }
}

/// Watches one connection.
#[derive(Debug)]
pub struct Parting {
    /// See [`is_end_answered`].
    is_end_answered: bool,
    network: Arc<Network>,
    /// The changes of the network when the server was heard last.
    heard_after: u64,
    /// Since when we wait on a network that is not the one the server was heard on.
    changed_since: Option<Instant>,
    place: Option<Place>,
    /// After such a silence the answer counts as whole; `None`: nothing came.
    patience: Option<Duration>,
    /// Since when the server is silent and the application waits.
    silent_since: Option<Instant>,
    /// Since when, besides, everything we sent has arrived.
    arrived_since: Option<Instant>,
    looks_at: Option<Instant>,
    is_over: bool,
}

impl Parting {
    pub fn new(is_end_answered: bool, network: Arc<Network>) -> Self {
        Self {
            is_end_answered,
            heard_after: network.changes(),
            network,
            changed_since: None,
            place: None,
            patience: None,
            silent_since: None,
            arrived_since: None,
            looks_at: None,
            is_over: false,
        }
    }

    /// Called after the layers. `is_answer`: they have just given the application something;
    /// `has_arrived`: nothing of ours is still on its way, as far as anybody knows. Ends `app`
    /// when it is time. `waker` is woken when the network changes.
    pub fn advance(
        &mut self,
        waker: &Waker,
        now: Instant,
        app: &mut Duplex,
        is_answer: bool,
        has_arrived: bool,
    ) -> Result<(), DialError> {
        if is_answer {
            self.heard_after = self.network.changes();
            self.changed_since = None;
            self.patience = Some(if app.up.is_ended() && !self.is_end_answered {
                AFTER_ANSWER
            } else {
                AFTER_EARLIER_ANSWER
            });
        }
        // An application that reads slowly is not a silent server.
        let is_waiting = app.up.is_finished() && app.down.is_empty() && !app.down.is_ended();
        if is_answer || !is_waiting {
            self.silent_since = None;
            self.arrived_since = None;
        }
        self.looks_at = None;
        if !is_waiting {
            self.place = None;
            return Ok(());
        }
        // The place first: a change right after the look at the count must wake us.
        self.place
            .get_or_insert_with(|| Place::take(&self.network, waker));
        let mut forgotten_at = *self.silent_since.get_or_insert(now) + FORGOTTEN;
        // What is still on its way is not judged by the server's silence.
        if self.network.changes() != self.heard_after && has_arrived {
            let since = *self.changed_since.get_or_insert(now);
            forgotten_at = forgotten_at.min(since + AFTER_CHANGE);
        } else {
            self.changed_since = None;
        }
        if now >= forgotten_at {
            return Err(given_up());
        }
        let mut looks_at = forgotten_at;
        if let Some(patience) = self.patience {
            looks_at = if has_arrived {
                *self.arrived_since.get_or_insert(now) + patience
            } else {
                self.arrived_since = None;
                now + LOOK
            };
            if now >= looks_at {
                if self.is_end_answered {
                    return Err(given_up());
                }
                self.is_over = true;
                app.down.finish();
                return Ok(());
            }
        }
        self.looks_at = Some(looks_at.min(forgotten_at));
        Ok(())
    }

    /// The end was made: whatever else the server says is late.
    pub const fn is_over(&self) -> bool {
        self.is_over
    }

    pub const fn wake_at(&self) -> Option<Instant> {
        self.looks_at
    }
}

fn given_up() -> DialError {
    DialError::new(
        Stage::Proxy,
        Reason::Timeout,
        "the server went silent after our end and did not end the connection",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Bed {
        start: Instant,
        network: Arc<Network>,
        parting: Parting,
        app: Duplex,
        has_arrived: bool,
    }

    impl Bed {
        /// Where the end does not travel.
        fn new() -> Self {
            Self::with(false)
        }

        fn with(is_end_answered: bool) -> Self {
            let network = Arc::<Network>::default();
            Self {
                start: Instant::now(),
                parting: Parting::new(is_end_answered, network.clone()),
                network,
                app: Duplex::default(),
                has_arrived: true,
            }
        }

        /// Whether the application sees the end, and when to look again.
        fn at(&mut self, seconds: u64) -> Result<(bool, Option<u64>), Reason> {
            self.step(seconds, false)
        }

        /// The application reads the answer as soon as it comes.
        fn answer_at(&mut self, seconds: u64) {
            self.app.down.push_slice(b"answer");
            assert_eq!(self.step(seconds, true), Ok((false, None)));
            self.app.down.pop();
        }

        fn step(&mut self, seconds: u64, is_answer: bool) -> Result<(bool, Option<u64>), Reason> {
            let now = self.start + Duration::from_secs(seconds);
            self.parting
                .advance(
                    Waker::noop(),
                    now,
                    &mut self.app,
                    is_answer,
                    self.has_arrived,
                )
                .map_err(|error| error.reason)?;
            let wake = self.parting.wake_at().map(|at| (at - self.start).as_secs());
            assert_eq!(self.app.down.is_finished(), self.parting.is_over());
            Ok((self.app.down.is_finished(), wake))
        }
    }

    #[test]
    fn a_silent_server_is_left_after_its_answer() {
        let mut bed = Bed::new();
        bed.app.up.finish();
        assert_eq!(bed.at(0), Ok((false, Some(300))));
        bed.app.down.push_slice(b"answer");
        // Unread, however long.
        assert_eq!(bed.step(1, true), Ok((false, None)));
        assert_eq!(bed.at(1_000), Ok((false, None)));
        bed.app.down.pop();
        assert_eq!(bed.at(1_001), Ok((false, Some(1_008))));
        // It goes on: the silence starts anew.
        bed.answer_at(1_007);
        assert_eq!(bed.at(1_007), Ok((false, Some(1_014))));
        assert_eq!(bed.at(1_013), Ok((false, Some(1_014))));
        assert_eq!(bed.at(1_014), Ok((true, None)));
    }

    #[test]
    fn a_target_that_has_not_answered_the_end_gets_longer() {
        let mut bed = Bed::new();
        bed.answer_at(0);
        // The application is not done.
        assert_eq!(bed.at(1_000), Ok((false, None)));
        bed.app.up.finish();
        assert_eq!(bed.at(1_001), Ok((false, Some(1_031))));
        bed.answer_at(1_030);
        assert_eq!(bed.at(1_030), Ok((false, Some(1_037))));
        assert_eq!(bed.at(1_037), Ok((true, None)));
    }

    /// The upload takes longer than any patience, and the answer comes after it.
    #[test]
    fn a_slow_upload_is_not_cut() {
        let mut bed = Bed::new();
        bed.answer_at(0);
        bed.app.up.finish();
        bed.has_arrived = false;
        for second in 1..100 {
            assert_eq!(bed.at(second), Ok((false, Some(second + 1))));
        }
        bed.has_arrived = true;
        assert_eq!(bed.at(100), Ok((false, Some(130))));
        assert_eq!(bed.at(129), Ok((false, Some(130))));
        bed.answer_at(129);
        assert_eq!(bed.at(136), Ok((false, Some(143))));
        assert_eq!(bed.at(143), Ok((true, None)));
    }

    #[test]
    fn a_forgotten_connection_is_a_failure() {
        // Without an answer, and with an upload nobody confirms.
        for has_answer in [false, true] {
            let mut bed = Bed::new();
            if has_answer {
                bed.answer_at(0);
            }
            bed.has_arrived = false;
            assert_eq!(bed.at(1_000), Ok((false, None)));
            bed.app.up.finish();
            assert!(bed.at(1_000).is_ok());
            assert!(bed.at(1_299).is_ok_and(|(_, wake)| wake == Some(1_300)));
            assert_eq!(bed.at(1_300), Err(Reason::Timeout));
            assert!(!bed.app.down.is_ended());
        }
    }

    #[test]
    fn the_servers_own_end_stops_the_count() {
        let mut bed = Bed::new();
        bed.app.up.finish();
        assert_eq!(bed.at(0), Ok((false, Some(300))));
        bed.app.down.finish();
        let end = bed.start + Duration::from_secs(1_000);
        let waker = Waker::noop();
        bed.parting
            .advance(waker, end, &mut bed.app, false, true)
            .unwrap();
        assert_eq!(bed.parting.wake_at(), None);
    }

    /// Where the end travels, pauses in the answer are nobody's end, and a silence is no whole
    /// answer.
    #[test]
    fn a_server_that_could_have_ended_is_given_up_later() {
        let mut bed = Bed::with(true);
        bed.app.up.finish();
        assert_eq!(bed.at(0), Ok((false, Some(300))));
        for second in [10, 39, 68] {
            bed.answer_at(second);
            assert_eq!(bed.at(second), Ok((false, Some(second + 30))));
        }
        assert_eq!(bed.at(97), Ok((false, Some(98))));
        assert_eq!(bed.at(98), Err(Reason::Timeout));
        assert!(!bed.app.down.is_ended());
    }

    #[test]
    fn a_change_of_network_shortens_the_wait() {
        for is_end_answered in [false, true] {
            // While we wait, and before the application left.
            let mut bed = Bed::with(is_end_answered);
            bed.app.up.finish();
            assert_eq!(bed.at(0), Ok((false, Some(300))));
            bed.network.changed();
            assert_eq!(bed.at(100), Ok((false, Some(130))));
            bed.network.changed();
            assert_eq!(bed.at(110), Ok((false, Some(130))));
            assert_eq!(bed.at(130), Err(Reason::Timeout));

            let mut bed = Bed::with(is_end_answered);
            bed.network.changed();
            assert_eq!(bed.at(50), Ok((false, None)));
            bed.app.up.finish();
            assert_eq!(bed.at(60), Ok((false, Some(90))));
            // Heard after all: the old way works.
            bed.answer_at(80);
            let patience = if is_end_answered { 30 } else { 7 };
            assert_eq!(bed.at(80), Ok((false, Some(80 + patience))));
        }
    }

    #[test]
    fn a_change_of_network_does_not_hurry_an_upload() {
        let mut bed = Bed::with(true);
        bed.app.up.finish();
        bed.has_arrived = false;
        bed.network.changed();
        assert_eq!(bed.at(0), Ok((false, Some(300))));
        assert_eq!(bed.at(100), Ok((false, Some(300))));
        bed.has_arrived = true;
        assert_eq!(bed.at(110), Ok((false, Some(140))));
    }

    #[test]
    fn those_who_wait_hear_of_a_change_and_leave_nothing() {
        use std::sync::atomic::AtomicUsize;
        use std::task::Wake;

        #[derive(Default)]
        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let network = Arc::<Network>::default();
        let count = Arc::<Count>::default();
        let waker = Waker::from(count.clone());
        let mut parting = Parting::new(true, network.clone());
        let mut app = Duplex::default();
        let now = Instant::now();
        parting.advance(&waker, now, &mut app, false, true).unwrap();
        network.changed();
        assert_eq!(count.0.load(Ordering::Relaxed), 0, "nothing to wait for");
        app.up.finish();
        for _ in 0..3 {
            parting.advance(&waker, now, &mut app, false, true).unwrap();
        }
        network.changed();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert_eq!(network.waiting().wakers.len(), 1);
        drop(parting);
        assert!(network.waiting().wakers.is_empty());
    }

    #[test]
    fn the_link_tells_where_ends_are_answered() {
        const VLESS: &str = "vless://5b0c4a8e-93f1-4d27-8c6a-1f2e3d4c5b6a@192.0.2.1:443\
                             ?encryption=none&security=tls&sni=front.test";
        for (link, expected) in [
            (VLESS.to_owned(), true),
            (format!("{VLESS}&type=grpc&serviceName=a"), true),
            (format!("{VLESS}&type=xhttp&mode=stream-one"), true),
            (format!("{VLESS}&type=xhttp"), false),
            (format!("{VLESS}&type=ws"), false),
            (format!("{VLESS}&type=httpupgrade"), false),
            (
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@192.0.2.1:8388".to_owned(),
                true,
            ),
            (
                "ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@192.0.2.1:8388"
                    .to_owned(),
                false,
            ),
        ] {
            let settings = crate::link::Link::parse(&link).unwrap().settings;
            let crate::client::ServerSettings::Stream(server) = settings else {
                panic!("not a stream server");
            };
            assert_eq!(is_end_answered(&server), expected, "{link}");
        }
    }
}
