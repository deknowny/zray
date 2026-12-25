//! One client's connection from its first byte to its end.
//!
//! The machine reads the request, asks for the target and then passes bytes both ways. It never
//! waits by itself: call [`Connection::advance`] when a pipe has changed or [`Connection::wake_at`]
//! has come. Backpressure is the pipes': while one is full nothing is taken for it.
//!
//! What has left a pipe counts as delivered. So the driver takes bytes out only as the socket
//! accepts them, or does not call [`Connection::advance`] while it still holds some: otherwise
//! [`End::Done`] comes too early and they are lost without an error.
//!
//! A target that takes no more may still have something to say. Then the driver empties the pipe
//! to it, finishes that pipe and goes on.
//!
//! For UDP the pipes of the target carry the same stream as those of the client, see
//! [`datagrams`](crate::datagrams), and so for Mux, see [`sessions`](crate::sessions). UDP has no end
//! of its own, so silence is how it usually ends.

use std::sync::Arc;
use std::time::{Duration, Instant};

use zray_machine::{Duplex, Pipe};

use crate::request::{Order, Refusal, read_order, read_user};
use crate::users::{User, UserId, Users};

/// The version, and extras of no length.
const ANSWER: [u8; 2] = [0, 0];

/// How long a connection may wait for what.
#[derive(Clone, Copy, Debug)]
pub struct Patience {
    /// For the whole request, counted from the start: a byte now and then does not prolong it.
    pub request: Duration,
    /// For any byte in either direction, read or written out, or the end of one.
    pub idle: Duration,
    /// In place of `idle` for UDP, which has no end: every question to a DNS server keeps its
    /// connection for so long. No other limit after the request is longer for UDP.
    pub idle_udp: Duration,
    /// The same, once the client is done and only the target may speak.
    pub after_client: Duration,
    /// The same, once the target is done and only the client may speak.
    pub after_target: Duration,
    /// For either reader to take something, once both sides are done and only the last bytes are
    /// left to write out.
    pub last_bytes: Duration,
}

/// What the driver has to do.
#[derive(Debug, Eq, PartialEq)]
pub enum Step {
    /// Nothing until a pipe changes or the time comes.
    Wait,
    /// Find a way to the target, then call [`Connection::opened`]. Returned once.
    Open(Order),
    /// Close both sides at once. After [`End::Done`] everything was delivered: close in the usual
    /// way, not with a reset. After the others what is still in the pipes is not worth waiting for.
    Close(End),
}

/// Why a connection is over.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum End {
    #[error("both sides are done")]
    Done,
    #[error("the request was not complete in time")]
    SlowRequest,
    #[error("{0}")]
    Refused(#[from] Refusal),
    #[error("unknown user")]
    Stranger,
    #[error("the user was removed")]
    Removed,
    #[error("nothing was sent for too long")]
    Idle,
    #[error("the last bytes were not taken")]
    NotRead,
}

/// Bytes of the application that were taken to be passed on. Whether they arrived is not known. Of
/// UDP the lengths count too, two bytes for a datagram, and of Mux all frames.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Traffic {
    pub up: u64,
    pub down: u64,
}

#[derive(Debug)]
pub struct Connection {
    patience: Patience,
    stage: Stage,
    user: Option<Arc<User>>,
    /// The start, then the last byte or the end of one direction.
    since: Instant,
    /// Bytes ever taken out of the pipes to the readers.
    written: u64,
    traffic: Traffic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    User,
    Order,
    /// The driver looks for a way to the target. How long is its business.
    Opening,
    Open,
    Over(End),
}

impl Connection {
    #[must_use]
    pub const fn new(patience: Patience, now: Instant) -> Self {
        Self {
            patience,
            stage: Stage::User,
            user: None,
            since: now,
            written: 0,
            traffic: Traffic { up: 0, down: 0 },
        }
    }

    /// Whose connection it is, once that is known.
    #[must_use]
    pub const fn user(&self) -> Option<&Arc<User>> {
        self.user.as_ref()
    }

    /// Whether the client has not proved yet that it may be here.
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        self.user.is_none()
    }

    /// What was passed on since the last call.
    pub fn take_traffic(&mut self) -> Traffic {
        std::mem::take(&mut self.traffic)
    }

    /// Does whatever is possible now. In both pairs `up` is on its way from the client to the
    /// target and `down` back. `find` looks in the list of users, and is called once at most in the
    /// life of the connection.
    pub fn advance(
        &mut self,
        now: Instant,
        find: impl FnOnce(&UserId) -> Option<Arc<User>>,
        client: &mut Duplex,
        target: &mut Duplex,
    ) -> Step {
        match self.turn(now, find, client, target) {
            Ok(step) => step,
            Err(end) => {
                self.stage = Stage::Over(end);
                Step::Close(end)
            }
        }
    }

    fn turn(
        &mut self,
        now: Instant,
        find: impl FnOnce(&UserId) -> Option<Arc<User>>,
        client: &mut Duplex,
        target: &mut Duplex,
    ) -> Result<Step, End> {
        if self.stage == Stage::User
            && let Some(id) = read_user(&mut client.up)?
        {
            self.user = Some(find(&id).ok_or(End::Stranger)?);
            self.stage = Stage::Order;
        }
        if self.stage == Stage::Order
            && let Some(order) = read_order(&mut client.up)?
        {
            if matches!(order, Order::Udp(_)) {
                let patience = &mut self.patience;
                patience.idle = patience.idle_udp;
                patience.after_client = patience.after_client.min(patience.idle_udp);
            }
            self.stage = Stage::Opening;
            return Ok(Step::Open(order));
        }
        match self.stage {
            Stage::Over(end) => return Err(end),
            Stage::Open => self.pass(now, client, target)?,
            Stage::User | Stage::Order | Stage::Opening => {}
        }
        match self.wake_at() {
            Some(time) if time <= now => Err(match self.stage {
                Stage::Open if target.up.is_ended() && client.down.is_ended() => End::NotRead,
                Stage::Open => End::Idle,
                _ => End::SlowRequest,
            }),
            _ => Ok(Step::Wait),
        }
    }

    fn pass(&mut self, now: Instant, client: &mut Duplex, target: &mut Duplex) -> Result<(), End> {
        let was_done = (target.up.is_ended(), client.down.is_ended());
        let up = forward(&mut client.up, &mut target.up);
        let down = forward(&mut target.down, &mut client.down);
        self.traffic.up += up;
        self.traffic.down += down;
        let is_done = (target.up.is_ended(), client.down.is_ended());
        // A slow reader is not silence: bytes go out although none come in.
        let written = target.up.removed() + client.down.removed();
        if up + down > 0 || is_done != was_done || written != self.written {
            self.since = now;
            self.written = written;
        }
        // How long silence may last depends on who may still speak.
        match is_done {
            (true, true) if target.up.is_empty() && client.down.is_empty() => {
                return Err(End::Done);
            }
            (true, true) => self.patience.idle = self.patience.last_bytes,
            (true, false) => self.patience.idle = self.patience.after_client,
            (false, true) => self.patience.idle = self.patience.after_target,
            (false, false) => {}
        }
        Ok(())
    }

    /// The user is not in the list any more: the next [`Connection::advance`] closes the
    /// connection, whatever it is doing. Call it right away, nothing else may wake a silent
    /// connection for long. Whoever changes the list calls it for all connections of
    /// [`Removed::users`](crate::users::Removed::users).
    pub fn remove(&mut self) {
        if !matches!(self.stage, Stage::Over(_)) {
            self.stage = Stage::Over(End::Removed);
        }
    }

    /// The target is connected. The user is checked again: removed while the way was looked for
    /// means removed. After it call [`Connection::advance`].
    pub fn opened(&mut self, now: Instant, users: &Users, client: &mut Duplex) {
        if self.stage != Stage::Opening {
            return;
        }
        let is_current = |user: &Arc<User>| users.is_current(user);
        if self.user.as_ref().is_some_and(is_current) {
            client.down.push_slice(&ANSWER);
            self.since = now;
            self.stage = Stage::Open;
        } else {
            self.stage = Stage::Over(End::Removed);
        }
    }

    /// Something moved behind the pipes of the target, which is no silence either: sessions of Mux
    /// hold bytes of their own.
    pub fn stir(&mut self, now: Instant) {
        if self.stage == Stage::Open {
            self.since = now;
        }
    }

    /// When to call [`Connection::advance`] even if nothing arrives.
    #[must_use]
    pub fn wake_at(&self) -> Option<Instant> {
        match self.stage {
            Stage::User | Stage::Order => Some(self.since + self.patience.request),
            Stage::Open => Some(self.since + self.patience.idle),
            Stage::Opening | Stage::Over(_) => None,
        }
    }
}

/// Moves what there is room for, and the end behind it; returns how many bytes.
fn forward(from: &mut Pipe, to: &mut Pipe) -> u64 {
    let before = from.len();
    from.forward(to);
    (before - from.len()) as u64
}

#[cfg(test)]
mod tests {
    use zray_machine::{Host, Target};

    use super::*;

    const ID: &str = "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f358";
    const SECOND: Duration = Duration::from_secs(1);
    const PATIENCE: Patience = Patience {
        request: Duration::from_secs(4),
        idle: Duration::from_secs(100),
        idle_udp: Duration::from_secs(15),
        after_client: Duration::from_secs(20),
        after_target: Duration::from_secs(10),
        last_bytes: Duration::from_secs(5),
    };

    /// A connection with both its sides in hand.
    struct Bench {
        machine: Connection,
        users: Users,
        now: Instant,
        client: Duplex,
        target: Duplex,
    }

    impl Bench {
        fn new() -> Self {
            let now = Instant::now();
            let mut users = Users::default();
            users.add(vec![User::new("a", ID).unwrap()]).unwrap();
            Self {
                machine: Connection::new(PATIENCE, now),
                users,
                now,
                client: Duplex::default(),
                target: Duplex::default(),
            }
        }

        /// After the request and `data` behind it, with the target connected.
        fn open(data: &[u8]) -> Self {
            let mut bench = Self::new();
            bench.client.up.push_slice(&request());
            bench.client.up.push_slice(data);
            assert_eq!(bench.advance(), Step::Open(order()));
            bench.opened();
            assert_eq!(bench.advance(), Step::Wait);
            bench
        }

        fn advance(&mut self) -> Step {
            let (client, target) = (&mut self.client, &mut self.target);
            let find = |id: &UserId| self.users.find(id).cloned();
            self.machine.advance(self.now, find, client, target)
        }

        fn opened(&mut self) {
            self.machine.opened(self.now, &self.users, &mut self.client);
        }

        /// Goes on until just before the machine wants to wake up, then until that time.
        fn sleep(&mut self, expected: Duration) -> Step {
            let wake_at = self.machine.wake_at().unwrap();
            assert_eq!(wake_at - self.now, expected);
            self.now = wake_at - Duration::from_millis(1);
            assert_eq!(self.advance(), Step::Wait);
            self.now = wake_at;
            self.advance()
        }
    }

    fn request() -> Vec<u8> {
        let mut out = vec![0];
        let id = ID.replace('-', "");
        out.extend((0..16).map(|at| u8::from_str_radix(&id[2 * at..][..2], 16).unwrap()));
        out.extend_from_slice(&[0, 1, 1, 187, 1, 192, 0, 2, 7]);
        out
    }

    fn order() -> Order {
        Order::Tcp(Target::new(Host::parse("192.0.2.7"), 443))
    }

    fn all(pipe: &mut Pipe) -> Vec<u8> {
        let length = pipe.len();
        pipe.take(length).unwrap().to_vec()
    }

    #[test]
    fn what_moves_behind_the_pipes_is_no_silence() {
        let mut bench = Bench::open(b"");
        bench.now += PATIENCE.idle - SECOND;
        bench.machine.stir(bench.now);
        assert_eq!(bench.sleep(PATIENCE.idle), Step::Close(End::Idle));
        bench.machine.stir(bench.now);
        assert_eq!(bench.advance(), Step::Close(End::Idle));
    }

    #[test]
    fn bytes_pass_both_ways_and_are_counted() {
        let mut bench = Bench::open(b"hello");
        assert_eq!(bench.machine.user().unwrap().email(), "a");
        assert_eq!(all(&mut bench.target.up), b"hello");
        assert_eq!(all(&mut bench.client.down), ANSWER);
        bench.target.down.push_slice(b"world!");
        assert_eq!(bench.advance(), Step::Wait);
        assert_eq!(all(&mut bench.client.down), b"world!");
        assert_eq!(bench.machine.take_traffic(), Traffic { up: 5, down: 6 });
        assert_eq!(bench.machine.take_traffic(), Traffic::default());
    }

    #[test]
    fn nothing_is_passed_before_the_target_is_connected() {
        let mut bench = Bench::new();
        bench.client.up.push_slice(&request());
        bench.client.up.push_slice(b"hello");
        assert_eq!(bench.advance(), Step::Open(order()));
        assert_eq!(bench.advance(), Step::Wait);
        assert_eq!(bench.machine.wake_at(), None);
        assert!(bench.target.up.is_empty() && bench.client.down.is_empty());
    }

    #[test]
    fn each_side_ends_separately() {
        let mut bench = Bench::open(b"question");
        bench.client.up.finish();
        assert_eq!(bench.advance(), Step::Wait);
        assert!(bench.target.up.is_ended() && !bench.client.down.is_ended());
        bench.target.down.push_slice(b"answer");
        bench.target.down.finish();
        // Not before both have their bytes.
        assert_eq!(bench.advance(), Step::Wait);
        assert_eq!(all(&mut bench.target.up), b"question");
        assert_eq!(bench.advance(), Step::Wait);
        assert_eq!(all(&mut bench.client.down), b"\0\0answer");
        assert_eq!(bench.advance(), Step::Close(End::Done));
        assert_eq!(bench.advance(), Step::Close(End::Done));
    }

    #[test]
    fn an_end_waits_for_the_bytes_before_it() {
        let mut bench = Bench::open(b"");
        let size = 1_000_000;
        bench.target.down.push_slice(&vec![7; size]);
        bench.target.down.push_slice(&vec![8; size]);
        bench.target.down.finish();
        bench.client.up.finish();
        let mut got = 0;
        while bench.advance() == Step::Wait {
            let read = all(&mut bench.client.down).len();
            assert!(read > 0);
            got += read;
        }
        assert_eq!(got, 2 + 2 * size);
        assert_eq!(bench.advance(), Step::Close(End::Done));
    }

    #[test]
    fn a_slow_reader_gets_everything() {
        for is_client_done in [false, true] {
            let mut bench = Bench::open(b"");
            bench.target.down.push_slice(&[7; 30_000]);
            bench.target.down.finish();
            if is_client_done {
                bench.client.up.finish();
            }
            assert_eq!(bench.advance(), Step::Wait);
            // Longer than any limit after the end of the target.
            while !bench.client.down.is_empty() {
                assert_eq!(bench.advance(), Step::Wait);
                bench.client.down.skip(1000);
                bench.now += SECOND;
            }
            if is_client_done {
                assert_eq!(bench.advance(), Step::Close(End::Done));
            } else {
                assert_eq!(bench.advance(), Step::Wait);
                assert_eq!(bench.sleep(PATIENCE.after_target), Step::Close(End::Idle));
            }
        }
    }

    #[test]
    fn last_bytes_nobody_takes_do_not_hold_a_connection_forever() {
        let mut bench = Bench::open(b"question");
        bench.target.down.finish();
        bench.client.up.finish();
        assert_eq!(bench.advance(), Step::Wait);
        assert_eq!(bench.sleep(PATIENCE.last_bytes), Step::Close(End::NotRead));
    }

    #[test]
    fn a_removed_user_loses_an_open_connection() {
        let mut bench = Bench::open(b"");
        bench.target.down.push_slice(b"secret");
        bench.machine.remove();
        assert_eq!(bench.advance(), Step::Close(End::Removed));
        assert_eq!(all(&mut bench.client.down), ANSWER);
    }

    #[test]
    fn a_reader_that_does_not_read_stops_the_writer() {
        let mut bench = Bench::open(b"");
        let room = bench.target.up.room();
        while bench.client.up.room() > 0 {
            bench.client.up.push_slice(&[7; 1000]);
            bench.advance();
        }
        // One chunk may overshoot.
        assert!(bench.target.up.len() < room + 1000);
        // The other direction does not mind.
        bench.target.down.push_slice(b"news");
        bench.advance();
        assert_eq!(all(&mut bench.client.down), b"\0\0news");
    }

    #[test]
    fn a_request_has_a_limit_from_the_start() {
        let mut bench = Bench::new();
        for byte in &request()[..20] {
            bench.client.up.push_slice(&[*byte]);
            assert_eq!(bench.advance(), Step::Wait);
            bench.now += SECOND / 10;
        }
        assert!(!bench.machine.is_unknown());
        let step = bench.sleep(PATIENCE.request - 2 * SECOND);
        assert_eq!(step, Step::Close(End::SlowRequest));
        assert_eq!(bench.machine.wake_at(), None);
        assert!(bench.client.down.is_empty());
    }

    #[test]
    fn udp_is_a_stream_of_datagrams() {
        let mut bench = Bench::new();
        let mut udp = request();
        udp[18] = 2;
        bench.client.up.push_slice(&udp);
        bench.client.up.push_slice(&[0, 1, 9]);
        let target = Target::new(Host::parse("192.0.2.7"), 443);
        assert_eq!(bench.advance(), Step::Open(Order::Udp(target)));
        bench.opened();
        assert_eq!(bench.advance(), Step::Wait);
        assert_eq!(all(&mut bench.target.up), [0, 1, 9]);
        // It has a limit of its own, and the client's end does not make it longer.
        bench.client.up.finish();
        assert_eq!(bench.advance(), Step::Wait);
        assert_eq!(bench.sleep(PATIENCE.idle_udp), Step::Close(End::Idle));
    }

    #[test]
    fn strangers_and_bad_requests_hear_nothing() {
        let mut stranger = request();
        stranger[16] ^= 1;
        let mut version = request();
        version[0] = 1;
        let mut command = request();
        command[18] = 9;
        for (request, end) in [
            (stranger, End::Stranger),
            (version, End::Refused(Refusal::Version)),
            (command, End::Refused(Refusal::Command)),
        ] {
            let mut bench = Bench::new();
            bench.client.up.push_slice(&request);
            assert_eq!(bench.advance(), Step::Close(end));
            assert!(bench.client.down.is_empty() && bench.target.up.is_empty());
        }
    }

    #[test]
    fn a_user_removed_while_the_target_is_looked_for_does_not_get_in() {
        let mut bench = Bench::new();
        bench.client.up.push_slice(&request());
        assert_eq!(bench.advance(), Step::Open(order()));
        bench.users.remove(["a"]);
        // The same person added anew has to come anew.
        bench.users.add(vec![User::new("a", ID).unwrap()]).unwrap();
        bench.opened();
        assert_eq!(bench.advance(), Step::Close(End::Removed));
        assert!(bench.client.down.is_empty());
    }

    #[test]
    fn silence_ends_a_connection_and_a_byte_either_way_prolongs_it() {
        let mut bench = Bench::open(b"");
        for up in [true, false] {
            bench.now += PATIENCE.idle - SECOND;
            if up {
                bench.client.up.push_slice(b".");
            } else {
                bench.target.down.push_slice(b".");
            }
            assert_eq!(bench.advance(), Step::Wait);
        }
        assert_eq!(bench.sleep(PATIENCE.idle), Step::Close(End::Idle));

        // The new limit counts from the end, however long the silence before it was.
        let mut bench = Bench::open(b"");
        bench.now += PATIENCE.idle - SECOND;
        bench.client.up.finish();
        assert_eq!(bench.advance(), Step::Wait);
        assert_eq!(bench.sleep(PATIENCE.after_client), Step::Close(End::Idle));

        let mut bench = Bench::open(b"");
        bench.target.down.finish();
        assert_eq!(bench.advance(), Step::Wait);
        assert_eq!(bench.sleep(PATIENCE.after_target), Step::Close(End::Idle));
    }
}
