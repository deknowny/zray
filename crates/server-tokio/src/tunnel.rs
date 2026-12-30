//! The stream that many HTTP connections make together: on one side the relay, for which it stands
//! in place of the client's socket, on the other requests that bring and take bytes.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;
use zray_machine::Pipe;
use zray_server::http1::{self, Reader};
use zray_server::xhttp::{Broken, Offer, Pieces};

use crate::inbound::locked;

/// What anybody may bring before its turn, and a user. A stranger pays for it with nothing.
const OF_STRANGER: usize = 64 * 1024;
const OF_USER: usize = 1024 * 1024;

/// What a target may still say to nobody once it was sent all: enough for a short answer to the last
/// of an upload, and not for a download that nobody wants any more.
const UNHEARD: usize = 64 * 1024;

/// Silence that ends an upload in pieces once the client has got the end of the answer. Pieces may be on
/// their way then, and nothing says which is the last. As long as a target of Mux waits for the same.
const SILENCE: Duration = Duration::from_secs(2);

/// Why a tunnel is of no use to a request any more.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Fault {
    #[error(transparent)]
    Pieces(#[from] Broken),
    #[error("a request was cut or malformed")]
    Http(#[from] http1::Fault),
    #[error("one half did not come in time")]
    Alone,
    #[error("a half that is there already, or the two kinds of an upload")]
    Twice,
    #[error("the way down was closed while pieces were missing")]
    Left,
    #[error("too many requests wait for others")]
    TooManyEarly,
    #[error("the tunnel is over")]
    Over,
}

impl Fault {
    /// For counters. `None`: something else has ended it and is counted.
    #[must_use]
    pub const fn reason(self) -> Option<&'static str> {
        Some(match self {
            Self::Pieces(Broken::CutPiece) | Self::Http(http1::Fault::Cut) => "http_cut",
            Self::Pieces(Broken::TooManyEarly) | Self::TooManyEarly => "http_too_many_early",
            Self::Http(_) => "http_malformed",
            Self::Alone => "http_alone",
            Self::Twice => "http_twice",
            Self::Left => "http_left",
            Self::Over => return None,
        })
    }
}

/// How the upload comes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Way {
    Piece(u64),
    Stream,
}

impl Way {
    const fn key(self) -> u64 {
        match self {
            Self::Piece(number) => number,
            Self::Stream => 0,
        }
    }
}

/// What a request for the way down gets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Taken {
    Some,
    /// The task is woken up when there is more.
    Nothing,
    End,
}

/// How far the relay is with the upload.
#[derive(Clone, Copy, Debug)]
pub struct Upload {
    /// The target was sent all that it will get.
    pub is_done: bool,
    /// When it last took something, or was connected.
    pub taken_at: Instant,
}

/// Nobody takes the way down any more, and until some time the target may still take what there is.
#[derive(Clone, Copy, Debug)]
struct Left {
    at: Instant,
    within: Duration,
    /// Bytes that the target has said since it was sent all.
    unheard: usize,
}

impl Left {
    /// The target has said so much more. Returns whether that is too much, or too late.
    fn is_over(&mut self, said: usize, upload: Upload) -> bool {
        if upload.is_done {
            self.unheard += said;
        }
        let since = self.at.max(upload.taken_at);
        said > 0 && (self.unheard > UNHEARD || since.elapsed() >= self.within)
    }
}

#[derive(Debug)]
pub struct Tunnel {
    halves: Mutex<Halves>,
}

#[derive(Debug)]
struct Halves {
    up: Pipe,
    down: Pipe,
    pieces: Pieces,
    has_up: bool,
    is_stream: bool,
    has_down: bool,
    left: Option<Left>,
    /// The client has got the end of the way down, and may still bring pieces.
    is_told: bool,
    /// Since when it brings none, and the target has all that came.
    quiet_since: Option<Instant>,
    /// There is no room to wait for that.
    is_hurried: bool,
    /// The places of its user for requests that wait for others, once that is known.
    early: Option<Arc<Semaphore>>,
    /// Nothing that the relay took waits for the target.
    is_free: bool,
    /// The process has no room for more of the upload.
    is_held: bool,
    fault: Option<Fault>,
    /// Nobody but the way down counts what is left.
    is_relay_gone: bool,
    /// When a slow client last took something that is not here any more.
    moved_at: Option<Instant>,
    /// Also of whoever waits for the way down to leave, once the relay has gone.
    relay: Option<Waker>,
    taker: Option<Waker>,
    /// The taker's too, while it is busy with what it has.
    watcher: Option<Waker>,
    /// By the number of the piece; a stream has zero.
    bringers: BTreeMap<u64, Waker>,
}

impl Halves {
    fn wake_relay(&mut self) {
        if let Some(relay) = self.relay.take() {
            relay.wake();
        }
    }

    fn wake_taker(&mut self) {
        if let Some(taker) = self.taker.take() {
            taker.wake();
        }
    }

    /// The one whose turn it is, if it is there.
    fn wake_next(&mut self) {
        if let Some((_, bringer)) = self.bringers.pop_first() {
            bringer.wake();
        }
    }

    fn wake_bringers(&mut self) {
        for (_, bringer) in std::mem::take(&mut self.bringers) {
            bringer.wake();
        }
    }

    fn fail(&mut self, fault: Fault) {
        if self.fault.is_none() {
            self.fault = Some(fault);
            // Nobody will ask for these, and requests may keep the tunnel for long.
            self.up.skip(usize::MAX);
            self.pieces.clear();
            self.wake_relay();
            self.wake_taker();
            self.wake_bringers();
            if let Some(watcher) = self.watcher.take() {
                watcher.wake();
            }
        }
    }

    const fn check(&self) -> Result<(), Fault> {
        match self.fault {
            Some(fault) => Err(fault),
            None => Ok(()),
        }
    }

    /// The same as an error of a connection.
    fn broken(&self) -> io::Result<()> {
        self.check()
            .map_err(|fault| io::Error::new(io::ErrorKind::ConnectionReset, fault))
    }

    fn leave(&mut self, within: Duration) {
        self.left = Some(Left {
            at: Instant::now(),
            within,
            unheard: 0,
        });
        self.down.skip(usize::MAX);
        if !self.is_stream && self.pieces.has_gap() {
            self.fail(Fault::Left);
        }
        self.finish_left();
        self.wake_relay();
    }

    /// Whether the client says nothing after the end of the way down, and the target has all that came.
    fn is_quiet(&self) -> bool {
        let is_open = self.is_told && self.left.is_none();
        is_open && self.is_free && self.up.is_empty() && !self.pieces.is_coming()
    }

    /// The client has gone, and pieces have no other end. Those that still wait for room go first.
    fn finish_left(&mut self) {
        if self.left.is_some() && !self.is_stream && self.pieces.is_complete() {
            self.up.finish();
        }
    }

    fn has_turn(&self, way: Way) -> bool {
        match way {
            Way::Piece(number) => !self.pieces.is_early(number),
            Way::Stream => true,
        }
    }
}

impl Default for Tunnel {
    fn default() -> Self {
        Self {
            halves: Mutex::new(Halves {
                up: Pipe::default(),
                down: Pipe::default(),
                pieces: Pieces::new(OF_STRANGER),
                has_up: false,
                is_stream: false,
                has_down: false,
                left: None,
                is_told: false,
                quiet_since: None,
                is_hurried: false,
                early: None,
                is_free: true,
                is_held: false,
                fault: None,
                is_relay_gone: false,
                moved_at: None,
                relay: None,
                taker: None,
                watcher: None,
                bringers: BTreeMap::new(),
            }),
        }
    }
}

/// For requests.
impl Tunnel {
    /// Somebody wants the way down. There is one.
    pub fn start_down(&self) -> Result<(), Fault> {
        let mut halves = locked(&self.halves);
        halves.check()?;
        if std::mem::replace(&mut halves.has_down, true) {
            return Err(Fault::Twice);
        }
        // It may be done and wait only for this.
        halves.wake_relay();
        Ok(())
    }

    /// Somebody brings a part of the way up. After `Ok(Offer::Take)` it must be brought whole, or
    /// [`Self::cut`]: a piece that comes again is answered as if it were here.
    pub fn start_up(&self, way: Way) -> Result<Offer, Fault> {
        let mut halves = locked(&self.halves);
        halves.check()?;
        if halves.left.is_some() {
            return Err(Fault::Over);
        }
        let is_stream = way == Way::Stream;
        if halves.has_up && (is_stream || halves.is_stream) {
            return Err(Fault::Twice);
        }
        halves.has_up = true;
        halves.is_stream = is_stream;
        let Way::Piece(number) = way else {
            return Ok(Offer::Take);
        };
        halves.quiet_since = None;
        let offer = halves.pieces.offer(number);
        if let Err(broken) = offer {
            halves.fail(broken.into());
        }
        Ok(offer?)
    }

    /// Whether this is what all others wait for.
    #[must_use]
    pub fn has_turn(&self, way: Way) -> bool {
        locked(&self.halves).has_turn(way)
    }

    /// Whether nothing in front of it waits for the target: then it may be read although the process
    /// is full.
    #[must_use]
    pub fn is_free(&self, way: Way) -> bool {
        let halves = locked(&self.halves);
        halves.is_free && halves.up.is_empty() && halves.has_turn(way)
    }

    /// Whether it could not be read because the process is full.
    pub fn hold(&self, way: Way, is_held: bool) {
        let mut halves = locked(&self.halves);
        if halves.has_turn(way) && halves.is_held != is_held {
            halves.is_held = is_held;
            halves.wake_relay();
        }
    }

    /// Moves what is there of the body as far as there is room. The task is woken up when there is
    /// more room, or no use in it any more.
    pub fn bring(
        &self,
        way: Way,
        reader: &mut Reader,
        from: &mut Pipe,
        cx: &Context<'_>,
    ) -> Result<(), Fault> {
        let mut halves = locked(&self.halves);
        halves.check()?;
        let halves = &mut *halves;
        let mut has_moved = false;
        loop {
            let room = match way {
                Way::Piece(number) => halves.pieces.room(number, &halves.up),
                Way::Stream => halves.up.room(),
            };
            let piece = match reader.body(from, room) {
                Ok(Some(piece)) => piece,
                Ok(None) => break,
                Err(fault) => {
                    halves.fail(fault.into());
                    return Err(fault.into());
                }
            };
            has_moved = true;
            match way {
                Way::Piece(number) => halves.pieces.push(number, piece, &mut halves.up),
                Way::Stream => halves.up.push_joined(piece),
            }
        }
        halves.bringers.insert(way.key(), cx.waker().clone());
        if has_moved {
            halves.wake_relay();
        }
        Ok(())
    }

    /// All of it was brought.
    pub fn finish_up(&self, way: Way) {
        let mut halves = locked(&self.halves);
        let halves = &mut *halves;
        halves.bringers.remove(&way.key());
        if halves.has_turn(way) {
            // It was read to its end, and nobody else would say so.
            halves.is_held = false;
        }
        match way {
            Way::Piece(number) => {
                if halves.pieces.finish(number, &mut halves.up) {
                    halves.wake_bringers();
                }
            }
            Way::Stream => halves.up.finish(),
        }
        halves.wake_relay();
    }

    /// The rest of it will not come. What the target has got cannot be taken back, and nobody can say
    /// where to go on.
    pub fn cut(&self, way: Way) {
        let mut halves = locked(&self.halves);
        halves.bringers.remove(&way.key());
        let broken = match way {
            Way::Piece(number) => halves.pieces.cut(number).err(),
            Way::Stream => Some(Broken::CutPiece),
        };
        if let Some(broken) = broken {
            halves.fail(broken.into());
        }
    }

    /// Takes what is there of the way down. What the relay has written comes out also after it is gone,
    /// and then the end, if it was a proper one.
    pub fn take(&self, to: &mut Pipe, cx: &Context<'_>) -> Result<Taken, Fault> {
        let mut halves = locked(&self.halves);
        if halves.down.is_empty() {
            if halves.down.is_finished() {
                return Ok(Taken::End);
            }
            halves.check()?;
            halves.taker = Some(cx.waker().clone());
            return Ok(Taken::Nothing);
        }
        http1::write_chunk_of(to, &mut halves.down);
        halves.wake_relay();
        Ok(Taken::Some)
    }

    /// Whoever took the way down has gone, as a client does that closes its connection. Pieces have no
    /// end of their own, so this is it. What came before still goes to the target, unless a part is
    /// missing. One that talks meanwhile is not heard, and has to take something `within` this time, again
    /// and again; for one that is silent the relay has its own patience.
    pub fn leave(&self, within: Duration) {
        locked(&self.halves).leave(within);
    }

    /// Whoever took the way down has got its end. That says nothing of the way up: pieces may still come,
    /// see [`Self::hear_out`].
    pub fn end_down(&self) {
        let mut halves = locked(&self.halves);
        if halves.is_stream || halves.is_hurried || halves.is_relay_gone {
            halves.leave(Duration::ZERO);
        } else {
            halves.is_told = true;
            halves.wake_relay();
        }
    }

    /// Whether both halves have come. If not, the relay is woken up when the way down does.
    #[must_use]
    pub fn has_met(&self) -> bool {
        let halves = locked(&self.halves);
        halves.has_up && halves.has_down
    }

    pub fn fail(&self, fault: Fault) {
        locked(&self.halves).fail(fault);
    }

    /// What it broke of.
    #[must_use]
    pub fn fault(&self) -> Option<Fault> {
        locked(&self.halves).fault
    }

    /// Whether only what the relay has written is left. The taker is woken up then, and once more when
    /// the relay has gone.
    pub fn is_over(&self, cx: &Context<'_>) -> bool {
        let mut halves = locked(&self.halves);
        // Also after a fault: what is left counts as soon as the relay has gone.
        if !halves.is_relay_gone {
            halves.watcher = Some(cx.waker().clone());
        }
        halves.fault.is_some()
    }

    /// What is left for the way down and counted by nobody else.
    #[must_use]
    pub fn left(&self) -> usize {
        let halves = locked(&self.halves);
        if halves.is_relay_gone {
            halves.down.len()
        } else {
            0
        }
    }

    /// The client has taken a part of what a request took from here.
    pub fn stir(&self, now: Instant) {
        locked(&self.halves).moved_at = Some(now);
    }

    /// The places of its user for requests that wait for others. `None`: it has not shown one yet.
    #[must_use]
    pub fn early(&self) -> Option<Arc<Semaphore>> {
        locked(&self.halves).early.clone()
    }
}

/// For the relay.
impl Tunnel {
    /// Its user is known.
    pub fn know(&self, early: Arc<Semaphore>) {
        let mut halves = locked(&self.halves);
        halves.early = Some(early);
        halves.pieces.set_may_hold(OF_USER);
        halves.wake_bringers();
    }

    #[must_use]
    pub fn moved_at(&self) -> Option<Instant> {
        locked(&self.halves).moved_at
    }

    /// Waits for whoever takes the way down to leave, after the relay has gone.
    pub fn poll_left(&self, cx: &Context<'_>) -> Poll<()> {
        let mut halves = locked(&self.halves);
        if !halves.has_down || halves.left.is_some() || halves.is_told {
            return Poll::Ready(());
        }
        halves.relay = Some(cx.waker().clone());
        Poll::Pending
    }

    /// Bytes that are here and not with the relay.
    #[must_use]
    pub fn held(&self) -> usize {
        let halves = locked(&self.halves);
        halves.up.len() + halves.down.len() + halves.pieces.held()
    }

    /// Whether nothing of the way down waits here for a request to take it. When that changes, the task
    /// is woken up.
    #[must_use]
    pub fn is_down_free(&self) -> bool {
        locked(&self.halves).down.is_empty()
    }

    /// For the time when it does not read: the task is woken up when the tunnel breaks, or holds more.
    pub fn attend(&self, cx: &Context<'_>) -> io::Result<()> {
        let mut halves = locked(&self.halves);
        halves.relay = Some(cx.waker().clone());
        halves.broken()
    }

    /// Like [`link::read`](crate::link::read), also in what it returns.
    pub fn read(&self, to: &mut Pipe, is_free: bool, cx: &Context<'_>) -> io::Result<bool> {
        let mut halves = locked(&self.halves);
        let halves = &mut *halves;
        halves.relay = Some(cx.waker().clone());
        halves.broken()?;
        let was_free = std::mem::replace(&mut halves.is_free, is_free);
        let before = halves.up.len();
        halves.up.forward(to);
        let has_moved = halves.up.len() != before;
        // What was held has its turn as soon as there is room, and nobody else would say so.
        if has_moved && halves.pieces.advance(&mut halves.up) {
            halves.wake_bringers();
        } else if has_moved || (is_free && !was_free) {
            halves.wake_next();
        }
        halves.finish_left();
        if !halves.up.is_empty() && to.room() > 0 {
            halves.up.forward(to);
        }
        Ok(halves.is_held)
    }

    /// Like [`link::write`](crate::link::write).
    pub fn write(
        &self,
        from: &mut Pipe,
        has_ended: &mut bool,
        upload: Upload,
        cx: &Context<'_>,
    ) -> io::Result<()> {
        let mut halves = locked(&self.halves);
        halves.relay = Some(cx.waker().clone());
        let mut has_news = false;
        if let Some(left) = &mut halves.left {
            if left.is_over(from.len(), upload) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            from.skip(usize::MAX);
        }
        while halves.down.room() > 0
            && let Some(piece) = from.pop()
        {
            halves.down.push_joined(piece);
            has_news = true;
        }
        if from.is_finished() && !*has_ended {
            *has_ended = true;
            halves.down.finish();
            has_news = true;
        }
        if has_news {
            halves.wake_taker();
        }
        Ok(())
    }

    /// There is no room for a tunnel that only waits for pieces that may still come: the end of the way
    /// down is the end of the upload too. Returns whether that is news.
    pub fn hurry(&self) -> bool {
        let mut halves = locked(&self.halves);
        let is_open = !halves.is_stream && halves.left.is_none();
        is_open && !std::mem::replace(&mut halves.is_hurried, true)
    }

    /// Ends an upload in pieces when its client has been silent for long enough after the end of the way
    /// down. Until then returns when to ask again, or nothing while there is no silence: then the task is
    /// woken up when it begins.
    pub fn hear_out(&self, now: Instant) -> Option<Instant> {
        let mut halves = locked(&self.halves);
        if !halves.is_quiet() {
            halves.quiet_since = None;
            return None;
        }
        let until = *halves.quiet_since.get_or_insert(now) + SILENCE;
        if until <= now {
            halves.leave(Duration::ZERO);
            return None;
        }
        Some(until)
    }

    /// The patience of the relay is over before the silence was long enough. Ends an upload in pieces all
    /// the same if the client has got the end of the way down, and the target all that came, with nothing
    /// missing. Returns whether that is so. Then no more pieces are taken.
    #[must_use]
    pub fn end_up(&self) -> bool {
        let mut halves = locked(&self.halves);
        let is_whole = halves.is_quiet() && halves.pieces.is_complete();
        if is_whole {
            halves.leave(Duration::ZERO);
        }
        is_whole
    }

    /// The relay is gone. `is_whole`: nothing was cut, and the client may take it for the end.
    pub fn close(&self, is_whole: bool) {
        let mut halves = locked(&self.halves);
        if is_whole {
            halves.down.finish();
        }
        halves.is_relay_gone = true;
        halves.fail(Fault::Over);
        if let Some(watcher) = halves.watcher.take() {
            watcher.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use super::*;

    const LONG: Duration = Duration::from_secs(60);

    fn cx() -> Context<'static> {
        Context::from_waker(Waker::noop())
    }

    #[derive(Default)]
    struct Woken(AtomicUsize);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Woken {
        fn take(&self) -> bool {
            self.0.swap(0, Ordering::Relaxed) > 0
        }
    }

    /// A request, of which the head is read already.
    struct Request {
        way: Way,
        reader: Reader,
        from: Pipe,
        woken: Arc<Woken>,
    }

    impl Request {
        fn new(tunnel: &Tunnel, number: u64, bytes: &[u8]) -> Self {
            let way = Way::Piece(number);
            assert_eq!(tunnel.start_up(way), Ok(Offer::Take));
            let (mut reader, mut from) = (Reader::default(), Pipe::new(1 << 20));
            let length = bytes.len();
            let head = format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {length}\r\n\r\n");
            from.push_slice(head.as_bytes());
            from.push_slice(bytes);
            reader.head(&mut from).unwrap().unwrap();
            Self {
                way,
                reader,
                from,
                woken: Arc::default(),
            }
        }

        /// Returns whether it is done.
        fn go_on(&mut self, tunnel: &Tunnel) -> bool {
            let waker = Waker::from(Arc::clone(&self.woken));
            let cx = Context::from_waker(&waker);
            tunnel
                .bring(self.way, &mut self.reader, &mut self.from, &cx)
                .unwrap();
            let is_done = self.reader.is_between();
            if is_done {
                tunnel.finish_up(self.way);
            }
            is_done
        }
    }

    fn bring(tunnel: &Tunnel, number: u64, bytes: &[u8]) {
        assert!(Request::new(tunnel, number, bytes).go_on(tunnel));
    }

    /// The target says this, and has just taken something.
    fn write(tunnel: &Tunnel, from: &mut Pipe) -> io::Result<()> {
        let upload = Upload {
            is_done: false,
            taken_at: Instant::now(),
        };
        tunnel.write(from, &mut false, upload, &cx())
    }

    fn heard(tunnel: &Tunnel) -> (Vec<u8>, bool) {
        let mut to = Pipe::default();
        tunnel.read(&mut to, true, &cx()).unwrap();
        let length = to.len();
        (to.take(length).unwrap().to_vec(), to.is_finished())
    }

    #[test]
    fn a_client_that_leaves_is_heard_out() {
        let tunnel = Tunnel::default();
        tunnel.start_down().unwrap();
        bring(&tunnel, 1, b"two");
        bring(&tunnel, 0, b"one");
        tunnel.leave(LONG);
        // An answer that nobody wants does not get in the way of it.
        let mut from = Pipe::default();
        from.push_slice(b"answer");
        write(&tunnel, &mut from).unwrap();
        assert!(from.is_empty());
        assert_eq!(heard(&tunnel), (b"onetwo".to_vec(), true));
        assert_eq!(tunnel.start_up(Way::Piece(2)), Err(Fault::Over));
    }

    #[test]
    fn a_target_that_does_not_listen_is_not_waited_for_without_end() {
        const WITHIN: Duration = Duration::from_millis(20);
        let tunnel = Tunnel::default();
        let start = Instant::now();
        tunnel.leave(WITHIN);
        std::thread::sleep(2 * WITHIN);
        let mut from = Pipe::default();
        let mut say = |bytes: &[u8], taken_at| {
            from.push_slice(bytes);
            let upload = Upload {
                is_done: false,
                taken_at,
            };
            tunnel.write(&mut from, &mut false, upload, &cx())
        };
        // One that is silent is not late, and neither is one that has just taken something.
        say(b"", start).unwrap();
        say(b"answer", Instant::now() + LONG).unwrap();
        assert!(say(b"answer", start).is_err());
    }

    #[test]
    fn a_target_that_has_all_may_say_a_little_to_nobody_and_not_more() {
        let tunnel = Tunnel::default();
        let mut from = Pipe::default();
        let mut say = |length, is_done| {
            from.push_slice(&vec![7; length]);
            let upload = Upload {
                is_done,
                taken_at: Instant::now(),
            };
            tunnel.write(&mut from, &mut false, upload, &cx())
        };
        tunnel.leave(LONG);
        for _ in 0..4 {
            say(UNHEARD, false).unwrap();
        }
        say(UNHEARD, true).unwrap();
        assert!(say(1, true).is_err());
    }

    #[test]
    fn a_client_that_leaves_a_gap_is_a_break() {
        let tunnel = Tunnel::default();
        tunnel.start_down().unwrap();
        bring(&tunnel, 0, b"one");
        bring(&tunnel, 2, b"three");
        tunnel.leave(LONG);
        assert!(tunnel.read(&mut Pipe::default(), true, &cx()).is_err());
        assert_eq!(tunnel.fault(), Some(Fault::Left));
    }

    #[test]
    fn a_slow_target_gets_all_that_came_before_the_client_left() {
        const FULL: usize = 64 << 10;
        let tunnel = Tunnel::default();
        tunnel.start_down().unwrap();
        bring(&tunnel, 1, &[1; 20_000]);
        bring(&tunnel, 2, &[2; 20_000]);
        bring(&tunnel, 0, &[0; FULL]);
        // There was no room for the others behind it.
        tunnel.leave(LONG);
        let (mut got, mut has_ended) = (Vec::new(), false);
        for _ in 0..10 {
            let (heard, is_end) = heard(&tunnel);
            assert!(!has_ended || heard.is_empty(), "more after the end");
            got.extend_from_slice(&heard);
            has_ended |= is_end;
        }
        assert!(got == [&[0; FULL][..], &[1; 20_000], &[2; 20_000]].concat());
        assert!(has_ended);

        // The same with a gap.
        let tunnel = Tunnel::default();
        tunnel.start_down().unwrap();
        bring(&tunnel, 1, &[1; 20_000]);
        bring(&tunnel, 3, &[3; 20_000]);
        bring(&tunnel, 0, &[0; FULL]);
        tunnel.leave(LONG);
        assert_eq!(tunnel.fault(), Some(Fault::Left));
    }

    /// One whose client has got the end of the way down, and its target the first piece.
    fn told() -> Tunnel {
        let tunnel = Tunnel::default();
        tunnel.start_down().unwrap();
        bring(&tunnel, 0, b"one");
        tunnel.end_down();
        // What waits for the target is no silence.
        assert_eq!(tunnel.hear_out(Instant::now()), None);
        assert_eq!(heard(&tunnel), (b"one".to_vec(), false));
        tunnel
    }

    #[test]
    fn pieces_may_come_after_the_end_of_the_answer() {
        let tunnel = told();
        let mut now = Instant::now();
        assert_eq!(tunnel.hear_out(now), Some(now + SILENCE));
        // Only the head of the next one is here.
        let mut second = Request::new(&tunnel, 1, b"two");
        now += 2 * SILENCE;
        assert_eq!(tunnel.hear_out(now), None);
        assert!(!tunnel.end_up() && second.go_on(&tunnel));
        assert_eq!(heard(&tunnel), (b"two".to_vec(), false));
        assert_eq!(tunnel.hear_out(now), Some(now + SILENCE));
        // Nobody looked while this one came.
        now += SILENCE;
        bring(&tunnel, 2, b"three");
        assert_eq!(heard(&tunnel), (b"three".to_vec(), false));
        assert_eq!(tunnel.hear_out(now), Some(now + SILENCE));
        // The relay still has something for the target.
        tunnel.read(&mut Pipe::default(), false, &cx()).unwrap();
        now += SILENCE;
        assert_eq!(tunnel.hear_out(now), None);
        assert_eq!(heard(&tunnel), (Vec::new(), false));
        assert_eq!(tunnel.hear_out(now), Some(now + SILENCE));
        assert_eq!(tunnel.hear_out(now + SILENCE), None);
        assert_eq!(heard(&tunnel), (Vec::new(), true));
        assert_eq!(tunnel.start_up(Way::Piece(3)), Err(Fault::Over));
    }

    #[test]
    fn a_piece_that_is_missing_after_the_end_of_the_answer_is_a_break() {
        let tunnel = told();
        bring(&tunnel, 2, b"three");
        let now = Instant::now();
        assert_eq!(tunnel.hear_out(now), Some(now + SILENCE));
        assert!(!tunnel.end_up());
        assert_eq!(tunnel.hear_out(now + SILENCE), None);
        assert_eq!(tunnel.fault(), Some(Fault::Left));
    }

    #[test]
    fn a_relay_without_patience_takes_no_piece_that_nobody_would_pass_on() {
        let tunnel = told();
        assert!(tunnel.end_up());
        assert_eq!(tunnel.start_up(Way::Piece(1)), Err(Fault::Over));
        assert_eq!(heard(&tunnel), (Vec::new(), true));
    }

    #[test]
    fn without_room_the_end_of_the_answer_ends_the_upload() {
        let tunnel = Tunnel::default();
        tunnel.start_down().unwrap();
        bring(&tunnel, 0, b"one");
        assert!(tunnel.hurry() && !tunnel.hurry());
        tunnel.end_down();
        assert_eq!(heard(&tunnel), (b"one".to_vec(), true));
        assert_eq!(tunnel.start_up(Way::Piece(1)), Err(Fault::Over));

        // A stream says itself where it ends.
        let tunnel = Tunnel::default();
        tunnel.start_down().unwrap();
        tunnel.start_up(Way::Stream).unwrap();
        assert!(!tunnel.hurry());
        tunnel.end_down();
        assert_eq!(tunnel.hear_out(Instant::now()), None);
        assert_eq!(heard(&tunnel), (Vec::new(), false));
    }

    #[test]
    fn nobody_waits_for_pieces_once_the_relay_has_gone() {
        for is_told_first in [true, false] {
            let tunnel = Tunnel::default();
            tunnel.start_down().unwrap();
            if is_told_first {
                tunnel.end_down();
            }
            tunnel.close(true);
            if !is_told_first {
                assert!(tunnel.poll_left(&cx()).is_pending());
                tunnel.end_down();
            }
            assert!(tunnel.poll_left(&cx()).is_ready());
        }
    }

    #[test]
    fn a_target_that_takes_by_fits_wakes_whoever_waits() {
        const LENGTH: usize = 300_000;
        let bytes: Vec<u8> = (0..LENGTH).map(|at| (at % 251) as u8).collect();
        let tunnel = Tunnel::default();
        let mut first = Request::new(&tunnel, 0, &bytes);
        let mut second = Request::new(&tunnel, 1, &bytes);
        assert!(!second.go_on(&tunnel) && !first.go_on(&tunnel));
        let (mut to, mut got) = (Pipe::new(1000), Vec::new());
        let mut is_done = [false; 2];
        while got.len() < 2 * LENGTH {
            let before = got.len();
            tunnel.read(&mut to, true, &cx()).unwrap();
            while let Some(piece) = to.pop() {
                got.extend_from_slice(&piece);
            }
            let mut has_woken = false;
            for (request, is_done) in [&mut first, &mut second].into_iter().zip(&mut is_done) {
                if request.woken.take() && !*is_done {
                    has_woken = true;
                    *is_done = request.go_on(&tunnel);
                }
            }
            assert!(has_woken || got.len() > before, "all wait for each other");
        }
        assert_eq!(is_done, [true; 2]);
        assert!(got == [&bytes[..], &bytes[..]].concat());
    }

    #[test]
    fn whoever_has_no_turn_may_not_be_read_into_a_full_process() {
        let tunnel = Tunnel::default();
        let is_free = |number| tunnel.is_free(Way::Piece(number));
        assert!(is_free(0) && !is_free(1));
        let mut first = Request::new(&tunnel, 0, &[1; 100_000]);
        assert!(!first.go_on(&tunnel) && !is_free(0));
        let mut to = Pipe::default();
        tunnel.read(&mut to, true, &cx()).unwrap();
        assert!(first.go_on(&tunnel));
        tunnel.read(&mut Pipe::default(), false, &cx()).unwrap();
        // The relay still has something for the target.
        let mut second = Request::new(&tunnel, 1, b"");
        second.from.push_slice(b"x");
        assert!(!is_free(1));
        let waker = Waker::from(Arc::clone(&second.woken));
        second.reader = Reader::default();
        let _ = tunnel.bring(
            second.way,
            &mut second.reader,
            &mut second.from,
            &Context::from_waker(&waker),
        );
        assert!(!second.woken.take());
        tunnel.read(&mut Pipe::default(), true, &cx()).unwrap();
        assert!(second.woken.take() && is_free(1));
    }

    /// Whether the relay is told that there is more and no memory for it.
    fn is_held(tunnel: &Tunnel) -> bool {
        tunnel.read(&mut Pipe::default(), true, &cx()).unwrap()
    }

    #[test]
    fn an_upload_that_is_here_whole_waits_for_no_memory() {
        let tunnel = Tunnel::default();
        assert_eq!(tunnel.start_up(Way::Stream), Ok(Offer::Take));
        tunnel.hold(Way::Stream, true);
        assert!(is_held(&tunnel));
        tunnel.finish_up(Way::Stream);
        assert!(!is_held(&tunnel));
    }

    #[test]
    fn nor_does_a_piece_that_ends_while_there_is_no_room_for_it() {
        const ROOM: usize = 64 * 1024;
        let tunnel = Tunnel::default();
        let mut first = Request::new(&tunnel, 0, &[1; 2 * ROOM]);
        assert!(!first.go_on(&tunnel));
        // Early, and its end is not here yet.
        let mut second = Request::new(&tunnel, 1, b"early");
        let (reader, from) = (&mut second.reader, &mut second.from);
        tunnel.bring(second.way, reader, from, &cx()).unwrap();
        tunnel.read(&mut Pipe::default(), true, &cx()).unwrap();
        // Now it has the turn, and what is before it takes all the room.
        assert!(first.go_on(&tunnel) && tunnel.has_turn(second.way));
        tunnel.hold(second.way, true);
        tunnel.finish_up(second.way);
        assert!(!is_held(&tunnel));
        assert_eq!(heard(&tunnel).0, b"early");
    }

    #[test]
    fn a_whole_answer_outlives_the_relay_and_a_cut_one_has_no_end() {
        for is_whole in [true, false] {
            let tunnel = Tunnel::default();
            let mut from = Pipe::default();
            from.push_slice(b"answer");
            write(&tunnel, &mut from).unwrap();
            tunnel.close(is_whole);
            let mut to = Pipe::default();
            assert_eq!(tunnel.take(&mut to, &cx()), Ok(Taken::Some));
            let end = tunnel.take(&mut to, &cx());
            let expected = if is_whole {
                Ok(Taken::End)
            } else {
                Err(Fault::Over)
            };
            assert_eq!(end, expected);
        }
    }

    #[test]
    fn a_tunnel_that_is_over_keeps_only_the_answer() {
        for fault in [None, Some(Fault::Alone)] {
            let tunnel = Tunnel::default();
            tunnel.start_down().unwrap();
            bring(&tunnel, 0, b"one");
            bring(&tunnel, 2, b"three");
            let mut from = Pipe::default();
            from.push_slice(b"answer");
            write(&tunnel, &mut from).unwrap();
            // Besides the bytes, a piece that waits has a price.
            assert_eq!((tunnel.held(), tunnel.left()), (14 + 2048, 0));
            if let Some(fault) = fault {
                tunnel.fail(fault);
                assert_eq!((tunnel.held(), tunnel.left()), (6, 0));
            }
            tunnel.close(false);
            assert_eq!((tunnel.held(), tunnel.left()), (6, 6));
            assert!(tunnel.poll_left(&cx()).is_pending());
            tunnel.leave(LONG);
            assert!(tunnel.poll_left(&cx()).is_ready());
            assert_eq!(tunnel.left(), 0);
        }
    }

    #[test]
    fn whoever_counts_what_is_left_hears_when_nobody_else_does() {
        for fault in [None, Some(Fault::Alone)] {
            let tunnel = Tunnel::default();
            tunnel.start_down().unwrap();
            let mut from = Pipe::default();
            from.push_slice(b"answer");
            write(&tunnel, &mut from).unwrap();
            let woken = Arc::<Woken>::default();
            let waker = Waker::from(Arc::clone(&woken));
            let cx = Context::from_waker(&waker);
            assert!(!tunnel.is_over(&cx));
            if let Some(fault) = fault {
                tunnel.fail(fault);
                assert!(woken.take() && tunnel.is_over(&cx));
                // The relay is still there and counts it.
                assert_eq!(tunnel.left(), 0);
            }
            tunnel.close(false);
            assert!(woken.take(), "{fault:?}");
            assert_eq!(tunnel.left(), 6);
        }
    }

    #[test]
    fn there_is_one_of_each_half() {
        let tunnel = Tunnel::default();
        assert!(!tunnel.has_met());
        assert_eq!(tunnel.start_down(), Ok(()));
        assert_eq!(tunnel.start_down(), Err(Fault::Twice));
        assert_eq!(tunnel.start_up(Way::Stream), Ok(Offer::Take));
        assert!(tunnel.has_met());
        assert_eq!(tunnel.start_up(Way::Stream), Err(Fault::Twice));
        assert_eq!(tunnel.start_up(Way::Piece(0)), Err(Fault::Twice));
        tunnel.cut(Way::Stream);
        assert_eq!(tunnel.start_up(Way::Piece(0)), Err(Broken::CutPiece.into()));
    }
}
