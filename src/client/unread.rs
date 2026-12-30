//! One limit for the answers over HTTP/2 that wait for the application.
//!
//! A server may send 6 MiB of an answer and 15 MiB over one connection before anybody reads. And a
//! connection that takes no more requests stays for as long as the application keeps an answer on it,
//! so there may be many of them. An upload at its limit waits. An answer cannot: what comes was allowed
//! before. So there are two bounds.
//!
//! Beyond the limit an answer goes that the application has not read for a second, the one that it left
//! first, and it hears of that: [`zray_machine::DialError::unread`]. One that is read never goes, however
//! slowly, so there may be more than the limit. Hence the second bound, twice as high. There a new stream
//! waits before it asks the server for anything, and those that are open go on. Nobody can tell what they
//! will bring, so this one is a guess: a new answer counts as if its window was full, and an older one
//! as twice of what waits of it, but all on one connection never as more than that connection may bring.
//!
//! So neither is exact. Streams that were open long before may all begin to bring something at once, and
//! what was allowed still comes until the connection's task has its turn. What waits above the shared
//! connection does not count: up to 64 KiB in the stream's own pipe and twice as much in the layer above it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use zray_machine::{LinkId, StreamId};

use super::transport::{CONNECTION_WINDOW, STREAM_WINDOW};

/// What four connections hold that are full of answers.
const LIMIT: usize = 64 * 1024 * 1024;

/// For so long after a read, or after its first bytes, an answer is in use.
pub(super) const IN_USE: Duration = Duration::from_secs(1);

/// So long after its request an answer has shown whether it is a large one.
const NEW: Duration = Duration::from_secs(2);

/// How often it is asked what only time brings about: that an answer is not in use or not new any more.
pub(super) const LOOK: Duration = Duration::from_millis(250);

/// Shared by all whose answers are to stay under one limit. Clones are the same limit, and so is every
/// [`Unread::default`] of a process: 64 MiB for all.
#[derive(Clone)]
pub struct Unread(Arc<Inner>);

struct Inner {
    limit: usize,
    /// What a server may send of one answer and over one connection before anybody reads.
    windows: [usize; 2],
    /// All times are nanoseconds since then.
    start: Instant,
    /// See [`Unread::is_over`].
    is_over: AtomicBool,
    answers: Mutex<Answers>,
}

#[derive(Default)]
struct Answers {
    /// Without those that were chosen.
    kept: usize,
    all: BTreeMap<u64, Answer>,
    next: u64,
    /// Whose requests wait for room, in the order they came.
    queue: VecDeque<(u64, Option<Waker>)>,
    /// The most streams there have been, and the most connections.
    most: [usize; 2],
}

struct Answer {
    bytes: usize,
    /// When something came and nothing had waited before. A stream may be silent for an hour, and its
    /// first bytes are not old.
    begun: u64,
    /// When its request got room.
    asked: u64,
    reader: Arc<Reader>,
    home: Arc<dyn Home>,
    stream: StreamId,
    /// The connection that brings it.
    link: Option<LinkId>,
    /// It has to go, or [has gone](Account::close). Its bytes do not count any more, whatever is said about them.
    is_chosen: bool,
}

impl Answer {
    fn last_used(&self) -> u64 {
        self.begun.max(self.reader.read.load(Ordering::Relaxed))
    }

    /// Its connection. Another home may give one of its own the same name.
    fn way(&self) -> Option<(*const (), LinkId)> {
        let home = Arc::as_ptr(&self.home).cast();
        self.link.map(|link| (home, link))
    }

    /// How much of it may wait soon.
    fn expected(&self, window: usize) -> usize {
        if self.is_chosen {
            return 0;
        }
        let soon = if self.reader.is_new.load(Ordering::Relaxed) {
            window
        } else {
            window.min(2 * self.bytes)
        };
        soon.max(self.bytes)
    }
}

/// Where answers wait, and who can give them up.
pub(super) trait Home: Send + Sync {
    /// Only notes that this one has to go. Who is to be woken for it, outside of all locks.
    fn choose(&self, stream: StreamId) -> Waker;
}

impl Answers {
    fn connections(&self) -> usize {
        let links = self.all.values().filter_map(Answer::way);
        links.collect::<BTreeSet<_>>().len()
    }

    /// Beyond the limit those go that are not in use, until there are no more of them. Whom to wake for it.
    fn relieve(&mut self, inner: &Inner, now: impl Fn() -> u64) -> Vec<Waker> {
        let mut woken = Vec::new();
        if self.kept > inner.limit {
            let in_use_since = now().saturating_sub(nanoseconds(IN_USE));
            while self.kept > inner.limit {
                let left = self.all.values_mut().filter(|one| {
                    one.bytes > 0 && !one.is_chosen && one.last_used() < in_use_since
                });
                let Some(answer) = left.min_by_key(|one| one.last_used()) else {
                    break;
                };
                answer.is_chosen = true;
                self.kept -= answer.bytes;
                woken.push(answer.home.choose(answer.stream));
            }
        }
        let is_over = self.kept > inner.limit;
        inner.is_over.store(is_over, Ordering::Relaxed);
        woken
    }

    /// Gives room to those who have waited for the longest, while there is any. Whom to wake for it: they
    /// have it already, and nobody else is woken.
    fn admit(&mut self, inner: &Inner, now: impl Fn() -> u64) -> Vec<Waker> {
        let mut woken = Vec::new();
        if self.queue.is_empty() {
            return woken;
        }
        let now = now();
        for answer in self.all.values() {
            if answer.asked.saturating_add(nanoseconds(NEW)) <= now {
                answer.reader.is_new.store(false, Ordering::Relaxed);
            }
        }
        // Not less than one, or nobody would ever come in with a limit of nothing.
        let most = inner.limit.saturating_mul(2).max(1);
        while self.expected(inner.windows) < most
            && let Some((id, waker)) = self.queue.pop_front()
        {
            if let Some(answer) = self.all.get_mut(&id) {
                answer.asked = now;
                answer.reader.is_new.store(true, Ordering::Relaxed);
            }
            woken.extend(waker);
        }
        woken
    }

    /// How much of all of them may wait soon.
    fn expected(&self, [stream, connection]: [usize; 2]) -> usize {
        let mut links = BTreeMap::new();
        for answer in self.all.values() {
            let expected = answer.expected(stream);
            if expected > 0 {
                let home = Arc::as_ptr(&answer.home).cast::<()>();
                *links.entry((home, answer.link)).or_insert(0) += expected;
            }
        }
        links.into_values().map(|sum| connection.min(sum)).sum()
    }
}

impl fmt::Debug for Unread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Unread")
            .field("limit", &self.0.limit)
            .field("kept", &self.kept())
            .field("waiting", &self.waiting())
            .finish_non_exhaustive()
    }
}

impl Default for Unread {
    fn default() -> Self {
        static PROCESS: LazyLock<Unread> = LazyLock::new(|| Unread::new(LIMIT));
        if cfg!(test) {
            // Tests run beside each other, and one would give up the answers of another.
            Self::new(LIMIT)
        } else {
            PROCESS.clone()
        }
    }
}

impl Unread {
    /// `limit`: bytes. Beyond it answers go that the application does not read, and with twice as much new
    /// streams wait. One connection alone may hold 15 MiB, so less than that is of little use.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self::with_windows(limit, [STREAM_WINDOW, CONNECTION_WINDOW])
    }

    pub(crate) fn with_windows(limit: usize, windows: [usize; 2]) -> Self {
        Self(Arc::new(Inner {
            limit,
            windows,
            start: Instant::now(),
            is_over: AtomicBool::new(false),
            answers: Mutex::default(),
        }))
    }

    /// What all answers keep now.
    #[must_use]
    pub fn kept(&self) -> usize {
        self.lock().kept
    }

    /// How many new streams wait now until there is room for their answers.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.lock().queue.len()
    }

    /// How many streams there are now, with those that wait and those that say nothing.
    #[must_use]
    pub fn streams(&self) -> usize {
        self.lock().all.len()
    }

    /// Over how many connections they go. Each may bring 15 MiB before anybody reads.
    #[must_use]
    pub fn connections(&self) -> usize {
        self.lock().connections()
    }

    /// The most [streams](Self::streams) there have been at once.
    #[must_use]
    pub fn most_streams(&self) -> usize {
        self.lock().most[0]
    }

    /// The most [connections](Self::connections) there have been at once.
    #[must_use]
    pub fn most_connections(&self) -> usize {
        self.lock().most[1]
    }

    /// The account of a new stream.
    pub(super) fn account(&self, home: Arc<dyn Home>, stream: StreamId) -> Account {
        let mut answers = self.lock();
        let id = answers.next;
        answers.next += 1;
        let reader = Arc::new(Reader {
            unread: self.clone(),
            id,
            read: AtomicU64::new(0),
            is_new: AtomicBool::new(false),
            is_given_up: AtomicBool::new(false),
        });
        let answer = Answer {
            bytes: 0,
            begun: 0,
            asked: 0,
            reader: reader.clone(),
            home,
            stream,
            link: None,
            is_chosen: false,
        };
        answers.all.insert(id, answer);
        answers.most[0] = answers.most[0].max(answers.all.len());
        drop(answers);
        Account {
            told: (0, None),
            reader,
        }
    }

    /// There is more than the limit, because all of it was in use. Somebody has to [look](Self::look) again:
    /// the application may stop to read, and then nothing else may happen.
    pub(super) fn is_over(&self) -> bool {
        self.0.is_over.load(Ordering::Relaxed)
    }

    /// Does what only time has brought about. Whom to wake for it, outside of all locks.
    #[must_use]
    pub(super) fn look(&self) -> Vec<Waker> {
        self.look_at(Instant::now())
    }

    fn look_at(&self, now: Instant) -> Vec<Waker> {
        let now = self.time(now);
        let mut answers = self.lock();
        let mut woken = answers.relieve(&self.0, || now);
        woken.append(&mut answers.admit(&self.0, || now));
        woken
    }

    fn lock(&self) -> MutexGuard<'_, Answers> {
        self.0
            .answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn time(&self, now: Instant) -> u64 {
        nanoseconds(now.saturating_duration_since(self.0.start))
    }
}

/// Enough for five hundred years.
fn nanoseconds(time: Duration) -> u64 {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)
}

/// The application's side of one answer. It reads often, so this takes no lock.
pub(super) struct Reader {
    unread: Unread,
    id: u64,
    /// When the application took something last.
    read: AtomicU64,
    /// It was asked for not long ago, and nobody knows yet how much comes.
    is_new: AtomicBool,
    is_given_up: AtomicBool,
}

impl Reader {
    /// The application has just taken something. Not a layer below it: that takes 64 KiB at once, and who
    /// reads a little at a time would seem not to read at all.
    pub(super) fn note(&self) {
        self.note_at(Instant::now());
    }

    fn note_at(&self, now: Instant) {
        self.read.store(self.unread.time(now), Ordering::Relaxed);
    }

    /// The application has taken all there was and wants more, so it keeps up with the server, and the
    /// answer needs no room in advance.
    pub(super) fn note_wait(&self) {
        self.note_wait_at(Instant::now);
    }

    fn note_wait_at(&self, now: impl Fn() -> Instant) {
        // Before the first byte it only waits for the server.
        if !self.is_new.load(Ordering::Relaxed) || self.read.load(Ordering::Relaxed) == 0 {
            return;
        }
        self.is_new.store(false, Ordering::Relaxed);
        let unread = &self.unread;
        let woken = unread.lock().admit(&unread.0, || unread.time(now()));
        woken.into_iter().for_each(Waker::wake);
    }

    /// The answer had to go. True before anybody is woken for that.
    pub(super) fn is_given_up(&self) -> bool {
        self.is_given_up.load(Ordering::Acquire)
    }

    /// The request could go now. It gets in line, and [`Self::poll_room`] tells when there is room.
    pub(super) fn ask(&self) {
        self.ask_at(Instant::now());
    }

    fn ask_at(&self, now: Instant) {
        self.unread.lock().queue.push_back((self.id, None));
        let woken = self.unread.look_at(now);
        woken.into_iter().for_each(Waker::wake);
    }

    /// After [`Self::ask`]. Whoever waits has to [look](Unread::look) now and then, too.
    pub(super) fn poll_room(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut answers = self.unread.lock();
        let Some((_, waker)) = answers.queue.iter_mut().find(|(id, _)| *id == self.id) else {
            return Poll::Ready(());
        };
        let former = waker.replace(cx.waker().clone());
        drop(answers);
        // It may be the last thing that holds a task, and with it another stream of ours.
        drop(former);
        Poll::Pending
    }

    pub(super) const fn unread(&self) -> &Unread {
        &self.unread
    }
}

/// What one answer keeps. Dropped with its stream.
pub(super) struct Account {
    /// What was said last, or the lock would be taken for no news.
    told: (usize, Option<LinkId>),
    reader: Arc<Reader>,
}

impl Account {
    pub(super) fn reader(&self) -> Arc<Reader> {
        self.reader.clone()
    }

    /// So much of the answer waits from now on, and this connection brings it. Whom to wake because another
    /// answer, or this one, has to go, or because there is room for a new one: outside of all locks.
    #[must_use]
    pub(super) fn set(&mut self, bytes: usize, link: Option<LinkId>) -> Vec<Waker> {
        self.set_at(bytes, link, Instant::now)
    }

    /// `now` is asked only when it matters.
    fn set_at(
        &mut self,
        bytes: usize,
        link: Option<LinkId>,
        now: impl Fn() -> Instant,
    ) -> Vec<Waker> {
        if std::mem::replace(&mut self.told, (bytes, link)) == (bytes, link) {
            return Vec::new();
        }
        let unread = &self.reader.unread;
        let now = || unread.time(now());
        let mut answers = unread.lock();
        let answers = &mut *answers;
        let Some(answer) = answers.all.get_mut(&self.reader.id) else {
            return Vec::new();
        };
        if answer.is_chosen {
            return Vec::new();
        }
        let is_moved = std::mem::replace(&mut answer.link, link) != link;
        let before = std::mem::replace(&mut answer.bytes, bytes);
        if before == 0 && bytes > 0 {
            answer.begun = now();
        }
        if is_moved {
            answers.most[1] = answers.most[1].max(answers.connections());
        }
        answers.kept = answers.kept - before + bytes;
        let mut woken = answers.relieve(&unread.0, now);
        if bytes < before || !woken.is_empty() {
            woken.append(&mut answers.admit(&unread.0, now));
        }
        woken
    }

    /// It was chosen, but nothing of it waited any more when its turn came. It counts again.
    pub(super) fn spare(&mut self) {
        self.told = (0, None);
        let mut answers = self.reader.unread.lock();
        if let Some(answer) = answers.all.get_mut(&self.reader.id) {
            answer.is_chosen = false;
            answer.bytes = 0;
        }
    }

    /// It does not count any more, whatever is said about it. Whom to wake because there is room now, outside
    /// of all locks.
    #[must_use]
    pub(super) fn close(&self) -> Vec<Waker> {
        let unread = &self.reader.unread;
        let mut answers = unread.lock();
        let answers = &mut *answers;
        if let Some(answer) = answers.all.get_mut(&self.reader.id)
            && !std::mem::replace(&mut answer.is_chosen, true)
        {
            answers.kept -= answer.bytes;
            return answers.admit(&unread.0, || unread.time(Instant::now()));
        }
        Vec::new()
    }

    /// It was chosen and is gone.
    pub(super) fn give_up(&self) {
        self.reader.is_given_up.store(true, Ordering::Release);
    }
}

impl Drop for Account {
    /// Not under a lock of the caller: this wakes those who get its room.
    fn drop(&mut self) {
        let (unread, id) = (&self.reader.unread, self.reader.id);
        let mut answers = unread.lock();
        let answer = answers.all.remove(&id);
        if let Some(answer) = answer.as_ref().filter(|one| !one.is_chosen) {
            answers.kept -= answer.bytes;
        }
        // It may still have waited, or have got room without having heard of it.
        let place = answers.queue.iter().position(|(other, _)| *other == id);
        let waiting = place.and_then(|place| answers.queue.remove(place));
        let woken = answers.admit(&unread.0, || unread.time(Instant::now()));
        // Its home and its waker may hold more than this. Not under the lock.
        drop(answers);
        drop((answer, waiting));
        woken.into_iter().for_each(Waker::wake);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::sync::atomic::AtomicUsize;
    use std::task::Wake;

    use super::*;

    /// Who was chosen there.
    #[derive(Default)]
    struct Notes(Mutex<Vec<u64>>);

    impl Home for Notes {
        fn choose(&self, stream: StreamId) -> Waker {
            self.0.lock().unwrap().push(stream.0);
            Waker::noop().clone()
        }
    }

    impl Notes {
        fn take(&self) -> Vec<u64> {
            std::mem::take(&mut self.0.lock().unwrap())
        }
    }

    fn accounts<const COUNT: usize>(unread: &Unread, home: &Arc<Notes>) -> [Account; COUNT] {
        std::array::from_fn(|id| unread.account(home.clone(), StreamId(id as u64)))
    }

    /// So many milliseconds after the beginning.
    fn after(unread: &Unread, time: u64) -> Instant {
        unread.0.start + Duration::from_millis(time)
    }

    impl Account {
        /// Each has a connection of its own.
        fn set_after(&mut self, time: u64, bytes: usize) -> usize {
            self.set_on(self.reader.id, time, bytes)
        }

        fn set_on(&mut self, link: u64, time: u64, bytes: usize) -> usize {
            let now = after(&self.reader.unread, time);
            self.set_at(bytes, Some(LinkId(link)), || now).len()
        }

        fn read_after(&self, time: u64) {
            self.reader.note_at(after(&self.reader.unread, time));
        }

        /// Its request could go over this connection.
        fn ask_on(&mut self, link: u64, time: u64) {
            assert_eq!(self.set_on(link, time, 0), 0);
            self.reader.ask_at(after(&self.reader.unread, time));
        }

        fn has_room(&self) -> bool {
            let queue = &self.reader.unread.lock().queue;
            queue.iter().all(|(id, _)| *id != self.reader.id)
        }
    }

    /// How often it was woken.
    #[derive(Default)]
    struct Woken(AtomicUsize);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Woken {
        /// Waits for the room of this one.
        fn wait(self: &Arc<Self>, account: &Account) -> bool {
            let waker = Waker::from(self.clone());
            let mut cx = Context::from_waker(&waker);
            account.reader.poll_room(&mut cx).is_pending()
        }

        fn times(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    /// Room for five new answers on connections of their own, or for ten times 20 bytes that wait.
    fn five() -> Unread {
        Unread::with_windows(100, [40, 100])
    }

    fn rooms(accounts: &[Account]) -> Vec<bool> {
        accounts.iter().map(Account::has_room).collect()
    }

    #[test]
    fn streams_and_their_connections_are_counted() {
        let (unread, home, other) = (five(), Arc::<Notes>::default(), Arc::<Notes>::default());
        let count = || (unread.streams(), unread.connections());
        let most = || (unread.most_streams(), unread.most_connections());
        let mut here: [Account; 3] = accounts(&unread, &home);
        // None of them has a connection yet.
        assert_eq!(count(), (3, 0));
        here[0].ask_on(1, 0);
        here[1].ask_on(1, 0);
        assert_eq!(count(), (3, 1));
        let [mut there] = accounts(&unread, &other);
        there.ask_on(1, 0);
        assert_eq!(count(), (4, 2));
        here[2].set_on(2, 0, 10);
        assert_eq!(count(), (4, 3));
        drop(here);
        assert_eq!(count(), (1, 1));
        drop(there);
        assert_eq!((count(), most()), ((0, 0), (4, 3)));
    }

    #[test]
    fn the_one_that_nobody_has_read_for_the_longest_goes() {
        let (unread, home) = (Unread::new(100), Arc::<Notes>::default());
        let [mut first, mut second, mut third] = accounts(&unread, &home);
        assert_eq!((first.set_after(0, 40), second.set_after(10, 40)), (0, 0));
        // More of an answer does not make it younger, a read does.
        assert_eq!((second.set_after(20, 41), first.set_after(30, 42)), (0, 0));
        first.read_after(40);
        assert_eq!(third.set_after(5_000, 40), 1);
        assert_eq!((home.take(), unread.kept()), (vec![1], 82));
        // Whatever is still said about the one that goes.
        assert_eq!(second.set_after(5_010, 5_000), 0);
        assert_eq!(second.set_after(5_020, 41), 0);
        assert_eq!((home.take(), unread.kept()), (vec![], 82));
        // Now the third is the oldest: the first was read after it began.
        first.read_after(5_030);
        assert_eq!(first.set_after(10_000, 90), 1);
        assert_eq!((home.take(), unread.kept()), (vec![2], 90));
        drop((first, second, third));
        assert_eq!((unread.kept(), unread.lock().all.len()), (0, 0));
    }

    /// The reader takes a piece every 100 ms. Of the other answer the application has had a byte, and that
    /// was later than the last piece.
    #[test]
    fn what_is_read_stays_however_much_there_is() {
        let (unread, home) = (Unread::new(100), Arc::<Notes>::default());
        let [mut slow, mut late] = accounts(&unread, &home);
        assert_eq!(slow.set_after(0, 60), 0);
        slow.read_after(9_900);
        assert_eq!((late.set_after(9_950, 30), unread.is_over()), (0, false));
        late.read_after(9_960);
        assert_eq!((late.set_after(10_000, 90), unread.is_over()), (0, true));
        assert_eq!((home.take(), unread.kept()), (vec![], 150));
        // Nothing comes and nothing is read any more, so only time tells.
        let look = |time| unread.look_at(after(&unread, time)).len();
        assert_eq!((look(10_900), home.take()), (0, vec![]));
        slow.read_after(10_890);
        assert_eq!((look(10_961), home.take()), (1, vec![1]));
        assert_eq!((unread.kept(), unread.is_over()), (60, false));
        assert_eq!((look(60_000), home.take()), (0, vec![]));
    }

    #[test]
    fn one_that_nobody_reads_goes_before_all_that_are_in_use() {
        let (unread, home) = (Unread::new(100), Arc::<Notes>::default());
        let [mut slow, mut left, mut late] = accounts(&unread, &home);
        assert_eq!((slow.set_after(0, 40), left.set_after(10, 40)), (0, 0));
        // Only its first byte.
        left.read_after(20);
        slow.read_after(1_900);
        assert_eq!(late.set_after(2_000, 40), 1);
        assert_eq!((home.take(), unread.kept()), (vec![1], 80));
    }

    #[test]
    fn silence_does_not_make_an_answer_old() {
        let (unread, home) = (Unread::new(100), Arc::<Notes>::default());
        let [mut silent, mut unread_one] = accounts(&unread, &home);
        // It was read once, long ago.
        assert_eq!(silent.set_after(0, 10), 0);
        silent.read_after(10);
        assert_eq!(silent.set_after(20, 0), 0);
        assert_eq!(unread_one.set_after(30, 60), 0);
        // Nobody has read the other one since, and this one has only just come.
        assert_eq!(silent.set_after(60_000, 60), 1);
        assert_eq!((home.take(), unread.kept()), (vec![1], 60));
    }

    #[test]
    fn as_many_go_as_are_needed_and_none_that_holds_nothing() {
        let (unread, home) = (Unread::new(100), Arc::<Notes>::default());
        let [mut empty, mut first, mut second, mut large] = accounts(&unread, &home);
        assert_eq!((empty.set_after(0, 1), empty.set_after(10, 0)), (0, 0));
        assert_eq!((first.set_after(20, 50), second.set_after(30, 50)), (0, 0));
        assert_eq!(large.set_after(5_000, 90), 2);
        assert_eq!((home.take(), unread.kept()), (vec![1, 2], 90));
        // One alone that is larger than the limit goes, too, once it is not in use.
        assert_eq!(large.set_after(5_010, 101), 0);
        assert_eq!(large.set_after(6_010, 102), 1);
        assert_eq!((home.take(), unread.kept()), (vec![3], 0));
    }

    #[test]
    fn one_that_was_read_to_its_end_in_time_counts_again() {
        let (unread, home) = (Unread::new(100), Arc::<Notes>::default());
        let [mut spared, mut other] = accounts(&unread, &home);
        assert_eq!(spared.set_after(10, 60), 0);
        assert_eq!(other.set_after(5_000, 60), 1);
        assert_eq!((home.take(), unread.kept()), (vec![0], 60));
        spared.spare();
        assert_eq!(unread.kept(), 60);
        assert!(!spared.reader().is_given_up());
        assert_eq!(spared.set_after(5_010, 40), 0);
        assert_eq!(unread.kept(), 100);
        // It has begun anew, so the other one is older.
        assert_eq!(spared.set_after(10_000, 41), 1);
        assert_eq!((home.take(), unread.kept()), (vec![1], 41));
    }

    /// Two threads go beyond the limit at once. One answer less is enough, and one goes.
    #[test]
    fn two_at_once_choose_one() {
        for _ in 0..200 {
            let (unread, home) = (Unread::new(100), Arc::<Notes>::default());
            let [mut oldest, mut first, mut second] = accounts(&unread, &home);
            assert_eq!(oldest.set_after(0, 30), 0);
            assert_eq!((first.set_after(1, 30), second.set_after(1, 30)), (0, 0));
            let both = &Barrier::new(2);
            std::thread::scope(|scope| {
                for one in [&mut first, &mut second] {
                    scope.spawn(move || {
                        both.wait();
                        one.set_after(5_000, 45);
                    });
                }
            });
            assert_eq!((home.take(), unread.kept()), (vec![0], 90));
        }
    }

    #[test]
    fn who_finds_no_room_waits_in_line() {
        let (unread, home) = (five(), Arc::<Notes>::default());
        let mut all: [Account; 8] = accounts(&unread, &home);
        for (link, one) in all.iter_mut().enumerate() {
            one.ask_on(link as u64, 0);
        }
        let first_five = [true, true, true, true, true, false, false, false];
        assert_eq!((rooms(&all), unread.waiting()), (first_five.to_vec(), 3));
        let woken: [Arc<Woken>; 8] = std::array::from_fn(|_| Arc::default());
        for (woken, one) in woken.iter().zip(&all) {
            assert_eq!(woken.wait(one), !one.has_room());
        }
        let times = || woken.iter().map(|one| one.times()).collect::<Vec<_>>();
        let mut all = all.map(Some);
        // One goes, and one comes.
        all[3] = None;
        assert_eq!(times(), [0, 0, 0, 0, 0, 1, 0, 0]);
        // Who leaves the line takes nothing along.
        all[6] = None;
        assert_eq!(
            (times(), unread.waiting()),
            (vec![0, 0, 0, 0, 0, 1, 0, 0], 1)
        );
        // Nor does one that has got room and has not looked yet.
        all[5] = None;
        assert_eq!(
            (times(), unread.waiting()),
            (vec![0, 0, 0, 0, 0, 1, 0, 1], 0)
        );
        assert!(!woken[7].wait(all[7].as_ref().unwrap()));
        drop(all);
        assert_eq!((unread.kept(), unread.lock().all.len()), (0, 0));
    }

    /// A page asks for a hundred things at once over one connection, and that brings no more than its window.
    #[test]
    fn one_connection_never_counts_as_more_than_its_window() {
        let (unread, home) = (five(), Arc::<Notes>::default());
        let mut all: [Account; 100] = accounts(&unread, &home);
        for one in &mut all {
            one.ask_on(0, 0);
        }
        assert_eq!(unread.waiting(), 0);
        let mut others: [Account; 3] = accounts(&unread, &home);
        for one in &mut others {
            one.ask_on(1, 0);
        }
        // The same number elsewhere is another connection.
        let [mut elsewhere] = accounts(&unread, &Arc::default());
        elsewhere.ask_on(0, 0);
        assert_eq!(rooms(&others), [true; 3]);
        assert!(!elsewhere.has_room());
        // Nor may one of these come before it.
        let [mut late] = accounts(&unread, &home);
        late.ask_on(0, 0);
        assert_eq!(unread.waiting(), 2);
        drop(others);
        assert!(elsewhere.has_room() && late.has_room());
    }

    #[test]
    fn an_answer_is_new_only_for_a_while() {
        let (unread, home) = (five(), Arc::<Notes>::default());
        let mut all: [Account; 7] = accounts(&unread, &home);
        for (link, one) in all.iter_mut().enumerate() {
            one.ask_on(link as u64, 100);
        }
        // As much of one waits as can, and of the others a little.
        assert_eq!(all[0].set_after(200, 40), 0);
        for one in &mut all[1..5] {
            assert_eq!(one.set_after(200, 10), 0);
        }
        let look = |time| unread.look_at(after(&unread, time)).len();
        assert_eq!((look(2_099), unread.waiting()), (0, 2));
        // 40 and four times 20, and with the first of those who waited 160. They had nobody to wake.
        assert_eq!((look(2_100), unread.waiting()), (0, 0));
    }

    /// An application has left many small answers unread. What they keep is little, so nobody waits for them.
    #[test]
    fn what_grows_no_more_is_not_in_the_way() {
        let (unread, home) = (five(), Arc::<Notes>::default());
        let mut left: [Account; 5] = accounts(&unread, &home);
        for (link, one) in left.iter_mut().enumerate() {
            one.ask_on(link as u64, 0);
            assert_eq!(one.set_after(10, 5), 0);
        }
        let mut late: [Account; 3] = accounts(&unread, &home);
        for one in &mut late {
            one.ask_on(one.reader.id, 9_000);
        }
        assert_eq!((unread.waiting(), unread.kept()), (0, 25));
    }

    #[test]
    fn there_is_room_again_when_an_answer_is_read() {
        let (unread, home) = (five(), Arc::<Notes>::default());
        let mut all: [Account; 5] = accounts(&unread, &home);
        for (link, one) in all.iter_mut().enumerate() {
            one.ask_on(link as u64, 0);
            one.read_after(2_900);
            assert_eq!(one.set_after(2_950, 40), 0);
        }
        // All are in use, so there is twice the limit.
        assert_eq!(unread.kept(), 200);
        let [mut late] = accounts(&unread, &home);
        late.ask_on(5, 3_000);
        assert!(!late.has_room());
        // Of 25 as much as before may wait soon.
        assert_eq!((all[0].set_after(3_010, 25), late.has_room()), (0, false));
        assert_eq!((all[0].set_after(3_020, 19), late.has_room()), (0, true));
        // Then nobody reads any more, and one after the other goes until there is no more than the limit.
        let [mut next] = accounts(&unread, &home);
        next.ask_on(6, 3_030);
        assert!(!next.has_room());
        assert_eq!(unread.look_at(after(&unread, 4_000)).len(), 3);
        assert_eq!((home.take().len(), unread.kept()), (3, 80));
        assert!(next.has_room());
    }

    #[test]
    fn who_keeps_up_needs_no_room_in_advance() {
        let (unread, home) = (five(), Arc::<Notes>::default());
        let mut all: [Account; 7] = accounts(&unread, &home);
        for (link, one) in all.iter_mut().enumerate() {
            one.ask_on(link as u64, 0);
        }
        let waits = |one: &Account, time| one.reader.note_wait_at(|| after(&unread, time));
        // It waits for the first byte, and so do all.
        waits(&all[0], 10);
        assert_eq!(unread.waiting(), 2);
        all[0].read_after(20);
        waits(&all[0], 30);
        assert_eq!(unread.waiting(), 1);
        // That was all it had.
        waits(&all[0], 40);
        assert_eq!(unread.waiting(), 1);
        assert!(all[5].has_room() && !all[6].has_room());
    }

    #[test]
    fn a_stream_that_has_failed_gives_its_room_back() {
        let (unread, home) = (five(), Arc::<Notes>::default());
        let mut all: [Account; 6] = accounts(&unread, &home);
        for (link, one) in all.iter_mut().enumerate() {
            one.ask_on(link as u64, 0);
        }
        assert_eq!(unread.waiting(), 1);
        assert_eq!(all[2].close().len() + all[2].close().len(), 0);
        assert_eq!(unread.waiting(), 0);
    }

    /// Nobody is kept out for ever, however little there is.
    #[test]
    fn without_any_memory_they_come_one_by_one() {
        let (unread, home) = (Unread::new(0), Arc::<Notes>::default());
        let [mut first, mut second] = accounts(&unread, &home);
        first.ask_on(0, 0);
        second.ask_on(1, 0);
        assert!(first.has_room() && !second.has_room());
        drop(first);
        assert!(second.has_room());
        let [mut any] = accounts(&Unread::new(usize::MAX), &home);
        any.ask_on(0, 0);
        assert!(any.has_room());
    }
}
