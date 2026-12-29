//! One limit for the answers over HTTP/2 that wait for the application.
//!
//! A server may send 6 MiB of an answer and 15 MiB over one connection before anybody reads. And a
//! connection that takes no more requests stays for as long as the application keeps an answer on it,
//! so there may be many of them. An upload at its limit waits. An answer cannot: what comes was allowed
//! before. So here one has to go, the one that the application has not read for the longest, and it
//! hears of that: [`zray_machine::DialError::unread`].
//!
//! Who reads a piece ten times a second has not read for longer than an answer that has just begun, and
//! nobody can tell yet whether that one will be read. So for a second an answer is in use, and as long as
//! there are others none of these goes. If all are in use, the stream that was opened last has no room.
//!
//! What was allowed still comes until the connection's task has its turn, so for that long there may be more.
//! What waits above the shared connection does not count: up to 64 KiB in the stream's own pipe and twice
//! as much in the layer above it.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::task::Waker;
use std::time::{Duration, Instant};

use zray_machine::StreamId;

/// What four connections hold that are full of answers.
const LIMIT: usize = 64 * 1024 * 1024;

/// For so long after a read, or after its first bytes, an answer is in use.
pub(super) const IN_USE: Duration = Duration::from_secs(1);

/// Shared by all whose answers are to stay under one limit. Clones are the same limit, and so is every
/// [`Unread::default`] of a process: 64 MiB for all.
#[derive(Clone)]
pub struct Unread(Arc<Inner>);

struct Inner {
    limit: usize,
    /// All times are nanoseconds since then.
    start: Instant,
    answers: Mutex<Answers>,
}

#[derive(Default)]
struct Answers {
    /// Without those that were chosen.
    kept: usize,
    /// In the order in which their streams were opened.
    all: BTreeMap<u64, Answer>,
    next: u64,
}

struct Answer {
    bytes: usize,
    /// When something came and nothing had waited before. A stream may be silent for an hour, and its
    /// first bytes are not old.
    begun: u64,
    reader: Arc<Reader>,
    home: Arc<dyn Home>,
    stream: StreamId,
    /// It has to go. Its bytes do not count any more, whatever is said about them.
    is_chosen: bool,
}

impl Answer {
    fn last_used(&self) -> u64 {
        self.begun.max(self.reader.read.load(Ordering::Relaxed))
    }
}

/// Where answers wait, and who can give them up.
pub(super) trait Home: Send + Sync {
    /// Only notes that this one has to go. Who is to be woken for it, outside of all locks.
    fn choose(&self, stream: StreamId) -> Waker;
}

impl fmt::Debug for Unread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Unread")
            .field("limit", &self.0.limit)
            .field("kept", &self.kept())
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
    /// `limit`: bytes. Below 32 MiB, which two connections may hold, answers may have to go that the
    /// application only reads slowly.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self(Arc::new(Inner {
            limit,
            start: Instant::now(),
            answers: Mutex::default(),
        }))
    }

    /// What all answers keep now.
    #[must_use]
    pub fn kept(&self) -> usize {
        self.lock().kept
    }

    /// The account of a new stream.
    pub(super) fn account(&self, home: Arc<dyn Home>, stream: StreamId) -> Account {
        let reader = Arc::new(Reader {
            unread: self.clone(),
            read: AtomicU64::new(0),
            is_given_up: AtomicBool::new(false),
        });
        let mut answers = self.lock();
        let id = answers.next;
        answers.next += 1;
        let answer = Answer {
            bytes: 0,
            begun: 0,
            reader: reader.clone(),
            home,
            stream,
            is_chosen: false,
        };
        answers.all.insert(id, answer);
        drop(answers);
        Account {
            id,
            told: 0,
            reader,
        }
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

/// Not for merging. `BEFORE=1`: a number for every read, and no clock.
#[cfg(test)]
static IS_AS_BEFORE: LazyLock<bool> =
    LazyLock::new(|| crate::client::driver::stand::is_on("BEFORE"));
#[cfg(test)]
static TURN: AtomicU64 = AtomicU64::new(1);

/// Enough for five hundred years.
fn nanoseconds(time: Duration) -> u64 {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)
}

/// The application's side of one answer. It reads often, so this takes no lock.
pub(super) struct Reader {
    unread: Unread,
    /// When the application took something last.
    read: AtomicU64,
    is_given_up: AtomicBool,
}

impl Reader {
    /// The application has just taken something. Not a layer below it: that takes 64 KiB at once, and who
    /// reads a little at a time would seem not to read at all.
    pub(super) fn note(&self) {
        #[cfg(test)]
        if *IS_AS_BEFORE {
            self.read
                .store(TURN.fetch_add(1, Ordering::Relaxed), Ordering::Relaxed);
            return;
        }
        self.note_at(Instant::now());
    }

    fn note_at(&self, now: Instant) {
        self.read.store(self.unread.time(now), Ordering::Relaxed);
    }

    /// The answer had to go. True before anybody is woken for that.
    pub(super) fn is_given_up(&self) -> bool {
        self.is_given_up.load(Ordering::Acquire)
    }
}

/// What one answer keeps. Dropped with its stream.
pub(super) struct Account {
    id: u64,
    /// What was said last, or the lock would be taken for no news.
    told: usize,
    reader: Arc<Reader>,
}

impl Account {
    pub(super) fn reader(&self) -> Arc<Reader> {
        self.reader.clone()
    }

    /// So much of the answer waits from now on. Whom to wake because another answer, or this one, has to
    /// go: outside of all locks.
    #[must_use]
    pub(super) fn set(&mut self, bytes: usize) -> Vec<Waker> {
        #[cfg(test)]
        if *IS_AS_BEFORE {
            let start = self.reader.unread.0.start;
            return self.set_at(bytes, || start);
        }
        self.set_at(bytes, Instant::now)
    }

    /// `now` is asked only when it matters.
    fn set_at(&mut self, bytes: usize, now: impl Fn() -> Instant) -> Vec<Waker> {
        if std::mem::replace(&mut self.told, bytes) == bytes {
            return Vec::new();
        }
        let unread = &self.reader.unread;
        let mut answers = unread.lock();
        let answers = &mut *answers;
        let Some(answer) = answers.all.get_mut(&self.id) else {
            return Vec::new();
        };
        if answer.is_chosen {
            return Vec::new();
        }
        let before = std::mem::replace(&mut answer.bytes, bytes);
        if before == 0 {
            answer.begun = unread.time(now());
        }
        answers.kept = answers.kept - before + bytes;
        let mut woken = Vec::new();
        if answers.kept <= unread.0.limit {
            return woken;
        }
        let in_use_since = unread.time(now()).saturating_sub(nanoseconds(IN_USE));
        while answers.kept > unread.0.limit {
            let waiting = answers.all.iter_mut();
            let waiting = waiting.filter(|(_, one)| one.bytes > 0 && !one.is_chosen);
            let first = waiting.min_by_key(|(opened, one)| {
                let last_used = one.last_used();
                if last_used < in_use_since {
                    (false, last_used)
                } else {
                    (true, u64::MAX - **opened)
                }
            });
            let Some((_, answer)) = first else {
                break;
            };
            answer.is_chosen = true;
            answers.kept -= answer.bytes;
            woken.push(answer.home.choose(answer.stream));
        }
        woken
    }

    /// It was chosen, but nothing of it waited any more when its turn came. It counts again.
    pub(super) fn spare(&mut self) {
        self.told = 0;
        let mut answers = self.reader.unread.lock();
        if let Some(answer) = answers.all.get_mut(&self.id) {
            answer.is_chosen = false;
            answer.bytes = 0;
        }
    }

    /// It was chosen and is gone.
    pub(super) fn give_up(&self) {
        self.reader.is_given_up.store(true, Ordering::Release);
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        let mut answers = self.reader.unread.lock();
        let answer = answers.all.remove(&self.id);
        if let Some(answer) = answer.as_ref().filter(|one| !one.is_chosen) {
            answers.kept -= answer.bytes;
        }
        // Its home may hold more than this. Not under the lock.
        drop(answers);
        drop(answer);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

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

    impl Account {
        /// So many milliseconds after the beginning.
        fn set_after(&mut self, time: u64, bytes: usize) -> usize {
            let now = self.reader.unread.0.start + Duration::from_millis(time);
            self.set_at(bytes, || now).len()
        }

        fn read_after(&self, time: u64) {
            let now = self.reader.unread.0.start + Duration::from_millis(time);
            self.reader.note_at(now);
        }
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
    fn who_reads_slowly_is_not_older_than_who_has_just_come() {
        let (unread, home) = (Unread::new(100), Arc::<Notes>::default());
        let [mut slow, mut late] = accounts(&unread, &home);
        assert_eq!(slow.set_after(0, 60), 0);
        slow.read_after(9_900);
        assert_eq!(late.set_after(9_950, 30), 0);
        late.read_after(9_960);
        assert_eq!(late.set_after(10_000, 50), 1);
        assert_eq!((home.take(), unread.kept()), (vec![1], 60));
        drop((slow, late));
        // It is the same if more comes for the one that reads.
        let [mut slow, mut late] = accounts(&unread, &home);
        assert_eq!(slow.set_after(20_000, 70), 0);
        assert_eq!(late.set_after(20_010, 20), 0);
        slow.read_after(20_020);
        late.read_after(20_030);
        assert_eq!(slow.set_after(20_100, 85), 1);
        assert_eq!(home.take(), vec![1]);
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
    fn if_all_are_in_use_the_last_that_was_opened_goes() {
        let (unread, home) = (Unread::new(100), Arc::<Notes>::default());
        let [mut first, mut second, mut third] = accounts(&unread, &home);
        // The first is read less often than any other, and has only just got something again.
        assert_eq!((second.set_after(0, 40), third.set_after(0, 40)), (0, 0));
        second.read_after(5_500);
        third.read_after(5_900);
        assert_eq!(first.set_after(6_000, 40), 1);
        assert_eq!((home.take(), unread.kept()), (vec![2], 80));
        // A second later it is the read that counts again.
        assert_eq!(first.set_after(6_600, 70), 1);
        assert_eq!((home.take(), unread.kept()), (vec![1], 70));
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
        drop((silent, unread_one));
        // Also when the other one is in use: that was opened later.
        let [mut silent, mut busy] = accounts(&unread, &home);
        assert_eq!(busy.set_after(70_000, 60), 0);
        assert_eq!(silent.set_after(70_020, 20), 0);
        busy.read_after(70_200);
        assert_eq!(busy.set_after(70_220, 85), 1);
        assert_eq!((home.take(), unread.kept()), (vec![1], 20));
    }

    #[test]
    fn as_many_go_as_are_needed_and_none_that_holds_nothing() {
        let (unread, home) = (Unread::new(100), Arc::<Notes>::default());
        let [mut empty, mut first, mut second, mut large] = accounts(&unread, &home);
        assert_eq!((empty.set_after(0, 1), empty.set_after(10, 0)), (0, 0));
        assert_eq!((first.set_after(20, 50), second.set_after(30, 50)), (0, 0));
        assert_eq!(large.set_after(5_000, 90), 2);
        assert_eq!((home.take(), unread.kept()), (vec![1, 2], 90));
        // One alone that is larger than the limit goes, too.
        assert_eq!(large.set_after(5_010, 101), 1);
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
}
