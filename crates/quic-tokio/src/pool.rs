//! The connections of one server: the one new streams use, the one before it, and those that
//! only live for the streams they still have.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use zray_quic::spare::{Choice, Health, choose};

/// How long the former connection is kept although nobody uses it. While it is there, a silence
/// of the current one costs no handshake at once.
const KEPT: Duration = Duration::from_secs(10);
/// No connection beside a [clogged](Member::is_clogged) one so soon after any handshake: a network may
/// punish the third within a minute, and one may still be needed when it falls silent.
const AFTER_HANDSHAKE: Duration = Duration::from_secs(60);
/// Nor for so long after one that did not come about.
const AFTER_FAILURE: Duration = Duration::from_secs(600);
/// So many at most, those included that only live for their streams. Each may hold a whole window of
/// answers that nobody reads.
const MOST_BESIDE: usize = 2;

pub(crate) trait Member: Send + Sync + 'static {
    /// `None`: it is over.
    fn health(&self) -> Option<Health>;

    /// Answers that nobody reads hold so much of its window that new streams may get nothing.
    fn is_clogged(&self) -> bool;

    /// Notified once when it is over, for the pool.
    fn over(&self) -> Arc<Notify>;
}

pub(crate) enum Pick<C> {
    Use(Arc<C>),
    Dial,
    /// This one is clogged. Another in its place, and if that fails, this one after all: see
    /// [`Pool::relief_failed`].
    Relieve(Arc<C>),
    /// Until one of the two is heard, or for so long.
    Wait([Arc<C>; 2], Duration),
}

struct Members<C> {
    current: Option<Arc<C>>,
    former: Option<Arc<C>>,
    /// Counts the changes of `former`.
    turn: u64,
    retired: Vec<Weak<C>>,
    /// Before that, no connection beside a clogged one.
    relief_at: Option<Instant>,
}

pub(crate) struct Pool<C> {
    members: Arc<Mutex<Members<C>>>,
    kept: Duration,
    /// See [`AFTER_HANDSHAKE`].
    pause: Duration,
}

impl<C> Default for Pool<C> {
    fn default() -> Self {
        Self {
            members: Arc::new(Mutex::new(Members {
                current: None,
                former: None,
                turn: 0,
                retired: Vec::new(),
                relief_at: None,
            })),
            kept: KEPT,
            pause: AFTER_HANDSHAKE,
        }
    }
}

fn lock<C>(members: &Mutex<Members<C>>) -> MutexGuard<'_, Members<C>> {
    members.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<C> Members<C> {
    /// From now on only its streams keep the former connection.
    fn retire(&mut self) {
        if let Some(former) = self.former.take() {
            self.retired.retain(|member| member.strong_count() > 0);
            self.retired.push(Arc::downgrade(&former));
        }
    }

    /// It is over: nobody needs its memory until the next opening, which may be hours away.
    fn drop_member(&mut self, over: &Weak<C>) {
        for place in [&mut self.current, &mut self.former] {
            place.take_if(|member| std::ptr::eq(Arc::as_ptr(member), over.as_ptr()));
        }
        self.retired.retain(|member| member.strong_count() > 0);
    }
}

impl<C: Member> Pool<C> {
    /// With another pause after a handshake.
    #[cfg(test)]
    pub(crate) fn resting(pause: Duration) -> Self {
        Self {
            pause,
            ..Self::default()
        }
    }

    pub(crate) fn pick(&self) -> Pick<C> {
        let mut members = lock(&self.members);
        members.former.take_if(|former| former.health().is_none());
        members
            .current
            .take_if(|current| current.health().is_none());
        if members.current.is_none() {
            members.current = members.former.take();
        }
        let Some(current) = members.current.clone() else {
            return Pick::Dial;
        };
        // One that ended just now is as good as silent: the stream will tell.
        let silent = Health {
            in_doubt: true,
            silent: Duration::ZERO,
        };
        let former = members.former.clone();
        let health = former.as_ref().map(|c| c.health().unwrap_or(silent));
        match (choose(current.health().unwrap_or(silent), health), former) {
            (Choice::Former, Some(former)) => {
                members.current = Some(former.clone());
                self.keep(&mut members, current);
                self.beside(&mut members, former)
            }
            (Choice::Wait(time), Some(former)) => Pick::Wait([current, former], time),
            (Choice::Dial, _) => Pick::Dial,
            _ => self.beside(&mut members, current),
        }
    }

    /// `current` was picked. If it is clogged, another one that is not, or a new one if there may be one.
    fn beside(&self, members: &mut Members<C>, current: Arc<C>) -> Pick<C> {
        if !current.is_clogged() {
            return Pick::Use(current);
        }
        let retired = members.retired.iter().filter_map(Weak::upgrade);
        let others = members.former.iter().cloned().chain(retired);
        let others: Vec<_> = others
            .filter(|one| !Arc::ptr_eq(one, &current))
            .filter_map(|one| one.health().map(|health| (one, health)))
            .collect();
        let count = 1 + others.len();
        let is_free = |(one, health): &(Arc<C>, Health)| !health.in_doubt && !one.is_clogged();
        if let Some((free, _)) = others.into_iter().find(is_free) {
            // From now on it is in one place only.
            members.former.take_if(|former| Arc::ptr_eq(former, &free));
            members
                .retired
                .retain(|member| !std::ptr::eq(member.as_ptr(), Arc::as_ptr(&free)));
            members.retire();
            members.current = Some(free.clone());
            self.keep(members, current);
            return Pick::Use(free);
        }
        let is_early = members.relief_at.is_some_and(|at| Instant::now() < at);
        if count >= MOST_BESIDE || is_early {
            Pick::Use(current)
        } else {
            Pick::Relieve(current)
        }
    }

    /// A handshake for a [`Pick::Relieve`] begins. Whatever becomes of it, also if nobody waits for it to
    /// the end, the next one has to wait.
    pub(crate) fn relief_begins(&self) {
        lock(&self.members).relief_at = Some(Instant::now() + self.pause);
    }

    /// The connection for a [`Pick::Relieve`] did not come about.
    pub(crate) fn relief_failed(&self) {
        lock(&self.members).relief_at = Some(Instant::now() + AFTER_FAILURE);
    }

    /// A new connection takes the place of the current one.
    pub(crate) fn add(&self, new: Arc<C>) {
        let (over, added) = (new.over(), Arc::downgrade(&new));
        let pool = Arc::downgrade(&self.members);
        tokio::spawn(async move {
            over.notified().await;
            if let Some(members) = pool.upgrade() {
                lock(&members).drop_member(&added);
            }
        });
        let mut members = lock(&self.members);
        members.relief_at = Some(Instant::now() + self.pause);
        if let Some(old) = members.current.replace(new) {
            members.retire();
            self.keep(&mut members, old);
        }
    }

    fn keep(&self, members: &mut Members<C>, old: Arc<C>) {
        members.former = Some(old);
        members.turn += 1;
        let (turn, kept) = (members.turn, self.kept);
        let members = Arc::downgrade(&self.members);
        tokio::spawn(async move {
            tokio::time::sleep(kept).await;
            if let Some(members) = members.upgrade() {
                let mut members = lock(&members);
                if members.turn == turn {
                    members.retire();
                }
            }
        });
    }

    /// Every connection that somebody may use.
    pub(crate) fn all(&self) -> Vec<Arc<C>> {
        let members = lock(&self.members);
        let kept = members.current.iter().chain(&members.former).cloned();
        let retired = members.retired.iter().filter_map(Weak::upgrade);
        kept.chain(retired).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    struct Fake(Mutex<Option<Health>>, Arc<Notify>, AtomicBool);

    impl Member for Fake {
        fn health(&self) -> Option<Health> {
            *self.0.lock().unwrap()
        }

        fn is_clogged(&self) -> bool {
            self.2.load(Ordering::Relaxed)
        }

        fn over(&self) -> Arc<Notify> {
            self.1.clone()
        }
    }

    impl Fake {
        fn new() -> Arc<Self> {
            let fake = Arc::new(Self(
                Mutex::new(None),
                Arc::default(),
                AtomicBool::default(),
            ));
            fake.set(false, 0);
            fake
        }

        fn set(&self, in_doubt: bool, silent: u64) {
            let silent = Duration::from_millis(silent);
            *self.0.lock().unwrap() = Some(Health { in_doubt, silent });
        }
    }

    fn pool(kept: u64) -> Pool<Fake> {
        Pool {
            kept: Duration::from_millis(kept),
            ..Pool::default()
        }
    }

    fn uses(pool: &Pool<Fake>, wanted: &Arc<Fake>) -> bool {
        matches!(pool.pick(), Pick::Use(member) if Arc::ptr_eq(&member, wanted))
    }

    #[tokio::test]
    async fn a_connection_heard_again_is_used_again() {
        let pool = pool(60_000);
        assert!(matches!(pool.pick(), Pick::Dial));
        let (first, second) = (Fake::new(), Fake::new());
        pool.add(first.clone());
        assert!(uses(&pool, &first));
        first.set(true, 1_000);
        assert!(matches!(pool.pick(), Pick::Dial));
        pool.add(second.clone());
        assert!(uses(&pool, &second));

        // Both silent: no third before its time.
        second.set(true, 1_000);
        let Pick::Wait(_, time) = pool.pick() else {
            panic!("two are enough");
        };
        assert_eq!(time, Duration::from_millis(3_500));
        first.set(false, 0);
        assert!(uses(&pool, &first));
        // Now the second is the spare one.
        first.set(true, 1_000);
        second.set(false, 0);
        assert!(uses(&pool, &second));

        first.set(true, 4_600);
        second.set(true, 4_500);
        assert!(matches!(pool.pick(), Pick::Dial));
        // One that is over does not count.
        *second.0.lock().unwrap() = None;
        first.set(false, 0);
        assert!(uses(&pool, &first));
    }

    #[tokio::test]
    async fn a_clogged_connection_gets_one_beside_it() {
        let clog = |member: &Fake, is_clogged| member.2.store(is_clogged, Ordering::Relaxed);
        let wants = |pool: &Pool<Fake>, wanted: &Arc<Fake>| matches!(pool.pick(), Pick::Relieve(member) if Arc::ptr_eq(&member, wanted));
        let (first, second, third) = (Fake::new(), Fake::new(), Fake::new());
        // Not within a minute after a handshake.
        let early = pool(60_000);
        early.add(first.clone());
        clog(&first, true);
        assert!(uses(&early, &first));

        let pool = Pool {
            pause: Duration::ZERO,
            ..pool(50)
        };
        pool.add(first.clone());
        assert!(wants(&pool, &first));
        pool.add(second.clone());
        assert!(uses(&pool, &second));
        // The first lives for its streams alone, and has room again when the second has none.
        tokio::time::sleep(Duration::from_millis(300)).await;
        clog(&second, true);
        assert!(uses(&pool, &second), "two are enough");
        clog(&first, false);
        assert!(uses(&pool, &first));
        assert_eq!(pool.all().len(), 2);
        // It is one connection still, and the other comes back in the same way.
        clog(&first, true);
        clog(&second, false);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(uses(&pool, &second));
        clog(&first, false);
        clog(&second, true);
        assert!(uses(&pool, &first));
        assert_eq!(pool.all().len(), 2);
        // But not one that may be dead.
        clog(&first, true);
        clog(&second, false);
        second.set(true, 1_000);
        assert!(uses(&pool, &first));
        // With the second gone there may be another, unless the last try failed.
        *second.0.lock().unwrap() = None;
        assert!(wants(&pool, &first));
        pool.relief_failed();
        assert!(uses(&pool, &first));
        // One that is needed for other reasons is made all the same.
        first.set(true, 1_000);
        assert!(matches!(pool.pick(), Pick::Dial));
        pool.add(third.clone());
        assert!(uses(&pool, &third));
    }

    #[tokio::test]
    async fn a_connection_that_is_over_is_not_kept_for_the_next_opening() {
        let pool = pool(60_000);
        let (first, second) = (Fake::new(), Fake::new());
        pool.add(first.clone());
        pool.add(second.clone());
        for (member, left) in [(second, 1), (first, 0)] {
            *member.0.lock().unwrap() = None;
            member.1.notify_one();
            let gone = Arc::downgrade(&member);
            drop(member);
            for _ in 0..500 {
                if gone.strong_count() == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!((gone.strong_count(), pool.all().len()), (0, left));
        }
        assert!(matches!(pool.pick(), Pick::Dial));
    }

    #[tokio::test]
    async fn a_spare_connection_goes_when_nobody_uses_it() {
        let pool = pool(50);
        let (first, second) = (Fake::new(), Fake::new());
        pool.add(first.clone());
        pool.add(second.clone());
        assert_eq!(pool.all().len(), 2);
        tokio::time::sleep(Duration::from_millis(300)).await;
        // A stream still has it: it hears of a new network, but takes no new streams.
        assert_eq!(pool.all().len(), 2);
        second.set(true, 1_000);
        assert!(matches!(pool.pick(), Pick::Dial));
        drop(first);
        assert_eq!(pool.all().len(), 1);
    }
}
