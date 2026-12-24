//! The connections of one server: the one new streams use, the one before it, and those that
//! only live for the streams they still have.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::Notify;
use zray_quic::spare::{Choice, Health, choose};

/// How long the former connection is kept although nobody uses it. While it is there, a silence
/// of the current one costs no handshake at once.
const KEPT: Duration = Duration::from_secs(10);

pub(crate) trait Member: Send + Sync + 'static {
    /// `None`: it is over.
    fn health(&self) -> Option<Health>;

    /// Notified once when it is over, for the pool.
    fn over(&self) -> Arc<Notify>;
}

pub(crate) enum Pick<C> {
    Use(Arc<C>),
    Dial,
    /// Until one of the two is heard, or for so long.
    Wait([Arc<C>; 2], Duration),
}

struct Members<C> {
    current: Option<Arc<C>>,
    former: Option<Arc<C>>,
    /// Counts the changes of `former`.
    turn: u64,
    retired: Vec<Weak<C>>,
}

pub(crate) struct Pool<C> {
    members: Arc<Mutex<Members<C>>>,
    kept: Duration,
}

impl<C> Default for Pool<C> {
    fn default() -> Self {
        Self {
            members: Arc::new(Mutex::new(Members {
                current: None,
                former: None,
                turn: 0,
                retired: Vec::new(),
            })),
            kept: KEPT,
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
                Pick::Use(former)
            }
            (Choice::Wait(time), Some(former)) => Pick::Wait([current, former], time),
            (Choice::Dial, _) => Pick::Dial,
            _ => Pick::Use(current),
        }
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
    use super::*;

    struct Fake(Mutex<Option<Health>>, Arc<Notify>);

    impl Member for Fake {
        fn health(&self) -> Option<Health> {
            *self.0.lock().unwrap()
        }

        fn over(&self) -> Arc<Notify> {
            self.1.clone()
        }
    }

    impl Fake {
        fn new() -> Arc<Self> {
            let fake = Arc::new(Self(Mutex::new(None), Arc::default()));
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
