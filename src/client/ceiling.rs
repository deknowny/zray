//! One limit for what all uploads of an engine keep in memory.
//!
//! What an application writes waits in several queues until the network has taken it. Every upload
//! has limits of its own, but fifty of them add up. With a [`Ceiling`] they share one: at the limit
//! a write waits, nothing is thrown away.
//!
//! An upload may keep as much as is still free, so one alone gets half of the ceiling, and `n` get
//! an equal part, 1/(n + 1), each: a long upload never takes it all. A stream that keeps little
//! writes in any case, or small messages would wait behind large files, and streams could wait for
//! each other for ever. So the limit is the ceiling and [`ALWAYS`] for every stream above it. It is
//! not exact: streams that write at the same moment are told of the same room, and each may take a
//! write of up to 32 KiB there.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Waker;

/// So much every stream may keep, however full the ceiling is. Two of the largest frames: a write
/// waits until a whole one fits.
pub const ALWAYS: usize = 32 * 1024;
/// Nor is anything taken in smaller pieces than this, unless the write itself is smaller. Half of
/// [`ALWAYS`], so whoever keeps no more than the other half may always write.
const PIECE: usize = ALWAYS / 2;
/// Who waits is woken for no less than this: many small pieces cost a lot of turns and requests.
const STEP: usize = 64 * 1024;

/// Shared by everything that is to stay under one limit. Clones are the same ceiling.
#[derive(Clone, Debug)]
pub struct Ceiling {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Debug)]
struct Inner {
    limit: usize,
    kept: usize,
    /// By streams: what waits above a shared connection, and what waits inside.
    parts: BTreeMap<u64, [usize; 2]>,
    /// In the order they came.
    waiting: VecDeque<Waiting>,
    next: u64,
}

#[derive(Debug)]
struct Waiting {
    id: u64,
    kept: usize,
    waker: Waker,
    /// It got nothing, see [`Share::waits`].
    is_refused: bool,
}

impl Inner {
    const fn free(&self) -> usize {
        self.limit.saturating_sub(self.kept)
    }

    fn kept_by(&self, id: u64) -> usize {
        self.parts.get(&id).map_or(0, |parts| parts.iter().sum())
    }

    /// What a stream that keeps `own` may add.
    fn room(&self, own: usize) -> usize {
        let fair = self.free().saturating_sub(own);
        fair.max(ALWAYS.saturating_sub(own))
    }

    /// Takes out those who have a step of room now, or hardly anything of their own left.
    fn next(&mut self) -> Vec<Waker> {
        let step = STEP.min(self.limit / 16).max(1);
        let mut free = self.free();
        let mut woken = Vec::new();
        self.waiting.retain(|one| {
            let has_step = free.saturating_sub(one.kept) >= step;
            let is_next = has_step || one.kept <= ALWAYS - PIECE;
            if is_next {
                free = free.saturating_sub(step);
                woken.push(one.waker.clone());
            }
            !is_next
        });
        woken
    }
}

impl Ceiling {
    /// `limit`: bytes.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                limit,
                kept: 0,
                parts: BTreeMap::new(),
                waiting: VecDeque::new(),
                next: 0,
            })),
        }
    }

    /// What all streams keep now.
    #[must_use]
    pub fn kept(&self) -> usize {
        self.lock().kept
    }

    /// The account of a new stream.
    #[must_use]
    pub(crate) fn share(&self) -> Share {
        let mut inner = self.lock();
        inner.next += 1;
        let id = inner.next;
        inner.parts.insert(id, [0; 2]);
        drop(inner);
        Share(Arc::new(Account {
            ceiling: self.clone(),
            id,
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whose bytes they are, for [`Share::set`].
#[derive(Clone, Copy, Debug)]
pub(crate) enum Place {
    /// The stream's own queues.
    Above,
    /// The queues of the shared connection.
    Shared,
}

/// What one stream keeps. The last clone gives everything back.
#[derive(Clone, Debug)]
pub(crate) struct Share(Arc<Account>);

#[derive(Debug)]
struct Account {
    ceiling: Ceiling,
    id: u64,
}

impl Share {
    /// How much the stream may take from the application now, nothing rather than a crumb. With less
    /// than `wanted` it is woken when there is more.
    pub(crate) fn room(&self, wanted: usize, waker: &Waker) -> usize {
        let id = self.0.id;
        let mut inner = self.0.ceiling.lock();
        let kept = inner.kept_by(id);
        let room = inner.room(kept);
        let is_refused = room < wanted.min(PIECE);
        let place = inner.waiting.iter().position(|one| one.id == id);
        let former = if room >= wanted {
            place.and_then(|place| inner.waiting.remove(place))
        } else {
            let one = Waiting {
                id,
                kept,
                waker: waker.clone(),
                is_refused,
            };
            if let Some(place) = place {
                Some(std::mem::replace(&mut inner.waiting[place], one))
            } else {
                inner.waiting.push_back(one);
                None
            }
        };
        drop(inner);
        // Its waker may be the last thing that holds a task, and with it another stream of ours.
        drop(former);
        if is_refused { 0 } else { room }
    }

    /// The writer waits for nothing but room here: it got none, and nothing of its own waits above the shared
    /// connection. It is woken here as soon as it gets some, so there is no use in waking it for every piece
    /// that leaves.
    pub(crate) fn waits(&self) -> bool {
        let id = self.0.id;
        let inner = self.0.ceiling.lock();
        let has_own = inner
            .parts
            .get(&id)
            .is_none_or(|parts| parts[Place::Above as usize] > 0);
        !has_own
            && inner
                .waiting
                .iter()
                .any(|one| one.id == id && one.is_refused)
    }

    /// The writer does something else now, and waits for other things.
    pub(crate) fn stop_asking(&self) {
        let id = self.0.id;
        let mut inner = self.0.ceiling.lock();
        if let Some(one) = inner.waiting.iter_mut().find(|one| one.id == id) {
            one.is_refused = false;
        }
    }

    /// So much of the stream is there from now on.
    pub(crate) fn set(&self, place: Place, now: usize) {
        let id = self.0.id;
        let mut inner = self.0.ceiling.lock();
        let Some(part) = inner.parts.get_mut(&id) else {
            return;
        };
        let before = std::mem::replace(&mut part[place as usize], now);
        if before == now {
            return;
        }
        inner.kept = inner.kept - before + now;
        let kept = inner.kept_by(id);
        if let Some(one) = inner.waiting.iter_mut().find(|one| one.id == id) {
            one.kept = kept;
        }
        if now < before {
            wake(inner);
        }
    }
}

/// Outside the lock: a waker may do anything.
fn wake(mut inner: MutexGuard<'_, Inner>) {
    let woken = inner.next();
    drop(inner);
    woken.into_iter().for_each(Waker::wake);
}

impl Drop for Account {
    fn drop(&mut self) {
        let mut inner = self.ceiling.lock();
        inner.kept -= inner.kept_by(self.id);
        inner.parts.remove(&self.id);
        let place = inner.waiting.iter().position(|one| one.id == self.id);
        let former = place.and_then(|place| inner.waiting.remove(place));
        wake(inner);
        // As in `Share::room`: not under the lock.
        drop(former);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use super::*;

    const LIMIT: usize = 4 * 1024 * 1024;

    #[derive(Default)]
    struct Calls(AtomicUsize);

    impl Wake for Calls {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Calls {
        fn count(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    impl Share {
        fn kept(&self) -> usize {
            self.0.ceiling.lock().kept_by(self.0.id)
        }

        fn keep(&self, kept: usize) {
            self.set(Place::Above, kept);
        }
    }

    /// Takes what it may, in pieces, until it has to wait.
    fn fill(share: &Share, calls: &Arc<Calls>) {
        let waker = Waker::from(calls.clone());
        loop {
            let room = share.room(16 * 1024, &waker).min(16 * 1024);
            if room == 0 {
                break;
            }
            share.keep(share.kept() + room);
        }
    }

    #[test]
    fn many_uploads_stay_under_the_ceiling_and_share_it() {
        for count in [1, 2, 10, 50, 200] {
            let ceiling = Ceiling::new(LIMIT);
            let calls = Arc::<Calls>::default();
            let all: Vec<_> = (0..count).map(|_| ceiling.share()).collect();
            // The first ones have taken theirs when the last ones come: give some back, in turn.
            for _ in 0..200 {
                for share in &all {
                    share.keep(share.kept() - share.kept() / 4);
                    fill(share, &calls);
                }
            }
            let kept: Vec<_> = all.iter().map(Share::kept).collect();
            let (least, most) = (kept.iter().min().unwrap(), kept.iter().max().unwrap());
            println!("{count}: {} in all, {least} to {most}", ceiling.kept());
            assert!(ceiling.kept() <= LIMIT + count * ALWAYS);
            assert!(*least > ALWAYS - PIECE);
            assert!(*most <= LIMIT / 2 + ALWAYS);
            if count <= 50 {
                assert!(*most <= 2 * least, "{kept:?}");
            }
            drop(all);
            assert_eq!(ceiling.kept(), 0);
        }
    }

    #[test]
    fn a_small_stream_writes_under_a_full_ceiling() {
        let ceiling = Ceiling::new(LIMIT);
        let calls = Arc::<Calls>::default();
        let all: Vec<_> = (0..400).map(|_| ceiling.share()).collect();
        for share in &all {
            fill(share, &calls);
        }
        assert!(ceiling.kept() >= LIMIT);
        let waker = Waker::noop();
        let small = ceiling.share();
        assert_eq!(small.room(ALWAYS, waker), ALWAYS);
    }

    #[test]
    fn who_waits_is_woken_when_there_is_room() {
        let ceiling = Ceiling::new(LIMIT);
        let calls = [(); 2].map(|()| Arc::<Calls>::default());
        let all = [(); 2].map(|()| ceiling.share());
        fill(&all[0], &calls[0]);
        fill(&all[1], &calls[1]);
        assert_eq!(calls.each_ref().map(|one| one.count()), [0, 0]);
        // The other one's bytes leave.
        let kept = all[0].kept();
        all[0].keep(kept - 2 * STEP);
        assert_eq!(calls[1].count(), 1);
        // Once, not again and again.
        all[0].keep(kept - 4 * STEP);
        assert_eq!(calls[1].count(), 1);
        // Or the other one is gone.
        fill(&all[1], &calls[1]);
        let [gone, _left] = all;
        drop(gone);
        assert_eq!(calls[1].count(), 2);
    }

    /// Whatever the ceiling, a stream whose own bytes have left goes on.
    #[test]
    fn nobody_waits_for_ever() {
        for limit in [0, 1, STEP, LIMIT] {
            let ceiling = Ceiling::new(limit);
            let calls = [(); 3].map(|()| Arc::<Calls>::default());
            let all = [(); 3].map(|()| ceiling.share());
            for (share, calls) in all.iter().zip(&calls) {
                fill(share, calls);
            }
            for place in 0..all.len() {
                let before = calls[place].count();
                all[place].keep(0);
                assert!(calls[place].count() > before, "{limit}, {place}");
                for (share, calls) in all.iter().zip(&calls) {
                    fill(share, calls);
                    assert!(share.kept() >= ALWAYS, "{limit}");
                }
            }
        }
    }

    /// Uploads to servers that take nothing keep what they have got, and twelve of them leave hardly
    /// anything. An upload to another server still goes on with what every stream may keep.
    #[test]
    fn stuck_uploads_leave_room_for_others() {
        // What one upload may keep by its own limits.
        const OWN: usize = 448 * 1024;
        const SIZE: usize = 10_000_000;
        for count in [1, 12, 50, 400] {
            let ceiling = Ceiling::new(LIMIT);
            let calls = Arc::<Calls>::default();
            let waker = Waker::from(calls.clone());
            let stuck: Vec<_> = (0..count).map(|_| ceiling.share()).collect();
            for share in &stuck {
                while share.kept() < OWN {
                    let room = share.room(ALWAYS, Waker::noop()).min(ALWAYS);
                    if room == 0 {
                        break;
                    }
                    share.keep(share.kept() + room);
                }
            }
            let share = ceiling.share();
            let (mut left, mut most) = (SIZE, 0);
            while left > 0 {
                let before = calls.count();
                loop {
                    let wanted = ALWAYS.min(left);
                    let room = share.room(wanted, &waker).min(wanted);
                    if room == 0 {
                        break;
                    }
                    left -= room;
                    share.keep(share.kept() + room);
                }
                most = most.max(share.kept());
                assert!(ceiling.kept() <= LIMIT + (count + 1) * ALWAYS);
                // The network takes it.
                share.keep(0);
                assert!(left == 0 || calls.count() > before, "{count}: not woken");
            }
            println!("{count} stuck: {most} at once");
            let least = if count == 1 { LIMIT / 4 } else { ALWAYS };
            assert!(most >= least, "{count}: {most}");
        }
    }

    /// The waker of a stream may hold another stream, as the task of both does.
    #[test]
    fn a_waker_may_let_go_of_another_stream() {
        struct Task(Share);

        impl Wake for Task {
            fn wake(self: Arc<Self>) {
                self.0.keep(0);
            }
        }

        let (done, is_done) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let ceiling = Ceiling::new(0);
            let waits = |share: &Share| {
                share.keep(ALWAYS);
                let waker = Waker::from(Arc::new(Task(ceiling.share())));
                assert_eq!(share.room(1, &waker), 0);
            };
            let share = ceiling.share();
            waits(&share);
            // Another waker in its place, then none, and then the stream itself goes.
            waits(&share);
            share.keep(0);
            waits(&share);
            assert_eq!(share.room(0, Waker::noop()), 0);
            waits(&share);
            drop(share);
            done.send(ceiling.kept()).unwrap();
        });
        let kept = is_done.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(kept, Ok(0), "it waits for itself");
    }

    /// An upload that leaves in small pieces does not come in small pieces.
    #[test]
    fn nobody_gets_crumbs() {
        let ceiling = Ceiling::new(LIMIT);
        let full = ceiling.share();
        full.keep(LIMIT);
        let waker = Waker::noop();
        let share = ceiling.share();
        let mut pieces = 0;
        for _ in 0..10_000 {
            let room = share.room(ALWAYS, waker);
            assert!(room == 0 || room >= PIECE, "{room}");
            pieces += usize::from(room > 0);
            share.keep(share.kept() + room);
            share.keep(share.kept().saturating_sub(100));
        }
        assert!(pieces > 10, "{pieces}");
        // A small write is no crumb.
        share.keep(ALWAYS - 100);
        assert_eq!(share.room(100, waker), 100);
        assert_eq!(share.room(101, waker), 0);
    }

    /// A few bytes less elsewhere are no reason to wake anybody.
    #[test]
    fn nobody_is_woken_for_little() {
        let ceiling = Ceiling::new(LIMIT);
        let calls = [(); 2].map(|()| Arc::<Calls>::default());
        let all = [(); 2].map(|()| ceiling.share());
        for (share, calls) in all.iter().zip(&calls) {
            fill(share, calls);
        }
        let kept = all[0].kept();
        for less in (0..STEP).step_by(1_500) {
            all[0].keep(kept - less);
        }
        assert_eq!(calls[1].count(), 0);
        all[0].keep(kept - STEP - 16);
        assert_eq!(calls[1].count(), 1);
    }

    /// Only who got nothing waits here alone, and only until it is woken, does something else, or has something
    /// above the shared connection that has to move.
    #[test]
    fn who_got_nothing_waits_for_nothing_else() {
        let ceiling = Ceiling::new(LIMIT);
        let full = ceiling.share();
        full.keep(LIMIT);
        let share = ceiling.share();
        let ask = || share.room(ALWAYS, Waker::noop());
        assert!(!share.waits());
        share.set(Place::Shared, ALWAYS - PIECE);
        assert_eq!(ask(), PIECE);
        assert!(!share.waits(), "it got something");
        share.set(Place::Shared, ALWAYS);
        assert_eq!(ask(), 0);
        assert!(share.waits());
        share.set(Place::Above, 1);
        assert!(!share.waits(), "something waits above");
        share.set(Place::Above, 0);
        share.stop_asking();
        assert!(!share.waits(), "it does something else");
        assert_eq!(ask(), 0);
        assert!(share.waits());
        share.set(Place::Shared, ALWAYS - PIECE);
        assert!(!share.waits(), "it has been woken");
    }

    /// What waits inside a shared connection counts too, until the last holder is gone.
    #[test]
    fn both_places_of_a_stream_count() {
        let ceiling = Ceiling::new(LIMIT);
        let share = ceiling.share();
        let shared = share.clone();
        share.set(Place::Above, 1_000);
        shared.set(Place::Shared, 5_000);
        assert_eq!((ceiling.kept(), share.kept()), (6_000, 6_000));
        shared.set(Place::Shared, 2_000);
        drop(share);
        assert_eq!(ceiling.kept(), 3_000);
        drop(shared);
        assert_eq!(ceiling.kept(), 0);
    }
}
