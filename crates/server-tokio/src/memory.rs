//! What all connections of the process have together: memory, with those that wait for it, and
//! outside sockets.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Waker};

use zray_server::limits::{Memory, Usage};

use crate::sockets::Together;

/// The most that is read at once.
pub const PIECE: usize = 16 * 1024;

/// One for all inbounds.
#[derive(Debug)]
pub struct Pool {
    books: Mutex<Books>,
    pub(crate) sockets: Together,
}

#[derive(Debug)]
struct Books {
    memory: Memory,
    next: u64,
    /// The oldest first.
    waiting: BTreeMap<u64, Waker>,
}

impl Pool {
    /// Of so many bytes and outside sockets.
    #[must_use]
    pub fn new(memory: usize, sockets: usize) -> Self {
        let books = Books {
            memory: Memory::new(memory),
            next: 0,
            waiting: BTreeMap::new(),
        };
        Self {
            books: Mutex::new(books),
            sockets: Together::new(sockets),
        }
    }

    #[must_use]
    pub fn usage(&self) -> Usage {
        self.books().memory.usage()
    }

    fn books(&self) -> MutexGuard<'_, Books> {
        self.books.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What one connection holds. Given back when it is dropped.
#[derive(Debug)]
pub struct Share {
    pool: Arc<Pool>,
    counted: usize,
    /// Its place among those that wait.
    place: Option<u64>,
}

impl Share {
    pub const fn new(pool: Arc<Pool>) -> Self {
        Self {
            pool,
            counted: 0,
            place: None,
        }
    }

    /// Whether one more [`PIECE`] may be read; `is_free`: nothing in its direction waits for its
    /// reader. If not, the task is woken up when it may.
    pub fn take(&mut self, is_free: bool, cx: &Context<'_>) -> bool {
        let mut books = self.pool.books();
        let books = &mut *books;
        if books.memory.take(is_free, PIECE) {
            self.counted += PIECE;
            return true;
        }
        let place = *self.place.get_or_insert_with(|| {
            books.memory.hit();
            books.next += 1;
            books.next
        });
        books.waiting.insert(place, cx.waker().clone());
        false
    }

    /// The same for whoever comes back soon anyway, and so does not have to be woken up.
    pub fn take_more(&mut self) -> bool {
        let is_taken = self.pool.books().memory.take(false, PIECE);
        if is_taken {
            self.counted += PIECE;
        }
        is_taken
    }

    /// The same for a datagram, which does not wait: if not, it is lost.
    pub fn take_datagram(&mut self, is_free: bool, size: usize) -> bool {
        let mut books = self.pool.books();
        let is_taken = books.memory.take(is_free, size);
        if is_taken {
            self.counted += size;
        } else {
            books.memory.hit();
        }
        is_taken
    }

    /// Does not wait any more.
    pub fn quit(&mut self) {
        if let Some(place) = self.place.take() {
            self.pool.books().waiting.remove(&place);
        }
    }

    /// Says how much is really held after all reading and writing. Call it after every turn: it
    /// also passes on to the next one what this one was woken up for and does not need.
    pub fn settle(&mut self, held: usize) {
        let mut ready = Vec::new();
        let mut books = self.pool.books();
        if let Some(place) = self.place
            && !books.waiting.contains_key(&place)
        {
            // It was woken up and did not wait again. The next time it stands behind the others.
            self.place = None;
        }
        books.memory.change(self.counted, held);
        self.counted = held;
        let mut pieces = books.memory.room() / PIECE;
        while pieces > 0
            && let Some((place, waker)) = books.waiting.pop_first()
        {
            if self.place == Some(place) {
                self.place = None;
            }
            ready.push(waker);
            pieces -= 1;
        }
        drop(books);
        for waker in ready {
            waker.wake();
        }
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.quit();
        self.settle(0);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use super::*;

    #[derive(Default)]
    struct Woken(AtomicUsize);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn waiter() -> (Arc<Woken>, Waker) {
        let woken = Arc::<Woken>::default();
        (Arc::clone(&woken), Waker::from(woken))
    }

    fn count(woken: &Woken) -> usize {
        woken.0.load(Ordering::Relaxed)
    }

    #[test]
    fn room_goes_to_the_oldest_and_from_who_does_not_need_it_to_the_next() {
        let pool = Arc::new(Pool::new(2 * PIECE, 0));
        let share = || Share::new(Arc::clone(&pool));
        let [mut holder, mut first, mut second, mut third] = [(); 4].map(|()| share());
        let wakers = [waiter(), waiter(), waiter()];
        let mut contexts = wakers
            .each_ref()
            .map(|(_, waker)| Context::from_waker(waker));
        let counts = || wakers.each_ref().map(|(woken, _)| count(woken));
        let [one, two, three] = &mut contexts;

        assert!(holder.take(true, one) && holder.take(false, one));
        assert!(!first.take(false, one));
        assert!(!second.take(false, two));
        // Again and again the same one: one hit, and its place stays.
        assert!(!first.take(false, one));
        assert!(!third.take(false, three));
        assert_eq!(pool.usage().hits, 3);
        assert_eq!(counts(), [0, 0, 0]);

        holder.settle(PIECE + 1);
        assert_eq!(counts(), [0, 0, 0]);
        holder.settle(PIECE);
        assert_eq!(counts(), [1, 0, 0]);
        // It has nothing to read any more.
        first.settle(0);
        assert_eq!(counts(), [1, 1, 0]);
        assert!(second.take(false, two));
        second.settle(PIECE);
        assert_eq!(counts(), [1, 1, 0]);
        // Whoever had its turn stands behind those who wait.
        assert!(!first.take(false, one));
        assert_eq!(pool.usage().hits, 4);
        drop(holder);
        assert_eq!(counts(), [1, 1, 1]);
        third.settle(0);
        assert_eq!(counts(), [2, 1, 1]);
        drop((first, second, third));
        assert_eq!(pool.usage().used, 0);
        assert!(pool.books().waiting.is_empty());
    }
}
