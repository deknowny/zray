//! The connection's receive window while answers lie unread.
//!
//! What an application has not read yet fills the window of the whole connection. A few such answers,
//! and the server may send nothing on any stream. So for each of them the window grows by what it can
//! hold at most, the window of a stream, and shrinks again afterwards.
//!
//! Quinn takes no permission back. A window made smaller is a debt, and only what is read pays it off;
//! one made larger allows the server more at once, whatever is still owed. Answers begun and given up
//! one after another would let it send without end. So the debt is counted here too, as room that
//! the server has already: the window and the debt together never exceed the limit.

#[derive(Debug)]
pub(crate) struct Window {
    ordinary: u64,
    /// For every unread answer.
    each: u64,
    most: u64,
    now: u64,
    /// At least what quinn has as its debt: it also counts what it drops with a stream.
    owed: u64,
}

impl Window {
    pub(crate) const fn new(ordinary: u64, each: u64, most: u64) -> Self {
        Self {
            ordinary,
            each,
            most,
            now: ordinary,
            owed: 0,
        }
    }

    /// So much more than usual the server may send.
    pub(crate) const fn extra(&self) -> u64 {
        self.now - self.ordinary + self.owed
    }

    /// So many bytes were taken out of quinn.
    pub(crate) const fn read(&mut self, count: usize) {
        self.owed = self.owed.saturating_sub(count as u64);
    }

    /// The window to set for so many unread answers; `None`: the one that is set. To be asked again
    /// while there are any, because the room shrinks as the debt is paid off.
    pub(crate) fn turn(&mut self, unread: usize) -> Option<u64> {
        let more = self.each.saturating_mul(unread as u64);
        let wanted = self.ordinary.saturating_add(more).min(self.most);
        if wanted < self.now {
            self.owed += self.now - wanted;
        } else {
            let lack = wanted.saturating_sub(self.now + self.owed);
            // Each step is a frame for the server, so no crumbs.
            if lack == 0 || lack < self.each.min(self.ordinary / 8) {
                return None;
            }
            self.now += lack;
            return Some(self.now);
        }
        self.now = wanted;
        Some(wanted)
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::{Random, SeededRandom};

    use super::Window;

    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const ORDINARY: u64 = 15 * MIB;
    const EACH: u64 = 6 * MIB;
    const MOST: u64 = 30 * MIB;

    /// How quinn-proto 0.11.19 keeps the window, and a server that sends whatever it may.
    struct Quinn {
        window: u64,
        debt: u64,
        allowed: u64,
        sent: u64,
        read: u64,
    }

    impl Quinn {
        const fn new() -> Self {
            Self {
                window: ORDINARY,
                debt: 0,
                allowed: ORDINARY,
                sent: 0,
                read: 0,
            }
        }

        fn set(&mut self, window: u64) {
            if window > self.window {
                self.allowed += window - self.window;
            } else {
                self.debt += self.window - window;
            }
            self.window = window;
        }

        fn take(&mut self, count: u64) {
            self.read += count;
            let paid = count.min(self.debt);
            self.debt -= paid;
            self.allowed += count - paid;
        }

        /// Sends up to `most` bytes; how many.
        fn send(&mut self, most: u64) -> u64 {
            let count = most.min(self.allowed - self.sent);
            self.sent += count;
            count
        }

        /// What may come and lie here.
        const fn exposed(&self) -> u64 {
            self.allowed - self.read
        }
    }

    struct Both(Quinn, Window);

    impl Both {
        const fn new() -> Self {
            Self(Quinn::new(), Window::new(ORDINARY, EACH, MOST))
        }

        fn turn(&mut self, unread: usize) -> bool {
            let window = self.1.turn(unread);
            if let Some(window) = window {
                self.0.set(window);
            }
            assert!(self.0.exposed() <= MOST, "{}", self.0.exposed());
            assert!(self.0.exposed() <= ORDINARY + self.1.extra());
            assert!(self.0.debt <= self.1.owed);
            window.is_some()
        }

        fn read(&mut self, count: u64) {
            self.0.take(count);
            self.1.read(usize::try_from(count).unwrap());
        }

        const fn free(&self) -> u64 {
            self.0.allowed - self.0.sent
        }
    }

    #[test]
    fn three_unread_answers_leave_room_for_others() {
        let mut both = Both::new();
        let mut held = [0; 3].map(|_: u8| both.0.send(EACH));
        assert_eq!(both.free(), 0, "without more room everybody waits");
        both.turn(3);
        for held in &mut held {
            *held += both.0.send(EACH - *held);
            assert_eq!(*held, EACH);
        }
        assert_eq!(both.free(), 12 * MIB);
        // Read to the end, and all is as before.
        for held in held {
            both.read(held);
        }
        both.turn(0);
        let owed = both.0.send(both.1.owed);
        both.read(owed);
        assert!(!both.turn(0));
        assert_eq!((both.0.exposed(), both.1.extra()), (ORDINARY, 0));
    }

    /// The usual way through short clips: open, look, away.
    #[test]
    fn answers_given_up_one_after_another_do_not_add_up() {
        for size in [300 * KIB, 2 * MIB, 6 * MIB] {
            for is_drained in [true, false] {
                let mut both = Both::new();
                for _ in 0..200 {
                    let mut held = both.0.send(size);
                    let first = held.min(64 * KIB);
                    both.read(first);
                    held -= first;
                    both.turn(1);
                    held += both.0.send(size - first - held);
                    if is_drained {
                        both.read(held);
                    } else {
                        both.0.take(held);
                    }
                    both.turn(0);
                }
                let mut held = [0; 3].map(|_: u8| both.0.send(EACH));
                both.turn(3);
                for held in &mut held {
                    *held += both.0.send(EACH - *held);
                }
                let free = both.free();
                println!("{size}, drained: {is_drained}: {free} free");
                assert!(
                    free >= if is_drained { 10 * MIB } else { 6 * MIB },
                    "{free}"
                );
            }
        }
    }

    /// Paying the debt off takes room away, and it has to come back while the three stay unread.
    #[test]
    fn a_download_beside_unread_answers_goes_on() {
        let mut both = Both::new();
        // As much debt as there can be.
        both.turn(3);
        both.turn(0);
        both.turn(3);
        for _ in 0..3 {
            assert_eq!(both.0.send(EACH), EACH);
        }
        let mut steps = 0;
        for _ in 0..4096 {
            let count = both.0.send(64 * KIB);
            assert_eq!(count, 64 * KIB);
            both.read(count);
            steps += usize::from(both.turn(3));
            assert!(both.free() >= 10 * MIB, "{}", both.free());
        }
        println!("{steps} steps");
        assert!(steps <= 9, "{steps}");
    }

    #[test]
    fn the_limit_holds_whatever_happens() {
        for seed in 1..=50 {
            let mut random = SeededRandom(seed);
            let mut both = Both::new();
            for _ in 0..2000 {
                let mut bytes = [0; 4];
                random.fill(&mut bytes);
                let [kind, unread, high, low] = bytes;
                let count = u64::from(u16::from_be_bytes([high, low])) * 64;
                match kind % 4 {
                    0 => {
                        both.0.send(count);
                    }
                    1 => both.read(count.min(both.0.sent - both.0.read)),
                    // Dropped with its stream.
                    2 => both.0.take(count.min(both.0.sent - both.0.read)),
                    _ => {}
                }
                both.turn(usize::from(unread % 7));
            }
        }
    }
}
