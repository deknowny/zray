//! Outside UDP ports that a client comes back to over another connection.
//!
//! A client names its UDP socket with 8 bytes, see `resume` in [`crate::mux`], and says them again
//! when it has lost the connection: whom it talked to then still finds it at the same address and
//! port. The name counts only together with the user, so nobody comes to a port of someone else.
//!
//! Decisions of ours, as long as it is not measured what others do:
//! - whoever comes last with a name has the port, also if the connection before is still there: the
//!   server often hears of a lost connection long after the client. Two never share a port;
//! - without a connection a port is kept for a short time, and only so many of them: then the oldest
//!   goes, of the same user if that user has too many.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use crate::limits::Usage;
use crate::users::UserId;

/// What the client calls its socket.
pub type Resume = [u8; 8];

/// Of ports without a connection. Those in use are limited by the sessions they belong to.
///
/// At worst each port holds the full buffers of its sockets, which are not in the common limit of
/// memory: choose the numbers for that.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Zero: none is kept.
    pub together: usize,
    pub of_user: usize,
    pub patience: Duration,
}

impl Limits {
    /// Whether one user cannot push out the ports of all others.
    #[must_use]
    pub const fn is_sound(&self) -> bool {
        self.together == 0 || self.of_user < self.together
    }
}

/// Tells the one who has a port from those who had it before.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket(u64);

/// `T` is whatever holds the sockets.
#[derive(Debug)]
pub struct Ports<T> {
    limits: Limits,
    next: u64,
    users: HashMap<UserId, OfUser<T>>,
    /// Those without a connection, the oldest first.
    left: BTreeMap<u64, Left>,
    hits: u64,
}

#[derive(Debug)]
struct OfUser<T> {
    ports: HashMap<Resume, Port<T>>,
    /// Their places in [`Ports::left`].
    left: BTreeSet<u64>,
}

#[derive(Debug)]
struct Port<T> {
    ticket: Ticket,
    socket: T,
    left: Option<u64>,
}

#[derive(Debug)]
struct Left {
    user: UserId,
    resume: Resume,
    until: Instant,
}

impl<T> Ports<T> {
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            next: 0,
            users: HashMap::new(),
            left: BTreeMap::new(),
            hits: 0,
        }
    }

    /// Somebody comes with this name. From now on `socket` stands for it; returns what stood for it
    /// until now, from which the sockets have to be taken.
    pub fn claim(&mut self, user: UserId, resume: Resume, socket: T) -> (Ticket, Option<T>) {
        let ticket = Ticket(self.number());
        let of_user = self.users.entry(user).or_insert_with(|| OfUser {
            ports: HashMap::new(),
            left: BTreeSet::new(),
        });
        let port = Port {
            ticket,
            socket,
            left: None,
        };
        let old = of_user.ports.insert(resume, port);
        if let Some(place) = old.as_ref().and_then(|old| old.left) {
            of_user.left.remove(&place);
            self.left.remove(&place);
        }
        (ticket, old.map(|old| old.socket))
    }

    /// The connection is gone, and the client may come back. Nothing happens if the port belongs to
    /// somebody else by now, or if the user was removed.
    pub fn leave(&mut self, now: Instant, user: UserId, resume: Resume, ticket: Ticket) {
        let place = self.number();
        let Some(of_user) = self.users.get_mut(&user) else {
            return;
        };
        let Some(port) = of_user.ports.get_mut(&resume) else {
            return;
        };
        if port.ticket != ticket || port.left.is_some() {
            return;
        }
        port.left = Some(place);
        of_user.left.insert(place);
        let left = Left {
            user,
            resume,
            until: now + self.limits.patience,
        };
        self.left.insert(place, left);
        let first_of_user = of_user.left.first().copied();
        let oldest = if of_user.left.len() > self.limits.of_user {
            first_of_user
        } else if self.left.len() > self.limits.together {
            self.left.keys().next().copied()
        } else {
            return;
        };
        self.hits += 1;
        if let Some(oldest) = oldest {
            self.close(oldest);
        }
    }

    /// The client does not need the port any more.
    pub fn forget(&mut self, user: UserId, resume: Resume, ticket: Ticket) {
        let Some(of_user) = self.users.get_mut(&user) else {
            return;
        };
        let is_same = |port: &Port<T>| port.ticket == ticket && port.left.is_none();
        if of_user.ports.get(&resume).is_some_and(is_same) {
            of_user.ports.remove(&resume);
            if of_user.ports.is_empty() {
                self.users.remove(&user);
            }
        }
    }

    /// Closes what the user has left, and lets nobody come back to what is still in use.
    pub fn remove_user(&mut self, user: UserId) {
        for place in self.users.remove(&user).into_iter().flat_map(|of| of.left) {
            self.left.remove(&place);
        }
    }

    /// Closes the ports whose time is over.
    pub fn expire(&mut self, now: Instant) {
        while let Some((place, left)) = self.left.first_key_value()
            && left.until <= now
        {
            let place = *place;
            self.close(place);
        }
    }

    /// When to call [`Ports::expire`].
    #[must_use]
    pub fn wake_at(&self) -> Option<Instant> {
        self.left.values().next().map(|left| left.until)
    }

    /// Of the ports without a connection.
    #[must_use]
    pub fn usage(&self) -> Usage {
        Usage {
            name: "left_ports",
            limit: Some(self.limits.together),
            used: self.left.len(),
            hits: self.hits,
        }
    }

    const fn number(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    fn close(&mut self, place: u64) {
        let Some(left) = self.left.remove(&place) else {
            return;
        };
        if let Some(of_user) = self.users.get_mut(&left.user) {
            of_user.left.remove(&place);
            of_user.ports.remove(&left.resume);
            if of_user.ports.is_empty() {
                self.users.remove(&left.user);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);
    const A: UserId = UserId::from_bytes([1; 16]);
    const B: UserId = UserId::from_bytes([2; 16]);

    fn ports() -> Ports<&'static str> {
        Ports::new(Limits {
            together: 3,
            of_user: 2,
            patience: 10 * SECOND,
        })
    }

    #[test]
    fn a_port_is_found_again_by_its_user_only() {
        let (mut ports, now) = (ports(), Instant::now());
        let (ticket, old) = ports.claim(A, *b"socket-1", "first");
        assert_eq!(old, None);
        ports.leave(now, A, *b"socket-1", ticket);
        assert_eq!(ports.usage().used, 1);
        assert_eq!(ports.claim(B, *b"socket-1", "of b").1, None);
        assert_eq!(ports.claim(A, *b"socket-2", "other").1, None);
        assert_eq!(ports.claim(A, *b"socket-1", "second").1, Some("first"));
        assert_eq!((ports.usage().used, ports.wake_at()), (0, None));
    }

    #[test]
    fn who_comes_last_has_it_and_the_one_before_has_no_say() {
        let (mut ports, now) = (ports(), Instant::now());
        let (old, _) = ports.claim(A, *b"socket-1", "old");
        let (new, taken) = ports.claim(A, *b"socket-1", "new");
        assert_eq!(taken, Some("old"));
        ports.leave(now, A, *b"socket-1", old);
        ports.forget(A, *b"socket-1", old);
        assert_eq!(ports.usage().used, 0);
        ports.leave(now, A, *b"socket-1", new);
        // Not in use any more, so there is nobody to give it up.
        ports.forget(A, *b"socket-1", new);
        assert_eq!(ports.claim(A, *b"socket-1", "third").1, Some("new"));
    }

    #[test]
    fn a_port_given_up_is_not_found() {
        let mut ports = ports();
        let (ticket, _) = ports.claim(A, *b"socket-1", "old");
        ports.forget(A, *b"socket-1", ticket);
        assert!(ports.users.is_empty());
        assert_eq!(ports.claim(A, *b"socket-1", "new").1, None);
    }

    #[test]
    fn time_and_limits_close_the_oldest() {
        let (mut ports, start) = (ports(), Instant::now());
        let leave = |ports: &mut Ports<_>, after: u32, user, resume| {
            let (ticket, _) = ports.claim(user, resume, "");
            ports.leave(start + after * SECOND, user, resume, ticket);
        };
        leave(&mut ports, 0, B, *b"socket-1");
        for (after, resume) in [(1, *b"socket-1"), (2, *b"socket-2"), (3, *b"socket-3")] {
            leave(&mut ports, after, A, resume);
        }
        // The first of the same user went, not the oldest of all.
        assert_eq!((ports.usage().used, ports.usage().hits), (3, 1));
        assert!(!ports.users[&A].ports.contains_key(b"socket-1"));
        leave(&mut ports, 4, B, *b"socket-2");
        assert_eq!((ports.usage().used, ports.usage().hits), (3, 2));
        assert!(!ports.users[&B].ports.contains_key(b"socket-1"));

        assert_eq!(ports.wake_at(), Some(start + 12 * SECOND));
        ports.expire(start + 12 * SECOND);
        assert_eq!(ports.wake_at(), Some(start + 13 * SECOND));
        ports.expire(start + 14 * SECOND);
        assert!(ports.left.is_empty() && ports.users.is_empty());
        assert_eq!(ports.usage().hits, 2);
    }

    #[test]
    fn nothing_is_kept_of_a_removed_user() {
        let (mut ports, now) = (ports(), Instant::now());
        let (left, _) = ports.claim(A, *b"socket-1", "left");
        ports.leave(now, A, *b"socket-1", left);
        let (used, _) = ports.claim(A, *b"socket-2", "used");
        let (other, _) = ports.claim(B, *b"socket-1", "other");
        ports.leave(now, B, *b"socket-1", other);
        ports.remove_user(A);
        // Its connection hears of the removal a little later.
        ports.leave(now, A, *b"socket-2", used);
        assert_eq!(ports.usage().used, 1);
        assert_eq!(ports.claim(A, *b"socket-1", "").1, None);
        assert_eq!(ports.claim(A, *b"socket-2", "").1, None);
        assert_eq!(ports.claim(B, *b"socket-1", "").1, Some("other"));
    }

    #[test]
    fn a_limit_of_zero_keeps_nothing() {
        let mut ports = Ports::new(Limits {
            together: 0,
            of_user: 0,
            patience: SECOND,
        });
        let (ticket, _) = ports.claim(A, *b"socket-1", "");
        ports.leave(Instant::now(), A, *b"socket-1", ticket);
        assert!(ports.left.is_empty() && ports.users.is_empty());
    }
}
