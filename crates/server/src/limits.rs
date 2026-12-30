//! How much strangers and users may take, and what happens at each limit.
//!
//! - All connections: the oldest unknown one gives way to the new one, so silent strangers do not keep
//!   users out. But nobody knows yet who a new one is: strangers that come faster than a user shows
//!   itself push it out as well, and the fewer places users leave, the sooner. If all are of users,
//!   the driver stops accepting until one ends, see [`Gate::is_full`].
//! - Unknown connections, those that have not shown a user yet: the oldest gives way to the new
//!   one. Waiting instead would let silent strangers keep users out.
//! - Unknown connections from one address: the new one is refused. Behind a proxy on the same
//!   machine everybody has one address, and then this limit must be off.
//! - Connections of one user: the new one is refused.
//! - Memory: whoever wants more waits, see [`Memory`].

use std::collections::BTreeMap;
use std::net::IpAddr;

/// The limits of [`Gate`].
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Each may hold up to four full pipes, 256 KiB, besides what the system keeps for its sockets. A
    /// tunnel of XHTTP may hold 1 MiB more: pieces of an upload that came before their turn.
    pub connections: usize,
    /// They count in `connections` too. Zero works as one: there is nobody to push out, and the new
    /// one gets in.
    pub unknown: usize,
    /// `None`: off.
    pub unknown_from_address: Option<usize>,
    pub from_user: usize,
}

impl Limits {
    /// Whether anybody can get in, and one user cannot take all places.
    #[must_use]
    pub const fn is_sound(&self) -> bool {
        self.from_user > 0 && self.from_user < self.connections
    }
}

/// How many times each limit was hit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Hits {
    /// Somebody unknown was pushed out, or the new one did not get in, because the server was full.
    pub connections: u64,
    /// Somebody unknown was pushed out because there were too many of them.
    pub unknown: u64,
    pub unknown_from_address: u64,
    pub from_user: u64,
}

/// How near a limit is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Usage {
    pub name: &'static str,
    /// `None`: off.
    pub limit: Option<usize>,
    /// Of limits for one address or user: the most that any of them has.
    pub used: usize,
    pub hits: u64,
}

/// A connection in the books of [`Gate`]. Later ones are larger.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Ticket(u64);

/// The new connection is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Refused {
    #[error("too many connections")]
    Full,
    #[error("too many unknown connections from one address")]
    Address,
    #[error("too many connections of one user")]
    User,
}

/// Counts connections and tells who may come in.
#[derive(Debug)]
pub struct Gate {
    limits: Limits,
    hits: Hits,
    next: u64,
    connections: BTreeMap<Ticket, Who>,
    unknown: BTreeMap<Ticket, IpAddr>,
    addresses: BTreeMap<IpAddr, usize>,
    users: BTreeMap<String, usize>,
}

#[derive(Debug)]
enum Who {
    Unknown,
    User(String),
}

impl Gate {
    #[must_use]
    pub const fn new(limits: Limits) -> Self {
        Self {
            limits,
            hits: Hits {
                connections: 0,
                unknown: 0,
                unknown_from_address: 0,
                from_user: 0,
            },
            next: 0,
            connections: BTreeMap::new(),
            unknown: BTreeMap::new(),
            addresses: BTreeMap::new(),
            users: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    #[must_use]
    pub const fn hits(&self) -> &Hits {
        &self.hits
    }

    /// Open connections, and how many of them are unknown.
    #[must_use]
    pub fn open(&self) -> (usize, usize) {
        (self.connections.len(), self.unknown.len())
    }

    #[must_use]
    pub fn usage(&self) -> [Usage; 4] {
        let usage = |name, limit, used, hits| Usage {
            name,
            limit,
            used,
            hits,
        };
        let (limits, hits) = (&self.limits, &self.hits);
        [
            usage(
                "connections",
                Some(limits.connections),
                self.connections.len(),
                hits.connections,
            ),
            usage(
                "unknown",
                Some(limits.unknown),
                self.unknown.len(),
                hits.unknown,
            ),
            usage(
                "unknown_from_address",
                limits.unknown_from_address,
                most(&self.addresses),
                hits.unknown_from_address,
            ),
            usage(
                "from_user",
                Some(limits.from_user),
                most(&self.users),
                hits.from_user,
            ),
        ]
    }

    /// Nobody should be accepted until [`Gate::leave`].
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.connections.len() >= self.limits.connections && self.unknown.is_empty()
    }

    /// Whether a connection of that user that is hardly needed may stay for a moment: no more than a half
    /// of the places goes to these.
    #[must_use]
    pub fn is_half_free(&self, email: &str) -> bool {
        let of_user = self.users.get(email).copied().unwrap_or(0);
        let limits = &self.limits;
        self.connections.len() <= limits.connections / 2 && of_user <= limits.from_user / 2
    }

    /// A new connection. The second ticket, if any, is of one that must be closed for it; it is
    /// already out of the books.
    pub fn enter(&mut self, address: IpAddr) -> Result<(Ticket, Option<Ticket>), Refused> {
        let place = place(address);
        let from_address = self.addresses.get(&place).copied().unwrap_or(0);
        if let Some(limit) = self.limits.unknown_from_address
            && from_address >= limit
        {
            self.hits.unknown_from_address += 1;
            return Err(Refused::Address);
        }
        if self.is_full() {
            self.hits.connections += 1;
            return Err(Refused::Full);
        }
        let mut evicted = None;
        if self.connections.len() >= self.limits.connections {
            evicted = self.unknown.keys().next().copied();
            self.hits.connections += 1;
        } else if self.unknown.len() >= self.limits.unknown {
            evicted = self.unknown.keys().next().copied();
            self.hits.unknown += 1;
        }
        if let Some(ticket) = evicted {
            self.leave(ticket);
        }
        let ticket = Ticket(self.next);
        self.next += 1;
        self.connections.insert(ticket, Who::Unknown);
        self.unknown.insert(ticket, place);
        *self.addresses.entry(place).or_default() += 1;
        Ok((ticket, evicted))
    }

    /// The connection has shown its user. After an error it is still in the books, unknown:
    /// close it and let it [`Gate::leave`].
    pub fn know(&mut self, ticket: Ticket, email: &str) -> Result<(), Refused> {
        if !self.unknown.contains_key(&ticket) {
            // Already closed for another one.
            return Err(Refused::Full);
        }
        let open = self.users.get(email).copied().unwrap_or(0);
        if open >= self.limits.from_user {
            self.hits.from_user += 1;
            return Err(Refused::User);
        }
        self.forget_address(ticket);
        *self.users.entry(email.to_owned()).or_default() += 1;
        self.connections.insert(ticket, Who::User(email.to_owned()));
        Ok(())
    }

    /// The connection is closed. Harmless for one that is not in the books.
    pub fn leave(&mut self, ticket: Ticket) {
        match self.connections.remove(&ticket) {
            Some(Who::Unknown) => self.forget_address(ticket),
            Some(Who::User(email)) => take_one(&mut self.users, &email),
            None => {}
        }
    }

    fn forget_address(&mut self, ticket: Ticket) {
        if let Some(place) = self.unknown.remove(&ticket) {
            take_one(&mut self.addresses, &place);
        }
    }
}

fn most<K>(counts: &BTreeMap<K, usize>) -> usize {
    counts.values().copied().max().unwrap_or(0)
}

fn take_one<K: Ord>(counts: &mut BTreeMap<K, usize>, key: &K) {
    if let Some(count) = counts.get_mut(key) {
        *count -= 1;
        if *count == 0 {
            counts.remove(key);
        }
    }
}

/// One subscriber has a whole /64 of IPv6 addresses.
fn place(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => {
            let network = u128::from(address) >> 64 << 64;
            IpAddr::V6(network.into())
        }
        address => address,
    }
}

/// Bytes read and not written out yet, over all connections of the process.
///
/// A direction of a connection in which nothing waits for its reader always gets the next piece:
/// otherwise connections whose readers have stopped could take everything and stop the others. The
/// beginning of a request or of a frame waits only for the rest of it. So all together hold at most
/// the limit, and for each connection 160 KiB: the largest frame, 64 KiB, and a piece in both
/// directions. Buffers are larger than the bytes in them: up to twice, and the first in a pipe may
/// be of a whole piece for a single byte.
#[derive(Debug)]
pub struct Memory {
    limit: usize,
    used: usize,
    hits: u64,
}

impl Memory {
    #[must_use]
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            used: 0,
            hits: 0,
        }
    }

    /// Whether `piece` bytes more may be read; `is_free`: nothing in their direction waits
    /// for its reader.
    pub const fn take(&mut self, is_free: bool, piece: usize) -> bool {
        let fits = is_free || piece <= self.room();
        if fits {
            self.used += piece;
        }
        fits
    }

    /// Somebody has to wait, or to lose a datagram.
    pub const fn hit(&mut self) {
        self.hits += 1;
    }

    /// A connection that was counted with `before` bytes holds `now`.
    pub fn change(&mut self, before: usize, now: usize) {
        debug_assert!(before <= self.used, "more than was taken");
        self.used = self.used.saturating_sub(before) + now;
    }

    #[must_use]
    pub const fn room(&self) -> usize {
        self.limit.saturating_sub(self.used)
    }

    #[must_use]
    pub const fn usage(&self) -> Usage {
        Usage {
            name: "memory",
            limit: Some(self.limit),
            used: self.used,
            hits: self.hits,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        connections: 100,
        unknown: 100,
        unknown_from_address: None,
        from_user: 100,
    };

    #[test]
    fn limits_leave_a_place_for_somebody_else() {
        let is_sound = |connections, from_user| {
            let limits = Limits {
                connections,
                from_user,
                ..LIMITS
            };
            limits.is_sound()
        };
        assert!(is_sound(2, 1));
        for (connections, from_user) in [(0, 0), (1, 0), (1, 1), (2, 2), (2, 3)] {
            assert!(!is_sound(connections, from_user));
        }
    }

    #[test]
    fn half_of_the_places_is_for_those_that_are_needed() {
        for (connections, from_user) in [(4, 100), (100, 4)] {
            let limits = Limits {
                connections,
                from_user,
                ..LIMITS
            };
            let mut gate = Gate::new(limits);
            for is_free in [true, true, false] {
                let ticket = enter(&mut gate);
                gate.know(ticket, "a").unwrap();
                assert_eq!(gate.is_half_free("a"), is_free);
            }
            // Places of a user are nobody else's.
            assert_eq!(gate.is_half_free("b"), connections == 100);
        }
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn enter(gate: &mut Gate) -> Ticket {
        let (ticket, evicted) = gate.enter(address("192.0.2.1")).unwrap();
        assert_eq!(evicted, None);
        ticket
    }

    #[test]
    fn a_full_server_waits_for_somebody_to_leave() {
        let mut gate = Gate::new(Limits {
            connections: 2,
            ..LIMITS
        });
        let first = enter(&mut gate);
        gate.know(first, "a").unwrap();
        let second = enter(&mut gate);
        assert!(!gate.is_full());
        gate.know(second, "a").unwrap();
        assert!(gate.is_full());
        assert_eq!(gate.enter(address("192.0.2.9")), Err(Refused::Full));
        assert_eq!(gate.hits().connections, 1);
        gate.leave(first);
        gate.leave(first);
        assert_eq!(gate.open(), (1, 0));
        enter(&mut gate);
    }

    #[test]
    fn a_stranger_does_not_keep_a_place_in_a_full_server() {
        let mut gate = Gate::new(Limits {
            connections: 2,
            ..LIMITS
        });
        let [user, stranger] = [enter(&mut gate), enter(&mut gate)];
        gate.know(user, "a").unwrap();
        let (new, evicted) = gate.enter(address("192.0.2.2")).unwrap();
        assert_eq!(evicted, Some(stranger));
        assert_eq!((gate.hits().connections, gate.hits().unknown), (1, 0));
        gate.know(new, "a").unwrap();
        assert!(gate.is_full());
    }

    #[test]
    fn the_oldest_unknown_gives_way_and_users_do_not() {
        let mut gate = Gate::new(Limits {
            unknown: 2,
            ..LIMITS
        });
        let user = enter(&mut gate);
        gate.know(user, "a").unwrap();
        let [old, middle] = [enter(&mut gate), enter(&mut gate)];
        let (_, evicted) = gate.enter(address("192.0.2.2")).unwrap();
        assert_eq!(evicted, Some(old));
        assert_eq!(gate.hits().unknown, 1);
        assert_eq!(gate.open(), (3, 2));
        // It shows its user too late.
        assert!(gate.know(old, "b").is_err());
        gate.leave(old);
        assert_eq!(gate.open(), (3, 2));
        gate.know(middle, "b").unwrap();
        enter(&mut gate);
    }

    #[test]
    fn one_address_cannot_take_all_places() {
        let mut gate = Gate::new(Limits {
            unknown_from_address: Some(1),
            ..LIMITS
        });
        let first = enter(&mut gate);
        for same in ["192.0.2.1", "::ffff:192.0.2.1"] {
            assert_eq!(gate.enter(address(same)), Err(Refused::Address));
        }
        assert_eq!(gate.hits().unknown_from_address, 2);
        gate.enter(address("192.0.2.2")).unwrap();
        // Users do not count.
        gate.know(first, "a").unwrap();
        let again = enter(&mut gate);
        gate.leave(again);
        enter(&mut gate);

        gate.enter(address("2001:db8::1")).unwrap();
        assert_eq!(gate.enter(address("2001:db8::2")), Err(Refused::Address));
        gate.enter(address("2001:db8:0:1::1")).unwrap();
    }

    #[test]
    fn one_user_has_a_limit_of_its_own() {
        let mut gate = Gate::new(Limits {
            from_user: 1,
            ..LIMITS
        });
        let [first, second, other] = [(); 3].map(|()| enter(&mut gate));
        gate.know(first, "a").unwrap();
        assert_eq!(gate.know(second, "a"), Err(Refused::User));
        assert_eq!(gate.hits().from_user, 1);
        let usage = gate.usage()[3];
        assert_eq!((usage.limit, usage.used, usage.hits), (Some(1), 1, 1));
        gate.know(other, "b").unwrap();
        gate.leave(first);
        gate.know(second, "a").unwrap();
    }

    #[test]
    fn memory_is_waited_for_but_not_by_who_holds_nothing() {
        let mut memory = Memory::new(100);
        assert!(memory.take(true, 40) && memory.take(false, 60));
        assert!(!memory.take(false, 1));
        // A newcomer goes on whatever the others hold.
        assert!(memory.take(true, 40));
        assert_eq!((memory.usage().used, memory.room()), (140, 0));
        memory.change(100, 30);
        assert_eq!(memory.room(), 30);
        assert!(!memory.take(false, 31) && memory.take(false, 30));
        assert_eq!(memory.usage().hits, 0);
        memory.hit();
        assert_eq!(memory.usage().hits, 1);
    }
}
