//! What the connections of one inbound share.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::{Notify, OwnedMutexGuard, Semaphore, oneshot};
use tokio::task::{JoinHandle, spawn_blocking};
use tokio::time::sleep;
use zray_server::connection::Patience;
use zray_server::control::{self, Fault};
use zray_server::counters::{Counters, Kind, Presence};
use zray_server::egress::Rules;
use zray_server::limits::{Gate, Limits, Refused, Ticket, Usage};
use zray_server::ports;
use zray_server::sessions;
use zray_server::users::{Added, Conflict, Origin, Removed, User, Users};

use crate::dial::{Means, Names, Waits};
use crate::http;
use crate::memory::{Pool, Share};
use crate::outside::Left;
use crate::sockets::Sockets;
use crate::store;

/// Between tries to write a list the disk did not take.
const AGAIN: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct Settings {
    pub name: String,
    pub patience: Patience,
    pub limits: Limits,
    /// To find and connect a target, all its addresses together.
    pub dial_within: Duration,
    pub rules: Rules,
    /// How many names may be looked for at a time, each in a thread.
    pub names: usize,
    /// The same for one user, less than for all: names that nobody answers for take their places
    /// for long.
    pub names_of_user: usize,
    /// Outside sockets of one user, less than the process may have, see [`Pool::new`]: also those of
    /// ports without a connection.
    pub sockets_of_user: usize,
    pub mux: sessions::Limits,
    pub mux_patience: sessions::Patience,
    /// Outside UDP ports without a connection.
    pub ports: ports::Limits,
    /// Connections to targets come from this address.
    pub source: Option<IpAddr>,
    /// Clients come by XHTTP, and not each over a TCP connection of its own.
    pub http: Option<http::Settings>,
    /// What counters call the way out.
    pub outbound: String,
}

impl Settings {
    /// Sockets of clients.
    pub(crate) fn connections(&self) -> usize {
        let limit = self.limits.connections;
        let http = self.http.as_ref();
        http.map_or(limit, |http| http.connections(limit))
    }
}

#[derive(Debug)]
pub struct Inbound {
    settings: Settings,
    users: Mutex<Users>,
    counters: Arc<Mutex<Counters>>,
    open: Mutex<Open>,
    door: Mutex<Door>,
    /// Somebody has left.
    room: Notify,
    ended: Mutex<BTreeMap<&'static str, u64>>,
    lost: AtomicU64,
    /// In nanoseconds: it grows by very little at a time.
    stood: AtomicU64,
    names: Arc<Semaphore>,
    waits: Arc<Waits>,
    /// How many times a user had too many outside sockets.
    socket_hits: Arc<AtomicU64>,
    left: Mutex<Left>,
    memory: Arc<Pool>,
    origin: Origin,
    /// `None`: the list lives only in memory.
    file: Option<PathBuf>,
    /// Held from a change of the list until the disk has it, so that changes reach the disk in
    /// their order.
    order: Arc<tokio::sync::Mutex<()>>,
    disk: Arc<Disk>,
    /// The file is damaged and nobody was added since: an empty list must not replace it.
    is_waiting: AtomicBool,
}

/// What is on the disk.
#[derive(Debug)]
struct Disk {
    /// The revision there, or [`NOTHING`].
    revision: AtomicU64,
    is_damaged: AtomicBool,
}

/// No list comes to so many changes.
const NOTHING: u64 = u64::MAX;

/// Why the inbound cannot start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("a stuck session of Mux must end sooner than a silent one")]
    Patience,
    #[error("the limits of connections leave no place for somebody else")]
    Connections,
    #[error("a limit of zero lets nothing through")]
    Zero,
    #[error("too many places for looking for names to count them")]
    Uncountable,
    #[error("one user must not take all places for looking for names")]
    Names,
    #[error("one user must not take all outside sockets")]
    Sockets,
    #[error("one user must not take all places for ports without a connection")]
    Ports,
    #[error("the path needs a slash at both ends, and pieces that come early need places")]
    Http,
    #[error("permanent users: {0}")]
    Users(#[from] Conflict),
    #[error("the file with the users")]
    File(#[from] io::Error),
}

/// A change of the list that was made.
#[derive(Debug)]
pub struct Change<T> {
    pub done: T,
    /// Of the list after it.
    pub revision: u64,
    /// Otherwise the list lives only in memory, or the disk did not take it: then it is in force all
    /// the same, and will be written again.
    pub is_saved: bool,
}

/// Everybody who was let in, and how to push out those who are still unknown.
#[derive(Debug)]
struct Door {
    gate: Gate,
    unknown: BTreeMap<Ticket, oneshot::Sender<()>>,
}

/// Open connections by the emails of their users.
#[derive(Debug)]
struct Open {
    next: u64,
    by_email: HashMap<String, HashMap<u64, oneshot::Sender<()>>>,
    /// For looking for names. A thread that still looks for one has its place.
    names: Places,
    /// For outside sockets. A port without a connection has its place.
    sockets: Places,
    /// For requests that wait for others, see [`http::Settings::early`].
    early: Places,
}

/// Places of every user, the same ones for as long as somebody has any of them.
#[derive(Debug)]
struct Places {
    /// Of one user.
    limit: usize,
    by_email: HashMap<String, Weak<Semaphore>>,
    /// So many entries are looked through for those of nobody.
    many: usize,
}

impl Places {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            by_email: HashMap::new(),
            many: 64,
        }
    }

    fn of(&mut self, email: &str) -> Arc<Semaphore> {
        if let Some(own) = self.by_email.get(email).and_then(Weak::upgrade) {
            return own;
        }
        if self.by_email.len() >= self.many {
            // Whoever kept a place for longer than the connection has left an entry.
            self.by_email.retain(|_, own| own.strong_count() > 0);
            self.many = 2 * self.by_email.len() + 64;
        }
        let own = Arc::new(Semaphore::new(self.limit));
        self.by_email.insert(email.to_owned(), Arc::downgrade(&own));
        own
    }

    /// The last connection of the user is over.
    fn leave(&mut self, email: &str, own: &Arc<Semaphore>) {
        // This one and nobody else: a place that is taken stays taken also for a user who comes again.
        if Arc::strong_count(own) == 1 {
            self.by_email.remove(email);
        }
    }

    /// How many places the user with the most of them has.
    fn most(&self) -> usize {
        let own = self.by_email.values().filter_map(Weak::upgrade);
        own.map(|own| self.limit - own.available_permits())
            .max()
            .unwrap_or(0)
    }
}

impl Inbound {
    /// With a list that lives only in memory.
    pub fn new(
        settings: Settings,
        users: Users,
        counters: Arc<Mutex<Counters>>,
        memory: Arc<Pool>,
    ) -> Result<Self, StartError> {
        if !settings.mux_patience.is_sound() {
            return Err(StartError::Patience);
        }
        if !settings.limits.is_sound() {
            return Err(StartError::Connections);
        }
        if settings.names_of_user == 0 || settings.sockets_of_user == 0 || !settings.mux.is_sound()
        {
            return Err(StartError::Zero);
        }
        if settings.names > Semaphore::MAX_PERMITS {
            return Err(StartError::Uncountable);
        }
        if settings.names_of_user >= settings.names {
            return Err(StartError::Names);
        }
        if settings.sockets_of_user >= memory.sockets.limit() {
            return Err(StartError::Sockets);
        }
        if !settings.ports.is_sound() {
            return Err(StartError::Ports);
        }
        if settings.http.as_ref().is_some_and(|http| !http.is_sound()) {
            return Err(StartError::Http);
        }
        let share = Share::new(Arc::clone(&memory));
        let door = Door {
            gate: Gate::new(settings.limits),
            unknown: BTreeMap::new(),
        };
        let open = Open {
            next: 0,
            by_email: HashMap::new(),
            names: Places::new(settings.names_of_user),
            sockets: Places::new(settings.sockets_of_user),
            early: Places::new(
                settings
                    .http
                    .as_ref()
                    .map_or(0, http::Settings::early_of_user),
            ),
        };
        Ok(Self {
            names: Arc::new(Semaphore::new(settings.names)),
            waits: Arc::default(),
            socket_hits: Arc::default(),
            left: Mutex::new(Left::new(settings.ports, share)),
            settings,
            door: Mutex::new(door),
            room: Notify::new(),
            ended: Mutex::default(),
            lost: AtomicU64::new(0),
            stood: AtomicU64::new(0),
            memory,
            disk: Arc::new(Disk {
                revision: AtomicU64::new(users.revision()),
                is_damaged: AtomicBool::new(false),
            }),
            is_waiting: AtomicBool::new(false),
            users: Mutex::new(users),
            counters,
            open: Mutex::new(open),
            origin: Origin::New,
            file: None,
            order: Arc::default(),
        })
    }

    /// With the list from the file, and `permanent` users from the settings. A damaged file lets
    /// nobody in, and stays until somebody is added. Reads the disk, so it is for the start of the server.
    pub fn open(
        settings: Settings,
        permanent: Vec<User>,
        file: PathBuf,
        counters: Arc<Mutex<Counters>>,
        memory: Arc<Pool>,
    ) -> Result<Self, StartError> {
        let saved = store::read(&file)?;
        let (users, origin) = Users::load(&settings.name, permanent, saved.as_deref())?;
        let is_damaged = origin == Origin::Damaged;
        let revision = if matches!(origin, Origin::Damaged | Origin::Reduced) {
            NOTHING
        } else {
            users.revision()
        };
        Ok(Self {
            origin,
            disk: Arc::new(Disk {
                revision: AtomicU64::new(revision),
                is_damaged: AtomicBool::new(is_damaged),
            }),
            is_waiting: AtomicBool::new(is_damaged),
            file: Some(file),
            ..Self::new(settings, users, counters, memory)?
        })
    }

    /// Where the list came from at the start.
    #[must_use]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    /// Whether the disk has this list, which is the inbound's own.
    #[must_use]
    pub fn is_saved(&self, users: &Users) -> bool {
        self.file.is_some() && self.disk.revision.load(Ordering::Acquire) == users.revision()
    }

    #[must_use]
    pub const fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The list. Do not hold it for long, all connections need it.
    pub fn users(&self) -> MutexGuard<'_, Users> {
        locked(&self.users)
    }

    /// Lets a connection in, if the limits do. Somebody unknown may have to go for it.
    pub fn admit(self: &Arc<Self>, address: IpAddr) -> Result<Pass, Refused> {
        let mut door = locked(&self.door);
        let (ticket, evicted) = door.gate.enter(address)?;
        if let Some(evicted) = evicted.and_then(|evicted| door.unknown.remove(&evicted)) {
            // It may be leaving by itself.
            let _ = evicted.send(());
        }
        let (sender, eviction) = oneshot::channel();
        door.unknown.insert(ticket, sender);
        drop(door);
        Ok(Pass {
            inbound: Arc::clone(self),
            ticket,
            eviction,
        })
    }

    /// Waits until somebody leaves. One who left since the last call counts.
    pub async fn room(&self) {
        self.room.notified().await;
    }

    /// The last two, memory and outside sockets, are of the whole process.
    #[must_use]
    pub fn usage(&self) -> [Usage; 8] {
        let [connections, unknown, from_address, from_user] = locked(&self.door).gate.usage();
        let ports = self.left().ports().usage();
        let of_user = Usage {
            name: "sockets_of_user",
            limit: Some(self.settings.sockets_of_user),
            used: locked(&self.open).sockets.most(),
            hits: self.socket_hits.load(Ordering::Relaxed),
        };
        let (memory, together) = (self.memory.usage(), self.memory.sockets.usage());
        [
            connections,
            unknown,
            from_address,
            from_user,
            ports,
            of_user,
            memory,
            together,
        ]
    }

    /// What it has together with the other inbounds.
    pub(crate) fn pool(&self) -> &Pool {
        &self.memory
    }

    /// How many connections, and sessions of Mux that failed, ended for which reason.
    #[must_use]
    pub fn ended(&self) -> BTreeMap<&'static str, u64> {
        locked(&self.ended).clone()
    }

    /// How many datagrams there was no room for, here or in the system.
    #[must_use]
    pub fn lost(&self) -> u64 {
        self.lost.load(Ordering::Relaxed)
    }

    pub(crate) fn count_lost(&self, datagrams: u64) {
        self.lost.fetch_add(datagrams, Ordering::Relaxed);
    }

    /// For how long Mux connections stood still because of slow targets, all together.
    #[must_use]
    pub fn stood(&self) -> Duration {
        Duration::from_nanos(self.stood.load(Ordering::Relaxed))
    }

    #[must_use]
    pub fn names(&self) -> control::Names {
        control::Names {
            now: self.settings.names - self.names.available_permits(),
            waited_for_own: self.waits.own.load(Ordering::Relaxed),
            waited_for_all: self.waits.all.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn count_mux(&self, counts: &sessions::Counts) {
        let stood = u64::try_from(counts.stood.as_nanos()).unwrap_or(u64::MAX);
        self.stood.fetch_add(stood, Ordering::Relaxed);
        self.count_lost(counts.lost);
        for (reason, count) in [
            ("mux_refused", counts.refused),
            ("mux_stuck", counts.stuck),
            ("mux_idle", counts.idle),
        ] {
            if count > 0 {
                *locked(&self.ended).entry(reason).or_default() += count;
            }
        }
    }

    pub(crate) fn left(&self) -> MutexGuard<'_, Left> {
        locked(&self.left)
    }

    pub(crate) fn share(&self) -> Share {
        Share::new(Arc::clone(&self.memory))
    }

    pub(crate) fn count_end(&self, reason: &'static str) {
        *locked(&self.ended).entry(reason).or_default() += 1;
    }

    /// Adds all of them or nobody, if `check` lets it. Once begun it goes on to the disk, also when
    /// nobody waits for the outcome any more.
    pub async fn add(
        &self,
        batch: Vec<User>,
        check: impl FnOnce(&Users) -> Result<(), Fault>,
    ) -> Result<Change<Added>, Fault> {
        let order = Arc::clone(&self.order).lock_owned().await;
        let (done, saving) = {
            let mut users = self.users();
            check(&users)?;
            let done = users.add(batch)?;
            // Also if they were all there: now the list is known to be what it should.
            self.is_waiting.store(false, Ordering::Release);
            (done, self.save(&users, order))
        };
        Ok(saving.wait(done).await)
    }

    /// Removes users and wakes their connections up to close, if `check` lets it; returns also how
    /// many connections there were. Goes on like [`Inbound::add`].
    pub async fn remove<'a>(
        &self,
        emails: impl IntoIterator<Item = &'a str>,
        check: impl FnOnce(&Users) -> Result<(), Fault>,
    ) -> Result<Change<(Removed, usize)>, Fault> {
        let order = Arc::clone(&self.order).lock_owned().await;
        // First the list. A connection that enters itself after this finds its user gone.
        let (removed, saving) = {
            let mut users = self.users();
            check(&users)?;
            let removed = users.remove(emails);
            (removed, self.save(&users, order))
        };
        // The disk may be slow, and nobody should stay for that.
        let closed = self.close(&removed);
        Ok(saving.wait((removed, closed)).await)
    }

    fn close(&self, removed: &Removed) -> usize {
        let mut open = locked(&self.open);
        let mut closed = 0;
        for user in &removed.users {
            self.left().remove_user(*user.id());
            for (_, connection) in open.by_email.remove(user.email()).into_iter().flatten() {
                closed += usize::from(connection.send(()).is_ok());
            }
        }
        closed
    }

    /// Starts to write the list. The thread holds `order`, so it comes before all later ones
    /// whatever happens to the caller.
    fn save(&self, users: &Users, order: OwnedMutexGuard<()>) -> Saving {
        let revision = users.revision();
        let writing = match &self.file {
            Some(file) if self.is_behind(users) => {
                let (file, disk) = (file.clone(), Arc::clone(&self.disk));
                let (name, users) = (self.settings.name.clone(), users.snapshot());
                Some(spawn_blocking(move || {
                    // Here nobody waits for the list.
                    let text = users.save(&name);
                    let is_saved = store::write(&file, &text, &disk.is_damaged).is_ok();
                    if is_saved {
                        disk.revision.store(revision, Ordering::Release);
                    }
                    drop(order);
                    is_saved
                }))
            }
            _ => None,
        };
        Saving {
            revision,
            was_saved: self.is_saved(users),
            writing,
        }
    }

    /// Whether the list has to be written.
    fn is_behind(&self, users: &Users) -> bool {
        self.file.is_some() && !self.is_saved(users) && !self.is_waiting.load(Ordering::Acquire)
    }

    /// Writes the list again while the disk does not have it.
    pub async fn keep_saved(&self) {
        loop {
            sleep(AGAIN).await;
            let is_behind = self.is_behind(&self.users());
            if is_behind {
                let order = Arc::clone(&self.order).lock_owned().await;
                let saving = self.save(&self.users(), order);
                saving.wait(()).await;
            }
        }
    }

    /// A connection of the user, until the entry is dropped. After it the user has to be checked
    /// once more.
    pub(crate) fn enter(&self, email: &str) -> (Entry<'_>, oneshot::Receiver<()>) {
        let (sender, removal) = oneshot::channel();
        let mut open = locked(&self.open);
        let number = open.next;
        open.next += 1;
        open.by_email
            .entry(email.to_owned())
            .or_default()
            .insert(number, sender);
        let (names, sockets) = (open.names.of(email), open.sockets.of(email));
        let has_early = self.settings.http.is_some();
        let early = has_early.then(|| open.early.of(email));
        drop(open);
        let means = Means {
            names: Names {
                own: names,
                all: Arc::clone(&self.names),
                waits: Arc::clone(&self.waits),
            },
            sockets: Sockets {
                own: sockets,
                limit: self.settings.sockets_of_user,
                hits: Arc::clone(&self.socket_hits),
                pool: Arc::clone(&self.memory),
            },
        };
        let mut counters = locked(&self.counters);
        let meters = [
            (Kind::User, email),
            (Kind::Inbound, &self.settings.name),
            (Kind::Outbound, &self.settings.outbound),
        ]
        .map(|(kind, name)| Presence::new(counters.meter(kind, name)));
        let entry = Entry {
            inbound: self,
            email: email.to_owned(),
            number,
            meters,
            means,
            early,
        };
        (entry, removal)
    }
}

/// The place of one connection, given back when it is dropped.
#[derive(Debug)]
pub struct Pass {
    pub(crate) inbound: Arc<Inbound>,
    ticket: Ticket,
    /// Comes when the place is needed for another. Not for a connection of a known user.
    pub(crate) eviction: oneshot::Receiver<()>,
}

impl Pass {
    /// The connection has shown its user.
    pub(crate) fn know(&self, email: &str) -> Result<(), Refused> {
        let mut door = locked(&self.inbound.door);
        door.gate.know(self.ticket, email)?;
        door.unknown.remove(&self.ticket);
        Ok(())
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        let mut door = locked(&self.inbound.door);
        door.gate.leave(self.ticket);
        door.unknown.remove(&self.ticket);
        drop(door);
        self.inbound.room.notify_one();
    }
}

/// A list on its way to the disk.
struct Saving {
    revision: u64,
    was_saved: bool,
    writing: Option<JoinHandle<bool>>,
}

impl Saving {
    async fn wait<T>(self, done: T) -> Change<T> {
        let is_saved = match self.writing {
            Some(writing) => writing.await.unwrap_or(false),
            None => self.was_saved,
        };
        Change {
            done,
            revision: self.revision,
            is_saved,
        }
    }
}

/// An open connection of a known user.
#[derive(Debug)]
pub(crate) struct Entry<'a> {
    inbound: &'a Inbound,
    email: String,
    number: u64,
    pub(crate) meters: [Presence; 3],
    pub(crate) means: Means,
    /// Places for requests that wait for others, where there are any.
    pub(crate) early: Option<Arc<Semaphore>>,
}

impl Entry<'_> {
    /// Whether it may stay for a moment although it is hardly needed, with its place and its socket.
    pub(crate) fn is_half_free(&self) -> bool {
        self.means.sockets.is_half_free()
            && locked(&self.inbound.door).gate.is_half_free(&self.email)
    }
}

impl Drop for Entry<'_> {
    fn drop(&mut self) {
        let mut open = locked(&self.inbound.open);
        let open = &mut *open;
        if let Some(connections) = open.by_email.get_mut(&self.email) {
            connections.remove(&self.number);
            if connections.is_empty() {
                open.by_email.remove(&self.email);
                open.names.leave(&self.email, &self.means.names.own);
                open.sockets.leave(&self.email, &self.means.sockets.own);
                if let Some(early) = &self.early {
                    open.early.leave(&self.email, early);
                }
            }
        }
    }
}

/// Nothing here panics halfway through a change, so what is behind the lock is whole.
pub(crate) fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An inbound for the user `email`, in which nothing ends by itself.
    pub fn inbound(user: User) -> Arc<Inbound> {
        const LONG: Duration = Duration::from_secs(60);
        let settings = Settings {
            name: "in".to_owned(),
            patience: Patience {
                request: LONG,
                idle: LONG,
                idle_udp: LONG,
                after_client: LONG,
                after_target: LONG,
                last_bytes: LONG,
            },
            limits: Limits {
                connections: 10,
                unknown: 10,
                unknown_from_address: None,
                from_user: 9,
            },
            dial_within: LONG,
            rules: Rules::default(),
            names: 2,
            names_of_user: 1,
            sockets_of_user: 9,
            mux: sessions::Limits {
                sessions: 16,
                from_session: 1 << 16,
                together: 1 << 18,
            },
            mux_patience: sessions::Patience {
                stuck: LONG / 2,
                idle: LONG,
                idle_udp: LONG,
                after_client: LONG,
            },
            ports: ports::Limits {
                together: 4,
                of_user: 2,
                patience: LONG,
            },
            source: None,
            http: None,
            outbound: "out".to_owned(),
        };
        let mut users = Users::default();
        users.add(vec![user]).unwrap();
        let pool = Arc::new(Pool::new(1 << 20, 10));
        Arc::new(Inbound::new(settings, users, Arc::default(), pool).unwrap())
    }

    #[test]
    fn a_user_who_comes_again_does_not_get_more_places() {
        let mut places = Places::new(1);
        let first = places.of("a");
        // A thread still has it, whatever became of the connection.
        let place = Arc::clone(&first).try_acquire_owned().unwrap();
        places.leave("a", &first);
        drop(first);
        assert_eq!(places.of("a").available_permits(), 0);
        assert_eq!(places.of("b").available_permits(), 1);
        assert_eq!(places.most(), 1);
        drop(place);
        assert_eq!(places.of("a").available_permits(), 1);
        assert_eq!(places.most(), 0);
        for number in 0..1000 {
            places.of(&number.to_string());
        }
        assert!(places.by_email.len() < 100);
        let last = places.of("last");
        places.leave("last", &last);
        assert!(!places.by_email.contains_key("last"));
    }
}
