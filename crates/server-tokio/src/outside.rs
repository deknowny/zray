//! The outside sockets of a UDP session, which another connection may take over.

use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::Waker;
use std::time::Instant;

use tokio::runtime::Handle;
use tokio::time::sleep_until;
use zray_server::ports::{Limits, Ports, Resume, Ticket};
use zray_server::users::UserId;

use crate::inbound::{Inbound, locked};
use crate::memory::Share;
use crate::mux::Udp;

/// What a port without a connection costs, about.
///
/// What the system keeps for its sockets is not counted anywhere: datagrams go on coming, up to the
/// size of a socket's buffer. A port has up to two sockets, for IPv4 and IPv6, and the usual buffer
/// on Linux is 212 KiB: 256 ports hold 106 MiB at worst, 1000 ports 414 MiB.
const PORT: usize = 1024;

/// The sockets, as long as nobody has taken them.
#[derive(Debug, Default)]
pub struct Held {
    pub udp: Option<Udp>,
    /// Whom to tell that they are gone.
    pub waker: Option<Waker>,
}

/// The sockets of one session.
#[derive(Debug)]
pub struct Outside {
    held: Arc<Mutex<Held>>,
    /// `None`: the client does not come back for them.
    name: Option<(Resume, Ticket)>,
}

impl Outside {
    pub fn new() -> Self {
        let held = Held {
            udp: Some(Udp::default()),
            waker: None,
        };
        Self {
            held: Arc::new(Mutex::new(held)),
            name: None,
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, Held> {
        locked(&self.held)
    }
}

/// Ports of all connections of an inbound.
#[derive(Debug)]
pub struct Left {
    ports: Ports<Arc<Mutex<Held>>>,
    share: Share,
    /// Whether there is a task that closes them in time.
    is_watched: bool,
}

impl Left {
    pub fn new(limits: Limits, share: Share) -> Self {
        Self {
            ports: Ports::new(limits),
            share,
            is_watched: false,
        }
    }

    pub const fn ports(&self) -> &Ports<Arc<Mutex<Held>>> {
        &self.ports
    }

    pub fn remove_user(&mut self, user: UserId) {
        self.ports.remove_user(user);
        self.settle();
    }

    fn settle(&mut self) {
        self.share.settle(PORT * self.ports.usage().used);
    }
}

impl Inbound {
    /// The sockets the client calls so, or new ones.
    pub(crate) fn claim(&self, user: UserId, resume: Resume) -> Outside {
        let mut outside = Outside::new();
        let users = self.users();
        if users.find(&user).is_none() {
            // The connection does not know yet that it is over.
            return outside;
        }
        // The list may change after this, but then the removal also finds this port.
        let mut left = self.left();
        drop(users);
        let (ticket, old) = left.ports.claim(user, resume, Arc::clone(&outside.held));
        outside.name = Some((resume, ticket));
        if let Some(old) = old {
            let mut old = locked(&old);
            if let Some(mut udp) = old.udp.take() {
                udp.quit();
                outside.lock().udp = Some(udp);
            }
            if let Some(waker) = old.waker.take() {
                waker.wake();
            }
        }
        left.settle();
        outside
    }

    /// The connection is gone, and the client may come back.
    pub(crate) fn leave(self: &Arc<Self>, user: UserId, outside: Outside) {
        let Some((resume, ticket)) = outside.name else {
            return;
        };
        let is_used = {
            let mut held = outside.lock();
            held.waker = None;
            held.udp.as_mut().is_some_and(Udp::quit)
        };
        let mut left = self.left();
        if !is_used {
            left.ports.forget(user, resume, ticket);
            return;
        }
        left.ports.leave(Instant::now(), user, resume, ticket);
        left.settle();
        if !left.is_watched
            && left.ports.wake_at().is_some()
            && let Ok(runtime) = Handle::try_current()
        {
            left.is_watched = true;
            runtime.spawn(watch(Arc::downgrade(self)));
        }
    }

    /// The client has ended the session.
    pub(crate) fn forget(&self, user: UserId, outside: &Outside) {
        if let Some((resume, ticket)) = outside.name {
            self.left().ports.forget(user, resume, ticket);
        }
    }
}

/// Closes ports in time, as long as there are any.
async fn watch(inbound: Weak<Inbound>) {
    loop {
        let at = {
            let Some(inbound) = inbound.upgrade() else {
                return;
            };
            let mut left = inbound.left();
            left.ports.expire(Instant::now());
            left.settle();
            let Some(at) = left.ports.wake_at() else {
                left.is_watched = false;
                return;
            };
            at
        };
        sleep_until(at.into()).await;
    }
}
