//! Outside sockets, and the files of the process that they take.
//!
//! A process may have only so many open files. Without a free one nobody gets in any more, not even
//! whoever wants to remove the user that has taken them all.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{fs, ptr};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zray_server::control::Files;
use zray_server::limits::Usage;

use crate::inbound::Settings;
use crate::memory::Pool;

/// Besides connections, targets and names: listeners, the control socket and its clients, lists of
/// users on their way to the disk, the runtime's own.
const OTHERS: usize = 64;
/// A thread that looks for a name has a socket and may read a file.
const OF_NAME: usize = 2;

/// Outside sockets of the whole process.
#[derive(Debug)]
pub(crate) struct Together {
    limit: usize,
    places: Arc<Semaphore>,
    hits: AtomicU64,
}

impl Together {
    pub fn new(limit: usize) -> Self {
        // No system has so many, and a semaphore cannot count more.
        let limit = limit.min(Semaphore::MAX_PERMITS);
        Self {
            limit,
            places: Arc::new(Semaphore::new(limit)),
            hits: AtomicU64::new(0),
        }
    }

    pub const fn limit(&self) -> usize {
        self.limit
    }

    pub fn usage(&self) -> Usage {
        Usage {
            name: "sockets",
            limit: Some(self.limit),
            used: self.limit - self.places.available_permits(),
            hits: self.hits.load(Ordering::Relaxed),
        }
    }
}

/// Outside sockets of one user.
#[derive(Clone, Debug)]
pub struct Sockets {
    pub own: Arc<Semaphore>,
    /// How many of them there are.
    pub limit: usize,
    /// How many times users had too many.
    pub hits: Arc<AtomicU64>,
    pub pool: Arc<Pool>,
}

/// The right to an outside socket. Keep it for as long as the socket.
#[derive(Debug)]
pub struct Place {
    _own: OwnedSemaphorePermit,
    _together: OwnedSemaphorePermit,
}

impl Sockets {
    /// Whether one that is hardly needed may stay for a moment: no more than a half goes to these.
    pub fn is_half_free(&self) -> bool {
        let together = &self.pool.sockets;
        self.own.available_permits() >= self.limit / 2
            && together.places.available_permits() >= together.limit / 2
    }

    /// `None`: there are too many already. Nobody waits: a user would wait for itself.
    pub fn take(&self) -> Option<Place> {
        let Ok(own) = Arc::clone(&self.own).try_acquire_owned() else {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let together = &self.pool.sockets;
        let Ok(place) = Arc::clone(&together.places).try_acquire_owned() else {
            together.hits.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        Some(Place {
            _own: own,
            _together: place,
        })
    }
}

/// The limits together need more files than the process gets.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the limits need {needed} open files, and the system allows {allowed}")]
pub struct TooFewFiles {
    pub needed: usize,
    pub allowed: usize,
}

/// What these inbounds and their pools may need, and what the system allows.
pub(crate) fn files<'a>(inbounds: impl Iterator<Item = (&'a Settings, &'a Pool)>) -> Files {
    let (mut needed, mut pools) = (OTHERS, Vec::<&Pool>::new());
    for (settings, pool) in inbounds {
        needed = needed
            .saturating_add(settings.connections())
            .saturating_add(settings.names.saturating_mul(OF_NAME));
        // Most often all have the same one.
        if !pools.iter().any(|known| ptr::eq(*known, pool)) {
            needed = needed.saturating_add(pool.sockets.limit());
            pools.push(pool);
        }
    }
    let limits = fs::read_to_string("/proc/self/limits").ok();
    Files {
        needed,
        allowed: limits.and_then(|limits| allowed(&limits)),
    }
}

pub(crate) fn check(files: Files) -> Result<(), TooFewFiles> {
    match files.allowed {
        Some(allowed) if allowed < files.needed => Err(TooFewFiles {
            needed: files.needed,
            allowed,
        }),
        _ => Ok(()),
    }
}

/// The soft limit, the one that counts.
fn allowed(limits: &str) -> Option<usize> {
    let line = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max open files"))?;
    match line.split_whitespace().next()? {
        "unlimited" => Some(usize::MAX),
        number => number.parse().ok(),
    }
}

#[cfg(test)]
mod tests {
    use zray_server::users::User;

    use super::*;
    use crate::inbound::tests::inbound;

    #[test]
    fn the_soft_limit_is_the_one_that_counts() {
        let limits = |soft| {
            format!(
                "Limit                     Soft Limit           Hard Limit           Units     \n\
                 Max processes             1                    2                    processes \n\
                 Max open files            {soft}               1048576              files     \n"
            )
        };
        assert_eq!(allowed(&limits("1024")), Some(1024));
        assert_eq!(allowed(&limits("unlimited")), Some(usize::MAX));
        assert_eq!(allowed(&limits("many")), None);
        assert_eq!(allowed(""), None);

        let files = |allowed| Files {
            needed: 1025,
            allowed,
        };
        let refused = check(files(Some(1024))).unwrap_err();
        assert_eq!((refused.needed, refused.allowed), (1025, 1024));
        assert!(check(files(Some(1025))).is_ok() && check(files(None)).is_ok());
    }

    #[test]
    fn a_pool_counts_once_and_another_one_too() {
        let id = "3f9d2b61-7c05-4e8a-b1d4-6a7e90c2f358";
        let inbound = inbound(User::new("a", id).unwrap());
        let settings = inbound.settings();
        let [one, two] = [Pool::new(0, 100), Pool::new(0, 100)];
        let needed = |pools: &[&Pool]| files(pools.iter().map(|pool| (settings, *pool))).needed;
        let of_inbound = needed(&[&one]) - 100 - OTHERS;
        assert_eq!(needed(&[&one, &one]), OTHERS + 2 * of_inbound + 100);
        assert_eq!(needed(&[&one, &two]), OTHERS + 2 * of_inbound + 200);
    }

    #[test]
    fn a_place_is_free_again_with_its_socket() {
        let pool = Arc::new(Pool::new(0, 3));
        let user = |limit| Sockets {
            own: Arc::new(Semaphore::new(limit)),
            limit,
            hits: Arc::default(),
            pool: Arc::clone(&pool),
        };
        let [first, second] = [user(2), user(2)];
        let mut open = vec![first.take().unwrap(), first.take().unwrap()];
        assert!(first.take().is_none() && !first.is_half_free());
        open.push(second.take().unwrap());
        // It has a place of its own left, and the process has none.
        assert!(second.take().is_none());
        assert_eq!(second.own.available_permits(), 1);
        let usage = pool.sockets.usage();
        assert_eq!((usage.used, usage.hits), (3, 1));
        assert_eq!(first.hits.load(Ordering::Relaxed), 1);
        open.clear();
        assert_eq!(pool.sockets.usage().used, 0);
        assert!(first.take().is_some());
    }
}
