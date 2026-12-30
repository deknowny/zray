//! Bytes and presence by user, inbound and outbound.
//!
//! A connection asks for its meters once and then only adds to them. Meters stay for as long as the
//! process lives, also those of removed users: a number that has been read never goes down.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::connection::Traffic;

/// Whose bytes a meter counts. A user is counted over all inbounds together.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Kind {
    Inbound,
    Outbound,
    User,
}

impl Kind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
            Self::User => "user",
        }
    }
}

/// Counts for one user, inbound or outbound.
#[derive(Debug, Default)]
pub struct Meter {
    up: AtomicU64,
    down: AtomicU64,
    open: AtomicU32,
}

impl Meter {
    pub fn add(&self, traffic: Traffic) {
        self.up.fetch_add(traffic.up, Ordering::Relaxed);
        self.down.fetch_add(traffic.down, Ordering::Relaxed);
    }

    #[must_use]
    pub fn traffic(&self) -> Traffic {
        Traffic {
            up: self.up.load(Ordering::Relaxed),
            down: self.down.load(Ordering::Relaxed),
        }
    }

    /// Connections open now.
    #[must_use]
    pub fn open(&self) -> u32 {
        self.open.load(Ordering::Relaxed)
    }
}

/// An open connection of a meter; it counts until it is dropped.
#[derive(Debug)]
pub struct Presence(Arc<Meter>);

impl Presence {
    #[must_use]
    pub fn new(meter: Arc<Meter>) -> Self {
        meter.open.fetch_add(1, Ordering::Relaxed);
        Self(meter)
    }

    #[must_use]
    pub fn meter(&self) -> &Meter {
        &self.0
    }
}

impl Drop for Presence {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// All meters of the process.
#[derive(Debug, Default)]
pub struct Counters {
    meters: BTreeMap<Kind, BTreeMap<Arc<str>, Arc<Meter>>>,
}

impl Counters {
    /// The meter of that name, made if there was none.
    pub fn meter(&mut self, kind: Kind, name: &str) -> Arc<Meter> {
        let meters = self.meters.entry(kind).or_default();
        if let Some(meter) = meters.get(name) {
            return Arc::clone(meter);
        }
        let meter = Arc::<Meter>::default();
        meters.insert(name.into(), Arc::clone(&meter));
        meter
    }

    /// All meters there are now. They go on counting, and new connections do not wait for whoever
    /// reads them.
    #[must_use]
    pub fn all(&self) -> Meters {
        let all = self.meters.iter().flat_map(|(kind, meters)| {
            let named = meters.iter();
            named.map(|(name, meter)| (*kind, Arc::clone(name), Arc::clone(meter)))
        });
        Meters(all.collect())
    }
}

/// Meters in the order of their kinds and names.
#[derive(Clone, Debug)]
pub struct Meters(Vec<(Kind, Arc<str>, Arc<Meter>)>);

impl Meters {
    /// Every counter by its full name, like `user>>>a>>>traffic>>>uplink`.
    pub fn traffic(&self) -> impl Iterator<Item = (String, u64)> {
        self.0.iter().flat_map(|(kind, name, meter)| {
            let Traffic { up, down } = meter.traffic();
            [("uplink", up), ("downlink", down)].map(|(way, value)| {
                let kind = kind.as_str();
                (format!("{kind}>>>{name}>>>traffic>>>{way}"), value)
            })
        })
    }

    /// The users with an open connection.
    pub fn online(&self) -> impl Iterator<Item = &str> {
        self.0
            .iter()
            .filter(|(kind, _, meter)| *kind == Kind::User && meter.open() > 0)
            .map(|(_, name, _)| &**name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_name_is_one_meter() {
        let mut counters = Counters::default();
        let first = counters.meter(Kind::User, "a");
        first.add(Traffic { up: 1, down: 10 });
        // The same user by another connection, and an inbound of the same name.
        counters
            .meter(Kind::User, "a")
            .add(Traffic { up: 2, down: 20 });
        counters
            .meter(Kind::Inbound, "a")
            .add(Traffic { up: 5, down: 0 });
        let all: Vec<_> = counters.all().traffic().collect();
        let expected = [
            ("inbound>>>a>>>traffic>>>uplink", 5),
            ("inbound>>>a>>>traffic>>>downlink", 0),
            ("user>>>a>>>traffic>>>uplink", 3),
            ("user>>>a>>>traffic>>>downlink", 30),
        ];
        assert_eq!(all, expected.map(|(name, value)| (name.to_owned(), value)));
    }

    #[test]
    fn a_user_is_online_while_any_connection_is_open() {
        let mut counters = Counters::default();
        let one = Presence::new(counters.meter(Kind::User, "a"));
        let two = Presence::new(counters.meter(Kind::User, "a"));
        let _inbound = Presence::new(counters.meter(Kind::Inbound, "in"));
        counters.meter(Kind::User, "b");
        one.meter().add(Traffic { up: 1, down: 0 });
        drop(one);
        assert_eq!(counters.all().online().collect::<Vec<_>>(), ["a"]);
        drop(two);
        assert_eq!(counters.all().online().count(), 0);
        assert_eq!(counters.meter(Kind::User, "a").traffic().up, 1);
    }
}
