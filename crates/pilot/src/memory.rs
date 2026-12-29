//! What worked on each network. The host keeps it between runs; the key of a network is the
//! host's opaque string, routes are named by [`crate::Route::key`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// A penalty loses half of itself in this many seconds.
const HALF_LIFE: f64 = 120.0;
/// No penalty grows beyond this, so any route is tried again within minutes.
const PENALTY_CAP: f64 = 8.0;
/// A success is worth remembering this long (seconds).
const GOOD_FOR: i64 = 24 * 3600;
/// A verdict about the network itself: the censor's rules change within hours.
const VERDICT_FOR: i64 = 30 * 60;
/// How long handshakes are spaced after a crowd of them was punished for certain. Learning it
/// again costs a server that is silent for minutes.
const CROWD_FOR: i64 = 7 * 24 * 3600;
/// Networks and routes not seen for this long are forgotten.
const FORGET_AFTER: i64 = 30 * 24 * 3600;

/// Less than `span` seconds apart. A record from the future was made while the clock was ahead: it ages, too.
const fn is_within(at: i64, now: i64, span: i64) -> bool {
    now.abs_diff(at) < span.unsigned_abs()
}

/// A penalty that fades.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Penalty {
    value: f64,
    at: i64,
}

impl Penalty {
    pub(crate) fn at(self, now: i64) -> f64 {
        let age = now.abs_diff(self.at) as f64;
        self.value * 0.5_f64.powf(age / HALF_LIFE)
    }

    pub(crate) fn add(&mut self, now: i64, amount: f64) {
        self.value = (self.at(now) + amount).min(PENALTY_CAP);
        self.at = now;
    }
}

/// One server on one network.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RouteMemory {
    #[serde(default)]
    pub penalty: Penalty,
    /// When it last carried an answer (0: never).
    #[serde(default)]
    pub good_at: i64,
    /// The hello that worked then.
    #[serde(default)]
    pub good_hello: Option<String>,
    /// Time to connect, smoothed, in milliseconds (0: unknown).
    #[serde(default)]
    pub rtt_ms: u32,
    /// Connections go silent after about this many bytes from the server.
    #[serde(default)]
    pub cap: Option<Cap>,
    #[serde(default)]
    pub seen_at: i64,
}

impl RouteMemory {
    pub(crate) fn known_cap(&self, now: i64) -> Option<u64> {
        let cap = self.cap?;
        (cap.times >= 2 && is_within(cap.at, now, VERDICT_FOR)).then_some(cap.bytes)
    }
}

/// A connection's silent limit, as seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cap {
    pub bytes: u64,
    /// How many connections stopped there; one may be an accident.
    pub times: u32,
    pub at: i64,
}

/// One network.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NetworkMemory {
    #[serde(default)]
    pub routes: BTreeMap<String, RouteMemory>,
    /// Hellos left without an answer here, by the hello's name.
    #[serde(default)]
    pub hellos: BTreeMap<String, Penalty>,
    /// Big hellos vanish here while small ones are answered: when that was last seen.
    #[serde(default)]
    pub big_hello_cut_at: i64,
    /// Handshakes to one server are spaced here until then: a crowd of them was punished.
    #[serde(default)]
    pub crowd_cut_until: i64,
    #[serde(default)]
    pub seen_at: i64,
}

impl NetworkMemory {
    pub(crate) const fn cuts_crowds(&self, now: i64) -> bool {
        now < self.crowd_cut_until && is_within(self.crowd_cut_until, now, 2 * CROWD_FOR)
    }

    /// `certain`: the server answered one handshake of the crowd and not the other. Else it
    /// may be dead, or lose this hello, and the suspicion is short.
    pub(crate) fn crowd_cut(&mut self, now: i64, certain: bool) {
        let lasts = if certain { CROWD_FOR } else { VERDICT_FOR };
        let until = if self.cuts_crowds(now) {
            self.crowd_cut_until
        } else {
            0
        };
        self.crowd_cut_until = until.max(now + lasts);
    }

    pub(crate) fn cuts_big_hellos(&self, now: i64) -> bool {
        self.big_hello_cut_at > 0 && is_within(self.big_hello_cut_at, now, VERDICT_FOR)
    }

    pub(crate) fn cap(&self, route: &str, now: i64) -> Option<u64> {
        self.routes.get(route)?.known_cap(now)
    }

    pub(crate) fn is_good(&self, route: &str, now: i64) -> bool {
        self.routes
            .get(route)
            .is_some_and(|r| r.good_at > 0 && is_within(r.good_at, now, GOOD_FOR))
    }
}

/// Everything the pilot remembers.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Memory {
    #[serde(default)]
    pub networks: BTreeMap<String, NetworkMemory>,
    /// Servers that refused a small hello and took a big one: a fact about the server, valid on
    /// every network. The value is when it was learnt.
    #[serde(default)]
    pub needs_big_hello: BTreeMap<String, i64>,
}

impl Memory {
    pub(crate) fn forget_old(&mut self, now: i64) {
        self.networks
            .retain(|_, network| is_within(network.seen_at, now, FORGET_AFTER));
        for network in self.networks.values_mut() {
            network
                .routes
                .retain(|_, route| is_within(route.seen_at, now, FORGET_AFTER));
        }
        self.needs_big_hello
            .retain(|_, at| is_within(*at, now, FORGET_AFTER));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Learnt while the clock was a year ahead, read after it was put right.
    #[test]
    fn what_was_learnt_with_the_clock_ahead_does_not_last() {
        let (now, ahead) = (1_800_000_000, 1_800_000_000 + 365 * 24 * 3600);
        let route = |at| RouteMemory {
            good_at: at,
            cap: Some(Cap {
                bytes: 1,
                times: 2,
                at,
            }),
            seen_at: at,
            ..RouteMemory::default()
        };
        let network = |at| {
            let mut network = NetworkMemory {
                routes: BTreeMap::from([("one".to_owned(), route(at))]),
                big_hello_cut_at: at,
                seen_at: at,
                ..NetworkMemory::default()
            };
            network.crowd_cut(at, true);
            network
        };
        let says = |network: &NetworkMemory| {
            [
                network.cuts_crowds(now),
                network.cuts_big_hellos(now),
                network.cap("one", now).is_some(),
                network.is_good("one", now),
            ]
        };
        assert_eq!(says(&network(now)), [true; 4]);
        assert_eq!(says(&network(ahead)), [false; 4]);
        // A clock that is put back by a minute forgets nothing.
        assert_eq!(says(&network(now + 60)), [true; 4]);
        // A short suspicion now is not made as long as the clock was wrong.
        let mut later = network(ahead);
        later.crowd_cut(now, false);
        assert!(later.cuts_crowds(now) && !later.cuts_crowds(now + VERDICT_FOR));
        let mut memory = Memory {
            networks: BTreeMap::from([("a".into(), network(ahead)), ("b".into(), network(now))]),
            needs_big_hello: BTreeMap::from([("one".into(), ahead), ("two".into(), now)]),
        };
        memory.forget_old(now);
        assert_eq!(memory.networks.keys().collect::<Vec<_>>(), ["b"]);
        assert_eq!(memory.needs_big_hello.keys().collect::<Vec<_>>(), ["two"]);
    }
}
