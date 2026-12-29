//! What links learn about hellos. The caller owns the notes, one [`NetworkNotes`] per network
//! and one [`LinkNotes`] per link, gives them to every new [`crate::Link`] and feeds every
//! [`Lesson`] back: connections made side by side then share what they learn.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::Hello;

/// A penalty loses half of itself in this many seconds.
const HALF_LIFE: f64 = 120.0;
/// No penalty grows beyond this, so any hello is tried again within minutes.
const PENALTY_CAP: f64 = 8.0;
/// A verdict about the network itself: the censor's rules change within hours.
const VERDICT_FOR: i64 = 30 * 60;
/// A fact about the server.
const FACT_FOR: i64 = 30 * 24 * 3600;

/// Less than `span` seconds apart. A record from the future was made while the clock was ahead: it ages, too.
const fn is_within(at: i64, now: i64, span: i64) -> bool {
    now.abs_diff(at) < span.unsigned_abs()
}

/// Something a connection showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lesson {
    /// The hello got no answer though the address accepts connections. Alone it says nothing
    /// about the network: the server may be dead.
    HelloLost(Hello),
    /// The hello was lost, and the same server answered another one in the same opening.
    HelloCut(Hello),
    /// The server answered the hello.
    HelloAnswered(Hello),
    /// The same, and the lost one was big, the answered one small.
    BigHellosCut,
    /// The server refused a small hello and the link has big ones.
    NeedsBig,
    /// The server refused a big hello and took a small one.
    NeedsSmall,
    /// The server refused hellos of either size: it is the key.
    KeyRefused,
}

/// A penalty that fades.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Penalty {
    value: f64,
    at: i64,
}

impl Penalty {
    fn at(self, now: i64) -> f64 {
        let age = now.abs_diff(self.at) as f64;
        self.value * 0.5_f64.powf(age / HALF_LIFE)
    }
}

/// Something seen `times`, last `at`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Seen {
    times: u32,
    at: i64,
}

impl Seen {
    const fn is_fresh(self, now: i64) -> bool {
        self.times > 0 && is_within(self.at, now, VERDICT_FOR)
    }

    const fn again(&mut self, now: i64) {
        let times = if self.is_fresh(now) { self.times } else { 0 };
        self.times = times.saturating_add(1);
        self.at = now;
    }
}

/// Hellos that vanish while others get through.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Cuts {
    #[serde(default)]
    names: BTreeMap<String, Seen>,
    #[serde(default)]
    big: Seen,
}

impl Cuts {
    fn learn(&mut self, lesson: &Lesson, now: i64) {
        match lesson {
            Lesson::HelloCut(hello) => {
                self.names.entry(hello.name.clone()).or_default().again(now);
            }
            Lesson::BigHellosCut => self.big.again(now),
            Lesson::HelloAnswered(hello) => {
                self.names.remove(&hello.name);
                if hello.big {
                    self.big = Seen::default();
                }
            }
            _ => {}
        }
    }

    /// A verdict takes `times` cases and holds for a while from the last one. What gets through
    /// instead does not prolong it: the browser's own hello is tried again.
    fn score(&self, hello: &Hello, times: u32, now: i64) -> f64 {
        let holds = |seen: Seen| seen.is_fresh(now) && seen.times >= times;
        let name = self.names.get(&hello.name).copied().unwrap_or_default();
        let mut score = 0.0;
        if holds(name) {
            score += 2.0;
        }
        if hello.big && holds(self.big) {
            score += 2.0;
        }
        score
    }
}

/// Hellos on one network, whatever the server. Times are unix seconds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkNotes {
    #[serde(default)]
    cuts: Cuts,
}

impl NetworkNotes {
    /// One case may be a lost packet, and the verdict changes the hello for every server.
    const CASES: u32 = 2;

    pub fn learn(&mut self, lesson: &Lesson, now: i64) {
        self.cuts.learn(lesson, now);
    }

    /// Lower is earlier.
    pub(crate) fn score(&self, hello: &Hello, now: i64) -> f64 {
        self.cuts.score(hello, Self::CASES, now)
    }
}

/// One link, on every network.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LinkNotes {
    #[serde(default)]
    cuts: Cuts,
    /// Hellos left without an answer, whatever the reason: with a grant of one handshake the
    /// next opening tries another.
    #[serde(default)]
    lost: BTreeMap<String, Penalty>,
    /// When its server refused a small hello (0: never).
    #[serde(default)]
    needs_big_at: i64,
    /// When it refused a big hello and took a small one (0: never).
    #[serde(default)]
    needs_small_at: i64,
}

impl LinkNotes {
    pub fn learn(&mut self, lesson: &Lesson, now: i64) {
        self.cuts.learn(lesson, now);
        match lesson {
            Lesson::HelloLost(hello) => {
                let penalty = self.lost.entry(hello.name.clone()).or_default();
                *penalty = Penalty {
                    value: (penalty.at(now) + 1.0).min(PENALTY_CAP),
                    at: now,
                };
            }
            Lesson::HelloAnswered(hello) => {
                self.lost.remove(&hello.name);
            }
            Lesson::NeedsBig => {
                self.needs_big_at = now;
                self.needs_small_at = 0;
            }
            Lesson::NeedsSmall => {
                self.needs_small_at = now;
                self.needs_big_at = 0;
            }
            Lesson::KeyRefused => {
                self.needs_big_at = 0;
                self.needs_small_at = 0;
            }
            Lesson::HelloCut(_) | Lesson::BigHellosCut => {}
        }
    }

    /// Lower is earlier.
    pub(crate) fn score(&self, hello: &Hello, now: i64) -> f64 {
        // An order, not a ban: a server may be updated.
        let size = if hello.big && self.needs_small(now) {
            5.0
        } else {
            0.0
        };
        let lost = self.lost.get(&hello.name).map_or(0.0, |lost| lost.at(now));
        size + lost + self.cuts.score(hello, 1, now)
    }

    const fn needs_small(&self, now: i64) -> bool {
        self.needs_small_at > 0 && is_within(self.needs_small_at, now, FACT_FOR)
    }

    pub(crate) const fn needs_big(&self, now: i64) -> bool {
        self.needs_big_at > 0 && is_within(self.needs_big_at, now, FACT_FOR)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Learnt while the clock was a year ahead, read after it was put right.
    #[test]
    fn what_was_learnt_with_the_clock_ahead_does_not_last() {
        let (now, ahead) = (1_800_000_000, 1_800_000_000 + 365 * 24 * 3600);
        let hello = Hello {
            name: "chrome".to_owned(),
            big: true,
        };
        let lessons = [
            Lesson::HelloLost(hello.clone()),
            Lesson::HelloCut(hello.clone()),
            Lesson::BigHellosCut,
            Lesson::NeedsSmall,
        ];
        let (mut network, mut link) = (NetworkNotes::default(), LinkNotes::default());
        for lesson in lessons.iter().chain(&lessons) {
            network.learn(lesson, ahead);
            link.learn(lesson, ahead);
        }
        assert!(network.score(&hello, ahead) > 0.0 && link.score(&hello, ahead) > 0.0);
        assert!(network.score(&hello, now) < 0.001);
        assert!(link.score(&hello, now) < 0.001);
        link.learn(&Lesson::NeedsBig, ahead);
        assert!(link.needs_big(ahead) && !link.needs_big(now));
        // A clock that is put back by a minute forgets nothing.
        link.learn(&Lesson::NeedsBig, now + 60);
        assert!(link.needs_big(now));
    }
}
