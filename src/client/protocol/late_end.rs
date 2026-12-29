//! The end of our side, told late.
//!
//! Shadowsocks and Trojan have no word for "I am done, but still listening": all there is is the
//! end of the TCP stream, and some servers take it for the end of everything and drop the part
//! of the answer they have not sent yet. So the end waits until the answer has been quiet for a
//! while. The price: a target that answers only after the end hears of it later.

use std::time::{Duration, Instant};

use zray_machine::{Duplex, Env};

/// Longer than a mobile network usually pauses in the middle of an answer.
pub const QUIET: Duration = Duration::from_secs(2);

/// The end of the application's side on its way to the wire. Also for gRPC, which can tell the end
/// apart, but not every server of it does.
#[derive(Debug)]
pub struct LateEnd {
    /// The quiet it waits for.
    quiet: Duration,
    quiet_since: Option<Instant>,
    /// The incoming pipe as it was left the last time.
    heard: u64,
    /// Then some of the answer waited for the application.
    was_held: bool,
}

impl Default for LateEnd {
    fn default() -> Self {
        Self::after(QUIET)
    }
}

impl LateEnd {
    pub const fn after(quiet: Duration) -> Self {
        Self {
            quiet,
            quiet_since: None,
            heard: 0,
            was_held: false,
        }
    }

    /// Called last in every `advance`, when everything the application sent is on the wire.
    pub fn advance(&mut self, env: &Env<'_>, app: &Duplex, wire: &mut Duplex) {
        if !app.up.is_finished() || wire.up.is_ended() {
            return;
        }
        // An application that reads slowly holds the rest of the answer back.
        let is_held = !app.down.is_empty();
        if wire.down.is_ended() || self.is_quiet(env.now, wire.down.version(), is_held) {
            wire.up.finish();
            self.quiet_since = None;
        }
    }

    /// Asked again and again after the application's end: whether the answer has been quiet for
    /// long enough. `heard` changes with everything that arrives; `is_held`: some of it waits.
    /// Meanwhile nobody reads from the network, and what lies there shows only afterwards: so the
    /// quiet begins when the application has taken the last of it.
    #[track_caller]
    pub fn is_quiet(&mut self, now: Instant, heard: u64, is_held: bool) -> bool {
        let is_busy = heard != self.heard || is_held || self.was_held;
        if let Some(since) = self.quiet_since {
            let waited = now.saturating_duration_since(since);
            let is_late = waited > self.quiet + Duration::from_millis(300);
            if waited > Duration::from_millis(300) && (is_busy || is_late) {
                println!(
                    "TURN {} {}: busy {is_busy} after {waited:?}, heard {} -> {heard}, held {} -> {is_held}",
                    std::panic::Location::caller()
                        .file()
                        .rsplit('/')
                        .next()
                        .unwrap_or(""),
                    std::panic::Location::caller().line(),
                    self.heard,
                    self.was_held,
                );
            }
        }
        self.heard = heard;
        self.was_held = is_held;
        match self.quiet_since {
            Some(since) if !is_busy => now >= since + self.quiet,
            _ => {
                self.quiet_since = Some(now);
                false
            }
        }
    }

    pub fn wake_at(&self) -> Option<Instant> {
        self.quiet_since.map(|since| since + self.quiet)
    }
}

#[cfg(test)]
mod tests {
    use zray_machine::SeededRandom;

    use super::*;

    #[test]
    fn the_end_waits_for_a_quiet_answer() {
        let start = Instant::now();
        let mut late = LateEnd::default();
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        let mut at = |millis, app: &mut Duplex, wire: &mut Duplex| {
            wire.down.forward(&mut app.down);
            let env = Env {
                now: start + Duration::from_millis(millis),
                unix_time: Duration::ZERO,
                random: &mut SeededRandom(1),
            };
            late.advance(&env, app, wire);
            (wire.up.is_ended(), late.wake_at().map(|at| at - start))
        };
        assert_eq!(at(0, &mut app, &mut wire), (false, None));
        app.up.finish();
        let wake = |millis| Some(Duration::from_millis(millis));
        assert_eq!(at(100, &mut app, &mut wire), (false, wake(2100)));
        // The answer goes on, then waits for the application, then is over.
        wire.down.push_slice(b"more");
        assert_eq!(at(1500, &mut app, &mut wire), (false, wake(3500)));
        assert_eq!(at(3500, &mut app, &mut wire), (false, wake(5500)));
        app.down.pop();
        assert_eq!(at(9000, &mut app, &mut wire), (false, wake(11_000)));
        assert_eq!(at(10_999, &mut app, &mut wire), (false, wake(11_000)));
        assert_eq!(at(11_000, &mut app, &mut wire), (true, None));
    }

    #[test]
    fn the_servers_end_is_answered_at_once() {
        let (mut app, mut wire) = (Duplex::default(), Duplex::default());
        app.up.finish();
        wire.down.finish();
        let env = Env {
            now: Instant::now(),
            unix_time: Duration::ZERO,
            random: &mut SeededRandom(1),
        };
        LateEnd::default().advance(&env, &app, &mut wire);
        assert!(wire.up.is_ended());
    }
}
