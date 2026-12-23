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

/// The end of the application's side on its way to the wire.
#[derive(Debug, Default)]
pub struct LateEnd {
    quiet_since: Option<Instant>,
    /// The incoming pipe as it was left the last time.
    heard: u64,
}

impl LateEnd {
    /// Called last in every `advance`, when everything the application sent is on the wire.
    pub fn advance(&mut self, env: &Env<'_>, app: &Duplex, wire: &mut Duplex) {
        if !app.up.is_finished() || wire.up.is_ended() {
            return;
        }
        let heard = wire.down.version();
        // An application that reads slowly holds the rest of the answer back.
        let is_busy = heard != self.heard || !app.down.is_empty();
        self.heard = heard;
        let since = *self.quiet_since.get_or_insert(env.now);
        if wire.down.is_ended() || (!is_busy && env.now >= since + QUIET) {
            wire.up.finish();
            self.quiet_since = None;
        } else if is_busy {
            self.quiet_since = Some(env.now);
        }
    }

    pub fn wake_at(&self) -> Option<Instant> {
        self.quiet_since.map(|since| since + QUIET)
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
        assert_eq!(at(5499, &mut app, &mut wire), (false, wake(5500)));
        assert_eq!(at(5500, &mut app, &mut wire), (true, None));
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
