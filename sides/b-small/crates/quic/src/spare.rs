//! Which connection new streams use when the usual one falls silent.
//!
//! Over a network that loses much every connection falls silent now and again, the new one too.
//! Answering each silence with a handshake would make a crowd of them, which looks like an
//! attack and gets the client banned. So there are two connections at most, and a third is made
//! only when both stay silent for long.

use std::time::Duration;

/// How long the newer of two silent connections is waited for before a third is made.
pub const PATIENCE: Duration = Duration::from_millis(4_500);

/// What is known of a connection that is not over.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Health {
    /// The sign of life asked for did not come in time.
    pub in_doubt: bool,
    /// Since it was asked for.
    pub silent: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Choice {
    /// The newer connection.
    Current,
    /// The older one, which has been heard again.
    Former,
    /// Make another.
    Dial,
    /// Both are silent: until one is heard, or for so long.
    Wait(Duration),
}

#[must_use]
pub fn choose(current: Health, former: Option<Health>) -> Choice {
    match former {
        _ if !current.in_doubt => Choice::Current,
        None => Choice::Dial,
        Some(former) if !former.in_doubt => Choice::Former,
        Some(_) if current.silent >= PATIENCE => Choice::Dial,
        Some(_) => Choice::Wait(PATIENCE - current.silent),
    }
}
