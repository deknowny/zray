//! One connection's protocol between the application and the wire.

use std::time::Instant;

use crate::{DialError, Duplex, Env, Packet, PacketDuplex, Target};

/// A protocol layer: turns the application's bytes into the wire's and back.
///
/// `advance` does whatever is possible now and returns; it is called again when a pipe changed
/// or the wake-up time came, and calling it without a reason must be harmless. It
/// - takes from `app.up` and `wire.down`, adds to `wire.up` and `app.down` while they have room;
/// - passes the end of each direction on, separately (half-close);
/// - returns an error at most once: the connection is over.
pub trait Layer: Send {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError>;

    /// When to call `advance` even if nothing arrives.
    fn wake_at(&self) -> Option<Instant> {
        None
    }

    /// The layer's own handshake is over (a WebSocket upgrade was accepted). Layers whose
    /// refusal shows only in the answer to the first request are open from the start, and so is
    /// one that puts the application's first bytes into its handshake: the driver hands the
    /// stream out only when it is open.
    fn is_open(&self) -> bool {
        true
    }

    /// The server has said that it takes nothing more, though the connection may be whole. What is
    /// written from now on is lost.
    fn is_closed(&self) -> bool {
        false
    }

    /// Some of what the layer has taken from the application will not go out any more. That is no error of
    /// the layer: the answer may still be on its way through the layers above.
    fn has_lost(&self) -> bool {
        false
    }

    /// Something of the application's, or that has to go before it, waits inside the layer: an end told below
    /// now would be a false one. What still waits in `app` does not count.
    fn holds(&self) -> bool {
        false
    }

    /// What the layer sends first may reach the server twice, on two connections: the server
    /// takes both, and only the target could mind. Not so if the server remembers what it saw.
    fn is_replayable(&self) -> bool {
        false
    }

    /// The most of the application's bytes that one frame carries: a write takes no more, so an
    /// upload is full frames and not full ones with a tiny one behind each. `below` is what one
    /// frame of the wire's carries; without frames both are `usize::MAX`. It is about the next write
    /// and may be another number after it.
    fn max_piece(&self, below: usize) -> usize {
        below
    }
}

impl<L: Layer + ?Sized> Layer for Box<L> {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        (**self).advance(env, app, wire)
    }

    fn wake_at(&self) -> Option<Instant> {
        (**self).wake_at()
    }

    fn is_open(&self) -> bool {
        (**self).is_open()
    }

    fn is_closed(&self) -> bool {
        (**self).is_closed()
    }

    fn has_lost(&self) -> bool {
        (**self).has_lost()
    }

    fn holds(&self) -> bool {
        (**self).holds()
    }

    fn max_piece(&self, below: usize) -> usize {
        (**self).max_piece(below)
    }

    fn is_replayable(&self) -> bool {
        (**self).is_replayable()
    }
}

/// Datagrams carried by a byte stream: the same rules as for [`Layer`].
pub trait PacketLayer: Send {
    /// The largest payload that fits; the driver refuses larger ones, the layer may drop them.
    fn max_payload(&self) -> usize {
        usize::MAX
    }

    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut PacketDuplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError>;

    fn wake_at(&self) -> Option<Instant> {
        None
    }
}

impl<L: PacketLayer + ?Sized> PacketLayer for Box<L> {
    fn max_payload(&self) -> usize {
        (**self).max_payload()
    }

    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut PacketDuplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        (**self).advance(env, app, wire)
    }

    fn wake_at(&self) -> Option<Instant> {
        (**self).wake_at()
    }
}

/// Datagrams sent as datagrams, each sealed on its own (Shadowsocks UDP).
pub trait DatagramCodec: Send {
    /// Makes the datagram for the server.
    fn seal(
        &mut self,
        env: &mut Env<'_>,
        payload: &[u8],
        target: &Target,
    ) -> Result<Vec<u8>, DialError>;

    /// Opens a datagram from the server. An error concerns this datagram only: anybody can send
    /// one, so the driver drops it and goes on.
    fn open(&mut self, env: &mut Env<'_>, datagram: &[u8]) -> Result<Packet, DialError>;
}

/// `upper` on top of `lower`.
#[derive(Debug)]
pub struct Stack<U, L> {
    upper: U,
    between: Duplex,
    lower: L,
}

impl<U, L> Stack<U, L> {
    #[must_use]
    pub fn new(upper: U, lower: L) -> Self {
        Self {
            upper,
            between: Duplex::default(),
            lower,
        }
    }
}

fn earlier(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    a.into_iter().chain(b).min()
}

impl<U: Layer, L: Layer> Layer for Stack<U, L> {
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        loop {
            let before = self.between.version();
            self.upper.advance(env, app, &mut self.between)?;
            self.lower.advance(env, &mut self.between, wire)?;
            if self.between.version() == before {
                return Ok(());
            }
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        earlier(self.upper.wake_at(), self.lower.wake_at())
    }

    fn is_open(&self) -> bool {
        self.lower.is_open() && self.upper.is_open()
    }

    fn is_closed(&self) -> bool {
        self.lower.is_closed() || self.upper.is_closed()
    }

    fn has_lost(&self) -> bool {
        self.lower.has_lost() || self.upper.has_lost()
    }

    fn holds(&self) -> bool {
        !self.between.up.is_empty() || self.upper.holds() || self.lower.holds()
    }

    fn max_piece(&self, below: usize) -> usize {
        self.upper.max_piece(self.lower.max_piece(below))
    }
}

impl<U: PacketLayer, L: Layer> PacketLayer for Stack<U, L> {
    fn max_payload(&self) -> usize {
        self.upper.max_payload()
    }

    fn advance(
        &mut self,
        env: &mut Env<'_>,
        app: &mut PacketDuplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        loop {
            let before = self.between.version();
            self.upper.advance(env, app, &mut self.between)?;
            self.lower.advance(env, &mut self.between, wire)?;
            if self.between.version() == before {
                return Ok(());
            }
        }
    }

    fn wake_at(&self) -> Option<Instant> {
        earlier(self.upper.wake_at(), self.lower.wake_at())
    }
}

/// Passes everything through.
#[derive(Clone, Copy, Debug, Default)]
pub struct Transparent;

impl Layer for Transparent {
    fn advance(
        &mut self,
        _env: &mut Env<'_>,
        app: &mut Duplex,
        wire: &mut Duplex,
    ) -> Result<(), DialError> {
        app.up.forward(&mut wire.up);
        wire.down.forward(&mut app.down);
        Ok(())
    }
}
