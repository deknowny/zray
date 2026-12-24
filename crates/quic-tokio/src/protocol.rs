//! What a protocol does on a connection.

use std::time::Instant;

use zray_machine::{Env, PacketDuplex, SessionId, StreamId, Streams};
use zray_outbound::{DialError, Target};
use zray_quic::Quic;

/// What the server lets us do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Accepted {
    pub udp: bool,
}

/// The client side of a protocol on one QUIC connection. Sans-IO: called after everything that
/// happens.
pub trait Protocol: Send + 'static {
    /// Asks for a TCP connection. The application may write at once.
    fn open_tcp(&mut self, streams: &mut Streams, target: Target) -> StreamId;

    /// How many bytes of the stream `advance` has taken from the application that QUIC has not
    /// taken yet. A stream dropped meanwhile is kept until there are none.
    fn unsent(&self, stream: StreamId) -> usize;

    /// The server has ended the stream, and whether that was a failure shows only after our side's
    /// end: a shutdown waits until the stream fails, which the protocol has to see to. It stays
    /// true until the stream is dropped. Where our end is told late the protocol cannot know that
    /// the application has ended: without [`Protocol::answers_after_the_end`] only a stream that
    /// has failed already may be in doubt.
    fn doubts_end(&self, stream: StreamId) -> bool;

    fn open_udp(&mut self) -> SessionId;
    /// The datagrams of a session.
    fn udp(&mut self, session: SessionId) -> Option<&mut PacketDuplex>;
    /// Why the server ended a session, if it did: [`Reason::Closed`](zray_outbound::Reason::Closed)
    /// is an ordinary end. What came before may still be read.
    fn udp_end(&self, _session: SessionId) -> Option<DialError> {
        None
    }
    fn close_udp(&mut self, session: SessionId);

    /// Does whatever is possible now; called from the end of the QUIC handshake on. Frees the
    /// streams that are [abandoned](zray_machine::StreamEntry::abandoned). An error ends the
    /// connection.
    fn advance(
        &mut self,
        env: &mut Env<'_>,
        quic: &mut Quic,
        streams: &mut Streams,
    ) -> Result<(), DialError>;

    /// `None`: the server has not let us in yet, and openings wait. A protocol whose server says
    /// nothing about it has its answer after the first `advance`.
    fn accepted(&self) -> Option<Accepted>;

    /// When to call `advance` although nothing has happened.
    fn wake_at(&self) -> Option<Instant> {
        None
    }

    /// The server has closed the connection, or it broke. A protocol that knows what its server
    /// means by that says so.
    fn explain(&self, error: DialError) -> DialError {
        error
    }

    /// Every known server goes on with the answer after our side of a stream has ended. Without
    /// that the end is told late, when the answer has been quiet for a while.
    fn answers_after_the_end(&self) -> bool {
        false
    }

    /// The code our side closes the connection with.
    fn close_code(&self) -> u32;
}
