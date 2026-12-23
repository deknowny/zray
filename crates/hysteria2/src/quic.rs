//! What Hysteria needs from a QUIC connection. The QUIC machine lives elsewhere (crates/quic);
//! tests run the client on plain quinn-proto.

use bytes::Bytes;

/// What a stream had to give.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Read {
    Data(Bytes),
    /// Nothing now.
    Blocked,
    /// The peer finished the stream and everything was read.
    End,
    /// The peer reset the stream, or the connection is gone.
    Reset,
}

/// The stream is over: stopped by the peer, reset, or the connection is gone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stopped;

/// An established QUIC connection, client side. Nothing here blocks.
pub trait Quic {
    type Stream: Copy + Ord;

    /// `None`: the server allows no more streams now.
    fn open_bi(&mut self) -> Option<Self::Stream>;
    fn open_uni(&mut self) -> Option<Self::Stream>;
    /// The next stream the server opened (HTTP/3 has a few unidirectional ones).
    fn accept_uni(&mut self) -> Option<Self::Stream>;

    /// Up to `max` bytes in order.
    fn read(&mut self, stream: Self::Stream, max: usize) -> Read;
    /// How many bytes were accepted; fewer than given: wait.
    fn write(&mut self, stream: Self::Stream, data: &[u8]) -> Result<usize, Stopped>;
    fn finish(&mut self, stream: Self::Stream);
    /// Gives up sending.
    fn reset(&mut self, stream: Self::Stream, code: u32);
    /// Gives up receiving.
    fn stop(&mut self, stream: Self::Stream, code: u32);

    /// `None`: the server takes no datagrams.
    fn max_datagram_size(&mut self) -> Option<usize>;
    /// Queues a datagram; the oldest ones may be dropped for it.
    fn send_datagram(&mut self, datagram: Bytes);
    fn read_datagram(&mut self) -> Option<Bytes>;
}
