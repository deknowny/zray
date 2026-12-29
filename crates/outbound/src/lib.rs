//! The tokio side of the contract between zray's core and its outbound protocols. The
//! protocols themselves are sans-IO machines (`zray-machine`); this is what a caller holds.
//!
//! A share link becomes typed settings, settings become an [`Outbound`], and an outbound opens
//! TCP streams and UDP sessions to a [`Target`] through a proxy server. VLESS, VMess, Trojan,
//! Shadowsocks and AnyTLS (crate `zray`) and Hysteria and TUIC (crates of their own) implement the same
//! trait, so callers never look at the protocol. Every failure is a [`DialError`]: at which
//! stage it happened and a machine-readable reason.
//!
//! Sockets and names come from a [`Dialer`]: a phone binds them to an interface or protects them
//! from its own tunnel, a test puts a censor in between.

#![forbid(unsafe_code)]

mod dialer;

use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

pub use dialer::{Dialer, NEXT_ADDRESS_AFTER, SystemDialer, connect_tcp, in_turns};
pub use zray_machine::{
    CongestionControl, DialError, Host, Hysteria1Settings, Hysteria2Settings, Observer, Opening,
    PortRange, Progress, QuicTls, Reason, Stage, Target, TuicSettings, TuicUdpMode,
};

/// A boxed future, so that the traits here stay object safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A bidirectional byte stream.
///
/// `shutdown` ends our direction only: the peer sees the end of data and may keep sending
/// (half-close), as far as the protocol can express it.
///
/// Written bytes may wait inside until the stream is polled again. All of them are on their way
/// after a finished `flush` or `shutdown`, or while a read is pending, as in any relay; whoever
/// writes and then leaves the stream alone has to flush it.
///
/// A type of your own that you hand out as a [`BoxStream`] needs a line: `impl Stream for X {}`.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {
    /// The most that one write takes, if the bytes travel in frames. Whoever copies an upload reads
    /// that much at a time: each read is a full frame then, without a tiny one behind it.
    fn max_piece(&self) -> usize {
        usize::MAX
    }

    /// Why the server takes nothing more of the upload, if that is known. A write tells it only when the
    /// answer has been read; whoever reads on after an error of the writer need not wait.
    ///
    /// That says nothing of the answer. If the end of a whole one is still to be read, there may be an
    /// error here now and `None` later: ask again then.
    fn upload_error(&self) -> Option<std::io::Error> {
        None
    }
}

impl Stream for tokio::net::TcpStream {}
impl Stream for tokio::io::DuplexStream {}
impl Stream for tokio::io::Empty {}

/// An owned stream of any protocol.
pub type BoxStream = Box<dyn Stream>;

/// A proxy server reached with one protocol.
///
/// The caller chooses between servers and decides about repeating; an outbound only decides how
/// to speak to its own server, within the [`Opening`]'s deadline and budget of handshakes. It
/// may keep and share connections inside (QUIC, gRPC, XHTTP), but starts a new one only for an
/// opening and at its expense, never on its own. A dead server ends in a [`DialError`] with
/// [`Reason::Timeout`], never in a hang.
pub trait Outbound: Send + Sync + Debug {
    /// Opens a TCP connection to `target` through the proxy.
    ///
    /// VLESS, Trojan, VMess and Shadowsocks, whose servers answer only with the target's first
    /// bytes, and Hysteria2, to save a round trip, return before the server's answer; a refused
    /// request then shows up as the first read's error.
    fn connect_tcp<'a>(
        &'a self,
        target: &'a Target,
        opening: &'a Opening,
    ) -> BoxFuture<'a, Result<BoxStream, DialError>>;

    /// Opens a UDP session: one local "socket" that talks to any number of targets.
    ///
    /// `first` is the first packet's target; protocols that name the target when the session is
    /// opened use it. `resume` is random and stays the same for one local socket: a server that
    /// knows it gives the session its former port back after a reconnect (a call survives a
    /// change of network). Protocols without such a thing ignore it.
    fn open_udp<'a>(
        &'a self,
        first: &'a Target,
        resume: [u8; 8],
        opening: &'a Opening,
    ) -> BoxFuture<'a, Result<UdpSession, DialError>>;

    /// The device moved to another network (Wi-Fi to mobile): shared connections that can move
    /// do so, and new requests do not wait for the others. Starts no handshake. Nothing to do for a
    /// protocol that keeps no connection.
    ///
    /// An application on a phone must call it, once for a change: nothing else tells the library.
    /// Only for a real change, another interface or another own address: systems send events without
    /// one too, and an idle call costs a handshake or, on a bad network, a connection that lived.
    /// See `docs/transports.md`, "What the application must tell".
    fn network_changed(&self) {}

    /// The process was suspended and runs again: a shared connection checks whether it is still
    /// alive, so that the next opening does not wait on a dead one. Over HTTP/2 it may bring back a
    /// second connection that uploads needed before: at most one handshake, and none within a minute
    /// of the last. This is for the return from the background, not for a change of network.
    fn revive(&self) {}
}

/// Both directions of a UDP session. Dropping both ends the session.
pub struct UdpSession {
    pub sender: Box<dyn UdpSender>,
    pub receiver: Box<dyn UdpReceiver>,
}

impl Debug for UdpSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("UdpSession").finish_non_exhaustive()
    }
}

/// The sending direction of a UDP session.
pub trait UdpSender: Send {
    /// Sends one datagram. An error ends the session, except [`Reason::DatagramTooLarge`]
    /// (only this datagram was dropped).
    fn send_to<'a>(
        &'a mut self,
        payload: Bytes,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<(), DialError>>;
}

/// The receiving direction of a UDP session.
pub trait UdpReceiver: Send {
    /// Receives one datagram and its source as the server names it; `None` when the server
    /// ended the session. Cancel safe: dropping the future loses no datagram.
    fn recv_from(&mut self) -> BoxFuture<'_, Result<Option<(Bytes, Target)>, DialError>>;

    /// How many datagrams of the session the library has thrown away so far because they came faster than
    /// they were received: over QUIC the oldest of more than 64, or of more than 512 KiB. Inside a stream
    /// they wait and none is lost, so this is 0, and it is over a socket of the session's own as well,
    /// where only the system knows. What the network or the server loses is never counted.
    fn dropped(&self) -> u64 {
        0
    }
}
