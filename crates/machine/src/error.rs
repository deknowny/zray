//! Why a connection through a proxy did not work.

use std::fmt;
use std::io;

/// The layer that failed, from the network up.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Stage {
    /// Resolving the server's name.
    Resolve,
    /// The socket to the server: TCP connect, or QUIC's first answer.
    Connect,
    /// TLS or REALITY.
    Security,
    /// WebSocket, gRPC, HTTPUpgrade, XHTTP, HTTP/2, HTTP/3.
    Transport,
    /// The proxy protocol: authentication, request, framing.
    Proxy,
    /// The server's own connection to the target.
    Target,
}

impl Stage {
    /// The stable machine-readable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Resolve => "resolve",
            Self::Connect => "connect",
            Self::Security => "security",
            Self::Transport => "transport",
            Self::Proxy => "proxy",
            Self::Target => "target",
        }
    }
}

/// What went wrong. There may be more of these one day.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum Reason {
    /// The name does not resolve.
    Dns,
    /// Nobody answered in time.
    Timeout,
    /// The port is closed (RST) or the server refused.
    Refused,
    /// No route: the network or the host is unreachable.
    Unreachable,
    /// QUIC got no answer at all: UDP is probably blocked on this network.
    UdpBlocked,
    /// The peer closed or reset the connection.
    Closed,
    /// The certificate is not trusted, or not the pinned one.
    Certificate,
    /// The certificate is not trusted, the link turns the check off, and the host has not
    /// allowed that.
    Unverified,
    /// A REALITY server showed the real site: wrong key, short ID, name, or not REALITY.
    RealityRejected,
    /// The TLS handshake failed otherwise.
    Tls,
    /// The HTTP layer answered with an unexpected status.
    HttpStatus(u16),
    /// The server does not know the user or the password.
    Auth,
    /// The peer broke the protocol.
    Protocol,
    /// One datagram does not fit; the session goes on.
    DatagramTooLarge,
    /// The settings ask for something not implemented.
    Unsupported,
    /// The caller's budget of handshakes is used up (see [`crate::Opening`]).
    BudgetSpent,
    /// The application left the answer unread, and its memory was needed for others
    /// ([`DialError::unread`]). Nothing is wrong with the server.
    Unread,
    /// Other answers took all the memory there is for them until the opening's deadline
    /// ([`DialError::no_room`]). The server was not asked, so nothing is known against it.
    NoRoom,
    /// A local failure: sockets, permissions, randomness.
    Local,
}

impl Reason {
    /// The stable machine-readable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Timeout => "timeout",
            Self::Refused => "refused",
            Self::Unreachable => "unreachable",
            Self::UdpBlocked => "udp_blocked",
            Self::Closed => "closed",
            Self::Certificate => "certificate",
            Self::Unverified => "unverified",
            Self::RealityRejected => "reality_rejected",
            Self::Tls => "tls",
            Self::HttpStatus(_) => "http_status",
            Self::Auth => "auth",
            Self::Protocol => "protocol",
            Self::DatagramTooLarge => "datagram_too_large",
            Self::Unsupported => "unsupported",
            Self::BudgetSpent => "budget_spent",
            Self::Unread => "unread",
            Self::NoRoom => "no_room",
            Self::Local => "local",
        }
    }
}

/// A failed connection: the stage, the reason, and details for a person.
///
/// Details never carry keys, passwords or user IDs.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub struct DialError {
    pub stage: Stage,
    pub reason: Reason,
    pub detail: String,
}

impl fmt::Display for DialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/{}",
            self.stage.as_str(),
            self.reason.as_str()
        )?;
        if let Reason::HttpStatus(status) = self.reason {
            write!(formatter, " {status}")?;
        }
        if !self.detail.is_empty() {
            write!(formatter, ": {}", self.detail)?;
        }
        Ok(())
    }
}

impl DialError {
    #[must_use]
    pub fn new(stage: Stage, reason: Reason, detail: impl Into<String>) -> Self {
        Self {
            stage,
            reason,
            detail: detail.into(),
        }
    }

    /// The answer is whole, and a part of the upload was lost. A reader may get it in place of the
    /// ordinary end, and tells it from other failures by comparing.
    #[must_use]
    pub fn upload_cut() -> Self {
        Self::new(
            Stage::Transport,
            Reason::Closed,
            "the server did not take the whole upload",
        )
    }

    /// The task that carried it is gone, usually with its runtime. Another stream may well open.
    #[must_use]
    pub fn runtime_ended() -> Self {
        Self::new(
            Stage::Transport,
            Reason::Local,
            "the runtime that carried the connection has ended",
        )
    }

    /// The stream had a connection and waited until its deadline to use it: there was no memory for one
    /// more answer, and the application was still reading the others.
    #[must_use]
    pub fn no_room() -> Self {
        Self::new(
            Stage::Transport,
            Reason::NoRoom,
            "other answers have taken all the memory there is for them",
        )
    }

    /// The answer was given up here, because the application had not read it for longer than any other
    /// and there was no more memory for all of them. Reads and writes get the same.
    #[must_use]
    pub fn unread() -> Self {
        Self::new(
            Stage::Transport,
            Reason::Unread,
            "nobody read the answer, and others needed its memory",
        )
    }

    /// Classifies an IO error seen at `stage`. A [`DialError`] travelling inside an
    /// [`io::Error`] (see [`DialError::into_io`]) comes out unchanged.
    #[must_use]
    pub fn from_io(stage: Stage, error: &io::Error) -> Self {
        if let Some(inner) = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Self>())
        {
            return inner.clone();
        }
        let reason = match error.kind() {
            io::ErrorKind::TimedOut => Reason::Timeout,
            io::ErrorKind::ConnectionRefused => Reason::Refused,
            io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => {
                Reason::Unreachable
            }
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof => Reason::Closed,
            io::ErrorKind::InvalidData => Reason::Protocol,
            _ => Reason::Local,
        };
        Self::new(stage, reason, error.to_string())
    }

    /// Wraps the error for `AsyncRead`/`AsyncWrite`, keeping stage and reason.
    #[must_use]
    pub fn into_io(self) -> io::Error {
        let kind = match self.reason {
            Reason::Timeout | Reason::UdpBlocked => io::ErrorKind::TimedOut,
            Reason::Refused => io::ErrorKind::ConnectionRefused,
            Reason::Unreachable => io::ErrorKind::HostUnreachable,
            Reason::Closed => io::ErrorKind::ConnectionReset,
            Reason::Auth => io::ErrorKind::PermissionDenied,
            Reason::Unsupported => io::ErrorKind::Unsupported,
            Reason::Protocol | Reason::Tls | Reason::HttpStatus(_) => io::ErrorKind::InvalidData,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dial_error_survives_the_trip_through_io_error() {
        let error = DialError::new(Stage::Transport, Reason::HttpStatus(404), "GET /ws");
        assert_eq!(error.to_string(), "transport/http_status 404: GET /ws");
        assert_eq!(
            DialError::from_io(Stage::Proxy, &error.clone().into_io()),
            error
        );
        // Its kind says nothing, so who wants to know has to ask for the reason.
        let unread = DialError::unread().into_io();
        assert_eq!(unread.kind(), io::ErrorKind::Other);
        let reason = DialError::from_io(Stage::Proxy, &unread).reason;
        assert_eq!((reason, reason.as_str()), (Reason::Unread, "unread"));
        let no_room = DialError::no_room();
        assert_eq!(no_room.reason.as_str(), "no_room");
        assert_eq!(
            DialError::from_io(Stage::Proxy, &no_room.clone().into_io()),
            no_room
        );
    }

    #[test]
    fn io_errors_are_classified() {
        let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
        assert_eq!(
            DialError::from_io(Stage::Connect, &refused).reason,
            Reason::Refused
        );
    }
}
