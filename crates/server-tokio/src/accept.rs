//! Takes connections in.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio::time::sleep;
use zray_server::limits::Refused;

use crate::http;
use crate::inbound::Inbound;
use crate::serve::serve;

/// While the system has no descriptors or memory the next try would fail as well.
pub(crate) const PAUSE: Duration = Duration::from_millis(100);

/// Serves everybody who comes, until the future is dropped. All connections end with it. An inbound
/// has one listener: a place that becomes free wakes up only one, and it may be the one where nobody
/// waits. With [`Settings::http`](crate::inbound::Settings::http) it is a proxy that comes.
///
/// The queue of the listener should be long: a proxy opens hundreds of connections at once, and one
/// that finds the queue full comes only a second later.
pub async fn accept(listener: TcpListener, inbound: Arc<Inbound>) {
    if let Some(settings) = inbound.settings().http.clone() {
        return http::accept(listener, inbound, settings).await;
    }
    let mut open = JoinSet::new();
    loop {
        match listener.accept().await {
            Ok((client, address)) => {
                let pass = loop {
                    match inbound.admit(address.ip()) {
                        // Whoever comes now waits in the system's queue.
                        Err(Refused::Full) => inbound.room().await,
                        outcome => break outcome,
                    }
                };
                if let Ok(pass) = pass {
                    open.spawn(serve(client, pass));
                }
            }
            Err(error) if is_of_one(&error) => {}
            Err(_) => sleep(PAUSE).await,
        }
        while open.try_join_next().is_some() {}
    }
}

/// Errors of a connection that Linux tells of in place of it, and that have no kind of their own:
/// `ENONET`, `EPROTO`, `ENOPROTOOPT`, `EOPNOTSUPP` and `EHOSTDOWN`.
#[cfg(target_os = "linux")]
const OF_ONE: [i32; 5] = [64, 71, 92, 95, 112];
#[cfg(not(target_os = "linux"))]
const OF_ONE: [i32; 0] = [];

/// Whether only the connection that was to be accepted is gone. A pause for these would let a
/// stranger who hangs up early hold everybody.
pub(crate) fn is_of_one(error: &io::Error) -> bool {
    use io::ErrorKind::{
        ConnectionAborted, ConnectionReset, HostUnreachable, Interrupted, NetworkDown,
        NetworkUnreachable, PermissionDenied, TimedOut,
    };
    matches!(
        error.kind(),
        ConnectionAborted
            | ConnectionReset
            | HostUnreachable
            | Interrupted
            | NetworkDown
            | NetworkUnreachable
            | PermissionDenied
            | TimedOut
    ) || error
        .raw_os_error()
        .is_some_and(|number| OF_ONE.contains(&number))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_lack_of_resources_holds_everybody() {
        assert!(is_of_one(&io::ErrorKind::ConnectionAborted.into()));
        for number in OF_ONE {
            assert!(is_of_one(&io::Error::from_raw_os_error(number)));
        }
        // EMFILE and ENFILE, the same numbers on Linux and macOS.
        for number in [24, 23] {
            assert!(!is_of_one(&io::Error::from_raw_os_error(number)));
        }
    }
}
