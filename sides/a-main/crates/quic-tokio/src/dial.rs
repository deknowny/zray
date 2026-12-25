//! Attempts to connect to a server, within the bounds of an opening.

use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use zray_outbound::{
    DialError, Dialer, Host, NEXT_ADDRESS_AFTER, Opening, Progress, Reason, Stage, in_turns,
};

/// Limit of a name lookup.
const RESOLVE: Duration = Duration::from_secs(5);
/// Addresses of the server's name tried.
const MAX_ADDRESSES: usize = 3;

/// Where a server is.
pub(crate) struct Site {
    pub host: Host,
    pub dialer: Arc<dyn Dialer>,
}

/// Tries the addresses: the next one joins every 300 ms, or as soon as one fails, as over TCP. An
/// address that is silent takes seconds to fail. Every try is one attempt of the opening's budget.
///
/// A server that answers and refuses ends the search: no more addresses are tried. Those under way may
/// still succeed, because an old record may lead to a stranger. If none does, the refusal is the error.
pub(crate) async fn dial<C, F: Future<Output = Result<C, DialError>>>(
    site: &Site,
    opening: &Opening,
    attempt: impl Fn(IpAddr) -> F,
) -> Result<C, DialError> {
    let addresses = match &site.host {
        Host::Ip(ip) => vec![*ip],
        Host::Domain(name) => {
            let limit = opening.remaining(Instant::now(), RESOLVE);
            tokio::time::timeout(limit, site.dialer.resolve(name))
                .await
                .map_err(|_| DialError::new(Stage::Resolve, Reason::Timeout, "no DNS answer"))?
                .map_err(|e| DialError::new(Stage::Resolve, Reason::Dns, e.to_string()))?
        }
    };
    let mut waiting = in_turns(addresses).into_iter().take(MAX_ADDRESSES);
    let mut running: Vec<Pin<Box<F>>> = Vec::new();
    let mut next_at = Box::pin(tokio::time::sleep(NEXT_ADDRESS_AFTER));
    let mut last = DialError::new(Stage::Resolve, Reason::Dns, "no addresses");
    let mut is_tried = false;
    let mut refusal = None;
    loop {
        if let Some(ip) = waiting.next() {
            match opening.begin(Instant::now()) {
                Ok(()) => {
                    is_tried = true;
                    running.push(Box::pin(attempt(ip)));
                    let at = tokio::time::Instant::now() + NEXT_ADDRESS_AFTER;
                    next_at.as_mut().reset(at);
                }
                Err(spent) => {
                    // What went wrong before says more than the end of the budget.
                    if !is_tried {
                        last = spent;
                    }
                    waiting = Vec::new().into_iter().take(0);
                }
            }
        }
        if running.is_empty() {
            return Err(refusal.unwrap_or(last));
        }
        let event = std::future::poll_fn(|cx| {
            for index in 0..running.len() {
                if let Poll::Ready(result) = running[index].as_mut().poll(cx) {
                    drop(running.swap_remove(index));
                    return Poll::Ready(Some(result));
                }
            }
            if waiting.len() > 0 && next_at.as_mut().poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            Poll::Pending
        })
        .await;
        match event {
            Some(Ok(connection)) => return Ok(connection),
            Some(Err(error)) => {
                opening.report(Progress::AttemptFailed(error.clone()));
                if error.stage == Stage::Connect {
                    last = error;
                } else {
                    waiting = Vec::new().into_iter().take(0);
                    refusal.get_or_insert(error);
                }
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io;
    use std::net::SocketAddr;

    use tokio::net::TcpStream;
    use zray_outbound::BoxFuture;

    use super::*;

    /// Knows the addresses of one name.
    #[derive(Debug)]
    struct Names(&'static [&'static str]);

    impl Dialer for Names {
        fn resolve<'a>(&'a self, _: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
            Box::pin(async { Ok(self.0.iter().map(|ip| ip.parse().unwrap()).collect()) })
        }

        fn connect(&self, _: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
            unreachable!("QUIC goes over UDP")
        }

        fn bind_udp(&self, _: IpAddr) -> io::Result<std::net::UdpSocket> {
            unreachable!("nobody asks for a socket here")
        }
    }

    const SILENT: Duration = Duration::from_secs(5);

    /// IPv6 leads nowhere and takes `silence` to say so. The addresses tried, and when it ended.
    async fn tried(
        names: &'static [&'static str],
        budget: u32,
        silence: Duration,
    ) -> (Vec<String>, Result<IpAddr, DialError>, Duration) {
        let site = Site {
            host: Host::parse("server.test"),
            dialer: Arc::new(Names(names)),
        };
        let start = Instant::now();
        let opening = Opening::silent(start + Duration::from_secs(30), budget);
        let all = RefCell::new(Vec::new());
        let result = dial(&site, &opening, |ip| {
            all.borrow_mut().push(ip.to_string());
            async move {
                if ip.is_ipv4() {
                    return Ok(ip);
                }
                tokio::time::sleep(silence).await;
                Err(DialError::new(Stage::Connect, Reason::UdpBlocked, "silent"))
            }
        })
        .await;
        (all.into_inner(), result, start.elapsed())
    }

    #[tokio::test]
    async fn silent_addresses_do_not_hide_the_one_that_answers() {
        let names = &["2001:db8::1", "2001:db8::2", "2001:db8::3", "192.0.2.1"];
        let (all, result, time) = tried(names, 3, SILENT).await;
        assert_eq!(all, ["2001:db8::1", "192.0.2.1"]);
        assert!(result.is_ok() && time < Duration::from_secs(3), "{time:?}");
    }

    /// The first address says `first` after 1.5 s, the others refuse at once.
    async fn beside_a_refusal(first: Result<(), DialError>) -> (usize, Result<(), DialError>) {
        let site = Site {
            host: Host::parse("server.test"),
            dialer: Arc::new(Names(&["192.0.2.1", "2001:db8::1", "192.0.2.2"])),
        };
        let opening = Opening::silent(Instant::now() + Duration::from_secs(30), 3);
        let count = std::cell::Cell::new(0);
        let result = dial(&site, &opening, |ip| {
            count.set(count.get() + 1);
            let first = first.clone();
            async move {
                if ip.to_string() == "192.0.2.1" {
                    tokio::time::sleep(Duration::from_millis(1_500)).await;
                    return first;
                }
                Err(DialError::new(Stage::Security, Reason::Tls, "a stranger"))
            }
        })
        .await;
        (count.get(), result)
    }

    #[tokio::test]
    async fn a_refusal_does_not_stop_who_is_under_way_and_ends_the_search() {
        let (count, result) = beside_a_refusal(Ok(())).await;
        assert!(result.is_ok() && count == 2, "{count}");
        for (stage, reason) in [
            (Stage::Connect, Reason::UdpBlocked),
            (Stage::Proxy, Reason::Auth),
        ] {
            let (count, result) = beside_a_refusal(Err(DialError::new(stage, reason, ""))).await;
            let error = result.unwrap_err();
            assert_eq!((count, error.stage), (2, Stage::Security), "{reason:?}");
        }
    }

    #[tokio::test]
    async fn an_address_that_fails_at_once_makes_room_for_the_next() {
        let (all, result, time) = tried(&["2001:db8::1", "192.0.2.1"], 3, Duration::ZERO).await;
        assert!(result.is_ok() && all.len() == 2);
        assert!(time < NEXT_ADDRESS_AFTER, "{time:?}");
    }

    #[tokio::test]
    async fn the_budget_bounds_the_addresses_and_the_failure_is_kept() {
        let names = &["2001:db8::1", "2001:db8::2", "2001:db8::3"];
        for (budget, count, reason) in [
            (0, 0, Reason::BudgetSpent),
            (1, 1, Reason::UdpBlocked),
            (3, 3, Reason::UdpBlocked),
        ] {
            let (all, result, _) = tried(names, budget, Duration::from_millis(10)).await;
            assert_eq!((all.len(), result.unwrap_err().reason), (count, reason));
        }
    }
}
