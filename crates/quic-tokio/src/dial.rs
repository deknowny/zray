//! Attempts to connect to a server, within the bounds of an opening.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zray_outbound::{DialError, Dialer, Host, Opening, Progress, Reason, Stage};

/// Limit of a name lookup.
const RESOLVE: Duration = Duration::from_secs(5);
/// Addresses of the server's name tried in turn.
const MAX_ADDRESSES: usize = 3;

/// Where a server is.
pub(crate) struct Site {
    pub host: Host,
    pub dialer: Arc<dyn Dialer>,
}

/// Tries the addresses in turn; every try is one attempt of the opening's budget.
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
    let mut last = DialError::new(Stage::Resolve, Reason::Dns, "no addresses");
    for (index, ip) in addresses.into_iter().take(MAX_ADDRESSES).enumerate() {
        if let Err(spent) = opening.begin(Instant::now()) {
            // What went wrong before says more than the end of the budget.
            return Err(if index == 0 { spent } else { last });
        }
        match attempt(ip).await {
            Ok(connection) => return Ok(connection),
            Err(error) => {
                opening.report(Progress::AttemptFailed(error.clone()));
                // A server that answers would say the same at its other address.
                if error.stage != Stage::Connect {
                    return Err(error);
                }
                last = error;
            }
        }
    }
    Err(last)
}
