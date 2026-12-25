//! A server whose link turns the certificate check off, used with the check on.

use std::sync::Arc;

use zray_outbound::{
    BoxFuture, BoxStream, DialError, Opening, Outbound, Reason, Target, UdpSession,
};

/// The certificate is checked although the link asks not to, because the host has not allowed
/// that. A bad certificate is then [`Reason::Unverified`]: the server may be fine, and whoever
/// uses it has to decide.
#[derive(Debug)]
pub(super) struct Checked(pub Arc<dyn Outbound>);

fn explain(mut error: DialError) -> DialError {
    if error.reason == Reason::Certificate {
        error.reason = Reason::Unverified;
        error.detail = format!(
            "needs allow_unverified: the link turns the certificate check off, and the \
             certificate does not pass it: {}",
            error.detail
        );
    }
    error
}

impl Outbound for Checked {
    fn connect_tcp<'a>(
        &'a self,
        target: &'a Target,
        opening: &'a Opening,
    ) -> BoxFuture<'a, Result<BoxStream, DialError>> {
        Box::pin(async move { self.0.connect_tcp(target, opening).await.map_err(explain) })
    }

    fn open_udp<'a>(
        &'a self,
        first: &'a Target,
        resume: [u8; 8],
        opening: &'a Opening,
    ) -> BoxFuture<'a, Result<UdpSession, DialError>> {
        Box::pin(async move {
            let session = self.0.open_udp(first, resume, opening).await;
            session.map_err(explain)
        })
    }

    fn network_changed(&self) {
        self.0.network_changed();
    }

    fn revive(&self) {
        self.0.revive();
    }
}

#[cfg(test)]
mod tests {
    use zray_outbound::Stage;

    use super::*;

    #[test]
    fn only_a_bad_certificate_asks_for_permission() {
        let error = |reason| explain(DialError::new(Stage::Security, reason, "expired"));
        let bad = error(Reason::Certificate);
        assert_eq!(
            (bad.stage, bad.reason),
            (Stage::Security, Reason::Unverified)
        );
        assert!(bad.detail.contains("allow_unverified"), "{bad}");
        assert!(bad.detail.ends_with("expired"), "{bad}");
        assert_eq!(error(Reason::Timeout).reason, Reason::Timeout);
    }
}
