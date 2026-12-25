//! REALITY, the client side.
//!
//! The server poses as somebody else's website. A client shows that it knows the server's public
//! key inside an ordinary browser ClientHello ([`mark`]); the server answers with a certificate
//! that only this client can tell from a forged one ([`proof`]). Everybody else is passed on to
//! the real website, so a wrong key or short ID looks like an honest TLS server with a
//! certificate that proves nothing to us.
//!
//! Both proofs use one secret: X25519 between the hello's own key and the server's.

mod browser_choice;
mod keys;
mod mark;
mod proof;

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use zray_browser_tls::{ClientConfig, Error, Profile, TlsStream};

pub use browser_choice::{BrowserChoice, UnknownBrowser};
pub use keys::{BadParameter, PrivateKey, PublicKeyBytes, ShortId, SignatureKey};

/// How to reach one REALITY server.
#[derive(Clone, Debug)]
pub struct Client {
    /// The website the server poses as.
    server_name: String,
    tls: ClientConfig,
}

impl Client {
    /// With `signature` the server must also have signed the handshake with that key: then
    /// nobody who learns to break X25519 can pose as the server.
    #[must_use]
    pub fn new(
        server_name: String,
        server: PublicKeyBytes,
        short_id: ShortId,
        browser: Profile,
        signature: Option<SignatureKey>,
    ) -> Self {
        let mut tls = ClientConfig::new(browser, Arc::new(proof::Verifier { server, signature }));
        // A resumed session comes without a certificate, and with it goes the server's proof.
        tls.sessions = None;
        tls.hello_mutator = Some(Arc::new(mark::Marker { server, short_id }));
        Self { server_name, tls }
    }

    /// The website the server poses as.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Makes the handshake over `stream`. Without `post_quantum` the hello leaves X25519MLKEM768
    /// out and is much shorter.
    ///
    /// # Errors
    ///
    /// [`Error::Certificate`] when the other end is not the REALITY server, whatever its
    /// certificate is worth; other errors as in any TLS handshake.
    pub async fn connect<S>(&self, stream: S, post_quantum: bool) -> Result<TlsStream<S>, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut tls = self.tls.clone();
        tls.post_quantum = post_quantum;
        zray_browser_tls::connect(stream, &self.server_name, &tls).await
    }
}
