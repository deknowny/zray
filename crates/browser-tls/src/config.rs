//! What a connection is set up with.

use std::sync::Arc;

use crate::Error;
use crate::profile::Profile;
use crate::session::SessionStore;
use crate::shaping::Shaping;
use crate::verify::ServerCertVerifier;

/// Rewrites the first ClientHello before it is sent (same length): REALITY seals its
/// metadata into the session ID with a key derived from the standalone X25519 share.
pub trait HelloMutator: Send + Sync {
    fn mutate(&self, client_hello: &mut [u8], x25519_private: &[u8; 32]) -> Result<(), Error>;
}

/// What a connection is set up with.
#[derive(Clone)]
pub struct ClientConfig {
    pub profile: Profile,
    /// ALPN; `None` for the profile's default (`h2`, `http/1.1`).
    pub alpn: Option<Vec<String>>,
    pub post_quantum: bool,
    pub verifier: Arc<dyn ServerCertVerifier>,
    /// Tickets for resumption; `None` disables it (REALITY).
    pub sessions: Option<Arc<dyn SessionStore>>,
    pub shaping: Shaping,
    pub hello_mutator: Option<Arc<dyn HelloMutator>>,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClientConfig")
            .field("profile", &self.profile)
            .field("alpn", &self.alpn)
            .field("post_quantum", &self.post_quantum)
            .field("verifier", &self.verifier)
            .field("resumption", &self.sessions.is_some())
            .field("shaping", &self.shaping)
            .finish_non_exhaustive()
    }
}

impl ClientConfig {
    /// The profile's defaults with `verifier`, an in-memory ticket store and exact browser
    /// shaping.
    #[must_use]
    pub fn new(profile: Profile, verifier: Arc<dyn ServerCertVerifier>) -> Self {
        Self {
            profile,
            alpn: None,
            post_quantum: true,
            verifier,
            sessions: Some(Arc::new(crate::session::MemoryStore::default())),
            shaping: Shaping::browser_exact(),
            hello_mutator: None,
        }
    }
}

impl ClientConfig {
    /// ALPN this config offers.
    #[must_use]
    pub fn offered_alpn(&self) -> Vec<String> {
        self.alpn.clone().unwrap_or_else(|| {
            self.profile
                .template()
                .alpn
                .iter()
                .map(|protocol| (*protocol).to_owned())
                .collect()
        })
    }
}
