//! Why a `zray` command could not do its job, in words for the person who typed it.

use std::io;

use thiserror::Error;

pub type Result<T> = std::result::Result<T, ZrayError>;

#[derive(Debug, Error)]
pub enum ZrayError {
    /// The command was given something it cannot use. The reason never quotes the input: it may
    /// be a key or a link.
    #[error("{protocol}: {reason}")]
    Protocol {
        /// The command.
        protocol: &'static str,
        reason: &'static str,
    },
    /// The system or the network refused.
    #[error("{context}: {source}")]
    Io {
        /// What was being done.
        context: &'static str,
        source: io::Error,
    },
}

impl ZrayError {
    #[must_use]
    pub const fn io(context: &'static str, source: io::Error) -> Self {
        Self::Io { context, source }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn the_text_says_what_failed_and_why() {
        const USAGE: ZrayError = ZrayError::Protocol {
            protocol: "run",
            reason: "unknown option",
        };
        assert_eq!(USAGE.to_string(), "run: unknown option");
        let error = ZrayError::io("listen", io::Error::other("the port is taken"));
        assert_eq!(error.to_string(), "listen: the port is taken");
        assert_eq!(error.source().unwrap().to_string(), "the port is taken");
    }

    #[test]
    fn it_travels_between_threads() {
        fn travels<T: Send + Sync + 'static>() {}
        travels::<ZrayError>();
    }
}
