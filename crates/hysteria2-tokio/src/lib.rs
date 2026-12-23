//! Hysteria 2 behind [`zray_outbound::Outbound`].
//!
//! The protocol is `zray-hysteria2`, QUIC is `zray-quic`, both without IO; `zray-quic-tokio`
//! runs them. Here are the settings of a link and what a connection is made of.

#![forbid(unsafe_code)]

mod outbound;
mod protocol;

pub use outbound::Hysteria2;
