//! Hysteria 2 behind [`zray_outbound::Outbound`].
//!
//! The protocol is `zray-hysteria2`, QUIC is `zray-quic`, both without IO. Here is what they
//! need around them: one QUIC connection per server shared by all streams ([`Hysteria2`]), a
//! task that moves datagrams and keeps time (`connection`), and tokio's stream interface
//! (`stream`).

#![forbid(unsafe_code)]

mod connection;
mod ending;
mod outbound;
mod pool;
mod stream;
mod verifier;

pub use outbound::Hysteria2;
