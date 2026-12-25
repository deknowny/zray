//! Connections through a share link: VLESS, VMess, Trojan, Shadowsocks and AnyTLS over TLS, REALITY
//! and the usual transports, wire-compatible with Xray; Hysteria 1 and 2 and TUIC over QUIC.
//!
//! [`link`] reads a link, [`client`] opens TCP and UDP through its server, [`cli`] is the `zray`
//! command on top of them. The protocols are state machines without sockets, clocks or tasks.

pub mod cli;
pub mod client;
mod der;
pub mod error;
pub mod link;
mod named_id;
pub mod reality;

pub use error::{Result, ZrayError};
