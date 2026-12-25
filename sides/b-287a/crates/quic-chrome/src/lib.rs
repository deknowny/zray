//! How Chrome begins a QUIC connection: its ClientHello and the datagrams it comes in. Every
//! protocol over QUIC that wants to look like a browser starts with it.
//!
//! From our own captures of Chrome; no other program's code.

#![forbid(unsafe_code)]

pub mod chrome;
pub mod flight;
