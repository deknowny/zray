// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! IO abstractions used by protocol and runtime code.
//!
//! Stream protocols operate on `AsyncRead + AsyncWrite` without assuming a
//! concrete socket type. Datagram protocols use a separate API because UDP-like
//! packet flows do not have stream semantics.

use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::{Decoder, Encoder, Framed};
use tracing::{debug, warn};

use crate::error::{Result, ZrayError};
use crate::session::Datagram;

/// Stream bounds expected by protocol transforms.
pub trait StreamIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> StreamIo for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// Datagram IO abstraction for UDP, DNS, and packet-like protocol paths.
#[allow(async_fn_in_trait)]
pub trait DatagramIo: Send {
    /// Receives one datagram from the underlying packet path.
    async fn recv_datagram(&mut self) -> Result<Datagram>;

    /// Sends one datagram to the underlying packet path.
    async fn send_datagram(&mut self, datagram: Datagram) -> Result<()>;
}

/// Byte counters returned by relay operations.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RelayStats {
    /// Bytes copied from left to right.
    pub uplink: u64,
    /// Bytes copied from right to left.
    pub downlink: u64,
}

/// Wraps a stream with a Tokio codec.
pub fn framed<S, C>(stream: S, codec: C) -> Framed<S, C>
where
    S: AsyncRead + AsyncWrite,
    C: Decoder + Encoder<Bytes>,
{
    Framed::new(stream, codec)
}

/// Writes `buffer` out until it is empty.
///
/// A stream that encodes what it is given calls this before it takes more, and once after. Bytes it
/// took are then never reported twice or not at all: a caller may repeat a pending write with more
/// data than before, as tokio's copy does.
pub(crate) fn poll_drain<W>(
    mut writer: Pin<&mut W>,
    cx: &mut Context<'_>,
    buffer: &mut BytesMut,
) -> Poll<std::io::Result<()>>
where
    W: AsyncWrite + ?Sized,
{
    while !buffer.is_empty() {
        let written = ready!(writer.as_mut().poll_write(cx, buffer))?;
        if written == 0 {
            return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
        }
        buffer.advance(written);
    }
    Poll::Ready(Ok(()))
}

/// Relays two bidirectional streams until EOF or error.
///
/// The relay contract accounts for half-close behavior, backpressure,
/// cancellation, and byte counters compatible with Xray stats.
#[tracing::instrument(name = "io.copy", skip(left, right))]
pub async fn copy_bidirectional<A, B>(left: &mut A, right: &mut B) -> Result<RelayStats>
where
    A: StreamIo,
    B: StreamIo,
{
    let (uplink, downlink) =
        tokio::io::copy_bidirectional(left, right)
            .await
            .map_err(|source| {
                warn!(error = %source, "bidirectional copy failed");
                ZrayError::io("io::copy_bidirectional", source)
            })?;
    debug!(uplink, downlink, "bidirectional copy completed");
    Ok(RelayStats { uplink, downlink })
}

#[cfg(test)]
pub(crate) mod growing_write {
    //! A caller that repeats a pending write with more data than the first time.

    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    /// Gives a few bytes at a time, so tokio's copy tops its buffer up while a write is pending.
    struct Drip<'a>(&'a [u8]);

    impl AsyncRead for Drip<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let (now, later) = self
                .0
                .split_at(self.0.len().min(100).min(output.remaining()));
            output.put_slice(now);
            self.0 = later;
            Poll::Ready(Ok(()))
        }
    }

    /// Copies 100 000 bytes into `writer` and checks what comes out of `reader`, the other end of
    /// a pipe much smaller than one write: `prefix`, then the same bytes.
    pub(crate) async fn check<W, R>(mut writer: W, mut reader: R, prefix: &[u8])
    where
        W: AsyncWrite + Unpin,
        R: AsyncRead + Unpin,
    {
        let sent: Vec<u8> = (0..100_000u32).map(|at| (at % 251) as u8).collect();
        let mut received = Vec::new();
        let send = async {
            tokio::io::copy(&mut Drip(&sent), &mut writer)
                .await
                .unwrap();
            writer.shutdown().await.unwrap();
        };
        let (_, result) = tokio::join!(send, reader.read_to_end(&mut received));
        result.unwrap();
        assert_eq!(received.len(), prefix.len() + sent.len());
        assert!(received == [prefix, &sent[..]].concat(), "wrong bytes");
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn relays_bytes_in_both_directions() {
        let (mut left_app, mut left_relay) = tokio::io::duplex(64);
        let (mut right_relay, mut right_app) = tokio::io::duplex(64);

        let relay = tokio::spawn(async move {
            copy_bidirectional(&mut left_relay, &mut right_relay)
                .await
                .unwrap()
        });

        let left = tokio::spawn(async move {
            left_app.write_all(b"left to right").await.unwrap();
            left_app.shutdown().await.unwrap();

            let mut received = Vec::new();
            left_app.read_to_end(&mut received).await.unwrap();
            received
        });

        let right = tokio::spawn(async move {
            right_app.write_all(b"right to left").await.unwrap();
            right_app.shutdown().await.unwrap();

            let mut received = Vec::new();
            right_app.read_to_end(&mut received).await.unwrap();
            received
        });

        let (stats, left_received, right_received) = tokio::join!(relay, left, right);

        assert_eq!(
            stats.unwrap(),
            RelayStats {
                uplink: 13,
                downlink: 13
            }
        );
        assert_eq!(left_received.unwrap(), b"right to left");
        assert_eq!(right_received.unwrap(), b"left to right");
    }

    #[tokio::test]
    async fn returns_zero_stats_for_empty_half_closed_streams() {
        let (mut left_app, mut left_relay) = tokio::io::duplex(8);
        let (mut right_relay, mut right_app) = tokio::io::duplex(8);

        left_app.shutdown().await.unwrap();
        right_app.shutdown().await.unwrap();

        let stats = copy_bidirectional(&mut left_relay, &mut right_relay)
            .await
            .unwrap();

        assert_eq!(stats, RelayStats::default());
    }
}
