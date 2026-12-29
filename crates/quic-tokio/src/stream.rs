//! Proxied TCP connections and UDP sessions as tokio and the outbound contract see them.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;
use zray_machine::{SessionId, StreamId};
use zray_outbound::{
    BoxFuture, DialError, Opening, Progress, Reason, Stage, Target, UdpReceiver, UdpSender,
};

use crate::connection::Connection;

/// Limit of the server's connection to a target.
const TARGET: Duration = Duration::from_secs(15);
/// The largest UDP payload there is over IPv4.
const MAX_PAYLOAD: usize = 65_507;

pub(crate) struct ProxiedStream {
    connection: Arc<Connection>,
    id: StreamId,
    /// Hears about the target's first bytes.
    opening: Option<Opening>,
    /// The server must have reached the target by then.
    target_by: Option<Pin<Box<Sleep>>>,
}

impl ProxiedStream {
    pub(crate) fn new(connection: Arc<Connection>, target: &Target, opening: &Opening) -> Self {
        let limit = opening.remaining(Instant::now(), TARGET);
        let id = connection.open_stream(target);
        Self {
            connection,
            id,
            opening: Some(opening.clone()),
            target_by: Some(Box::pin(tokio::time::sleep(limit))),
        }
    }

    /// A stream that is open already.
    #[cfg(test)]
    pub(crate) const fn of(connection: Arc<Connection>, id: StreamId) -> Self {
        Self {
            connection,
            id,
            opening: None,
            target_by: None,
        }
    }

    /// Waits until the server has shown that it still lives. False: try another connection.
    pub(crate) async fn alive(&self) -> Result<bool, DialError> {
        poll_fn(|cx| self.connection.poll_alive(self.id, cx)).await
    }

    fn poll_target_limit(&mut self, cx: &mut Context<'_>) -> Poll<DialError> {
        let Some(limit) = &mut self.target_by else {
            return Poll::Pending;
        };
        ready!(limit.as_mut().poll(cx));
        self.target_by = None;
        if self.connection.is_opening(self.id) {
            let detail = "the server did not reach the target in time";
            return Poll::Ready(DialError::new(Stage::Target, Reason::Timeout, detail));
        }
        Poll::Pending
    }
}

impl Drop for ProxiedStream {
    fn drop(&mut self) {
        self.connection.abandon(self.id);
    }
}

impl AsyncRead for ProxiedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let has_rest = !buf.filled().is_empty();
        let read = self
            .connection
            .poll_read(self.id, cx, buf.remaining(), has_rest);
        let Poll::Ready(read) = read else {
            return self.poll_target_limit(cx).map(|error| Err(error.into_io()));
        };
        self.target_by = None;
        let data = read.map_err(DialError::into_io)?;
        if !data.is_empty()
            && let Some(opening) = self.opening.take()
        {
            opening.report(Progress::Answered);
        }
        buf.put_slice(&data);
        Poll::Ready(Ok(()))
    }
}

impl zray_outbound::Stream for ProxiedStream {
    fn upload_error(&self) -> Option<io::Error> {
        let error = self.connection.upload_error(self.id);
        error.map(DialError::into_io)
    }
}

impl AsyncWrite for ProxiedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.connection
            .poll_write(self.id, cx, data)
            .map_err(DialError::into_io)
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // What was written leaves without being asked.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.connection.finish(self.id);
        self.connection
            .poll_finished(self.id, cx)
            .map_err(DialError::into_io)
    }
}

/// Shared by both directions; the session ends with the last of them.
pub(crate) struct Session {
    connection: Arc<Connection>,
    pub(crate) id: SessionId,
}

impl Session {
    pub(crate) fn open(connection: Arc<Connection>) -> Arc<Self> {
        let id = connection.open_session();
        Arc::new(Self { connection, id })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close_session(self.id);
    }
}

pub(crate) struct Sender(pub Arc<Session>);

impl UdpSender for Sender {
    fn send_to<'a>(
        &'a mut self,
        payload: Bytes,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<(), DialError>> {
        let result = if payload.len() > MAX_PAYLOAD {
            Err(DialError::new(
                Stage::Proxy,
                Reason::DatagramTooLarge,
                format!("{} bytes", payload.len()),
            ))
        } else {
            self.0
                .connection
                .send_packet(self.0.id, payload, target.clone())
        };
        Box::pin(std::future::ready(result))
    }
}

pub(crate) struct Receiver(pub Arc<Session>);

impl UdpReceiver for Receiver {
    fn recv_from(&mut self) -> BoxFuture<'_, Result<Option<(Bytes, Target)>, DialError>> {
        Box::pin(async move {
            let packet = poll_fn(|cx| self.0.connection.poll_packet(self.0.id, cx)).await?;
            Ok(packet.map(|packet| (packet.payload, packet.peer)))
        })
    }

    fn dropped(&self) -> u64 {
        self.0.connection.dropped_packets(self.0.id)
    }
}
