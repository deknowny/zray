//! Proxied TCP connections and UDP sessions as tokio and the outbound contract see them.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zray_hysteria2::client::SessionId;
use zray_machine::StreamId;
use zray_outbound::{
    BoxFuture, DialError, Opening, Progress, Reason, Stage, Target, UdpReceiver, UdpSender,
};

use crate::connection::Connection;

/// The largest UDP payload there is over IPv4.
const MAX_PAYLOAD: usize = 65_507;

pub(crate) struct HyStream {
    connection: Arc<Connection>,
    id: StreamId,
    /// Hears about the target's first bytes.
    opening: Option<Opening>,
}

impl HyStream {
    pub(crate) fn new(connection: Arc<Connection>, target: &Target, opening: &Opening) -> Self {
        let id = connection.open_stream(target);
        Self {
            connection,
            id,
            opening: Some(opening.clone()),
        }
    }

    /// Waits until the server has reached the target.
    pub(crate) async fn opened(&self) -> Result<(), DialError> {
        poll_fn(|cx| self.connection.poll_open(self.id, cx)).await
    }
}

impl Drop for HyStream {
    fn drop(&mut self) {
        self.connection.abandon(self.id);
    }
}

impl AsyncRead for HyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let data = ready!(self.connection.poll_read(self.id, cx, buf.remaining()))
            .map_err(DialError::into_io)?;
        if !data.is_empty()
            && let Some(opening) = self.opening.take()
        {
            opening.report(Progress::Answered);
        }
        buf.put_slice(&data);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for HyStream {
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

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.connection.finish(self.id);
        Poll::Ready(Ok(()))
    }
}

/// Shared by both directions; the session ends with the last of them.
pub(crate) struct Session {
    connection: Arc<Connection>,
    id: SessionId,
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
            Ok(Some((packet.payload, packet.peer)))
        })
    }
}
