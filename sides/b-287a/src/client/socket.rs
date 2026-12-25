//! The TCP connection to the server, with the first writes cut if the link asks for it.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::Sleep;

use super::driver::{SystemRandom, env_now};
use super::fragment::{Cutter, Step};
use super::settings::Fragment;

/// Dropped in a pause it sends nothing more.
#[derive(Debug)]
pub struct Socket {
    tcp: TcpStream,
    /// Until there is nothing more to cut.
    cutting: Option<Box<Cutting>>,
}

#[derive(Debug)]
struct Cutting {
    cutter: Cutter,
    /// On its way into the socket.
    piece: Bytes,
    pause: Option<Pin<Box<Sleep>>>,
    /// Told when the first flushed data is out.
    sent: Option<oneshot::Sender<()>>,
}

impl Socket {
    pub(super) fn new(
        tcp: TcpStream,
        fragments: &[Fragment],
        sent: Option<oneshot::Sender<()>>,
    ) -> io::Result<Self> {
        let cutting = if fragments.is_empty() {
            None
        } else {
            // Or the system may put the pieces together again.
            tcp.set_nodelay(true)?;
            Some(Box::new(Cutting {
                cutter: Cutter::new(fragments),
                piece: Bytes::new(),
                pause: None,
                sent,
            }))
        };
        Ok(Self { tcp, cutting })
    }

    /// Sends the pieces. Ready when all are in the socket; with `and_pause`, when the next
    /// write may go as well.
    fn poll_cut(&mut self, cx: &mut Context<'_>, and_pause: bool) -> Poll<io::Result<()>> {
        let Some(cutting) = &mut self.cutting else {
            return Poll::Ready(Ok(()));
        };
        loop {
            while !cutting.piece.is_empty() {
                let count = ready!(Pin::new(&mut self.tcp).poll_write(cx, &cutting.piece))?;
                if count == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                cutting.piece.advance(count);
            }
            if let Some(pause) = &mut cutting.pause {
                if !and_pause && cutting.cutter.is_drained() {
                    return Poll::Ready(Ok(()));
                }
                ready!(pause.as_mut().poll(cx));
                cutting.pause = None;
            }
            match cutting.cutter.next(&mut env_now(&mut SystemRandom)) {
                Step::Write(piece) => cutting.piece = piece,
                Step::Wait(pause) => cutting.pause = Some(Box::pin(tokio::time::sleep(pause))),
                Step::Idle => break,
            }
        }
        if cutting.cutter.is_spent() && cutting.sent.is_none() {
            self.cutting = None;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_cut(cx, true))?;
        let Some(cutting) = &mut this.cutting else {
            return Pin::new(&mut this.tcp).poll_write(cx, data);
        };
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // One write of the layer above is one write to the masks, whatever the socket takes.
        cutting.cutter.put(Bytes::copy_from_slice(data));
        if let Poll::Ready(Err(error)) = this.poll_cut(cx, false) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_cut(cx, false))?;
        if let Some(sent) = this
            .cutting
            .as_mut()
            .and_then(|cutting| cutting.sent.take())
        {
            // Nobody may be listening any more.
            let _ = sent.send(());
        }
        Pin::new(&mut this.tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_cut(cx, false))?;
        Pin::new(&mut this.tcp).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Instant, timeout};

    use super::*;
    use crate::client::settings::{Packets, Span};

    fn halves(delay: u32) -> Vec<Fragment> {
        let fixed = |value| Span {
            low: value,
            high: value,
        };
        vec![Fragment {
            packets: Packets::Writes { first: 1, last: 1 },
            lengths: vec![fixed(4)],
            delays: vec![fixed(delay)],
            max_split: fixed(2),
        }]
    }

    async fn pair(fragments: &[Fragment]) -> (Socket, TcpStream) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let ours = TcpStream::connect(listener.local_addr().unwrap());
        let (ours, theirs) = tokio::join!(ours, listener.accept());
        let socket = Socket::new(ours.unwrap(), fragments, None).unwrap();
        (socket, theirs.unwrap().0)
    }

    #[tokio::test]
    async fn pieces_come_apart_and_then_nothing_is_in_the_way() {
        let (mut ours, mut theirs) = pair(&halves(80)).await;
        let start = Instant::now();
        let writing = async {
            ours.write_all(b"12345678").await.unwrap();
            ours.flush().await.unwrap();
            // The pause after the last piece is the next write's.
            let flushed = start.elapsed();
            ours.write_all(b"next").await.unwrap();
            (flushed, start.elapsed())
        };
        let reading = async {
            let mut pieces = Vec::new();
            for _ in 0..3 {
                let mut buffer = [0; 64];
                let count = theirs.read(&mut buffer).await.unwrap();
                pieces.push(buffer[..count].to_vec());
            }
            pieces
        };
        let ((flushed, written), pieces) = tokio::join!(writing, reading);
        assert_eq!(pieces, [&b"1234"[..], b"5678", b"next"]);
        let ms = Duration::from_millis;
        assert!(
            flushed >= ms(80) && written >= ms(160),
            "{flushed:?} {written:?}"
        );
        assert!(ours.cutting.is_none());
    }

    #[tokio::test]
    async fn dropped_in_a_pause_it_sends_nothing_more() {
        let (mut ours, mut theirs) = pair(&halves(100)).await;
        let sending = async {
            ours.write_all(b"12345678").await.unwrap();
            ours.flush().await.unwrap();
        };
        assert!(timeout(Duration::from_millis(30), sending).await.is_err());
        drop(ours);
        let mut came = Vec::new();
        theirs.read_to_end(&mut came).await.unwrap();
        assert_eq!(came, b"1234");
    }
}
