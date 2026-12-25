//! A TCP connection with a pipe for each direction.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::BytesMut;
use tokio::io::AsyncWrite;
use tokio::net::TcpStream;
use zray_machine::Pipe;

use crate::memory::{PIECE, Share};

/// Reads until the socket has no more, or the pipe or the process no room. No memory is held while
/// there is nothing to read. `is_free`: nothing in this direction waits for its reader, so the first
/// piece may be read in any case; those behind it only then if the next turn finds it so again.
/// Returns whether there is more and the process has no room for it.
pub fn read(
    tcp: &TcpStream,
    to: &mut Pipe,
    is_free: bool,
    share: &mut Share,
    cx: &mut Context<'_>,
) -> io::Result<bool> {
    let mut is_first = true;
    while to.room() > 0 {
        if tcp.poll_read_ready(cx)?.is_pending() {
            break;
        }
        if is_free && !is_first {
            if !share.take_more() {
                break;
            }
        } else if !share.take(is_free, cx) {
            return Ok(true);
        }
        let mut buffer = BytesMut::with_capacity(PIECE);
        match tcp.try_read_buf(&mut buffer) {
            Ok(0) => to.finish(),
            Ok(_) => {
                to.push_joined(buffer);
                is_first = false;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

/// Writes until the pipe is empty or the socket full, and then the end. Bytes leave the pipe only
/// when the socket has them: the machine takes an empty pipe for a delivered one.
pub fn write(
    tcp: &mut TcpStream,
    from: &mut Pipe,
    has_ended: &mut bool,
    cx: &mut Context<'_>,
) -> io::Result<()> {
    while !from.is_empty() {
        // Little chunks are joined for one call, large ones are not copied.
        let Some(piece) = from.peek(from.len().min(PIECE)) else {
            break;
        };
        match Pin::new(&mut *tcp).poll_write(cx, piece)? {
            Poll::Ready(0) => return Err(io::ErrorKind::WriteZero.into()),
            Poll::Ready(count) => {
                from.skip(count);
            }
            Poll::Pending => return Ok(()),
        }
    }
    if from.is_finished() && !*has_ended && Pin::new(tcp).poll_shutdown(cx)?.is_ready() {
        *has_ended = true;
    }
    Ok(())
}
