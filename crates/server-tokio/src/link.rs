//! A TCP connection with a pipe for each direction.

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BytesMut};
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

/// How many chunks go in one call.
const MOST: usize = 64;

/// Writes until the pipe is empty or the socket full, and then the end. Bytes leave the pipe only
/// when the socket has them: the machine takes an empty pipe for a delivered one.
pub fn write<S: AsyncWrite + Unpin>(
    tcp: &mut S,
    from: &mut Pipe,
    has_ended: &mut bool,
    cx: &mut Context<'_>,
) -> io::Result<()> {
    while !from.is_empty() {
        let mut slices = [IoSlice::new(&[]); MOST];
        let ready = slices.iter_mut().zip(from.pieces());
        let (count, length) = ready.fold((0, 0), |(count, length), (slice, piece)| {
            *slice = IoSlice::new(piece);
            (count + 1, length + piece.len())
        });
        let is_worth_it = length >= PIECE || length == from.len();
        let written = if is_worth_it && tcp.is_write_vectored() {
            Pin::new(&mut *tcp).poll_write_vectored(cx, &slices[..count])?
        } else {
            // Of so little ones more go in one call when they are joined.
            let Some(piece) = from.peek(from.len().min(PIECE)) else {
                break;
            };
            Pin::new(&mut *tcp).poll_write(cx, piece)?
        };
        match written {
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

/// Chunks on their way to a socket. Between large ones there are little ones, and all go in one call
/// as they are. Unlike with [`write`] the pipe is empty before the socket has everything.
#[derive(Debug, Default)]
pub struct Gathered {
    chunks: VecDeque<BytesMut>,
    len: usize,
    written: u64,
}

impl Gathered {
    /// For one call.
    const MOST: usize = 16;

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Bytes from here that the socket has taken. This goes on when neither pipe changes.
    #[must_use]
    pub const fn written(&self) -> u64 {
        self.written
    }

    /// Writes until everything is written or the socket is full, and then the end.
    pub fn write(
        &mut self,
        tcp: &mut TcpStream,
        from: &mut Pipe,
        has_ended: &mut bool,
        cx: &mut Context<'_>,
    ) -> io::Result<()> {
        loop {
            while self.chunks.len() < Self::MOST
                && let Some(chunk) = from.pop()
            {
                self.len += chunk.len();
                self.chunks.push_back(chunk);
            }
            if self.is_empty() {
                return write(tcp, from, has_ended, cx);
            }
            let mut slices = [IoSlice::new(&[]); Self::MOST];
            for (slice, chunk) in slices.iter_mut().zip(&self.chunks) {
                *slice = IoSlice::new(chunk);
            }
            let slices = &slices[..self.chunks.len()];
            let written = Pin::new(&mut *tcp).poll_write_vectored(cx, slices)?;
            match written {
                Poll::Ready(0) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(count) => self.skip(count),
                Poll::Pending => return Ok(()),
            }
        }
    }

    fn skip(&mut self, count: usize) {
        self.len -= count;
        self.written += count as u64;
        let mut left = count;
        while let Some(chunk) = self.chunks.front_mut() {
            if chunk.len() > left {
                chunk.advance(left);
                break;
            }
            left -= chunk.len();
            self.chunks.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use super::*;

    /// Accepts as many bytes as its plan says for each call, and is full where it says 0. After the
    /// plan it accepts everything.
    #[derive(Default)]
    struct Socket {
        plan: VecDeque<usize>,
        got: Vec<u8>,
        /// The pieces of each call.
        calls: Vec<usize>,
        is_vectored: bool,
        has_end: bool,
    }

    impl AsyncWrite for Socket {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[IoSlice::new(data)])
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            slices: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            assert!(!self.has_end);
            self.calls.push(slices.len());
            let room = self.plan.pop_front().unwrap_or(usize::MAX);
            if room == 0 {
                return Poll::Pending;
            }
            let all: Vec<u8> = slices.iter().flat_map(|slice| slice.to_vec()).collect();
            let count = all.len().min(room);
            self.got.extend_from_slice(&all[..count]);
            Poll::Ready(Ok(count))
        }

        fn is_write_vectored(&self) -> bool {
            self.is_vectored
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.has_end = true;
            Poll::Ready(Ok(()))
        }
    }

    /// Chunks of these lengths, and all their bytes. No two bytes next to each other are the same.
    fn filled(lengths: &[usize]) -> (Pipe, Vec<u8>) {
        let mut pipe = Pipe::default();
        let mut all = Vec::new();
        for &length in lengths {
            let chunk: Vec<u8> = (all.len()..all.len() + length)
                .map(|at| (at % 251) as u8)
                .collect();
            pipe.push_slice(&chunk);
            all.extend(chunk);
        }
        (pipe, all)
    }

    fn turn(socket: &mut Socket, pipe: &mut Pipe, has_ended: &mut bool) {
        let mut cx = Context::from_waker(Waker::noop());
        write(socket, pipe, has_ended, &mut cx).unwrap();
    }

    #[test]
    fn every_byte_goes_once_wherever_the_socket_stops() {
        let lengths = [3, 1, 4, 2];
        for is_vectored in [true, false] {
            for first in 1..=10 {
                for second in 0..=10 {
                    let (mut pipe, all) = filled(&lengths);
                    pipe.finish();
                    let mut socket = Socket {
                        plan: [first, 0, second, 0].into(),
                        is_vectored,
                        ..Socket::default()
                    };
                    let mut has_ended = false;
                    for _ in 0..4 {
                        turn(&mut socket, &mut pipe, &mut has_ended);
                        // What the socket did not accept is still there, and nothing else.
                        assert_eq!(socket.got.len() + pipe.len(), all.len());
                        assert_eq!(has_ended, pipe.is_empty());
                    }
                    assert_eq!(socket.got, all, "{first} {second}");
                    assert!(socket.has_end);
                }
            }
        }
    }

    #[test]
    fn chunks_go_together_and_not_too_many_at_once() {
        let (mut pipe, all) = filled(&[PIECE / MOST; 2 * MOST + 1]);
        let mut socket = Socket {
            is_vectored: true,
            ..Socket::default()
        };
        turn(&mut socket, &mut pipe, &mut false);
        assert_eq!(socket.calls, [MOST, MOST, 1]);
        assert_eq!(socket.got, all);
        assert!(!socket.has_end);
    }

    #[test]
    fn little_chunks_take_no_more_calls_than_joined_ones() {
        let calls = [true, false].map(|is_vectored| {
            let (mut pipe, all) = filled(&[10; 2000]);
            let mut socket = Socket {
                is_vectored,
                ..Socket::default()
            };
            turn(&mut socket, &mut pipe, &mut false);
            assert_eq!(socket.got, all);
            socket.calls.len()
        });
        assert_eq!(calls, [2, 2]);
    }

    #[test]
    fn a_socket_that_takes_one_piece_gets_them_joined() {
        let (mut pipe, all) = filled(&[7; 100]);
        let mut socket = Socket::default();
        turn(&mut socket, &mut pipe, &mut false);
        assert_eq!(socket.calls, [1]);
        assert_eq!(socket.got, all);
    }

    #[test]
    fn an_empty_pipe_writes_nothing() {
        let mut socket = Socket {
            is_vectored: true,
            ..Socket::default()
        };
        turn(&mut socket, &mut Pipe::default(), &mut false);
        assert!(socket.calls.is_empty() && !socket.has_end);
    }
}
