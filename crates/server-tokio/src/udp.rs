//! Datagrams of one connection. What waits, waits in the pipes of the connection and nowhere else.

use std::io;
use std::task::Context;

use bytes::BytesMut;
use tokio::net::UdpSocket;
use zray_machine::Pipe;
use zray_server::datagrams::{Next, Reader, push};

use crate::memory::Share;
use crate::sockets::Place;

/// Errors in a row after which the socket is taken for broken. One is usual: a target without
/// anybody at the port makes each datagram an error of the next call.
const MANY: u32 = 16;

/// A socket connected to the target: the system drops what comes from others.
#[derive(Debug)]
pub struct Udp {
    socket: UdpSocket,
    _place: Place,
    reader: Reader,
    errors: u32,
}

impl Udp {
    pub fn new(socket: UdpSocket, place: Place) -> Self {
        Self {
            socket,
            _place: place,
            reader: Reader::default(),
            errors: 0,
        }
    }

    /// Reads all there is; returns how many datagrams were lost for want of room.
    /// `is_free`: nothing waits for the client behind the pipe either.
    pub fn read(
        &mut self,
        to: &mut Pipe,
        is_free: bool,
        share: &mut Share,
        cx: &mut Context<'_>,
    ) -> io::Result<u64> {
        let mut lost = 0;
        // Only while there is something to read: idle sessions hold no memory. Known: that is an
        // allocation for every time the socket wakes up, not measured yet.
        let mut buffer = BytesMut::new();
        while self.socket.poll_recv_ready(cx)?.is_ready() {
            buffer.clear();
            buffer.reserve(1 << 16);
            match self.socket.try_recv_buf(&mut buffer) {
                Ok(_) => {
                    self.errors = 0;
                    let size = 2 + buffer.len();
                    // First here: what is taken from the process counts until the end of the turn.
                    let has_room =
                        size <= to.room() && share.take_datagram(is_free && to.is_empty(), size);
                    lost += u64::from(!has_room || !push(to, &buffer));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    self.errors += 1;
                    if self.errors >= MANY {
                        return Err(error);
                    }
                }
            }
        }
        Ok(lost)
    }

    /// Sends all there is; returns how many datagrams the system did not take.
    pub fn write(&mut self, from: &mut Pipe) -> u64 {
        let mut lost = 0;
        while let Some(next) = self.reader.next(from) {
            let is_sent = match next {
                Next::Datagram(datagram) => self.send(&datagram),
                Next::TooLong => false,
            };
            lost += u64::from(!is_sent);
        }
        lost
    }

    fn send(&self, datagram: &[u8]) -> bool {
        match self.socket.try_send(datagram) {
            Ok(_) => true,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => false,
            // It may have been about one sent before, and then this one was not even tried.
            Err(_) => self.socket.try_send(datagram).is_ok(),
        }
    }
}
