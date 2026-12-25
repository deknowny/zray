//! UDP by command 2: datagrams with one target in the stream of a connection.
//!
//! ```text
//! length (2) | datagram
//! ```
//!
//! Both ways the same. A datagram that does not fit is lost at once, as in any network: one that
//! waits comes late, and holds memory.

use bytes::{BufMut, BytesMut};
use zray_machine::Pipe;

/// What UDP over IPv4 can carry. A pipe has room for one of these with its length.
pub const LONGEST: usize = 65_507;

/// What came next.
#[derive(Debug, Eq, PartialEq)]
pub enum Next {
    Datagram(BytesMut),
    /// No network could carry it. Its bytes are thrown away as they come.
    TooLong,
}

/// Takes datagrams out of the stream.
#[derive(Debug, Default)]
pub struct Reader {
    /// Left of one that is too long.
    unwanted: usize,
}

impl Reader {
    /// `None`: there is no whole one yet.
    pub fn next(&mut self, from: &mut Pipe) -> Option<Next> {
        self.unwanted -= from.skip(self.unwanted);
        if self.unwanted > 0 {
            return None;
        }
        let &[high, low] = from.peek(2)? else {
            return None;
        };
        let length = usize::from(u16::from_be_bytes([high, low]));
        if length > LONGEST {
            from.skip(2);
            self.unwanted = length;
            return Some(Next::TooLong);
        }
        if from.len() < 2 + length {
            return None;
        }
        from.skip(2);
        from.take(length).map(Next::Datagram)
    }
}

/// Adds a datagram to the stream; `false`: there is no room and it is lost.
#[must_use]
pub fn push(to: &mut Pipe, datagram: &[u8]) -> bool {
    let Ok(length) = u16::try_from(datagram.len()) else {
        return false;
    };
    if to.room() < 2 + datagram.len() {
        return false;
    }
    let mut frame = BytesMut::with_capacity(2 + datagram.len());
    frame.put_u16(length);
    frame.put_slice(datagram);
    to.push_joined(frame);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagrams_keep_their_edges_whatever_the_pieces() {
        let sent = [vec![1; 5], vec![], vec![2; 300]];
        let mut stream = Pipe::default();
        for datagram in &sent {
            assert!(push(&mut stream, datagram));
        }
        let (mut from, mut reader, mut came) = (Pipe::default(), Reader::default(), Vec::new());
        while let Some(byte) = stream.take(1).filter(|byte| !byte.is_empty()) {
            from.push(byte);
            while let Some(next) = reader.next(&mut from) {
                let Next::Datagram(datagram) = next else {
                    panic!("not too long");
                };
                came.push(datagram.to_vec());
            }
        }
        assert_eq!(came, sent);
        assert!(from.is_empty());
    }

    #[test]
    fn one_that_is_too_long_does_not_stop_the_next() {
        let (mut from, mut reader) = (Pipe::default(), Reader::default());
        from.push_slice(&[0xff, 0xff]);
        assert_eq!(reader.next(&mut from), Some(Next::TooLong));
        let mut left = 65_535;
        while left > 0 {
            let piece = left.min(10_000);
            from.push_slice(&vec![7; piece]);
            assert_eq!(reader.next(&mut from), None);
            // Nothing of it is kept.
            assert!(from.is_empty());
            left -= piece;
        }
        from.push_slice(&[0, 1, 9]);
        let next = reader.next(&mut from);
        assert_eq!(next, Some(Next::Datagram(BytesMut::from(&[9][..]))));
    }

    #[test]
    fn without_room_a_datagram_is_lost_and_the_largest_has_room() {
        let mut to = Pipe::default();
        assert!(push(&mut to, &vec![1; LONGEST]));
        let held = to.len();
        assert!(!push(&mut to, &[2; 100]));
        assert_eq!(to.len(), held);
        let whole = Reader::default().next(&mut to);
        assert_eq!(
            whole,
            Some(Next::Datagram(BytesMut::from(&vec![1; LONGEST][..])))
        );
        assert!(push(&mut to, &[2; 100]));
    }
}
