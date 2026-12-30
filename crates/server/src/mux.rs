//! The frames of Mux, in which one connection carries many streams and datagrams. All numbers are
//! big-endian:
//!
//! ```text
//! frame:        length of the description (2) | description | [length (2) | data]
//! description:  session (2) | state | options | [network | port (2) | address | [resume (8)]]
//! state:        1 opens a session   2 goes on   3 ends it   4 means nothing, keeps the connection alive
//! options:      bit 0: data follow   bit 1: the session failed
//! network:      1 TCP   2 UDP
//! ```
//!
//! The address stands in the frame that opens a session, and with UDP it may stand in every frame:
//! then it is the peer of that datagram. `resume` names a client's UDP socket, so that a new
//! connection can go on with its outside port, see [`crate::ports`].
//!
//! Only the form of frames is here. What a session is, and which one must wait, is not.

use std::net::IpAddr;

use bytes::{BufMut, BytesMut};
use zray_machine::{Pipe, Target};

use crate::request::read_target;

const OPENS: u8 = 1;
const GOES_ON: u8 = 2;
const ENDS: u8 = 3;
const IDLES: u8 = 4;

const HAS_DATA: u8 = 1;
const FAILED: u8 = 2;

const TCP: u8 = 1;
const UDP: u8 = 2;

/// The shortest description: a session, a state and options.
const SHORTEST: usize = 4;

/// The longest one. The largest that makes sense, a name of 255 bytes and `resume`, is 272.
const LONGEST: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    Tcp,
    Udp,
}

/// What a client says about a session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Said {
    Opens {
        network: Network,
        /// `None`: a name that cannot be one.
        target: Option<Target>,
        /// Zeros and nothing at all both mean that the client will not come back for the port.
        resume: Option<[u8; 8]>,
    },
    GoesOn(Peer),
    /// `failed`: the client says that its stream was cut.
    Ends {
        failed: bool,
    },
    Idles,
}

/// Whom the data of a frame are for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Peer {
    /// Not said: the target of the session.
    Same,
    Other(Target),
    /// A name that cannot be one.
    Nobody,
}

/// The description of a frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frame {
    pub session: u16,
    pub said: Said,
    /// Read them with [`Reader::data`] before the next frame, wanted or not.
    pub has_data: bool,
}

/// The bytes are not frames: where the next one begins is unknown, or what this one says is.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Broken {
    #[error("the connection ended inside a frame")]
    Cut,
    #[error("a frame description of a wrong length")]
    Length,
    #[error("an unknown state of a session")]
    State,
    #[error("an unknown network")]
    Network,
    #[error("a malformed address in a frame")]
    Address,
}

/// Takes frames apart, piece by piece.
#[derive(Debug, Default)]
pub struct Reader {
    next: Next,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Next {
    #[default]
    Description,
    Length,
    Data(usize),
}

impl Reader {
    /// The next frame. `Ok(None)`: more bytes are needed, or the client is done, or the data of
    /// the last frame are not read yet.
    pub fn frame(&mut self, from: &mut Pipe) -> Result<Option<Frame>, Broken> {
        if self.next != Next::Description || from.is_finished() {
            return Ok(None);
        }
        let Some(length) = number(from)? else {
            return Ok(None);
        };
        if !(SHORTEST..=LONGEST).contains(&length) {
            return Err(Broken::Length);
        }
        let Some(bytes) = from.peek(2 + length) else {
            return more(from);
        };
        let frame = describe(&bytes[2..])?;
        from.skip(2 + length);
        if frame.has_data {
            self.next = Next::Length;
        }
        Ok(Some(frame))
    }

    /// Whether the data of the last frame are still to be read.
    #[must_use]
    pub fn expects_data(&self) -> bool {
        self.next != Next::Description
    }

    /// The data of the last frame, all at once: a datagram. `Ok(None)`: more bytes are needed.
    /// They fit into a pipe of the usual size.
    pub fn datagram(&mut self, from: &mut Pipe) -> Result<Option<BytesMut>, Broken> {
        let Some(left) = self.left(from)? else {
            return Ok(None);
        };
        let Some(data) = from.take(left) else {
            return more(from);
        };
        self.next = Next::Description;
        Ok(Some(data))
    }

    /// A piece of the data of the last frame, no longer than `limit`: a stream does not wait for
    /// the rest. `Ok(None)`: more bytes are needed, or there are no more data in this frame, see
    /// [`Reader::expects_data`].
    pub fn data(&mut self, from: &mut Pipe, limit: usize) -> Result<Option<BytesMut>, Broken> {
        let Some(left) = self.left(from)? else {
            return Ok(None);
        };
        if left == 0 {
            self.next = Next::Description;
            return Ok(None);
        }
        if limit == 0 {
            return Ok(None);
        }
        let Some(data) = from.pop_up_to(left.min(limit)) else {
            return more(from);
        };
        self.next = match left - data.len() {
            0 => Next::Description,
            left => Next::Data(left),
        };
        Ok(Some(data))
    }

    /// How many bytes of data are left in this frame.
    fn left(&mut self, from: &mut Pipe) -> Result<Option<usize>, Broken> {
        match self.next {
            Next::Description => Ok(None),
            Next::Data(left) => Ok(Some(left)),
            Next::Length => {
                let Some(length) = number(from)? else {
                    return Ok(None);
                };
                from.skip(2);
                self.next = Next::Data(length);
                Ok(Some(length))
            }
        }
    }
}

fn more<T>(from: &Pipe) -> Result<Option<T>, Broken> {
    if from.is_ended() {
        Err(Broken::Cut)
    } else {
        Ok(None)
    }
}

/// The number in front, not taken yet.
fn number(from: &mut Pipe) -> Result<Option<usize>, Broken> {
    match from.peek(2) {
        Some(&[high, low]) => Ok(Some(u16::from_be_bytes([high, low]).into())),
        _ => more(from),
    }
}

fn describe(bytes: &[u8]) -> Result<Frame, Broken> {
    let Some((&[high, low, state, options], rest)) = bytes.split_first_chunk::<4>() else {
        return Err(Broken::Length);
    };
    let said = match state {
        OPENS => {
            let (network, target, rest) = addressed(rest)?;
            let resume = rest.first_chunk::<8>().copied();
            Said::Opens {
                network,
                target,
                resume: resume.filter(|resume| *resume != [0; 8]),
            }
        }
        GOES_ON if rest.is_empty() => Said::GoesOn(Peer::Same),
        GOES_ON => Said::GoesOn(addressed(rest)?.1.map_or(Peer::Nobody, Peer::Other)),
        ENDS => Said::Ends {
            failed: options & FAILED != 0,
        },
        IDLES => Said::Idles,
        _ => return Err(Broken::State),
    };
    Ok(Frame {
        session: u16::from_be_bytes([high, low]),
        said,
        has_data: options & HAS_DATA != 0,
    })
}

fn addressed(bytes: &[u8]) -> Result<(Network, Option<Target>, &[u8]), Broken> {
    let network = match bytes.first() {
        Some(&TCP) => Network::Tcp,
        Some(&UDP) => Network::Udp,
        _ => return Err(Broken::Network),
    };
    let (target, rest) = read_target(&bytes[1..]).ok_or(Broken::Address)?;
    Ok((network, target, rest))
}

/// Data of a session for the client. They must fit into a frame: `None` if they do not.
/// `peer` is whom a datagram came from; streams have none.
#[must_use]
pub fn data(session: u16, peer: Option<(IpAddr, u16)>, data: &[u8]) -> Option<BytesMut> {
    let length = u16::try_from(data.len()).ok()?;
    let mut description = BytesMut::with_capacity(SHORTEST + 20);
    description.put_u16(session);
    description.put_slice(&[GOES_ON, HAS_DATA]);
    if let Some((address, port)) = peer {
        description.put_u8(UDP);
        description.put_u16(port);
        match address {
            IpAddr::V4(address) => {
                description.put_u8(1);
                description.put_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                description.put_u8(3);
                description.put_slice(&address.octets());
            }
        }
    }
    let mut frame = BytesMut::with_capacity(4 + description.len() + data.len());
    // At most 24.
    frame.put_u16(description.len() as u16);
    frame.put_slice(&description);
    frame.put_u16(length);
    frame.put_slice(data);
    Some(frame)
}

/// Tells the client that a session is over.
#[must_use]
pub fn end(session: u16, failed: bool) -> [u8; 6] {
    let [high, low] = session.to_be_bytes();
    let options = if failed { FAILED } else { 0 };
    [0, SHORTEST as u8, high, low, ENDS, options]
}

#[cfg(test)]
mod tests {
    use zray_machine::Host;

    use super::*;

    const RESUME: [u8; 8] = *b"socket-1";

    fn frame(description: &[u8], data: Option<&[u8]>) -> Vec<u8> {
        let mut out = (description.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(description);
        if let Some(data) = data {
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    fn pipe(bytes: &[u8]) -> Pipe {
        let mut pipe = Pipe::default();
        pipe.push_slice(bytes);
        pipe
    }

    type Data = Option<&'static [u8]>;

    /// A frame of every kind, with what it must be read as.
    fn frames() -> Vec<(Vec<u8>, Frame, Data)> {
        let target = |host: &str| Target::new(Host::parse(host), 53);
        let mut resumed = vec![0, 0, 1, 1, 2, 0, 53, 1, 192, 0, 2, 7];
        let unresumed = [&resumed[..], &[0; 8]].concat();
        resumed.extend_from_slice(&RESUME);
        let opens = |network, host, resume| Said::Opens {
            network,
            target: Some(target(host)),
            resume,
        };
        let name = [&[1, 0, 1, 0, 1, 0, 53, 2, 11][..], b"example.com"].concat();
        let cases: Vec<(Vec<u8>, u16, Said, Data)> = vec![
            (name, 256, opens(Network::Tcp, "example.com", None), None),
            (
                resumed,
                0,
                opens(Network::Udp, "192.0.2.7", Some(RESUME)),
                Some(b"one"),
            ),
            (
                unresumed,
                0,
                opens(Network::Udp, "192.0.2.7", None),
                Some(b""),
            ),
            (vec![0, 2, 2, 1], 2, Said::GoesOn(Peer::Same), Some(b"more")),
            (
                vec![0, 2, 2, 1, 2, 0, 53, 1, 192, 0, 2, 9],
                2,
                Said::GoesOn(Peer::Other(target("192.0.2.9"))),
                Some(b"to another"),
            ),
            (
                vec![0, 2, 2, 1, 2, 0, 53, 2, 3, b'a', b' ', b'b'],
                2,
                Said::GoesOn(Peer::Nobody),
                Some(b"to nobody"),
            ),
            (vec![0, 2, 3, 0], 2, Said::Ends { failed: false }, None),
            (vec![0, 2, 3, 2], 2, Said::Ends { failed: true }, None),
            (vec![0, 0, 4, 1], 0, Said::Idles, Some(b"nothing")),
        ];
        cases
            .into_iter()
            .map(|(description, session, said, data)| {
                let expected = Frame {
                    session,
                    said,
                    has_data: data.is_some(),
                };
                (frame(&description, data), expected, data)
            })
            .collect()
    }

    #[test]
    fn frames_are_read_one_after_another() {
        let all: Vec<u8> = frames().into_iter().flat_map(|(bytes, ..)| bytes).collect();
        let (mut from, mut reader) = (pipe(&all), Reader::default());
        for (_, expected, data) in frames() {
            assert_eq!(reader.frame(&mut from), Ok(Some(expected)));
            assert_eq!(reader.expects_data(), data.is_some());
            if data.is_some() {
                // The next frame waits for the data of this one.
                assert_eq!(reader.frame(&mut from), Ok(None));
            }
            assert_eq!(reader.datagram(&mut from).unwrap().as_deref(), data);
        }
        from.finish();
        assert_eq!(reader.frame(&mut from), Ok(None));
    }

    #[test]
    fn a_frame_may_come_byte_by_byte_and_an_end_inside_it_is_noticed() {
        for (bytes, expected, data) in frames() {
            for cut in 1..bytes.len() {
                let (mut from, mut reader) = (pipe(&bytes[..cut]), Reader::default());
                from.finish();
                let refusal = match reader.frame(&mut from) {
                    Ok(Some(_)) => reader.datagram(&mut from).unwrap_err(),
                    other => other.unwrap_err(),
                };
                assert_eq!(refusal, Broken::Cut, "{cut}");
            }
            let (mut from, mut reader) = (Pipe::default(), Reader::default());
            let (mut frame, mut got) = (None, None);
            for byte in &bytes {
                assert_eq!(got, None);
                from.push_slice(&[*byte]);
                if frame.is_none() {
                    frame = reader.frame(&mut from).unwrap();
                } else {
                    got = reader.datagram(&mut from).unwrap();
                }
            }
            assert_eq!(frame, Some(expected));
            assert_eq!(got.as_deref(), data);
            assert!(from.is_empty() && !reader.expects_data());
        }
    }

    #[test]
    fn a_stream_does_not_wait_for_the_whole_frame() {
        let bytes = frame(&[0, 1, 2, 1], Some(b"0123456789"));
        let (mut from, mut reader) = (pipe(&bytes[..11]), Reader::default());
        reader.frame(&mut from).unwrap().unwrap();
        assert_eq!(reader.data(&mut from, 0), Ok(None));
        assert_eq!(reader.data(&mut from, 2).unwrap().unwrap(), "01");
        assert_eq!(reader.data(&mut from, 99).unwrap().unwrap(), "2");
        assert_eq!(reader.data(&mut from, 99), Ok(None));
        assert!(reader.expects_data());
        from.push_slice(&bytes[11..]);
        from.push_slice(&frame(&[0, 1, 3, 0], None));
        // Not a byte of the next frame.
        assert_eq!(reader.data(&mut from, 99).unwrap().unwrap(), "3456789");
        assert!(!reader.expects_data());
        let last = reader.frame(&mut from).unwrap().unwrap();
        assert_eq!(last.said, Said::Ends { failed: false });

        let (mut from, mut reader) = (pipe(&frame(&[0, 1, 2, 1], Some(b""))), Reader::default());
        reader.frame(&mut from).unwrap().unwrap();
        assert_eq!(reader.data(&mut from, 99), Ok(None));
        assert!(!reader.expects_data());
    }

    #[test]
    fn what_is_not_a_frame_is_refused() {
        let cases: [(&[u8], Broken); 9] = [
            (&[0, 1, 2], Broken::Length),
            (&[0; 513], Broken::Length),
            (&[0, 1, 0, 0], Broken::State),
            (&[0, 1, 5, 0], Broken::State),
            (&[0, 1, 1, 0], Broken::Network),
            (&[0, 1, 1, 0, 3, 0, 53, 1, 192, 0, 2, 7], Broken::Network),
            (&[0, 1, 1, 0, 1, 0, 53, 1, 192, 0, 2], Broken::Address),
            (&[0, 1, 2, 0, 2, 0, 53, 2, 5, b'a'], Broken::Address),
            (&[0, 1, 2, 0, 2, 0, 53, 4, 0], Broken::Address),
        ];
        for (description, broken) in cases {
            let mut from = pipe(&frame(description, None));
            let refusal = Reader::default().frame(&mut from);
            assert_eq!(refusal, Err(broken), "{description:?}");
        }
    }

    #[test]
    fn what_is_written_can_be_read() {
        let peers = [None, Some("192.0.2.7"), Some("2001:db8::7")];
        for peer in peers.map(|peer| peer.map(|text| text.parse::<IpAddr>().unwrap())) {
            let written = data(7, peer.map(|peer| (peer, 53)), b"answer").unwrap();
            let (mut from, mut reader) = (pipe(&written), Reader::default());
            let frame = reader.frame(&mut from).unwrap().unwrap();
            let peer = peer.map_or(Peer::Same, |peer| {
                Peer::Other(Target::new(Host::Ip(peer), 53))
            });
            assert_eq!((frame.session, frame.said), (7, Said::GoesOn(peer)));
            assert_eq!(reader.datagram(&mut from).unwrap().unwrap(), "answer");
        }
        assert!(data(7, None, &[0; 65_535]).is_some());
        assert!(data(7, None, &[0; 65_536]).is_none());
        for (failed, options) in [(false, 0), (true, 2)] {
            let written = end(258, failed);
            assert_eq!(written, [0, 4, 1, 2, 3, options]);
            let frame = Reader::default().frame(&mut pipe(&written));
            assert_eq!(frame.unwrap().unwrap().said, Said::Ends { failed });
        }
    }
}
