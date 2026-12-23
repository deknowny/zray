//! Reading the messages of WebSocket's `permessage-deflate` (RFC 7692), and writing them without
//! compressing: a DEFLATE stream may consist of stored blocks.

use bytes::{Buf, BytesMut};
use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};
use zray_machine::{DialError, Reason, Stage};

/// What the sender leaves out at the end of every message.
const TAIL: [u8; 4] = [0, 0, 0xff, 0xff];

/// A message may grow to this much. What was not read yet never takes more memory than the
/// reader's pipe, so this only ends a stream that a thousandth of its size keeps busy.
const MOST: u64 = 16 << 20;

/// Written at once.
const PART: usize = 16 * 1024;

/// Unpacks messages one after another. The window goes on from one to the next, which is right for
/// servers that start anew with each as well.
pub(super) struct Inflater {
    state: Box<InflateState>,
    input: BytesMut,
    part: Box<[u8]>,
    /// Bytes of the present message so far.
    made: u64,
    has_tail: bool,
}

impl Inflater {
    pub(super) fn new() -> Self {
        Self {
            state: InflateState::new_boxed(DataFormat::Raw),
            input: BytesMut::new(),
            part: vec![0; PART].into(),
            made: 0,
            has_tail: false,
        }
    }

    /// More of the message, after [`Inflater::pull`] asked for it.
    pub(super) fn feed(&mut self, data: BytesMut) {
        self.input = data;
    }

    /// The message has no more bytes. `true`: [`Inflater::pull`] what is still inside; `false`: it
    /// is over, and the next one may begin.
    pub(super) fn end(&mut self) -> bool {
        self.has_tail = !self.has_tail;
        if self.has_tail {
            self.input = BytesMut::from(&TAIL[..]);
        } else {
            self.made = 0;
        }
        self.has_tail
    }

    /// The next bytes, `room` (not zero) at most; `None`: it needs more input.
    pub(super) fn pull(&mut self, room: usize) -> Result<Option<&[u8]>, DialError> {
        let room = room.min(PART);
        loop {
            let part = &mut self.part[..room];
            let done = inflate(&mut self.state, &self.input, part, MZFlush::None);
            self.input.advance(done.bytes_consumed);
            if done.status == Ok(MZStatus::StreamEnd) {
                // A last block does not end the message, and the window stays.
                self.state.decompressor().init();
            }
            if done.bytes_written > 0 {
                self.made += done.bytes_written as u64;
                if self.made > MOST {
                    return Err(broken("a compressed message without end"));
                }
                return Ok(Some(&self.part[..done.bytes_written]));
            }
            match done.status {
                Ok(MZStatus::StreamEnd) => {}
                Ok(_) | Err(MZError::Buf) if self.input.is_empty() => return Ok(None),
                Ok(_) if done.bytes_consumed > 0 => {}
                _ => return Err(broken("a compressed message that cannot be read")),
            }
        }
    }
}

/// What stands before and after `length` bytes that travel as a message of their own.
pub(super) const fn stored(length: u16) -> ([u8; 5], [u8; 1]) {
    let [low, high] = length.to_le_bytes();
    ([0, low, high, !low, !high], [0])
}

fn broken(detail: &str) -> DialError {
    DialError::new(
        Stage::Transport,
        Reason::Protocol,
        format!("WebSocket: {detail}"),
    )
}

#[cfg(test)]
pub(super) mod tests {
    use miniz_oxide::deflate::core::{CompressorOxide, create_comp_flags_from_zip_params};
    use miniz_oxide::deflate::stream::deflate;

    use super::*;

    /// Compresses messages one after another, as a server does.
    pub(in crate::client::transport) struct Deflater(Box<CompressorOxide>);

    impl Deflater {
        pub(in crate::client::transport) fn new() -> Self {
            let flags = create_comp_flags_from_zip_params(6, -15, 0);
            Self(Box::new(CompressorOxide::new(flags)))
        }

        pub(in crate::client::transport) fn message(&mut self, mut data: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            let mut part = vec![0; 70_000];
            loop {
                let done = deflate(&mut self.0, data, &mut part, MZFlush::Sync);
                data = &data[done.bytes_consumed..];
                out.extend_from_slice(&part[..done.bytes_written]);
                if data.is_empty() && done.bytes_written < part.len() {
                    break;
                }
            }
            assert!(out.ends_with(&TAIL));
            out.truncate(out.len() - TAIL.len());
            out
        }
    }

    fn unpack(inflater: &mut Inflater, message: &[u8], step: usize) -> Result<Vec<u8>, DialError> {
        let mut out = Vec::new();
        for piece in message.chunks(step) {
            inflater.feed(BytesMut::from(piece));
            while let Some(part) = inflater.pull(step)? {
                out.extend_from_slice(part);
            }
        }
        assert!(inflater.end());
        while let Some(part) = inflater.pull(step)? {
            out.extend_from_slice(part);
        }
        assert!(!inflater.end());
        Ok(out)
    }

    /// RFC 7692, sections 7.2.3.1 to 7.2.3.5, one after another: the second needs the window of the
    /// first, and the fourth ends its stream.
    #[test]
    fn the_messages_of_the_rfc() {
        for step in [1, 3, 100] {
            let mut inflater = Inflater::new();
            for message in [
                &[0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00][..],
                &[0xf2, 0x00, 0x11, 0x00, 0x00],
                &[0, 5, 0, 0xfa, 0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0],
                &[0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00],
                &[
                    0xf2, 0x48, 0x05, 0, 0, 0, 0xff, 0xff, 0xca, 0xc9, 0xc9, 0x07, 0,
                ],
            ] {
                assert_eq!(unpack(&mut inflater, message, step).unwrap(), b"Hello");
            }
        }
    }

    #[test]
    fn long_messages_in_any_pieces() {
        let text: Vec<u8> = (0..200_000_u32)
            .flat_map(|n| (n / 7).to_le_bytes())
            .collect();
        for step in [977, 16_384, 100_000] {
            let (mut deflater, mut inflater) = (Deflater::new(), Inflater::new());
            for size in [1, 40_000, 800_000, 32_768, 65_536, 5] {
                let message = deflater.message(&text[..size]);
                let back = unpack(&mut inflater, &message, step).unwrap();
                assert!(back == text[..size], "{size} by {step}");
            }
        }
    }

    #[test]
    fn a_message_without_end_ends() {
        let most = vec![0; MOST as usize];
        let message = Deflater::new().message(&most);
        assert!(message.len() < most.len() / 500);
        assert_eq!(
            unpack(&mut Inflater::new(), &message, PART).unwrap().len(),
            most.len()
        );
        let more = Deflater::new().message(&[&most[..], &[0]].concat());
        let error = unpack(&mut Inflater::new(), &more, PART).unwrap_err();
        assert_eq!(error.reason, Reason::Protocol);
    }

    #[test]
    fn noise_is_an_error() {
        // The third kind of block does not exist.
        let error = unpack(&mut Inflater::new(), &[0xff; 9], 9).unwrap_err();
        assert_eq!(error.reason, Reason::Protocol);
    }
}
