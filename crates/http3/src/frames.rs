//! A stream cut into frames, however its bytes arrive.

use bytes::Bytes;

use zray_machine::varint;

/// Give it bytes with [`Frames::push`] once it has none left, and ask until it says `None`.
#[derive(Debug, Default)]
pub(crate) struct Frames {
    input: Bytes,
    /// The beginning of an integer whose other bytes have not come.
    partial: Vec<u8>,
    /// The type of a frame whose length has not come.
    kind: Option<u64>,
    /// Bytes of the present frame still to come.
    left: u64,
}

impl Frames {
    pub(crate) fn push(&mut self, data: Bytes) {
        debug_assert!(self.input.is_empty(), "bytes nobody took");
        self.input = data;
    }

    /// An integer outside a frame: the type of a stream.
    pub(crate) fn integer(&mut self) -> Option<u64> {
        loop {
            if let Some(value) = varint::take(&mut &self.partial[..]) {
                self.partial.clear();
                return Some(value);
            }
            if self.input.is_empty() {
                return None;
            }
            self.partial.push(self.input.split_to(1)[0]);
        }
    }

    /// All that has come, on a stream without frames.
    pub(crate) fn rest(&mut self) -> Bytes {
        std::mem::take(&mut self.input)
    }

    /// Type and length of the next frame. The present one must have been taken.
    pub(crate) fn header(&mut self) -> Option<(u64, u64)> {
        debug_assert_eq!(self.left, 0, "a frame nobody took");
        let kind = match self.kind {
            Some(kind) => kind,
            None => {
                let kind = self.integer()?;
                *self.kind.insert(kind)
            }
        };
        let length = self.integer()?;
        self.kind = None;
        self.left = length;
        Some((kind, length))
    }

    /// The next piece of the present frame.
    pub(crate) fn payload(&mut self) -> Option<Bytes> {
        let count = usize::try_from(self.left)
            .unwrap_or(usize::MAX)
            .min(self.input.len());
        if count == 0 {
            return None;
        }
        self.left -= count as u64;
        Some(self.input.split_to(count))
    }

    /// The present frame has been taken.
    pub(crate) const fn is_taken(&self) -> bool {
        self.left == 0
    }

    /// Between two frames, with nothing begun.
    pub(crate) fn is_between(&self) -> bool {
        self.left == 0 && self.kind.is_none() && self.partial.is_empty() && self.input.is_empty()
    }
}
