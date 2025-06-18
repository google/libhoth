// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#![no_std]
use core::cell::Cell;
use zerocopy_derive::FromBytes;

/// LEN must be a power of two.
#[derive(FromBytes)]
#[repr(C)]
pub struct FifoStream<T, const LEN: usize> {
    // All state is stored in Cells so this type can be mutated through &self,
    // making it possible to safely use as a global.

    // This is a count of the number of characters written to the fifo,
    // wrapped at 32 bits
    write_pos: Cell<usize>,

    /// Non-zero once the stream is full (and stays there)
    full: Cell<usize>,

    buf: [Cell<T>; LEN],
}
impl<T: Default, const LEN: usize> FifoStream<T, LEN> {
    pub fn new() -> Self {
        const { assert!(LEN.is_power_of_two(), "LEN must be a power of two") };
        Self {
            write_pos: Cell::new(0),
            full: Cell::new(0),
            buf: core::array::from_fn(|_| Default::default()),
        }
    }
}
impl<T: Default, const LEN: usize> Default for FifoStream<T, LEN> {
    fn default() -> Self {
        Self::new()
    }
}
impl<T, const LEN: usize> FifoStream<T, LEN> {
    const fn mask() -> usize {
        LEN - 1
    }
}

impl<T: Copy, const LEN: usize> FifoStream<T, LEN> {
    pub fn reader(&self) -> FifoReader<T, LEN> {
        let read_pos = if self.full.get() != 0 {
            self.write_pos.get().wrapping_sub(LEN)
        } else {
            0
        };
        FifoReader {
            stream: self,
            read_pos: Cell::new(read_pos),
        }
    }
    pub fn write(&self, data: &[T]) {
        let mask = Self::mask();
        let mut pos = self.write_pos.get();
        for val in data.iter() {
            self.buf[pos & mask].set(*val);
            pos = pos.wrapping_add(1);
        }
        self.write_pos.set(pos);
        if pos >= LEN {
            self.full.set(1);
        }
    }
}

#[derive(Eq, PartialEq, Debug)]
pub enum ReadResult {
    Skipped(usize),
    Read(usize),
}

pub struct FifoReader<'a, T, const LEN: usize> {
    stream: &'a FifoStream<T, LEN>,
    read_pos: Cell<usize>,
}
impl<T: Copy, const LEN: usize> FifoReader<'_, T, LEN> {
    pub fn pos(&self) -> usize {
        self.read_pos.get()
    }
    pub fn read(&self, buf: &mut [T]) -> ReadResult {
        let diff = self
            .stream
            .write_pos
            .get()
            .wrapping_sub(self.read_pos.get());
        if diff > LEN {
            self.read_pos
                .set(self.stream.write_pos.get().wrapping_sub(LEN));
            return ReadResult::Skipped(diff - LEN);
        }
        let bytes_to_read = diff.min(buf.len());
        let buf = &mut buf[..bytes_to_read];

        let mask = FifoStream::<T, LEN>::mask();
        for i in buf.iter_mut() {
            *i = self.stream.buf[self.read_pos.get() & mask].get();
            self.read_pos.set(self.read_pos.get().wrapping_add(1));
        }
        ReadResult::Read(buf.len())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn multi_reader() {
        let mut buf = [b'*'; 9];
        let queue = FifoStream::<u8, 8>::new();
        let reader1 = queue.reader();
        let reader2 = queue.reader();
        queue.write(b"Hello ");

        assert_eq!(reader1.read(&mut buf), ReadResult::Read(6));
        assert_eq!(&buf, b"Hello ***");

        queue.write(b"there ");
        assert_eq!(reader1.read(&mut buf), ReadResult::Read(6));
        assert_eq!(&buf, b"there ***");

        queue.write(b"world!");
        assert_eq!(reader1.read(&mut buf), ReadResult::Read(6));
        assert_eq!(&buf, b"world!***");

        assert_eq!(reader2.read(&mut buf), ReadResult::Skipped(10));
        assert_eq!(reader2.read(&mut buf), ReadResult::Read(8));
        assert_eq!(&buf, b"e world!*");

        let reader3 = queue.reader();
        assert_eq!(reader3.read(&mut buf), ReadResult::Read(8));
        assert_eq!(&buf, b"e world!*");
    }

    #[test]
    fn wrap_pos() {
        let mut buf = [b'*'; 9];
        let queue = FifoStream::<u8, 8>::new();
        // fill buffer
        queue.write(b"12345678");
        // fix write pos to allow wrap
        queue.write_pos.set(usize::MAX - 8);
        let reader1 = queue.reader();
        //wrap buffer
        queue.write(b"12345678");
        //wrap write pos
        queue.write(b"AB");
        // create reader which will have wrapped (sub) read pos (buffer full and pos-LEN < 0)
        let reader2 = queue.reader();
        assert_eq!(reader2.pos(), usize::MAX - 6);
        assert_eq!(reader2.read(&mut buf), ReadResult::Read(8));
        assert_eq!(&buf, b"345678AB*");
        assert_eq!(reader1.read(&mut buf), ReadResult::Skipped(10));
        //wrap read position forward
        assert_eq!(reader1.read(&mut buf), ReadResult::Read(8));
        assert_eq!(reader1.pos(), 1);
        assert_eq!(&buf, b"345678AB*");
    }

    #[test]
    fn small_buffer() {
        let mut buf = [b'*'; 9];
        let queue = FifoStream::<u8, 0x1000>::new();
        queue.write(b"The quick brown fox jumps over the lazy dog");
        let reader1 = queue.reader();
        assert_eq!(reader1.read(&mut buf), ReadResult::Read(9));
        assert_eq!(&buf, b"The quick");
    }
}
