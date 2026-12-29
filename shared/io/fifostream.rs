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
use zerocopy::FromBytes;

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
    pub fn reader(&self) -> FifoReader<'_, T, LEN> {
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
    pub fn reader_at(&self, mut position: usize) -> FifoReader<'_, T, LEN> {
        // If no data is available at this offset, it will be incremented to the first
        // available data.
        if self.write_pos.get().wrapping_sub(position) > LEN {
            if self.full.get() == 0 {
                position = 0;
            } else {
                position = self.write_pos.get().wrapping_sub(LEN);
            }
        }
        FifoReader {
            stream: self,
            read_pos: Cell::new(position),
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
    pub fn write_pos(&self) -> usize {
        self.write_pos.get()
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

    /// Calls the provided closure with one or two slices representing at most
    /// `max_len` bytes of available data in the ring buffer.  Returns
    /// `SlicesReadResult::Skipped(count)` if the buffer has overflowed, or
    /// `SlicesReadResult::Read(result)` with the closure's return value.
    ///
    /// # Safety
    /// This method is unsafe because it yields direct, immutable-looking slices
    /// (`&[T]`) to the interior of a `Cell`-based buffer. The caller must
    /// ensure that the closure `f` does not mutate the underlying `FifoStream`
    /// (e.g., by calling `.write()`), which would violate Rust's aliasing rules
    /// and cause undefined behavior.
    pub unsafe fn read_zerocopy<R>(
        &self,
        max_len: usize,
        f: impl for<'a> FnOnce(&'a [T], &'a [T]) -> R,
    ) -> SlicesReadResult<R> {
        let write_pos = self.stream.write_pos.get();
        let read_pos = self.read_pos.get();
        let diff = write_pos.wrapping_sub(read_pos);
        if diff > LEN {
            self.read_pos.set(write_pos.wrapping_sub(LEN));
            return SlicesReadResult::Skipped(diff - LEN);
        }
        let bytes_to_read = diff.min(max_len);
        if bytes_to_read == 0 {
            return SlicesReadResult::Read(f(&[], &[]));
        }

        let mask = FifoStream::<T, LEN>::mask();
        let start_idx = read_pos & mask;
        let len1 = bytes_to_read.min(LEN - start_idx);
        let len2 = bytes_to_read - len1;

        let buf_ptr = self.stream.buf.as_ptr() as *const T;
        // Safety:
        // 1. T is a Copy type, and the pointers represent valid, fully initialized memory
        //    in the FifoStream's buffer.
        // 2. The lifetime of the yielded references is safely constrained to the duration
        //    of the closure call `f`.
        // 3. Soundness of these yielded `&[T]` references relies on the caller upholding
        //    the safety contract of this `unsafe` function: namely, that the closure `f`
        //    does not perform any reentrant writes to this `FifoStream` (either directly
        //    or via logging/printing), and that no interrupts (which could write to the
        //    stream) occur during its execution.
        let slice1 = unsafe { core::slice::from_raw_parts(buf_ptr.add(start_idx), len1) };
        let slice2 = unsafe { core::slice::from_raw_parts(buf_ptr, len2) };

        self.read_pos.set(read_pos.wrapping_add(bytes_to_read));

        SlicesReadResult::Read(f(slice1, slice2))
    }
}

#[derive(Eq, PartialEq, Debug)]
pub enum SlicesReadResult<R> {
    Skipped(usize),
    Read(R),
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

    #[test]
    fn reader_at() {
        let mut buf = [b'*'; 3];
        let queue = FifoStream::<u8, 64>::new();
        queue.write(b"The quick brown fox jumps over the lazy dog");
        // buffer not full
        let reader1 = queue.reader_at(0x1000);
        assert_eq!(reader1.pos(), 0);
        queue.write(b"The quick brown fox jumps over the lazy dog");
        // bufer full
        let reader2 = queue.reader_at(0x1000);
        assert_eq!(reader2.pos(), (43 + 43) - 64);
        // get reader at a specific valid point
        let reader3 = queue.reader_at(40);
        assert_eq!(reader3.read(&mut buf), ReadResult::Read(3));
        assert_eq!(&buf, b"dog");
    }

    #[test]
    fn test_read_zerocopy() {
        let queue = FifoStream::<u8, 8>::new();
        let reader = queue.reader();

        // Safety: the closure does not mutate the underlying FifoStream in these tests.
        unsafe {
            // 1. Read when empty
            assert_eq!(
                reader.read_zerocopy(4, |s1, s2| {
                    assert!(s1.is_empty());
                    assert!(s2.is_empty());
                    42
                }),
                SlicesReadResult::Read(42)
            );

            // 2. Non-wrapped 100% full buffer read
            queue.write(b"12345678"); // starts at write_pos 0, so it does not wrap
            assert_eq!(
                reader.read_zerocopy(8, |s1, s2| {
                    assert_eq!(s1, b"12345678");
                    assert!(s2.is_empty());
                }),
                SlicesReadResult::Read(())
            );

            // 3. Non-wrapping read
            queue.write(b"abc");
            assert_eq!(
                reader.read_zerocopy(4, |s1, s2| {
                    assert_eq!(s1, b"abc");
                    assert!(s2.is_empty());
                    "ok"
                }),
                SlicesReadResult::Read("ok")
            );

            // 4. Wrapping read
            queue.write(b"defgh"); // total written: "abcdefgh"
            // Consume 2 bytes
            assert_eq!(
                reader.read_zerocopy(2, |s1, s2| {
                    assert_eq!(s1, b"de");
                    assert!(s2.is_empty());
                }),
                SlicesReadResult::Read(())
            );
            // Current unread: "fgh" (indices 5, 6, 7)
            // Write 3 bytes to trigger wrap of active data
            queue.write(b"ijk"); // indices 8, 9, 10 mapped to 0, 1, 2
            assert_eq!(
                reader.read_zerocopy(6, |s1, s2| {
                    assert_eq!(s1, b"fgh");
                    assert_eq!(s2, b"ijk");
                }),
                SlicesReadResult::Read(())
            );

            // 5. Wrapped 100% full buffer read
            // At this point, the queue is empty again, but aligned at 19 (3 mod 8).
            queue.write(b"ABCDEFGH"); // fills the queue (unread: 8, pos = 19, write_pos = 27)
            assert_eq!(
                reader.read_zerocopy(8, |s1, s2| {
                    assert_eq!(s1, b"ABCDE");
                    assert_eq!(s2, b"FGH");
                }),
                SlicesReadResult::Read(())
            );

            // 6. Respecting max_len limit during wrapping read
            queue.write(b"12345");
            queue.write(b"abc");
            // Active unread: "12345abc" (length 8: "12345" at 3..8, "abc" at 0..3)
            // Read with max_len = 6: expect slice1: "12345", slice2: "a"
            assert_eq!(
                reader.read_zerocopy(6, |s1, s2| {
                    assert_eq!(s1, b"12345");
                    assert_eq!(s2, b"a");
                }),
                SlicesReadResult::Read(())
            );
            // Remaining active: "bc"
            assert_eq!(
                reader.read_zerocopy(2, |s1, s2| {
                    assert_eq!(s1, b"bc");
                    assert!(s2.is_empty());
                }),
                SlicesReadResult::Read(())
            );

            // 7. Overflow/Skipped detection
            queue.write(b"abcdefghij");
            assert_eq!(
                reader.read_zerocopy::<()>(4, |_, _| {
                    panic!("Should not be called during overflow");
                }),
                SlicesReadResult::Skipped(2)
            );

            // 8. Read works successfully after the overflow/skip
            assert_eq!(
                reader.read_zerocopy(8, |s1, s2| {
                    assert_eq!(s1, b"cde");
                    assert_eq!(s2, b"fghij");
                }),
                SlicesReadResult::Read(())
            );
        }
    }
}
