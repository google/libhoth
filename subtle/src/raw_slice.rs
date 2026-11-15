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

// For additional assurance, test under Miri with:
// ```
// rustup toolchain install nightly --component miri
// cargo +nightly miri test
// ```

use core::cmp::min;
use core::cmp::{self};
use core::mem::MaybeUninit;
use core::ops::Range;
use core::ptr::copy_nonoverlapping;

#[derive(Debug, Eq, PartialEq)]
pub enum CopyErr {
    Truncated,
    Overlap,
}

/// Copies all bytes from `src` to the start of `dest`. If dest isn't big enough for
/// all of src, truncate.
///
/// # Errors
///
/// If the regions overlap (or overflow), returns `Err(CopyErr::Overlap)`.
///
/// If `dest` is not large enough to fit all the bytes, as many bytes as will
/// fit will be copied to `dest` and `Err(CopyErr::Truncated)` will be returned.
///
/// # Safety
///
/// Caller must meet all the safety requirements of `core::ptr::copy`.
#[inline(never)]
pub unsafe fn copy_nonoverlapping_truncated(
    dest: *mut [MaybeUninit<u8>],
    src: *const [u8],
) -> Result<(), CopyErr> {
    unsafe {
        if !disjoint_slices(dest, src) {
            return Err(CopyErr::Overlap);
        }
        copy_nonoverlapping(
            src.cast::<u8>(),
            dest.cast::<u8>(),
            cmp::min(src.len(), dest.len()),
        );
        if src.len() > dest.len() {
            Err(CopyErr::Truncated)
        } else {
            Ok(())
        }
    }
}

/// Copies all bytes from `src` to the start of `dest`. If dest isn't big enough for
/// all of src, truncate. `src` is a slice of slices, and each inner slice is
/// copied in order until `dest` is full or all `src` slices have been copied.
///
/// The first value in the return tuple is always the number of bytes copied.
///
/// # Errors
///
/// If the src and dest regions overlap (or addresses overflow), returns
/// `(x, Err(CopyErr::Overlap))`, where x is the number of bytes that were copied
/// before the overlapping region was reached.
///
/// If `dest_buf` is not large enough to hold the bytes, return
/// `(x, Err(CopyErr::Truncated))`, where x is the number of bytes copied before
/// hitting the end of the buffer.
///
/// # Safety
///
/// Caller must meet all the safety requirements of `core::ptr::copy`.
#[inline(never)]
pub unsafe fn copy_nonoverlapping_truncated_vectored_src(
    dest_buf: *mut [MaybeUninit<u8>],
    src: *const [*const [u8]],
) -> (usize, Result<(), CopyErr>) {
    if src.len() == 0 {
        // Required to prevent undefined behavior during &*src in case src is
        // null.
        return (0, Ok(()));
    }
    if !disjoint_slices(dest_buf, src) {
        return (0, Err(CopyErr::Overlap));
    }
    unsafe {
        let mut result = Ok(());
        let mut dest: *mut u8 = dest_buf.cast();
        let dest_end = dest.add(dest_buf.len());
        for &src_chunk in &*src {
            if !disjoint_slices(dest_buf, src_chunk) {
                result = Err(CopyErr::Overlap);
                break;
            }
            let dest_remaining = dest_end.offset_from_unsigned(dest);
            let chunk_len = min(dest_remaining, src_chunk.len());
            copy_nonoverlapping(src_chunk.cast::<u8>(), dest, chunk_len);
            dest = dest.add(chunk_len);
            if chunk_len != src_chunk.len() {
                result = Err(CopyErr::Truncated);
                break;
            }
        }
        (dest.offset_from_unsigned(dest_buf.cast::<u8>()), result)
    }
}

/// Returns true if a and b are disjoint (do not overlap). If they do overlap,
/// or either slice wraps around the address space, return false. Otherwise,
/// empty slices are always disjoint.
#[inline(always)]
pub fn disjoint_slices<A, B>(a: *const [A], b: *const [B]) -> bool {
    let (Some(a), Some(b)) = (addr_range(a), addr_range(b)) else {
        return false;
    };
    a.is_empty() || b.is_empty() || a.start >= b.end || a.end <= b.start
}

pub fn addr_range<T>(slice: *const [T]) -> Option<Range<usize>> {
    let start = slice.addr();
    let len = slice.len();
    let byte_len = len.checked_mul(core::mem::size_of::<T>())?;
    let end = start.checked_add(byte_len)?;
    Some(Range { start, end })
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::slice_assume_init;
    use core::ptr::slice_from_raw_parts;
    use core::ptr::without_provenance;

    #[test]
    fn test_copy_prefix_overlapping() {
        let mut dest = [MaybeUninit::uninit(); 20];
        unsafe {
            assert_eq!(
                copy_nonoverlapping_truncated(&mut dest, b"Hello world"),
                Ok(())
            );
            assert_eq!(slice_assume_init(&dest[..11]), b"Hello world");
        }
    }

    #[test]
    fn test_copy_prefix_overlapping_truncation() {
        let mut dest = [MaybeUninit::uninit(); 5];
        unsafe {
            assert_eq!(
                copy_nonoverlapping_truncated(&mut dest, b"Hello world"),
                Err(CopyErr::Truncated)
            );
            assert_eq!(slice_assume_init(&dest), b"Hello");
        }
    }

    mod copy_overlapping_truncated_vectored {
        use super::*;

        #[test]
        fn exact_length_match() {
            let mut dest = [MaybeUninit::uninit(); 11];

            // Add a known character to the end of the buffer to confirm the
            // copy call didn't clobber it.
            dest[10].write(b'!');

            let src1 = b"abc" as *const [u8];
            let src2 = b"defg" as *const [u8];
            let src3 = b"hij" as *const [u8];
            let src = [src1, src2, src3];

            unsafe {
                let (copied, truncated) =
                    copy_nonoverlapping_truncated_vectored_src(&mut dest[..10], &src);
                assert_eq!(copied, 10);
                assert_eq!(truncated, Ok(()));
                assert_eq!(slice_assume_init(&dest), b"abcdefghij!");
            }
        }

        #[test]
        fn dest_larger_than_source() {
            let mut dest = [MaybeUninit::new(b'!'); 13];

            let src1 = b"abc" as *const [u8];
            let src2 = b"defg" as *const [u8];
            let src3 = b"hij" as *const [u8];
            let src = [src1, src2, src3];

            unsafe {
                let (copied, truncated) =
                    copy_nonoverlapping_truncated_vectored_src(&mut dest, &src);
                assert_eq!(copied, 10);
                assert_eq!(truncated, Ok(()));
                assert_eq!(slice_assume_init(&dest), b"abcdefghij!!!");
            }
        }

        #[test]
        fn truncation_last_chunk() {
            let mut dest = [MaybeUninit::uninit(); 6];
            dest[5].write(b'!');

            let src1 = b"abc" as *const [u8];
            let src2 = b"defg" as *const [u8];
            let src = [src1, src2];

            unsafe {
                let (copied, truncated) =
                    copy_nonoverlapping_truncated_vectored_src(&mut dest[..5], &src);
                assert_eq!(copied, 5);
                assert_eq!(truncated, Err(CopyErr::Truncated));
                assert_eq!(slice_assume_init(&dest), b"abcde!");
            }
        }

        #[test]
        fn truncation_second_last_chunk() {
            let mut dest = [MaybeUninit::uninit(); 6];
            dest[5].write(b'!');

            let src1 = b"abc" as *const [u8];
            let src2 = b"defg" as *const [u8];
            let src3 = b"hij" as *const [u8];
            let src = [src1, src2, src3];

            unsafe {
                let (copied, truncated) =
                    copy_nonoverlapping_truncated_vectored_src(&mut dest[..5], &src);
                assert_eq!(copied, 5);
                assert_eq!(truncated, Err(CopyErr::Truncated));
                assert_eq!(slice_assume_init(&dest), b"abcde!");
            }
        }

        #[test]
        fn trailing_empty_chunk_no_truncation() {
            let mut dest = [MaybeUninit::uninit(); 3];
            let src1 = b"abc" as *const [u8];
            let src2 = b"" as *const [u8];
            let src = [src1, src2];

            unsafe {
                let (copied, truncated) =
                    copy_nonoverlapping_truncated_vectored_src(&mut dest, &src);
                assert_eq!(copied, 3);
                assert_eq!(truncated, Ok(()));
                assert_eq!(slice_assume_init(&dest), b"abc");
            }
        }

        #[test]
        fn test_copy_nonoverlapping_truncated_vectored_src_empty_dest() {
            let mut dest: [MaybeUninit<u8>; 0] = [];
            let src1 = b"abc" as *const [u8];
            let src = [src1];

            unsafe {
                let (copied, truncated) =
                    copy_nonoverlapping_truncated_vectored_src(&mut dest, &src);
                assert_eq!(copied, 0);
                assert_eq!(truncated, Err(CopyErr::Truncated));
            }
        }

        #[test]
        fn test_copy_nonoverlapping_truncated_vectored_src_empty_src() {
            let mut dest = [MaybeUninit::uninit(); 10];
            let src: [*const [u8]; 0] = [];
            unsafe {
                let (copied, truncated) =
                    copy_nonoverlapping_truncated_vectored_src(&mut dest, &src);
                assert_eq!(copied, 0);
                assert_eq!(truncated, Ok(()));
            }
        }

        #[test]
        fn chunk_overlaps_dest() {
            let mut buf: [MaybeUninit<u8>; 8] = b"abcdefgh".map(MaybeUninit::new);
            unsafe {
                let dest: *mut [MaybeUninit<u8>] = &mut buf[..6];
                let src: [*const [u8]; 2] = [b"xyz", slice_assume_init(&buf[5..])];

                assert_eq!(
                    copy_nonoverlapping_truncated_vectored_src(dest, &src),
                    (3, Err(CopyErr::Overlap))
                );
                assert_eq!(slice_assume_init(&buf), b"xyzdefgh");
            }
        }

        #[test]
        fn chunk_adjacent_to_dest() {
            let mut buf: [MaybeUninit<u8>; 8] = b"abcdefgh".map(MaybeUninit::new);
            unsafe {
                let (dest, rest) = buf.split_at_mut(5);
                let src: [*const [u8]; 2] = [b"xy", slice_assume_init(rest)];

                assert_eq!(
                    copy_nonoverlapping_truncated_vectored_src(dest, &src),
                    (5, Ok(()))
                );
                assert_eq!(slice_assume_init(&buf), b"xyfghfgh");
            }
        }

        #[test]
        fn src_array_overlaps_dest() {
            const SRC_SIZE: usize = size_of::<[*const [u8]; 2]>();
            union Buf {
                src: [*const [u8]; 2],
                bytes: [MaybeUninit<u8>; SRC_SIZE],
            }
            let mut buf = Buf {
                src: [b"abc", b"def"],
            };
            unsafe {
                // dest is only the last byte of the src array.
                let dest: *mut [MaybeUninit<u8>] = &mut buf.bytes[SRC_SIZE - 1..];
                let src: *const [*const [u8]] = &raw const buf.src;

                assert_eq!(
                    copy_nonoverlapping_truncated_vectored_src(dest, src),
                    (0, Err(CopyErr::Overlap))
                );
            }
        }

        #[test]
        fn src_array_adjacent_to_dest() {
            #[repr(C)]
            struct Buf {
                dest: [MaybeUninit<u8>; 8],
                src: [*const [u8]; 2],
            }
            let mut buf = Buf {
                dest: [MaybeUninit::uninit(); 8],
                src: [b"abc" as *const [u8], b"defg" as *const [u8]],
            };
            // The src array starts right after the end of dest.
            assert_eq!(core::mem::offset_of!(Buf, src), size_of_val(&buf.dest));
            unsafe {
                assert_eq!(
                    copy_nonoverlapping_truncated_vectored_src(
                        &raw mut buf.dest,
                        &raw const buf.src
                    ),
                    (7, Ok(()))
                );
                assert_eq!(slice_assume_init(&buf.dest[..7]), b"abcdefg");
            }
        }
    }

    #[test]
    fn test_addr_range() {
        assert_eq!(
            addr_range(slice_from_raw_parts(without_provenance::<u8>(0x2000), 0)),
            Some(0x2000..0x2000),
        );

        assert_eq!(
            addr_range(slice_from_raw_parts(without_provenance::<u8>(0x3000), 5)),
            Some(0x3000..0x3005),
        );

        assert_eq!(
            addr_range(slice_from_raw_parts(without_provenance::<u32>(0x4000), 3)),
            Some(0x4000..0x400c),
        );

        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u8>(usize::MAX),
                1
            )),
            None,
        );

        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u8>(usize::MAX),
                usize::MAX
            )),
            None,
        );

        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0x5000),
                usize::MAX
            )),
            None,
        );

        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0),
                0x3fff_ffff_ffff_ffff
            )),
            Some(0..0xffff_ffff_ffff_fffc),
        );

        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0),
                0x4000_0000_0000_0000
            )),
            None,
        );

        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0x8000_0000_0000_0000),
                0x1fff_ffff_ffff_ffff
            )),
            Some(0x8000_0000_0000_0000..0xffff_ffff_ffff_fffc),
        );

        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0x8000_0000_0000_0000),
                0x2000_0000_0000_0000
            )),
            None,
        );

        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0xffff_ffff_ffff_fffc),
                0
            )),
            Some(0xffff_ffff_ffff_fffc..0xffff_ffff_ffff_fffc),
        );

        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0xffff_ffff_ffff_ffff),
                0
            )),
            Some(0xffff_ffff_ffff_ffff..0xffff_ffff_ffff_ffff),
        );

        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0xffff_ffff_ffff_fffc),
                1
            )),
            None
        );

        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(usize::MAX - 3),
                1
            )),
            None,
        );

        #[cfg(target_pointer_width = "64")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u8>(usize::MAX - 1),
                1
            )),
            Some(0xffff_ffff_ffff_fffe..0xffff_ffff_ffff_ffff),
        );

        #[cfg(target_pointer_width = "32")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0),
                0x3fff_ffff
            )),
            Some(0..0xffff_fffc),
        );

        #[cfg(target_pointer_width = "32")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0),
                0x4000_0000
            )),
            None,
        );

        #[cfg(target_pointer_width = "32")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0x8000_0000),
                0x1fff_ffff
            )),
            Some(0x8000_0000..0xffff_fffc),
        );

        #[cfg(target_pointer_width = "32")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0x8000_0000),
                0x2000_0000
            )),
            None,
        );

        #[cfg(target_pointer_width = "32")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0xffff_fffc),
                0
            )),
            Some(0xffff_fffc..0xffff_fffc),
        );

        #[cfg(target_pointer_width = "32")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0xffff_ffff),
                0
            )),
            Some(0xffff_ffff..0xffff_ffff),
        );

        #[cfg(target_pointer_width = "32")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(0xffff_fffc),
                1
            )),
            None,
        );

        #[cfg(target_pointer_width = "32")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u32>(usize::MAX - 3),
                1
            )),
            None,
        );

        #[cfg(target_pointer_width = "32")]
        assert_eq!(
            addr_range(slice_from_raw_parts(
                without_provenance::<u8>(usize::MAX - 1),
                1
            )),
            Some(0xffff_fffe..0xffff_ffff),
        );
    }

    #[test]
    fn test_copy_overlap() {
        let mut buf: [MaybeUninit<u8>; 8] = b"abcdefgh".map(MaybeUninit::new);
        unsafe {
            let dest: *mut [MaybeUninit<u8>] = &mut buf[..4];
            let src: *const [u8] = slice_assume_init(&buf[3..7]);
            assert_eq!(
                copy_nonoverlapping_truncated(dest, src),
                Err(CopyErr::Overlap)
            );
            assert_eq!(slice_assume_init(&buf), b"abcdefgh");
        }
    }

    #[test]
    fn test_copy_adjacent() {
        let mut buf: [MaybeUninit<u8>; 8] = b"abcdefgh".map(MaybeUninit::new);
        unsafe {
            let (dest, src) = buf.split_at_mut(4);
            assert_eq!(
                copy_nonoverlapping_truncated(dest, slice_assume_init(src)),
                Ok(())
            );
            assert_eq!(slice_assume_init(&buf), b"efghefgh");
        }
    }

    #[test]
    fn test_disjoint_slices() {
        fn bytes(start: usize, len: usize) -> *const [u8] {
            slice_from_raw_parts(without_provenance(start), len)
        }

        // Separate
        assert!(disjoint_slices(bytes(0x1000, 4), bytes(0x2000, 4)));

        // Adjacent
        assert!(disjoint_slices(bytes(0x1000, 4), bytes(0x1004, 4)));
        assert!(disjoint_slices(bytes(0x1004, 4), bytes(0x1000, 4)));

        // Overlapping by one byte
        assert!(!disjoint_slices(bytes(0x1000, 5), bytes(0x1004, 4)));
        assert!(!disjoint_slices(bytes(0x1004, 4), bytes(0x1000, 5)));

        // One contains the other
        assert!(!disjoint_slices(bytes(0x1000, 16), bytes(0x1004, 4)));
        assert!(!disjoint_slices(bytes(0x1004, 4), bytes(0x1000, 16)));

        // Identical
        assert!(!disjoint_slices(bytes(0x1000, 4), bytes(0x1000, 4)));

        // Empty slices are always disjoint
        assert!(disjoint_slices(bytes(0x1002, 0), bytes(0x1000, 4)));
        assert!(disjoint_slices(bytes(0x1000, 4), bytes(0x1002, 0)));
        assert!(disjoint_slices(bytes(0x1000, 0), bytes(0x1000, 0)));

        // Slices that wrap around the address space are never disjoint
        assert!(!disjoint_slices(bytes(usize::MAX, 1), bytes(0x1000, 4)));
        assert!(!disjoint_slices(bytes(0x1000, 4), bytes(usize::MAX, 1)));
        assert!(!disjoint_slices(bytes(usize::MAX, 1), bytes(0x1000, 0)));

        // Lengths are scaled by the element size
        let words = slice_from_raw_parts(without_provenance::<u32>(0x1000), 2);
        assert!(!disjoint_slices(words, bytes(0x1007, 1)));
        assert!(disjoint_slices(words, bytes(0x1008, 1)));
    }
}
