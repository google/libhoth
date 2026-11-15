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

/// Copies all bytes from `src` to the start of `dest``. If dest isn't big enough for
/// all of src, truncate.
///
/// # Safety
///
/// Caller must meet all the safety requirements of
/// `core::ptr::copy_nonoverlapping`. The caller must guarantees that `src` and
/// `dest` are valid and do not overlap.
#[inline(always)]
pub unsafe fn copy_nonoverlapping_truncated(dest: *mut [MaybeUninit<u8>], src: *const [u8]) {
    unsafe {
        copy_nonoverlapping(
            src.cast::<u8>(),
            dest.cast::<u8>(),
            cmp::min(src.len(), dest.len()),
        );
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Truncated {
    No,
    Yes,
}

/// Copies all bytes from `src` to the start of `dest`. If dest isn't big enough for
/// all of src, truncate. `src` is a slice of slices, and each inner slice is
/// copied in order until `dest` is full or all `src` slices have been copied.
///
/// The return value is the number of bytes copied
///
/// # Safety
///
/// Caller must meet all the safety requirements of
/// `core::ptr::copy_nonoverlapping`. The caller must guarantees that `src` and
/// `dest` are valid and do not overlap.
#[inline(always)]
pub unsafe fn copy_nonoverlapping_truncated_vectored_src(
    dest_buf: *mut [MaybeUninit<u8>],
    src: *const [*const [u8]],
) -> (usize, Truncated) {
    if src.len() == 0 {
        // Required to prevent undefined behavior during &*src in case src is
        // null.
        return (0, Truncated::No);
    }
    unsafe {
        let mut truncated = Truncated::No;
        let mut dest: *mut u8 = dest_buf.cast();
        let dest_end = dest.add(dest_buf.len());
        for &src_chunk in &*src {
            let dest_remaining = dest_end.offset_from_unsigned(dest);
            let chunk_len = min(dest_remaining, src_chunk.len());
            copy_nonoverlapping(src_chunk.cast::<u8>(), dest, chunk_len);
            dest = dest.add(chunk_len);
            if chunk_len != src_chunk.len() {
                truncated = Truncated::Yes;
                break;
            }
        }
        (dest.offset_from_unsigned(dest_buf.cast::<u8>()), truncated)
    }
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
            copy_nonoverlapping_truncated(&mut dest, b"Hello world");
            assert_eq!(slice_assume_init(&dest[..11]), b"Hello world");
        }
    }

    #[test]
    fn test_copy_prefix_overlapping_truncation() {
        let mut dest = [MaybeUninit::uninit(); 5];
        unsafe {
            copy_nonoverlapping_truncated(&mut dest, b"Hello world");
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
                assert_eq!(truncated, Truncated::No);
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
                assert_eq!(truncated, Truncated::No);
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
                assert_eq!(truncated, Truncated::Yes);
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
                assert_eq!(truncated, Truncated::Yes);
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
                assert_eq!(truncated, Truncated::No);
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
                assert_eq!(truncated, Truncated::Yes);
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
                assert_eq!(truncated, Truncated::No);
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
}
