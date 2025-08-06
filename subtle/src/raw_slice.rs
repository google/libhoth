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

use core::cmp;
use core::mem::MaybeUninit;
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
            src as *const u8,
            dest as *mut u8,
            cmp::min(src.len(), dest.len()),
        );
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::slice_assume_init;

    // To test for undefined behavior, run these tests under MIRI
    // with `cargo +nightly miri test`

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
}
