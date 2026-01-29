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

use core::mem;
use core::mem::MaybeUninit;
use core::slice;

pub mod aligned_bytes;
mod power_of_2;
pub mod raw_slice;

pub use power_of_2::PowerOf2Usize;

/// Replace with `MaybeUninit::slice_assume_init_ref` once that is stabilized.`
///
/// # Safety
///
/// The caller must guarantee all elements of `slice` are in an initialized
/// state, or undefined behavior is possible.
#[inline(always)]
pub unsafe fn slice_assume_init<T>(slice: &[MaybeUninit<T>]) -> &[T] {
    // SAFETY: This is safe because `MaybeUninit<T> has the same layout as `T`
    // (https://doc.rust-lang.org/std/mem/union.MaybeUninit.html#layout-1),
    // and the caller guarantees that `slice` is initialized.
    unsafe { &*(slice as *const [MaybeUninit<T>] as *const [T]) }
}

/// Gets a mutable reference to the initialized form of `slice` (must have been
/// previously initialized).
///
/// Replace with `slice::assume_init_mut` once that has stabilized.
///
/// # Safety
///
/// The caller must guarantee all elements of `slice` are in an initialized
/// state, or undefined behavior is possible.
#[inline(always)]
pub unsafe fn slice_assume_init_mut<T>(slice: &mut [MaybeUninit<T>]) -> &mut [T] {
    // SAFETY: This is safe because `MaybeUninit<T> has the same layout as `T`
    // (https://doc.rust-lang.org/std/mem/union.MaybeUninit.html#layout-1),
    // and the caller guarantees that `slice` is initialized.
    unsafe { &mut *(slice as *mut [MaybeUninit<T>] as *mut [T]) }
}

/// Same as zerocopy::IntoBytes::as_bytes(), but available from a const context.
pub const fn as_bytes<T: zerocopy::IntoBytes + zerocopy::Immutable>(val: &T) -> &[u8] {
    let len = mem::size_of_val(val);
    let ptr: *const T = val;
    // Safety:
    unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) }
}

/// Same as zerocopy::IntoBytes::as_mut_bytes(), but available from a const context.
pub const fn as_mut_bytes<T: zerocopy::IntoBytes + zerocopy::FromBytes>(val: &mut T) -> &mut [u8] {
    let len = mem::size_of_val(val);
    let ptr: *mut T = val;
    // Safety:
    unsafe { slice::from_raw_parts_mut(ptr.cast::<u8>(), len) }
}

#[cfg(test)]
mod test {
    use core::mem::MaybeUninit;
    use core::ptr::copy_nonoverlapping;

    use super::*;

    #[test]
    fn test_slice_assume_init_mut() {
        let mut data = [MaybeUninit::<u8>::uninit(); 16];
        unsafe { copy_nonoverlapping(b"Hello".as_ptr(), data.as_mut_ptr() as *mut u8, 5) };
        let bytes: &mut [u8] = unsafe { slice_assume_init_mut(&mut data[2..5]) };
        assert_eq!(bytes, b"llo");
        bytes[2] = b'O';
        assert_eq!(unsafe { slice_assume_init(&data[..5]) }, b"HellO");
    }
}
