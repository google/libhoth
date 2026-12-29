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

// For additional assurance, test under Miri with:
// ```
// rustup toolchain install nightly --component miri
// cargo +nightly miri test
// ```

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

/// Reinterprets a mutable reference to a `MaybeUninit<T>` as a mutable slice of
/// `MaybeUninit<u8>`.
pub fn maybeuninit_as_mut_bytes<T: zerocopy::IntoBytes + zerocopy::FromBytes>(
    mu: &mut MaybeUninit<T>,
) -> &mut [MaybeUninit<u8>] {
    unsafe {
        slice::from_raw_parts_mut(
            mu.as_mut_ptr().cast::<MaybeUninit<u8>>(),
            mem::size_of::<T>(),
        )
    }
}

/// Like [`maybeuninit_as_mut_bytes`], but for types that are only
/// `TryFromBytes`.
///
/// Writing bytes through the returned slice is always sound, but unlike the
/// `FromBytes` variant, a fully-written `mu` is NOT necessarily a valid `T`.
/// Callers must validate the written bytes (e.g. with `T::try_ref_from_bytes`)
/// before calling `assume_init()` on `mu`.
pub fn maybeuninit_as_mut_bytes_unvalidated<T: zerocopy::TryFromBytes>(
    mu: &mut MaybeUninit<T>,
) -> &mut [MaybeUninit<u8>] {
    // SAFETY: `MaybeUninit<T>` has no validity invariant, so any byte
    // pattern (including uninit bytes) may be written through this view.
    unsafe {
        slice::from_raw_parts_mut(
            mu.as_mut_ptr().cast::<MaybeUninit<u8>>(),
            mem::size_of::<T>(),
        )
    }
}

/// Reinterprets an immutable reference to a `MaybeUninit<T>` as an immutable slice of
/// `MaybeUninit<u8>`.
pub fn maybeuninit_as_bytes<T: zerocopy::IntoBytes + zerocopy::Immutable>(
    mu: &MaybeUninit<T>,
) -> &[MaybeUninit<u8>] {
    unsafe { slice::from_raw_parts(mu.as_ptr().cast::<MaybeUninit<u8>>(), mem::size_of::<T>()) }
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

    #[test]
    fn test_maybeuninit_as_mut_bytes() {
        let mut mu = MaybeUninit::<u32>::uninit();
        let bytes = maybeuninit_as_mut_bytes(&mut mu);
        assert_eq!(bytes.len(), 4);
        for (i, b) in bytes.iter_mut().enumerate() {
            b.write(i as u8);
        }
        // SAFETY: All bytes of `mu` have been fully initialized above
        let val = unsafe { mu.assume_init() };
        assert_eq!(val, u32::from_ne_bytes([0, 1, 2, 3]));
    }

    #[test]
    fn test_maybeuninit_as_mut_bytes_unvalidated() {
        use zerocopy::TryFromBytes;

        let mut mu = MaybeUninit::<bool>::uninit();
        for (byte, expected) in [(0u8, Some(false)), (1, Some(true)), (2, None)] {
            let bytes = maybeuninit_as_mut_bytes_unvalidated(&mut mu);
            assert_eq!(bytes.len(), 1);
            bytes[0].write(byte);
            // SAFETY: All bytes of the slice have been initialized above.
            let init: &[u8] = unsafe { slice_assume_init(bytes) };
            assert_eq!(
                bool::try_read_from_bytes(init).ok(),
                expected,
                "byte {byte}"
            );
            if let Some(expected) = expected {
                // SAFETY: The bytes of `mu` were validated as a `bool` above.
                assert_eq!(unsafe { mu.assume_init() }, expected, "byte {byte}");
            }
        }
    }

    #[test]
    fn test_maybeuninit_as_bytes() {
        let mu = MaybeUninit::<u32>::new(u32::from_ne_bytes([10, 20, 30, 40]));
        let bytes = maybeuninit_as_bytes(&mu);
        assert_eq!(bytes.len(), 4);
        // SAFETY: All bytes of `mu` have been fully initialized above
        let init_bytes: &[u8] = unsafe { slice_assume_init(bytes) };
        assert_eq!(init_bytes, &[10, 20, 30, 40]);
    }
}
