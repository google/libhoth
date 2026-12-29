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

use aligned::A4;
use aligned::Aligned;
use zerocopy::IntoBytes;

/// Converts a `&[u32; NUM_WORDS]` to a `&Aligned<A4, [u8; NUM_BYTES]>`.
///
/// # Panics
///
/// This function will panic at compile time if `NUM_BYTES` is not equal to `NUM_WORDS * 4`.
///
/// # Examples
///
/// ```
/// use aligned::{A4, Aligned};
/// use openprot_subtle::aligned_bytes;
///
/// let data: [u32; 2] = [0x01020304, 0x05060708];
/// let aligned_bytes: &Aligned<A4, [u8; 8]> = aligned_bytes::from_u32_array(&data);
/// assert_eq!(&aligned_bytes[..], &[0x04, 0x03, 0x02, 0x01, 0x08, 0x07, 0x06, 0x05]);
/// ```
///
/// ```compile_fail
/// use aligned::{A4, Aligned};
/// use openprot_subtle::aligned_bytes;
///
/// let data: [u32; 2] = [0x01020304, 0x05060708];
/// // This will panic at compile time because 7 != 2 * 4.
/// let aligned_bytes: &Aligned<A4, [u8; 7]> = aligned_bytes::from_u32_array(&data);
/// ```
pub fn from_u32_array<const NUM_WORDS: usize, const NUM_BYTES: usize>(
    buf: &[u32; NUM_WORDS],
) -> &Aligned<A4, [u8; NUM_BYTES]> {
    const { assert!(NUM_BYTES == NUM_WORDS * 4) };
    unsafe { &*(buf.as_ptr() as *const Aligned<A4, [u8; NUM_BYTES]>) }
}

/// Converts a `&mut [u32; NUM_WORDS]` to a `&mut Aligned<A4, [u8; NUM_BYTES]>`.
///
/// # Panics
///
/// This function will panic at compile time if `NUM_BYTES` is not equal to `NUM_WORDS * 4`.
///
/// # Examples
///
/// ```
/// use aligned::{A4, Aligned};
/// use openprot_subtle::aligned_bytes;
///
/// let mut data: [u32; 2] = [0x01020304, 0x05060708];
/// let aligned_bytes: &mut Aligned<A4, [u8; 8]> = aligned_bytes::from_u32_array_mut(&mut data);
/// aligned_bytes[0] = 0xAA;
/// aligned_bytes[1] = 0xBB;
/// assert_eq!(data, [0x0102BBAA, 0x05060708]);
/// ```
///
/// ```compile_fail
/// use aligned::{A4, Aligned};
/// use openprot_subtle::aligned_bytes;
///
/// let mut data: [u32; 2] = [0x01020304, 0x05060708];
/// // This will panic at compile time because 7 != 2 * 4.
/// let aligned_bytes: &mut Aligned<A4, [u8; 7]> = aligned_bytes::from_u32_array_mut(&mut data);
/// ```
pub fn from_u32_array_mut<const NUM_WORDS: usize, const NUM_BYTES: usize>(
    buf: &mut [u32; NUM_WORDS],
) -> &mut Aligned<A4, [u8; NUM_BYTES]> {
    const { assert!(NUM_BYTES == NUM_WORDS * 4) };
    unsafe { &mut *(buf.as_mut_ptr() as *mut Aligned<A4, [u8; NUM_BYTES]>) }
}

/// Converts a `&[u32]` to a `&Aligned<A4, [u8]>`.
///
/// # Examples
///
/// ```
/// use aligned::{A4, Aligned};
/// use openprot_subtle::aligned_bytes;
///
/// let data: &[u32] = &[0x01020304, 0x05060708];
/// let aligned_bytes: &Aligned<A4, [u8]> = aligned_bytes::from_u32_slice(data);
/// assert_eq!(<&[u8]>::from(&aligned_bytes), &[0x04, 0x03, 0x02, 0x01, 0x08, 0x07, 0x06, 0x05]);
/// ```
pub fn from_u32_slice(buf: &[u32]) -> &Aligned<A4, [u8]> {
    unsafe { &*((buf.as_bytes() as *const [u8]) as *const Aligned<A4, [u8]>) }
}

/// Converts a `&mut [u32]` to a `&mut Aligned<A4, [u8]>`.
///
/// # Examples
///
/// ```
/// use aligned::{A4, Aligned};
/// use openprot_subtle::aligned_bytes;
///
/// let mut data: [u32; 2] = [0x01020304, 0x05060708];
/// let aligned_bytes: &mut Aligned<A4, [u8]> = aligned_bytes::from_u32_slice_mut(&mut data);
/// assert_eq!(<&[u8]>::from(&aligned_bytes), &[0x04, 0x03, 0x02, 0x01, 0x08, 0x07, 0x06, 0x05]);
/// <&mut [u8]>::from(aligned_bytes)[0] = 0xAA;
/// <&mut [u8]>::from(aligned_bytes)[1] = 0xBB;
/// assert_eq!(data, [0x0102BBAA, 0x05060708]);
/// ```
pub fn from_u32_slice_mut(buf: &mut [u32]) -> &mut Aligned<A4, [u8]> {
    unsafe { &mut *((buf.as_mut_bytes() as *mut [u8]) as *mut Aligned<A4, [u8]>) }
}
