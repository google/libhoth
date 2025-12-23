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

mod private {
    pub trait Sealed {}

    impl Sealed for u8 {}
    impl Sealed for u16 {}
    impl Sealed for usize {}
}

pub trait UnsignedInt: private::Sealed + Ord {}

impl UnsignedInt for u8 {}
impl UnsignedInt for u16 {}
impl UnsignedInt for usize {}

// WARNING: Do not derive any zero-copy derives on this type, since this can
// allow the construction of this type that violates the sizes invariant
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedSize<const LEN: usize, T>(T);

impl<const LEN: usize, T> BoundedSize<LEN, T>
where
    usize: From<T>, // Required for comparison with `LEN`
    // `T` must satisfy `UnsignedInt` since the current logic is implemented
    // only for unsigned integers
    T: UnsignedInt + Copy,
{
    #[inline(always)]
    pub fn new(val: T) -> Option<Self> {
        if usize::from(val) > LEN {
            return None;
        }

        Some(Self(val))
    }

    #[inline(always)]
    pub fn get(&self) -> T {
        unsafe {
            // SAFETY:
            // - Field `0` has value `<= LEN` since `new` would have returned
            // `None` otherwise, and nobody else should be able to (safely)
            // modify the value in field `0` after creating `self` using `new`
            core::hint::assert_unchecked(usize::from(self.0) <= LEN);
        }
        self.0
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    pub fn test() {
        assert_eq!(BoundedSize::<100, usize>::new(100), Some(BoundedSize(100)));
        assert_eq!(BoundedSize::<100, usize>::new(101), None);
        assert_eq!(BoundedSize::<100, usize>::new(100).unwrap().get(), 100);
        assert_eq!(BoundedSize::<100, usize>::new(25).unwrap().get(), 25);

        assert_eq!(
            BoundedSize::<300, u8>::new(u8::MAX),
            Some(BoundedSize(u8::MAX))
        );
        assert_eq!(BoundedSize::<100, u8>::new(101), None);
        assert_eq!(BoundedSize::<300, u8>::new(u8::MAX).unwrap().get(), u8::MAX);
        assert_eq!(BoundedSize::<100, u8>::new(25).unwrap().get(), 25);

        assert_eq!(
            BoundedSize::<100_000, u16>::new(u16::MAX),
            Some(BoundedSize(u16::MAX))
        );
        assert_eq!(BoundedSize::<1000, u16>::new(1001), None);
        assert_eq!(
            BoundedSize::<100_000, u16>::new(u16::MAX).unwrap().get(),
            u16::MAX
        );
        assert_eq!(BoundedSize::<1000, u16>::new(250).unwrap().get(), 250);
    }
}
