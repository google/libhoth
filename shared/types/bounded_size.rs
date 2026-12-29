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

pub trait UnsignedInt: private::Sealed {
    const MAX: usize;
}

impl UnsignedInt for u8 {
    const MAX: usize = u8::MAX as usize;
}
impl UnsignedInt for u16 {
    const MAX: usize = u16::MAX as usize;
}
impl UnsignedInt for usize {
    const MAX: usize = usize::MAX;
}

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
        const {
            assert!(LEN <= T::MAX, "LEN cannot exceed the integer's max value");
        }
        if usize::from(val) > LEN {
            return None;
        }
        Some(Self(val))
    }

    #[inline(always)]
    pub fn get(self) -> T {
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
    fn test_u8_basics() {
        assert_eq!(BoundedSize::<100, u8>::new(100), Some(BoundedSize(100)));
        assert_eq!(BoundedSize::<100, u8>::new(101), None);
        assert_eq!(BoundedSize::<100, u8>::new(100).unwrap().get(), 100);
        assert_eq!(BoundedSize::<100, u8>::new(99).unwrap().get(), 99);
        assert_eq!(BoundedSize::<100, u8>::new(25).unwrap().get(), 25);
    }

    #[test]
    fn test_u16_basics() {
        assert_eq!(BoundedSize::<1000, u16>::new(1000), Some(BoundedSize(1000)));
        assert_eq!(BoundedSize::<1000, u16>::new(1001), None);
        assert_eq!(BoundedSize::<1000, u16>::new(1000).unwrap().get(), 1000);
        assert_eq!(BoundedSize::<1000, u16>::new(999).unwrap().get(), 999);
        assert_eq!(BoundedSize::<1000, u16>::new(250).unwrap().get(), 250);
    }

    #[test]
    fn test_usize_basics() {
        assert_eq!(
            BoundedSize::<70000, usize>::new(70000),
            Some(BoundedSize(70000))
        );
        assert_eq!(BoundedSize::<70000, usize>::new(70001), None);
        assert_eq!(
            BoundedSize::<70000, usize>::new(70000).unwrap().get(),
            70000
        );
        assert_eq!(
            BoundedSize::<70000, usize>::new(69999).unwrap().get(),
            69999
        );
        assert_eq!(BoundedSize::<70000, usize>::new(25).unwrap().get(), 25);
    }

    #[test]
    fn test_len_zero() {
        assert_eq!(BoundedSize::<0, u8>::new(0), Some(BoundedSize(0)));
        assert_eq!(BoundedSize::<0, u8>::new(1), None);
    }

    #[test]
    fn test_len_one() {
        assert_eq!(BoundedSize::<1, u8>::new(0), Some(BoundedSize(0)));
        assert_eq!(BoundedSize::<1, u8>::new(1), Some(BoundedSize(1)));
        assert_eq!(BoundedSize::<1, u8>::new(2), None);
    }

    #[test]
    fn test_min_value() {
        assert_eq!(BoundedSize::<100, u8>::new(0), Some(BoundedSize(0)));
    }

    #[test]
    fn test_max_len_for_u8() {
        assert_eq!(
            BoundedSize::<{ u8::MAX as usize }, u8>::new(u8::MAX),
            Some(BoundedSize(u8::MAX))
        );
        assert_eq!(
            BoundedSize::<{ u8::MAX as usize }, u8>::new(u8::MAX)
                .unwrap()
                .get(),
            u8::MAX
        );
    }

    #[test]
    fn test_max_len_for_u16() {
        assert_eq!(
            BoundedSize::<{ u16::MAX as usize }, u16>::new(u16::MAX),
            Some(BoundedSize(u16::MAX))
        );
        assert_eq!(
            BoundedSize::<{ u16::MAX as usize }, u16>::new(u16::MAX)
                .unwrap()
                .get(),
            u16::MAX
        );
    }

    #[test]
    fn test_max_len_for_usize() {
        assert_eq!(
            BoundedSize::<{ usize::MAX }, usize>::new(usize::MAX),
            Some(BoundedSize(usize::MAX))
        );
        assert_eq!(
            BoundedSize::<{ usize::MAX }, usize>::new(0),
            Some(BoundedSize(0))
        );
    }

    #[test]
    fn test_len_near_u8_max() {
        const NEAR_U8_MAX: usize = (u8::MAX - 1) as usize;
        assert_eq!(
            BoundedSize::<NEAR_U8_MAX, u8>::new(u8::MAX - 1),
            Some(BoundedSize(254))
        );
        assert_eq!(BoundedSize::<NEAR_U8_MAX, u8>::new(u8::MAX), None);
    }

    #[test]
    fn test_len_near_u16_max() {
        const NEAR_U16_MAX: usize = (u16::MAX - 1) as usize;
        assert_eq!(
            BoundedSize::<NEAR_U16_MAX, u16>::new(u16::MAX - 1),
            Some(BoundedSize(65534))
        );
        assert_eq!(BoundedSize::<NEAR_U16_MAX, u16>::new(u16::MAX), None);
    }

    #[test]
    fn test_len_near_usize_max() {
        const NEAR_USIZE_MAX: usize = usize::MAX - 1;
        assert_eq!(
            BoundedSize::<NEAR_USIZE_MAX, usize>::new(usize::MAX - 1),
            Some(BoundedSize(usize::MAX - 1))
        );
        assert_eq!(BoundedSize::<NEAR_USIZE_MAX, usize>::new(usize::MAX), None);
    }
}
