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

use core::ops::Add;
use core::ops::Mul;
use core::ops::Sub;

use ufmt::uDisplay;
use ufmt::uwrite;

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]

/// Represents a specific point in time, measured in ticks of a clock with a
/// nominal frequency of `FREQ` Hz. The "epoch" is implementation-defined, but
/// often the time at which the device was powered on.
///
/// This struct is generic over the clock frequency `FREQ`, allowing for
/// type-safe operations with different time bases.
#[derive(Debug)]
pub struct Instant<const FREQ: u32>(pub u64);
impl<const FREQ: u32> Instant<FREQ> {
    pub const MAX: Self = Self(u64::MAX);

    pub fn checked_add(self, val: Duration<FREQ>) -> Option<Self> {
        self.0.checked_add(val.0).map(Self)
    }
    pub fn checked_sub(self, val: Duration<FREQ>) -> Option<Self> {
        self.0.checked_sub(val.0).map(Self)
    }

    pub fn from_u32_pair(low: u32, high: u32) -> Self {
        Self((low as u64) | ((high as u64) << 32))
    }

    pub fn low_bits(self) -> u32 {
        self.0 as u32
    }
    pub fn high_bits(self) -> u32 {
        (self.0 >> 32) as u32
    }
}
impl<const FREQ: u32> uDisplay for Instant<FREQ> {
    fn fmt<W>(&self, f: &mut ufmt::Formatter<'_, W>) -> Result<(), W::Error>
    where
        W: ufmt::uWrite + ?Sized,
    {
        // TODO: Rethink what this should look like...

        let integer = self.0 / 1_000_000;
        let fractional = self.0 % 1_000_000;
        uwrite!(f, "{}", integer)?;
        if fractional < 10 {
            uwrite!(f, ".00000{}", fractional)
        } else if fractional < 100 {
            uwrite!(f, ".0000{}", fractional)
        } else if fractional < 1000 {
            uwrite!(f, ".000{}", fractional)
        } else if fractional < 10000 {
            uwrite!(f, ".00{}", fractional)
        } else if fractional < 100000 {
            uwrite!(f, ".0{}", fractional)
        } else {
            uwrite!(f, ".{}", fractional)
        }
    }
}
impl<const FREQ: u32> Add<Duration<FREQ>> for Instant<FREQ> {
    type Output = Self;

    fn add(self, rhs: Duration<FREQ>) -> Self::Output {
        Instant(self.0 + rhs.0)
    }
}
impl<const FREQ: u32> Sub<Duration<FREQ>> for Instant<FREQ> {
    type Output = Self;

    fn sub(self, rhs: Duration<FREQ>) -> Self::Output {
        Instant(self.0 - rhs.0)
    }
}

/// Represents a duration of time, measured in ticks of a clock with a
/// nominal frequency of `FREQ` Hz.
///
/// This struct is generic over the clock frequency `FREQ`, allowing for
/// type-safe operations with different time bases.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Duration<const FREQ: u32>(pub u64);
impl<const FREQ: u32> Add<Instant<FREQ>> for Duration<FREQ> {
    type Output = Instant<FREQ>;

    fn add(self, rhs: Instant<FREQ>) -> Self::Output {
        Instant(self.0.wrapping_add(rhs.0))
    }
}
impl<const FREQ: u32> Add<Self> for Duration<FREQ> {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        Duration(self.0.wrapping_add(rhs.0))
    }
}
impl<const FREQ: u32> Sub<Self> for Duration<FREQ> {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        Duration(self.0.wrapping_sub(rhs.0))
    }
}
impl<const FREQ: u32> Mul<u64> for Duration<FREQ> {
    type Output = Self;

    fn mul(self, rhs: u64) -> Self::Output {
        Duration(self.0.wrapping_mul(rhs))
    }
}
impl<const FREQ: u32> Mul<Duration<FREQ>> for u64 {
    type Output = Duration<FREQ>;

    fn mul(self, rhs: Duration<FREQ>) -> Self::Output {
        Duration(rhs.0.wrapping_mul(self))
    }
}

/// Represents a duration of time, measured in nanoseconds.
///
/// This is a convenience type alias for `Duration<1_000_000_000>`.
pub type Nanoseconds = Duration<1_000_000_000>;
#[allow(non_snake_case)]
pub fn Nanoseconds(val: u64) -> Nanoseconds {
    Duration(val)
}

/// Represents a duration of time, measured in microseconds.
///
/// This is a convenience type alias for `Duration<1_000_000>`.
pub type Microseconds = Duration<1_000_000>;
#[allow(non_snake_case)]
pub fn Microseconds(val: u64) -> Microseconds {
    Duration(val)
}

/// Represents a duration of time, measured in milliseconds.
///
/// This is a convenience type alias for `Duration<1_000>`.
pub type Milliseconds = Duration<1_000>;
#[allow(non_snake_case)]
pub fn Milliseconds(val: u64) -> Milliseconds {
    Duration(val)
}

#[cfg(test)]
mod test {
    use ufmt::uWrite;

    use super::*;

    fn to_string(t: impl uDisplay) -> String {
        struct MyString(String);
        impl uWrite for MyString {
            type Error = ();

            fn write_str(&mut self, s: &str) -> Result<(), Self::Error> {
                core::fmt::Write::write_str(&mut self.0, s).unwrap();
                Ok(())
            }
        }
        let mut result = MyString(String::new());
        uwrite!(&mut result, "{}", t).unwrap();
        result.0
    }

    #[test]
    fn test_instant_format() {
        fn instant(val: u64) -> Instant<1_000_000> {
            Instant(val)
        }
        assert_eq!("0.000000", to_string(instant(0)));
        assert_eq!("0.000001", to_string(instant(1)));
        assert_eq!("0.000010", to_string(instant(10)));
        assert_eq!("0.000099", to_string(instant(99)));
        assert_eq!("0.000100", to_string(instant(100)));
        assert_eq!("0.000999", to_string(instant(999)));
        assert_eq!("0.001000", to_string(instant(1000)));
        assert_eq!("0.009999", to_string(instant(9999)));
        assert_eq!("0.010000", to_string(instant(10000)));
        assert_eq!("0.099999", to_string(instant(99999)));
        assert_eq!("0.100000", to_string(instant(100000)));
        assert_eq!("0.999999", to_string(instant(999999)));
        assert_eq!("1.000000", to_string(instant(1000000)));
        assert_eq!("9.999999", to_string(instant(9999999)));
        assert_eq!("10.000000", to_string(instant(10000000)));
        assert_eq!("99.999999", to_string(instant(99999999)));
        assert_eq!("100.000000", to_string(instant(100000000)));
        assert_eq!("999.999999", to_string(instant(999999999)));
        assert_eq!("1000.000000", to_string(instant(1000000000)));
        assert_eq!("9999.999999", to_string(instant(9999999999)));
        assert_eq!("10000.000000", to_string(instant(10000000000)));
        assert_eq!("99999.999999", to_string(instant(99999999999)));
    }
}
