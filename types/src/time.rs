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
use core::ops::Div;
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
impl<const FREQ: u32> Duration<FREQ> {
    /// Creates a `Duration` from the specified number of seconds.
    ///
    /// Cannot panic or overflow because the input value is u32.
    pub const fn from_secs(secs: u32) -> Self {
        Self((secs as u64) * (FREQ as u64))
    }

    /// Creates a `Duration` from the specified number of milliseconds.
    ///
    /// Cannot panic or overflow because the input value is u32.
    pub const fn from_millis(millis: u32) -> Self {
        Self((millis as u64) * (FREQ as u64) / 1_000)
    }

    /// Creates a `Duration` from the specified number of microseconds.
    ///
    /// Cannot panic or overflow because the input value is u32.
    pub const fn from_micros(micros: u32) -> Self {
        Self((micros as u64) * (FREQ as u64) / 1_000_000)
    }

    /// Creates a `Duration` from the specified number of nanoseconds.
    ///
    /// Cannot panic or overflow because the input value is u32.
    pub const fn from_nanos(nanos: u32) -> Self {
        Self((nanos as u64) * (FREQ as u64) / 1_000_000_000)
    }

    /// Creates a `Duration` from the specified number of seconds.
    ///
    /// Returns `None` if the result would overflow.
    pub const fn from_secs_checked(secs: u64) -> Option<Self> {
        match secs.checked_mul(FREQ as u64) {
            Some(val) => Some(Self(val)),
            None => None,
        }
    }

    /// Creates a `Duration` from the specified number of milliseconds.
    ///
    /// Returns `None` if the result would overflow.
    pub const fn from_millis_checked(millis: u64) -> Option<Self> {
        match (millis as u128).checked_mul(FREQ as u128) {
            Some(val) => Self::from_u128_checked(val / 1000),
            None => None,
        }
    }

    /// Creates a `Duration` from the specified number of microseconds.
    ///
    /// Returns `None` if the result would overflow.
    pub const fn from_micros_checked(micros: u64) -> Option<Self> {
        match (micros as u128).checked_mul(FREQ as u128) {
            Some(val) => Self::from_u128_checked(val / 1_000_000),
            None => None,
        }
    }

    /// Creates a `Duration` from the specified number of nanoseconds.
    ///
    /// Returns `None` if the result would overflow.
    pub const fn from_nanos_checked(nanos: u64) -> Option<Self> {
        match (nanos as u128).checked_mul(FREQ as u128) {
            Some(val) => Self::from_u128_checked(val / 1_000_000_000),
            None => None,
        }
    }

    /// Creates a `Duration` representing the period of a given frequency,
    /// rounding to the closest representation.
    ///
    /// Returns `None` if the result would overflow or if `freq` is zero.
    pub const fn period_from_freq(freq: u64) -> Option<Self> {
        match rounded_div64(FREQ as u64, freq) {
            Some(val) => Some(Self(val)),
            None => None,
        }
    }

    /// Returns `None` if the result would overflow.
    pub const fn checked_add(self, other: Self) -> Option<Self> {
        match self.0.checked_add(other.0) {
            Some(val) => Some(Self(val)),
            None => None,
        }
    }

    /// Returns `None` if the result would overflow.
    pub const fn checked_sub(self, other: Self) -> Option<Self> {
        match self.0.checked_sub(other.0) {
            Some(val) => Some(Self(val)),
            None => None,
        }
    }

    const fn from_u128_checked(val: u128) -> Option<Self> {
        if val <= u64::MAX as u128 {
            Some(Self(val as u64))
        } else {
            None
        }
    }
}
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
impl<const FREQ: u32> Div<u64> for Duration<FREQ> {
    type Output = Self;

    fn div(self, rhs: u64) -> Self::Output {
        Self(self.0 / rhs)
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

/// Represents a duration of time, measured in seconds.
///
/// This is a convenience type alias for `Duration<1>`.
pub type Seconds = Duration<1>;
#[allow(non_snake_case)]
pub fn Seconds(val: u64) -> Seconds {
    Duration(val)
}

/// Represents a 32-bit duration of time, measured in ticks of a clock with a
/// nominal frequency of `FREQ` Hz.
///
/// This struct is generic over the clock frequency `FREQ`, allowing for
/// type-safe operations with different time bases.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Duration32<const FREQ: u32>(pub u32);
impl<const FREQ: u32> Duration32<FREQ> {
    /// Creates a `Duration` from the specified number of seconds.
    ///
    /// Returns `None` if the result would overflow.
    pub const fn from_secs_checked(secs: u32) -> Option<Self> {
        match secs.checked_mul(FREQ) {
            Some(val) => Some(Self(val)),
            None => None,
        }
    }

    /// Creates a `Duration` from the specified number of milliseconds.
    ///
    /// Returns `None` if the result would overflow.
    pub const fn from_millis_checked(millis: u32) -> Option<Self> {
        match (millis as u64).checked_mul(FREQ as u64) {
            Some(val) => Self::from_u64_checked(val / 1000),
            None => None,
        }
    }

    /// Creates a `Duration` from the specified number of microseconds.
    ///
    /// Returns `None` if the result would overflow.
    pub const fn from_micros_checked(micros: u32) -> Option<Self> {
        match (micros as u64).checked_mul(FREQ as u64) {
            Some(val) => Self::from_u64_checked(val / 1_000_000),
            None => None,
        }
    }

    /// Creates a `Duration` from the specified number of nanoseconds.
    ///
    /// Returns `None` if the result would overflow.
    pub const fn from_nanos_checked(nanos: u32) -> Option<Self> {
        match (nanos as u64).checked_mul(FREQ as u64) {
            Some(val) => Self::from_u64_checked(val / 1_000_000_000),
            None => None,
        }
    }

    /// Creates a `Duration` representing the period of a given frequency,
    /// rounding to the closest representation.
    ///
    /// Returns `None` if the result would overflow or if `freq` is zero.
    pub const fn period_from_freq(freq: u32) -> Option<Self> {
        match rounded_div32(FREQ, freq) {
            Some(val) => Some(Self(val)),
            None => None,
        }
    }

    /// Returns `None` if the result would overflow.
    pub const fn checked_add(self, other: Self) -> Option<Self> {
        match self.0.checked_add(other.0) {
            Some(val) => Some(Self(val)),
            None => None,
        }
    }

    /// Returns `None` if the result would overflow.
    pub const fn checked_sub(self, other: Self) -> Option<Self> {
        match self.0.checked_sub(other.0) {
            Some(val) => Some(Self(val)),
            None => None,
        }
    }

    const fn from_u64_checked(val: u64) -> Option<Self> {
        if val <= u32::MAX as u64 {
            Some(Self(val as u32))
        } else {
            None
        }
    }
}
impl<const FREQ: u32> Add<Duration32<FREQ>> for Duration32<FREQ> {
    type Output = Self;

    fn add(self, rhs: Duration32<FREQ>) -> Self::Output {
        Self(self.0.wrapping_add(rhs.0))
    }
}
impl<const FREQ: u32> Sub<Duration32<FREQ>> for Duration32<FREQ> {
    type Output = Self;

    fn sub(self, rhs: Duration32<FREQ>) -> Self::Output {
        Self(self.0.wrapping_sub(rhs.0))
    }
}
impl<const FREQ: u32> Mul<u32> for Duration32<FREQ> {
    type Output = Self;

    fn mul(self, rhs: u32) -> Self::Output {
        Self(self.0.wrapping_mul(rhs))
    }
}
impl<const FREQ: u32> Mul<Duration32<FREQ>> for u32 {
    type Output = Duration32<FREQ>;

    fn mul(self, rhs: Duration32<FREQ>) -> Self::Output {
        Duration32(rhs.0.wrapping_mul(self))
    }
}
impl<const FREQ: u32> Div<u32> for Duration32<FREQ> {
    type Output = Self;

    fn div(self, rhs: u32) -> Self::Output {
        Self(self.0 / rhs)
    }
}

impl<const FREQ: u32> From<Duration32<FREQ>> for Duration<FREQ> {
    fn from(value: Duration32<FREQ>) -> Self {
        Self(u64::from(value.0))
    }
}

#[inline(always)]
const fn rounded_div64(a: u64, b: u64) -> Option<u64> {
    let Some(mut result) = a.checked_div(b) else {
        return None;
    };
    let Some(rem) = a.checked_rem(b) else {
        return None;
    };
    if (rem as u128) * 2 >= (b as u128) {
        result += 1;
    }
    Some(result)
}

#[inline(always)]
const fn rounded_div32(a: u32, b: u32) -> Option<u32> {
    let Some(mut result) = a.checked_div(b) else {
        return None;
    };
    let Some(rem) = a.checked_rem(b) else {
        return None;
    };
    if (rem as u64 * 2) >= (b as u64) {
        result += 1;
    }
    Some(result)
}

/// Represents a duration of time, measured in seconds.
///
/// This is a convenience type alias for `Duration32<1>`.
pub type Seconds32 = Duration32<1>;
#[allow(non_snake_case)]
pub fn Seconds32(val: u32) -> Seconds32 {
    Duration32(val)
}

/// Represents a 32-bit duration of time, measured in milliseconds.
///
/// This is a convenience type alias for `Duration32<1_000>`.
pub type Milliseconds32 = Duration32<1_000>;
#[allow(non_snake_case)]
pub fn Milliseconds32(val: u32) -> Milliseconds32 {
    Duration32(val)
}

/// Represents a 32-bit duration of time, measured in microseconds.
///
/// This is a convenience type alias for `Duration32<1_000_000>`.
pub type Microseconds32 = Duration32<1_000_000>;
#[allow(non_snake_case)]
pub fn Microseconds32(val: u32) -> Microseconds32 {
    Duration32(val)
}

/// Represents a 32-bit duration of time, measured in nanoseconds.
///
/// This is a convenience type alias for `Duration32<1_000_000_000>`.
pub type Nanoseconds32 = Duration32<1_000_000_000>;
#[allow(non_snake_case)]
pub fn Nanoseconds32(val: u32) -> Nanoseconds32 {
    Duration32(val)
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

    #[test]
    fn test_duration_ops() {
        // Addition
        assert_eq!(Seconds(10) + Seconds(5), Seconds(15));
        assert_eq!(Seconds(u64::MAX - 2) + Seconds(5), Seconds(2)); // Wrapping add
        // Checked addition
        assert_eq!(Seconds(u64::MAX).checked_add(Seconds(1)), None);
        assert_eq!(Seconds(42).checked_add(Seconds(1)), Some(Seconds(43)));

        // Subtraction
        assert_eq!(Seconds(10) - Seconds(5), Seconds(5));
        assert_eq!(Seconds(2) - Seconds(5), Seconds(u64::MAX - 2)); // Wrapping sub
        // Checked subtraction
        assert_eq!(Seconds(1).checked_sub(Seconds(2)), None);
        assert_eq!(Seconds(5).checked_sub(Seconds(2)), Some(Seconds(3)));

        // Multiplication
        assert_eq!(Seconds(10) * 5, Seconds(50));
        assert_eq!(5 * Seconds(10), Seconds(50));
        assert_eq!(Seconds(u64::MAX) * 2, Seconds(u64::MAX - 1)); // Wrapping mul

        // Division
        assert_eq!(Seconds(10) / 5, Seconds(2));
        assert_eq!(Seconds(11) / 3, Seconds(3));
    }

    // generate test case for the new function on Duration
    #[test]
    #[rustfmt::skip]
    fn test_duration_from_checked() {
        // Test from_secs_checked

        assert_eq!(Nanoseconds::from_secs_checked(1), Some(Nanoseconds(1_000_000_000)));
        assert_eq!(Nanoseconds::from_secs_checked(42), Some(Nanoseconds(42_000_000_000)));
        assert_eq!(Nanoseconds::from_secs_checked(u64::MAX / 1_000_000_000), Some(Nanoseconds(18446744073000000000)));
        assert_eq!(Nanoseconds::from_secs_checked(u64::MAX / 1_000_000_000 + 1), None);
        assert_eq!(Nanoseconds::from_secs_checked(u64::MAX), None);

        assert_eq!(Microseconds::from_secs_checked(1), Some(Microseconds(1_000_000)));
        assert_eq!(Microseconds::from_secs_checked(42), Some(Microseconds(42_000_000)));
        assert_eq!(Microseconds::from_secs_checked(u64::MAX / 1_000_000), Some(Microseconds(18446744073709000000)));
        assert_eq!(Microseconds::from_secs_checked(u64::MAX / 1_000_000 + 1), None);
        assert_eq!(Microseconds::from_secs_checked(u64::MAX), None);

        assert_eq!(Milliseconds::from_secs_checked(1), Some(Milliseconds(1_000)));
        assert_eq!(Milliseconds::from_secs_checked(42), Some(Milliseconds(42_000)));
        assert_eq!(Milliseconds::from_secs_checked(u64::MAX / 1_000), Some(Milliseconds(18446744073709551000)));
        assert_eq!(Milliseconds::from_secs_checked(u64::MAX / 1_000 + 1), None);
        assert_eq!(Milliseconds::from_secs_checked(u64::MAX), None);

        assert_eq!(Seconds::from_secs_checked(1), Some(Seconds(1)));
        assert_eq!(Seconds::from_secs_checked(42), Some(Seconds(42)));
        assert_eq!(Seconds::from_secs_checked(u64::MAX), Some(Seconds(u64::MAX)));

        // Test from_millis_checked
        assert_eq!(Nanoseconds::from_millis_checked(1), Some(Nanoseconds(1_000_000)));
        assert_eq!(Nanoseconds::from_millis_checked(42), Some(Nanoseconds(42_000_000)));
        assert_eq!(Nanoseconds::from_millis_checked(u64::MAX / 1_000_000), Some(Nanoseconds(18446744073709000000)));
        assert_eq!(Nanoseconds::from_millis_checked(u64::MAX / 1_000_000 + 1), None);
        assert_eq!(Nanoseconds::from_millis_checked(u64::MAX), None);

        assert_eq!(Microseconds::from_millis_checked(1), Some(Microseconds(1_000)));
        assert_eq!(Microseconds::from_millis_checked(42), Some(Microseconds(42_000)));
        assert_eq!(Microseconds::from_millis_checked(u64::MAX / 1_000), Some(Microseconds(18446744073709551000)));
        assert_eq!(Microseconds::from_millis_checked(u64::MAX / 1_000 + 1), None);
        assert_eq!(Microseconds::from_millis_checked(u64::MAX), None);

        assert_eq!(Milliseconds::from_millis_checked(1), Some(Milliseconds(1)));
        assert_eq!(Milliseconds::from_millis_checked(42), Some(Milliseconds(42)));
        assert_eq!(Milliseconds::from_millis_checked(u64::MAX), Some(Milliseconds(u64::MAX)));

        assert_eq!(Seconds::from_millis_checked(1000), Some(Seconds(1)));
        assert_eq!(Seconds::from_millis_checked(42000), Some(Seconds(42)));
        assert_eq!(Seconds::from_millis_checked(u64::MAX), Some(Seconds(u64::MAX / 1000)));

        // test from_micros_checked
        assert_eq!(Nanoseconds::from_micros_checked(1), Some(Nanoseconds(1_000)));
        assert_eq!(Nanoseconds::from_micros_checked(42), Some(Nanoseconds(42_000)));
        assert_eq!(Nanoseconds::from_micros_checked(u64::MAX / 1_000), Some(Nanoseconds(18446744073709551000)));
        assert_eq!(Nanoseconds::from_micros_checked(u64::MAX / 1_000 + 1), None);
        assert_eq!(Nanoseconds::from_micros_checked(u64::MAX), None);

        assert_eq!(Microseconds::from_micros_checked(1), Some(Microseconds(1)));
        assert_eq!(Microseconds::from_micros_checked(42), Some(Microseconds(42)));
        assert_eq!(Microseconds::from_micros_checked(u64::MAX), Some(Microseconds(u64::MAX)));

        assert_eq!(Milliseconds::from_micros_checked(1000), Some(Milliseconds(1)));
        assert_eq!(Milliseconds::from_micros_checked(42000), Some(Milliseconds(42)));
        assert_eq!(Milliseconds::from_micros_checked(u64::MAX), Some(Milliseconds(u64::MAX / 1000)));

        assert_eq!(Seconds::from_micros_checked(1_000_000), Some(Seconds(1)));
        assert_eq!(Seconds::from_micros_checked(42_000_000), Some(Seconds(42)));
        assert_eq!(Seconds::from_micros_checked(u64::MAX), Some(Seconds(u64::MAX / 1_000_000)));

        // test from_nanos_checked
        assert_eq!(Nanoseconds::from_nanos_checked(1), Some(Nanoseconds(1)));
        assert_eq!(Nanoseconds::from_nanos_checked(42), Some(Nanoseconds(42)));
        assert_eq!(Nanoseconds::from_nanos_checked(u64::MAX), Some(Nanoseconds(u64::MAX)));

        assert_eq!(Microseconds::from_nanos_checked(1000), Some(Microseconds(1)));
        assert_eq!(Microseconds::from_nanos_checked(42000), Some(Microseconds(42)));
        assert_eq!(Microseconds::from_nanos_checked(u64::MAX), Some(Microseconds(u64::MAX / 1000)));

        assert_eq!(Milliseconds::from_nanos_checked(1_000_000), Some(Milliseconds(1)));
        assert_eq!(Milliseconds::from_nanos_checked(42_000_000), Some(Milliseconds(42)));
        assert_eq!(Milliseconds::from_nanos_checked(u64::MAX), Some(Milliseconds(u64::MAX / 1_000_000)));

        assert_eq!(Seconds::from_nanos_checked(1_000_000_000), Some(Seconds(1)));
        assert_eq!(Seconds::from_nanos_checked(42_000_000_000), Some(Seconds(42)));
        assert_eq!(Seconds::from_nanos_checked(u64::MAX), Some(Seconds(u64::MAX / 1_000_000_000)));

        // Test period_from_freq
        assert_eq!(Nanoseconds::period_from_freq(24_000_000), Some(Nanoseconds(42)));
        assert_eq!(Nanoseconds::period_from_freq(24_100_000), Some(Nanoseconds(41)));
        assert_eq!(Nanoseconds::period_from_freq(1_000_000_000), Some(Nanoseconds(1)));
        assert_eq!(Nanoseconds::period_from_freq(1), Some(Nanoseconds(1_000_000_000)));
        assert_eq!(Nanoseconds::period_from_freq(0), None);

        assert_eq!(Microseconds::period_from_freq(24_000), Some(Microseconds(42)));
        assert_eq!(Milliseconds::period_from_freq(24), Some(Milliseconds(42)));
    }

    #[test]
    #[rustfmt::skip]
    fn test_duration_from() {
        // Test from_secs
        assert_eq!(Nanoseconds::from_secs(1), Nanoseconds(1_000_000_000));
        assert_eq!(Nanoseconds::from_secs(42), Nanoseconds(42_000_000_000));
        assert_eq!(Nanoseconds::from_secs(0xffff_ffff_u32), Nanoseconds(4294967295000000000));

        assert_eq!(Microseconds::from_secs(1), Microseconds(1_000_000));
        assert_eq!(Microseconds::from_secs(42), Microseconds(42_000_000));
        assert_eq!(Microseconds::from_secs(0xffff_ffff_u32), Microseconds(4294967295000000));

        assert_eq!(Milliseconds::from_secs(1), Milliseconds(1_000));
        assert_eq!(Milliseconds::from_secs(42), Milliseconds(42_000));
        assert_eq!(Milliseconds::from_secs(0xffff_ffff_u32), Milliseconds(4294967295000));

        assert_eq!(Seconds::from_secs(1), Seconds(1));
        assert_eq!(Seconds::from_secs(42), Seconds(42));
        assert_eq!(Seconds::from_secs(0xffff_ffff_u32), Seconds(0xffff_ffff));

        // Test from_millis
        assert_eq!(Nanoseconds::from_millis(1), Nanoseconds(1_000_000));
        assert_eq!(Nanoseconds::from_millis(42), Nanoseconds(42_000_000));
        assert_eq!(Nanoseconds::from_millis(0xffff_ffff_u32), Nanoseconds(4294967295000000));

        assert_eq!(Microseconds::from_millis(1), Microseconds(1_000));
        assert_eq!(Microseconds::from_millis(42), Microseconds(42_000));
        assert_eq!(Microseconds::from_millis(0xffff_ffff_u32), Microseconds(4294967295000));

        assert_eq!(Milliseconds::from_millis(1), Milliseconds(1));
        assert_eq!(Milliseconds::from_millis(42), Milliseconds(42));
        assert_eq!(Milliseconds::from_millis(0xffff_ffff_u32), Milliseconds(0xffff_ffff));

        assert_eq!(Seconds::from_millis(1000), Seconds(1));
        assert_eq!(Seconds::from_millis(42000), Seconds(42));
        assert_eq!(Seconds::from_millis(0xffff_ffff_u32), Seconds(4_294_967));

        // Test from_micros
        assert_eq!(Nanoseconds::from_micros(1), Nanoseconds(1_000));
        assert_eq!(Nanoseconds::from_micros(42), Nanoseconds(42_000));
        assert_eq!(Nanoseconds::from_micros(0xffff_ffff_u32), Nanoseconds(4294967295000));

        assert_eq!(Microseconds::from_micros(1), Microseconds(1));
        assert_eq!(Microseconds::from_micros(42), Microseconds(42));
        assert_eq!(Microseconds::from_micros(0xffff_ffff_u32), Microseconds(0xffff_ffff));

        assert_eq!(Milliseconds::from_micros(1000), Milliseconds(1));
        assert_eq!(Milliseconds::from_micros(42000), Milliseconds(42));
        assert_eq!(Milliseconds::from_micros(0xffff_ffff_u32), Milliseconds(4_294_967));

        assert_eq!(Seconds::from_micros(1_000_000), Seconds(1));
        assert_eq!(Seconds::from_micros(42_000_000), Seconds(42));
        assert_eq!(Seconds::from_micros(0xffff_ffff_u32), Seconds(4_294));

        // Test from_nanos
        assert_eq!(Nanoseconds::from_nanos(1), Nanoseconds(1));
        assert_eq!(Nanoseconds::from_nanos(42), Nanoseconds(42));
        assert_eq!(Nanoseconds::from_nanos(0xffff_ffff_u32), Nanoseconds(0xffff_ffff));

        assert_eq!(Microseconds::from_nanos(1000), Microseconds(1));
        assert_eq!(Microseconds::from_nanos(42000), Microseconds(42));
        assert_eq!(Microseconds::from_nanos(0xffff_ffff_u32), Microseconds(4_294_967));

        assert_eq!(Milliseconds::from_nanos(1_000_000), Milliseconds(1));
        assert_eq!(Milliseconds::from_nanos(42_000_000), Milliseconds(42));
        assert_eq!(Milliseconds::from_nanos(0xffff_ffff_u32), Milliseconds(4_294));

        assert_eq!(Seconds::from_nanos(1_000_000_000), Seconds(1));
        assert_eq!(Seconds::from_nanos(3_650_000_000), Seconds(3));
        assert_eq!(Seconds::from_nanos(0xffff_ffff_u32), Seconds(4));
    }

    #[test]
    fn test_duration32_ops() {
        // Addition
        assert_eq!(Seconds32(10) + Seconds32(5), Seconds32(15));
        assert_eq!(Seconds32(u32::MAX - 2) + Seconds32(5), Seconds32(2)); // Wrapping add
        assert_eq!(Seconds32(u32::MAX).checked_add(Seconds32(1)), None);
        assert_eq!(Seconds32(42).checked_add(Seconds32(1)), Some(Seconds32(43)));

        // Subtraction
        assert_eq!(Seconds32(10) - Seconds32(5), Seconds32(5));
        assert_eq!(Seconds32(2) - Seconds32(5), Seconds32(0xfffffffd)); // Wrapping sub
        assert_eq!(Seconds32(2).checked_sub(Seconds32(3)), None);
        assert_eq!(Seconds32(5).checked_sub(Seconds32(2)), Some(Seconds32(3)));

        // Multiplication
        assert_eq!(Seconds32(10) * 5, Seconds32(50));
        assert_eq!(5 * Seconds32(10), Seconds32(50));
        assert_eq!(Seconds32(u32::MAX) * 2, Seconds32(0xffff_fffe)); // Wrapping mul

        // Division
        assert_eq!(Seconds32(10) / 5, Seconds32(2));
        assert_eq!(Seconds32(11) / 3, Seconds32(3));

        // Conversion
        assert_eq!(Seconds::from(Seconds32(10)), Seconds(10));
        assert_eq!(Nanoseconds::from(Nanoseconds32(100)), Nanoseconds(100));
        assert_eq!(
            Nanoseconds::from(Nanoseconds32(0xffff_ffff)),
            Nanoseconds(0xffff_ffff)
        );
    }

    #[test]
    #[rustfmt::skip]
    fn test_duration32_from_checked() {
        // Test from_secs_checked
        assert_eq!(Nanoseconds32::from_secs_checked(1), Some(Nanoseconds32(1_000_000_000)));
        assert_eq!(Nanoseconds32::from_secs_checked(4), Some(Nanoseconds32(4_000_000_000)));
        assert_eq!(Nanoseconds32::from_secs_checked(5), None); // 5 * 1_000_000_000 > u32::MAX

        assert_eq!(Microseconds32::from_secs_checked(1), Some(Microseconds32(1_000_000)));
        assert_eq!(Microseconds32::from_secs_checked(42), Some(Microseconds32(42_000_000)));
        assert_eq!(Microseconds32::from_secs_checked(4294), Some(Microseconds32(4_294_000_000)));
        assert_eq!(Microseconds32::from_secs_checked(4295), None); // 4295 * 1_000_000 > u32::MAX

        assert_eq!(Milliseconds32::from_secs_checked(1), Some(Milliseconds32(1_000)));
        assert_eq!(Milliseconds32::from_secs_checked(42), Some(Milliseconds32(42_000)));
        assert_eq!(Milliseconds32::from_secs_checked(4294967), Some(Milliseconds32(4294967000)));
        assert_eq!(Milliseconds32::from_secs_checked(4294968), None); // 4294968 * 1_000 > u32::MAX

        assert_eq!(Seconds32::from_secs_checked(1), Some(Seconds32(1)));
        assert_eq!(Seconds32::from_secs_checked(42), Some(Seconds32(42)));
        assert_eq!(Seconds32::from_secs_checked(u32::MAX), Some(Seconds32(u32::MAX)));

        // Test from_millis_checked
        assert_eq!(Nanoseconds32::from_millis_checked(1), Some(Nanoseconds32(1_000_000)));
        assert_eq!(Nanoseconds32::from_millis_checked(42), Some(Nanoseconds32(42_000_000)));
        assert_eq!(Nanoseconds32::from_millis_checked(4294), Some(Nanoseconds32(4_294_000_000)));
        assert_eq!(Nanoseconds32::from_millis_checked(4295), None);

        assert_eq!(Microseconds32::from_millis_checked(1), Some(Microseconds32(1_000)));
        assert_eq!(Microseconds32::from_millis_checked(42), Some(Microseconds32(42_000)));
        assert_eq!(Microseconds32::from_millis_checked(4294967), Some(Microseconds32(4_294_967_000)));
        assert_eq!(Microseconds32::from_millis_checked(4294968), None);

        assert_eq!(Milliseconds32::from_millis_checked(1), Some(Milliseconds32(1)));
        assert_eq!(Milliseconds32::from_millis_checked(42), Some(Milliseconds32(42)));
        assert_eq!(Milliseconds32::from_millis_checked(u32::MAX), Some(Milliseconds32(u32::MAX)));

        assert_eq!(Seconds32::from_millis_checked(1000), Some(Seconds32(1)));
        assert_eq!(Seconds32::from_millis_checked(42000), Some(Seconds32(42)));
        assert_eq!(Seconds32::from_millis_checked(u32::MAX), Some(Seconds32(4_294_967)));

        // Test from_micros_checked
        assert_eq!(Nanoseconds32::from_micros_checked(1), Some(Nanoseconds32(1_000)));
        assert_eq!(Nanoseconds32::from_micros_checked(42), Some(Nanoseconds32(42_000)));
        assert_eq!(Nanoseconds32::from_micros_checked(4294967), Some(Nanoseconds32(4_294_967_000)));
        assert_eq!(Nanoseconds32::from_micros_checked(4294968), None);

        assert_eq!(Microseconds32::from_micros_checked(1), Some(Microseconds32(1)));
        assert_eq!(Microseconds32::from_micros_checked(42), Some(Microseconds32(42)));
        assert_eq!(Microseconds32::from_micros_checked(u32::MAX), Some(Microseconds32(u32::MAX)));

        assert_eq!(Milliseconds32::from_micros_checked(1000), Some(Milliseconds32(1)));
        assert_eq!(Milliseconds32::from_micros_checked(42000), Some(Milliseconds32(42)));
        assert_eq!(Milliseconds32::from_micros_checked(u32::MAX), Some(Milliseconds32(4294967)));

        assert_eq!(Seconds32::from_micros_checked(1_000_000), Some(Seconds32(1)));
        assert_eq!(Seconds32::from_micros_checked(42_000_000), Some(Seconds32(42)));
        assert_eq!(Seconds32::from_micros_checked(u32::MAX), Some(Seconds32(4294)));

        // Test from_nanos_checked
        assert_eq!(Nanoseconds32::from_nanos_checked(1), Some(Nanoseconds32(1)));
        assert_eq!(Nanoseconds32::from_nanos_checked(42), Some(Nanoseconds32(42)));
        assert_eq!(Nanoseconds32::from_nanos_checked(u32::MAX), Some(Nanoseconds32(u32::MAX)));

        assert_eq!(Microseconds32::from_nanos_checked(1000), Some(Microseconds32(1)));
        assert_eq!(Microseconds32::from_nanos_checked(42000), Some(Microseconds32(42)));
        assert_eq!(Microseconds32::from_nanos_checked(u32::MAX), Some(Microseconds32(4294967)));

        assert_eq!(Milliseconds32::from_nanos_checked(1_000_000), Some(Milliseconds32(1)));
        assert_eq!(Milliseconds32::from_nanos_checked(42_000_000), Some(Milliseconds32(42)));
        assert_eq!(Milliseconds32::from_nanos_checked(u32::MAX), Some(Milliseconds32(4294)));

        assert_eq!(Seconds32::from_nanos_checked(1_000_000_000), Some(Seconds32(1)));
        assert_eq!(Seconds32::from_nanos_checked(u32::MAX), Some(Seconds32(u32::MAX / 1_000_000_000)));

        // Test period_from_freq
        assert_eq!(Nanoseconds32::period_from_freq(24_000_000), Some(Nanoseconds32(42)));
        assert_eq!(Nanoseconds32::period_from_freq(24_100_000), Some(Nanoseconds32(41)));
        assert_eq!(Nanoseconds32::period_from_freq(1_000_000_000), Some(Nanoseconds32(1)));
        assert_eq!(Nanoseconds32::period_from_freq(1), Some(Nanoseconds32(1_000_000_000)));
        assert_eq!(Nanoseconds32::period_from_freq(0), None);

        assert_eq!(Microseconds32::period_from_freq(24_000), Some(Microseconds32(42)));
        assert_eq!(Milliseconds32::period_from_freq(24), Some(Milliseconds32(42)));
    }

    #[test]
    #[rustfmt::skip]
    fn test_rounded_div32() {
        assert_eq!(rounded_div32(0, 0), None);
        assert_eq!(rounded_div32(1, 0), None);

        assert_eq!(rounded_div32(0, 3), Some(0));
        assert_eq!(rounded_div32(1, 3), Some(0));
        assert_eq!(rounded_div32(2, 3), Some(1));
        assert_eq!(rounded_div32(3, 3), Some(1));
        assert_eq!(rounded_div32(4, 3), Some(1));
        assert_eq!(rounded_div32(5, 3), Some(2));
        assert_eq!(rounded_div32(6, 3), Some(2));
        assert_eq!(rounded_div32(7, 3), Some(2));
        assert_eq!(rounded_div32(0xffff_fffd, 3), Some(1431655764));  // actually 1431655764.33...
        assert_eq!(rounded_div32(0xffff_fffe, 3), Some(1431655765));  // actually 1431655764.66...
        assert_eq!(rounded_div32(0xffff_ffff, 3), Some(1431655765));  // actually 1431655765.00...

        assert_eq!(rounded_div32(0, 4), Some(0));
        assert_eq!(rounded_div32(1, 4), Some(0));
        assert_eq!(rounded_div32(2, 4), Some(1));
        assert_eq!(rounded_div32(3, 4), Some(1));
        assert_eq!(rounded_div32(4, 4), Some(1));
        assert_eq!(rounded_div32(5, 4), Some(1));
        assert_eq!(rounded_div32(6, 4), Some(2));
        assert_eq!(rounded_div32(7, 4), Some(2));
        assert_eq!(rounded_div32(8, 4), Some(2));
        assert_eq!(rounded_div32(0xffff_fffd, 4), Some(1073741823));  // actually 1073741823.25
        assert_eq!(rounded_div32(0xffff_fffe, 4), Some(1073741824));  // actually 1073741823.5
        assert_eq!(rounded_div32(0xffff_ffff, 4), Some(1073741824));  // actually 1073741823.75

        assert_eq!(rounded_div32(0xffff_fffd, 7), Some(613566756));  // actually 613566756.14...
        assert_eq!(rounded_div32(0xffff_fffe, 7), Some(613566756));  // actually 613566756.28...
        assert_eq!(rounded_div32(0xffff_ffff, 7), Some(613566756));  // actually 613566756.42...

        assert_eq!(rounded_div32(0xffff_fffd, 13), Some(330382099));  // actually 330382099.46...
        assert_eq!(rounded_div32(0xffff_fffe, 13), Some(330382100));  // actually 330382099.53...
        assert_eq!(rounded_div32(0xffff_ffff, 13), Some(330382100));  // actually 330382099.61...

        assert_eq!(rounded_div32(0xffff_ffff, 0x8000_0000), Some(2));
        assert_eq!(rounded_div32(0xffff_ffff, 0xaaaa_aaaa), Some(2));
        assert_eq!(rounded_div32(0xffff_ffff, 0xaaaa_aaab), Some(1));
        assert_eq!(rounded_div32(0xffff_ffff, 0xffff_ffff), Some(1));
        assert_eq!(rounded_div32(0x7fff_ffff, 0xffff_ffff), Some(0));
        assert_eq!(rounded_div32(0x8000_0000, 0xffff_ffff), Some(1));
    }

    #[test]
    #[rustfmt::skip]
    fn test_rounded_div64() {
        assert_eq!(rounded_div64(0, 0), None);
        assert_eq!(rounded_div64(1, 0), None);

        assert_eq!(rounded_div64(0, 3), Some(0));
        assert_eq!(rounded_div64(1, 3), Some(0));
        assert_eq!(rounded_div64(2, 3), Some(1));
        assert_eq!(rounded_div64(3, 3), Some(1));
        assert_eq!(rounded_div64(4, 3), Some(1));
        assert_eq!(rounded_div64(5, 3), Some(2));
        assert_eq!(rounded_div64(6, 3), Some(2));
        assert_eq!(rounded_div64(7, 3), Some(2));
        assert_eq!(rounded_div64(0xffff_ffff_ffff_fffd, 3), Some(6148914691236517204));  // actually 6148914691236517204.33...
        assert_eq!(rounded_div64(0xffff_ffff_ffff_fffe, 3), Some(6148914691236517205));  // actually 6148914691236517204.66...
        assert_eq!(rounded_div64(0xffff_ffff_ffff_ffff, 3), Some(6148914691236517205));  // actually 6148914691236517205.00

        assert_eq!(rounded_div64(0, 4), Some(0));
        assert_eq!(rounded_div64(1, 4), Some(0));
        assert_eq!(rounded_div64(2, 4), Some(1));
        assert_eq!(rounded_div64(3, 4), Some(1));
        assert_eq!(rounded_div64(4, 4), Some(1));
        assert_eq!(rounded_div64(5, 4), Some(1));
        assert_eq!(rounded_div64(6, 4), Some(2));
        assert_eq!(rounded_div64(7, 4), Some(2));
        assert_eq!(rounded_div64(8, 4), Some(2));
        assert_eq!(rounded_div64(0xffff_ffff_ffff_fffd, 4), Some(4611686018427387903));  // actually 4611686018427387904.25
        assert_eq!(rounded_div64(0xffff_ffff_ffff_fffe, 4), Some(4611686018427387904));  // actually 4611686018427387904.50
        assert_eq!(rounded_div64(0xffff_ffff_ffff_ffff, 4), Some(4611686018427387904));  // actually 4611686018427387904.75

        assert_eq!(rounded_div64(0xffff_ffff_ffff_fffd, 7), Some(2635249153387078802));  // actually 2635249153387078801.857...
        assert_eq!(rounded_div64(0xffff_ffff_ffff_fffe, 7), Some(2635249153387078802));  // actually 2635249153387078802.000
        assert_eq!(rounded_div64(0xffff_ffff_ffff_ffff, 7), Some(2635249153387078802));  // actually 2635249153387078802.142...

        assert_eq!(rounded_div64(0xffff_ffff_ffff_ffff, 19), Some(970881267037344822));  // actually 970881267037344821.842...

        assert_eq!(rounded_div64(0xffff_ffff_ffff_ffff, 0x8000_0000_0000_0000), Some(2));
        assert_eq!(rounded_div64(0xffff_ffff_ffff_ffff, 0xaaaa_aaaa_aaaa_aaaa), Some(2));
        assert_eq!(rounded_div64(0xffff_ffff_ffff_ffff, 0xaaaa_aaaa_aaaa_aaab), Some(1));
        assert_eq!(rounded_div64(0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff), Some(1));
        assert_eq!(rounded_div64(0x7fff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff), Some(0));
        assert_eq!(rounded_div64(0x8000_0000_0000_0000, 0xffff_ffff_ffff_ffff), Some(1));
     }
}
