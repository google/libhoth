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

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum GpioPinValue {
    Low = 0,
    High = 1,
}

pub trait ErrorType {
    type Error: core::fmt::Debug;
}

pub trait InputGpio: ErrorType {
    /// Reads the physical voltage level currently on the pin.
    fn read(&self) -> Result<GpioPinValue, Self::Error>;
}

pub trait OutputGpio: InputGpio {
    /// Sets the pin to a specific logical level.
    fn write(&mut self, value: GpioPinValue) -> Result<(), Self::Error>;

    /// Reads the configured output value (previously set with write above).
    fn read_output(&self) -> Result<GpioPinValue, Self::Error>;
}
