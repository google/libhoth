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

use bitfield_struct::bitfield;
use zerocopy_derive::FromBytes;
use zerocopy_derive::Immutable;
use zerocopy_derive::IntoBytes;

#[bitfield(u32)]
#[derive(Eq, PartialEq, FromBytes, Immutable, IntoBytes)]
pub struct ResetReason {
    pub power_on_reset: bool,
    pub low_power_exit: bool,
    pub software: bool,
    __: bool,
    pub watchdog: bool,
    pub glitch: bool,
    pub hw_alert: bool,
    pub debugger: bool,
    pub brownout: bool,

    #[bits(23)]
    __: (),
}

impl ufmt::uDebug for ResetReason {
    fn fmt<W: ufmt::uWrite + ?Sized>(
        &self,
        f: &mut ufmt::Formatter<'_, W>,
    ) -> Result<(), W::Error> {
        f.write_str("[")?;
        if self.power_on_reset() {
            f.write_str("power_on_reset,")?;
        }
        if self.low_power_exit() {
            f.write_str("low_power_exit,")?;
        }
        if self.software() {
            f.write_str("software,")?;
        }
        if self.watchdog() {
            f.write_str("watchdog,")?;
        }
        if self.glitch() {
            f.write_str("glitch,")?;
        }
        if self.hw_alert() {
            f.write_str("hw_alert,")?;
        }
        if self.debugger() {
            f.write_str("debugger,")?;
        }
        if self.brownout() {
            f.write_str("brownout,")?;
        }
        f.write_str("]")
    }
}
