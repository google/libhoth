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

//! Status polling, ASP mode detection, password authentication, and SPB operations on [`SecureSpiFlash`].

use crate::config::FlashVendor;
use crate::device::SecureSpiFlash;
use crate::macronix::OP_RDSCUR;
use crate::macronix::SecurityRegister;
use mutask_spi::SpiHost;
use mutask_types::error::ErrorCode;

impl<E: From<ErrorCode>, S: SpiHost<Error = E>> SecureSpiFlash<'_, S> {
    #[inline]
    pub(crate) fn transfer_req_resp(&self, req: &[u8], resp: &mut [u8]) -> Result<(), E> {
        self.flash.spi().transfer_req_resp(req, resp)
    }

    /// Waits for in-progress operations to complete (`WIP` = 0).
    #[inline]
    pub fn wait_for_busy_to_clear(&self) -> Result<(), E> {
        self.flash.wait_for_busy_to_clear()
    }

    /// Returns whether Advanced Sector Protection (ASP) mode is active on the flash device.
    pub fn is_asp_mode(&self) -> Result<bool, E> {
        match self.vendor {
            FlashVendor::Macronix => {
                let mut scur = [0u8; 1];
                self.transfer_req_resp(&[OP_RDSCUR], &mut scur)?;
                Ok(SecurityRegister::from(scur[0]).wpsel())
            }
        }
    }
}
