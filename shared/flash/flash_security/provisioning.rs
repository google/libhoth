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

//! Irreversible one-time-programmable (OTP) ASP enablement, password programming, and `PWDMLB` lock-down on [`SecureSpiFlash`].

use crate::config::FlashVendor;
use crate::device::SecureSpiFlash;
use crate::macronix::OP_WPSEL;
use crate::micron::OP_CLFSR_MICRON;
use crate::registers::LOCK_REG_PWD_LOCKED;
use crate::registers::LOCK_REG_PWDMLB;
use crate::registers::OP_RDPASS;
use crate::registers::OP_WRLR;
use crate::registers::OP_WRPASS;
use mutask_spi::SpiHost;
use mutask_types::error::ErrorCode;
use mutask_types::error::FLASH_GENERIC_SECURITY_AUTH_FAILED;
use mutask_types::error::FLASH_GENERIC_SECURITY_OPERATION_FAILED;
use mutask_types::error::FLASH_GENERIC_SECURITY_PASSWORD_MISMATCH;
use zeroize::Zeroize;
use zeroize::Zeroizing;

/// Returns `true` if `current` can transition to `target` using only `1 -> 0` OTP bit burns.
#[inline]
fn is_otp_compatible(current: &[u8; 8], target: &[u8; 8]) -> bool {
    current
        .iter()
        .zip(target.iter())
        .all(|(&cur, &tgt)| (cur & tgt) == tgt)
}

impl<E: From<ErrorCode>, S: SpiHost<Error = E>> SecureSpiFlash<'_, S> {
    fn abort_write(&self) {
        match self.vendor {
            FlashVendor::Macronix => {}
            FlashVendor::Micron => {
                let _ = self.transfer_req_resp(&[OP_CLFSR_MICRON], &mut []);
            }
        }
        let _ = self.write_disable();
    }

    pub(crate) fn read_raw_password(&self, password: &mut [u8; 8]) -> Result<(), E> {
        if let Err(e) = self.transfer_req_resp(&[OP_RDPASS], password) {
            password.zeroize();
            return Err(e);
        }
        Ok(())
    }

    pub(crate) fn write_password(&self, password: &[u8; 8]) -> Result<(), E> {
        self.write_enable()?;
        self.send_cmd_payload(OP_WRPASS, password)?;
        self.wait_for_busy_to_clear()
    }

    pub(crate) fn write_lock_register(&self, value: u16) -> Result<(), E> {
        self.write_enable()?;
        self.send_cmd_payload(OP_WRLR, &value.to_le_bytes())?;
        self.wait_for_busy_to_clear()
    }

    /// Stage 0: Enters ASP mode (`WPSEL` on Macronix; no-op on Micron) and clears volatile DPBs.
    pub(crate) fn enable_advanced_protection(&self) -> Result<(), E> {
        match self.vendor {
            FlashVendor::Micron => Ok(()),
            FlashVendor::Macronix => {
                if !self.is_asp_mode()? {
                    self.wren_cmd_wait(&[OP_WPSEL])?;

                    match self.is_asp_mode() {
                        Ok(true) => {}
                        Ok(false) => {
                            self.abort_write();
                            return Err(E::from(FLASH_GENERIC_SECURITY_AUTH_FAILED));
                        }
                        Err(e) => {
                            self.abort_write();
                            return Err(e);
                        }
                    }
                }
                self.clear_all_dpb()
            }
        }
    }

    /// Stage 1: Programs `password` from `[0xFF; 8]` (or a compatible partial burn) via `WRPASS` and verifies readback.
    pub(crate) fn set_password(&self, password: &[u8; 8]) -> Result<(), E> {
        if *password == [0xFF; 8] {
            return Err(E::from(FLASH_GENERIC_SECURITY_PASSWORD_MISMATCH));
        }

        // When `PWDMLB = 0` is already burned, `RDPASS`/`WRPASS` are disabled; Stage 2 verifies via `PASSULK`.
        if self.asp_password_lock()? {
            return Ok(());
        }

        let mut pre_write = Zeroizing::new([0u8; 8]);
        self.read_raw_password(&mut pre_write)?;
        if *pre_write == *password {
            return Ok(());
        }

        if !is_otp_compatible(&pre_write, password) {
            return Err(E::from(FLASH_GENERIC_SECURITY_PASSWORD_MISMATCH));
        }
        drop(pre_write);

        if let Err(e) = self.write_password(password) {
            self.abort_write();
            return Err(e);
        }

        let mut actual = Zeroizing::new([0u8; 8]);
        if let Err(e) = self.read_raw_password(&mut actual) {
            self.abort_write();
            return Err(e);
        }
        if *actual != *password {
            let err = if is_otp_compatible(&actual, password) {
                FLASH_GENERIC_SECURITY_OPERATION_FAILED
            } else {
                FLASH_GENERIC_SECURITY_PASSWORD_MISMATCH
            };
            self.abort_write();
            return Err(E::from(err));
        }
        Ok(())
    }

    /// Stage 2: Permanently locks Password Protection Mode (`PWDMLB = 0` in the 16-bit Lock Register) and verifies readback.
    pub(crate) fn lock_password(&self) -> Result<(), E> {
        if self.asp_password_lock()? {
            return Ok(());
        }

        if let Err(e) = self.write_lock_register(LOCK_REG_PWD_LOCKED) {
            self.abort_write();
            return Err(e);
        }

        let post = match self.read_lock_register() {
            Ok(post) => post,
            Err(e) => {
                self.abort_write();
                return Err(e);
            }
        };
        if (post & LOCK_REG_PWDMLB) != 0 {
            self.abort_write();
            return Err(E::from(FLASH_GENERIC_SECURITY_AUTH_FAILED));
        }

        Ok(())
    }

    /// Irreversibly provisions OTP ASP mode, programs `password`, locks `PWDMLB = 0`, and verifies authentication.
    pub fn provision_otp_password(&self, password: &[u8; 8]) -> Result<(), E> {
        if *password == [0xFF; 8] {
            return Err(E::from(FLASH_GENERIC_SECURITY_PASSWORD_MISMATCH));
        }
        self.enable_advanced_protection()?;
        self.set_password(password)?;
        self.lock_password()?;
        self.unlock_password(password)
    }
}
