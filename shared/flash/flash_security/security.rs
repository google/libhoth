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
use crate::micron::FlagStatusRegister;
use crate::micron::OP_CLFSR_MICRON;
use crate::micron::OP_EN4B_MICRON;
use crate::micron::OP_EX4B_MICRON;
use crate::micron::OP_RDFSR_MICRON;
use crate::registers::LOCK_REG_PSTMLB;
use crate::registers::LOCK_REG_PWDMLB;
use crate::registers::OP_ESSPB;
use crate::registers::OP_GBULK;
use crate::registers::OP_PASSULK;
use crate::registers::OP_RDLR;
use crate::registers::OP_RDSPBLK;
use crate::registers::OP_SPBLK;
use crate::registers::OP_WRITE_DI;
use crate::registers::OP_WRITE_EN;
use crate::registers::OP_WRSPB;
use crate::registers::SPB_LOCK_STATUS_UNLOCKED;
use mutask_spi::SpiHost;
use mutask_types::error::ErrorCode;
use mutask_types::error::FLASH_GENERIC_SECURITY_AUTH_FAILED;
use mutask_types::error::FLASH_GENERIC_SECURITY_INVALID_LOCK_REGISTER;
use mutask_types::error::FLASH_GENERIC_SECURITY_MODE_LOCK_CONFLICT;
use mutask_types::error::FLASH_GENERIC_SECURITY_NOT_ASP_MODE;
use mutask_types::error::FLASH_GENERIC_SECURITY_OPERATION_FAILED;
use mutask_types::error::FLASH_GENERIC_SECURITY_PASSWORD_NOT_LOCKED;
use zeroize::Zeroizing;

impl<E: From<ErrorCode>, S: SpiHost<Error = E>> SecureSpiFlash<'_, S> {
    #[inline]
    pub(crate) fn transfer_req_resp(&self, req: &[u8], resp: &mut [u8]) -> Result<(), E> {
        self.flash.spi().transfer_req_resp(req, resp)
    }

    /// Sends `[opcode, payload...]` in a single SPI transaction, zeroizing the stack frame on drop.
    pub(crate) fn send_cmd_payload<const N: usize>(
        &self,
        opcode: u8,
        payload: &[u8; N],
    ) -> Result<(), E> {
        const { assert!(N <= 8) };
        let mut frame = Zeroizing::new([0u8; 1 + 8]);
        frame[0] = opcode;
        frame[1..1 + N].copy_from_slice(payload);
        self.transfer_req_resp(&frame[..1 + N], &mut [])
    }

    #[inline]
    pub(crate) fn write_enable(&self) -> Result<(), E> {
        self.transfer_req_resp(&[OP_WRITE_EN], &mut [])
    }

    #[inline]
    pub(crate) fn write_disable(&self) -> Result<(), E> {
        self.transfer_req_resp(&[OP_WRITE_DI], &mut [])
    }

    /// Executes `WREN`, sends `frame`, and waits for `WIP` clearance, disarming `WEL` on error.
    pub(crate) fn wren_cmd_wait(&self, frame: &[u8]) -> Result<(), E> {
        let res = self
            .write_enable()
            .and_then(|()| self.transfer_req_resp(frame, &mut []))
            .and_then(|()| self.wait_for_busy_to_clear());
        if let Err(e) = res {
            let _ = self.write_disable();
            return Err(e);
        }
        Ok(())
    }

    pub(crate) fn require_asp_mode(&self) -> Result<(), E> {
        if self.is_asp_mode()? {
            Ok(())
        } else {
            Err(E::from(FLASH_GENERIC_SECURITY_NOT_ASP_MODE))
        }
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
            FlashVendor::Micron => Ok(true),
        }
    }

    /// Clears power-on/reset volatile DPB protection (`GBULK 0x98` on Macronix) when ASP mode is active.
    pub fn clear_all_dpb(&self) -> Result<(), E> {
        match self.vendor {
            FlashVendor::Macronix => {
                if self.is_asp_mode()? {
                    self.wren_cmd_wait(&[OP_GBULK])?;
                }
                Ok(())
            }
            FlashVendor::Micron => Ok(()),
        }
    }

    /// Authenticates with `password` (`PASSULK`), checking error flags (`P_FAIL`/`P_ERR`) and `RDSPBLK`.
    pub fn unlock_password(&self, password: &[u8; 8]) -> Result<(), E> {
        // Require `PWDMLB = 0`: when `PWDMLB = 1`, hardware ignores `PASSULK` and `RDSPBLK` defaults to `1`.
        if !self.asp_password_lock()? {
            return Err(E::from(FLASH_GENERIC_SECURITY_PASSWORD_NOT_LOCKED));
        }

        if self.vendor == FlashVendor::Micron {
            self.transfer_req_resp(&[OP_CLFSR_MICRON], &mut [])?;
        }

        let res = self
            .write_enable()
            .and_then(|()| self.send_cmd_payload(OP_PASSULK, password))
            .and_then(|()| self.wait_for_busy_to_clear());
        if let Err(e) = res {
            let _ = self.write_disable();
            return Err(e);
        }

        match self.vendor {
            FlashVendor::Macronix => {
                let mut scur = [0u8; 1];
                self.transfer_req_resp(&[OP_RDSCUR], &mut scur)?;
                if SecurityRegister::from(scur[0]).p_fail() {
                    return Err(E::from(FLASH_GENERIC_SECURITY_AUTH_FAILED));
                }
            }
            FlashVendor::Micron => {
                let reg = self.read_micron_fsr()?;
                if reg.p_err() || reg.prot_err() {
                    let _ = self.transfer_req_resp(&[OP_CLFSR_MICRON], &mut []);
                    let _ = self.write_disable();
                    return Err(E::from(FLASH_GENERIC_SECURITY_AUTH_FAILED));
                }
            }
        }

        if (self.spb_read_lock_status()? & SPB_LOCK_STATUS_UNLOCKED) != 0 {
            Ok(())
        } else {
            Err(E::from(FLASH_GENERIC_SECURITY_AUTH_FAILED))
        }
    }

    /// Reads the 16-bit Lock / ASP Register (factory default `0xFFFF`).
    pub(crate) fn read_lock_register(&self) -> Result<u16, E> {
        let mut buf = [0u8; 2];
        self.transfer_req_resp(&[OP_RDLR], &mut buf)?;
        Ok(u16::from_le_bytes(buf))
    }

    /// Reads the volatile SPB / PPB lock status (`0` = locked, `SPB_LOCK_STATUS_UNLOCKED` = unlocked).
    pub(crate) fn spb_read_lock_status(&self) -> Result<u8, E> {
        let mut status = [0u8; 1];
        self.transfer_req_resp(&[OP_RDSPBLK], &mut status)?;
        Ok(status[0])
    }

    fn read_micron_fsr(&self) -> Result<FlagStatusRegister, E> {
        let mut fsr = [0u8; 1];
        self.transfer_req_resp(&[OP_RDFSR_MICRON], &mut fsr)?;
        Ok(FlagStatusRegister::from(fsr[0]))
    }

    fn check_micron_fsr_errors(&self, check_erase: bool) -> Result<(), E> {
        let reg = self.read_micron_fsr()?;
        if reg.prot_err() || reg.p_err() || (check_erase && reg.e_err()) {
            let _ = self.transfer_req_resp(&[OP_CLFSR_MICRON], &mut []);
            let _ = self.write_disable();
            return Err(E::from(FLASH_GENERIC_SECURITY_OPERATION_FAILED));
        }
        Ok(())
    }

    fn set_micron_4b_mode(&self, op: u8) -> Result<(), E> {
        let res = self
            .write_enable()
            .and_then(|()| self.transfer_req_resp(&[op], &mut []));
        if let Err(e) = res {
            let _ = self.write_disable();
            return Err(e);
        }
        Ok(())
    }

    /// Programs the SPB / PPB bit(s) to protect the 64-KiB block at `addr` (`WRSPB 0xE3`).
    ///
    /// On Macronix, the bottom (`0x0`) and top (`capacity - 64 KiB`) 64-KiB blocks have sixteen
    /// 4-KiB sector SPBs rather than a single 64-KiB SPB, so all 16 sub-sectors are programmed.
    /// On Micron, `WRSPB` follows the device's 3-byte/4-byte addressing mode (`FSR.ADS`), so this
    /// temporarily enters 4-byte mode (`EN4B`/`EX4B`) when `ADS == 0` and verifies `FSR` flags.
    pub fn spb_program(&self, addr: u32) -> Result<(), E> {
        const BLOCK_SIZE: u32 = 64 * 1024;
        const SECTOR_SIZE: u32 = 4 * 1024;

        self.require_asp_mode()?;
        match self.vendor {
            FlashVendor::Macronix => {
                let last_block = self
                    .flash
                    .config()
                    .size
                    .get()
                    .saturating_sub(BLOCK_SIZE as usize);
                if addr == 0 || usize::try_from(addr).ok() == Some(last_block) {
                    for offset in (0..BLOCK_SIZE).step_by(SECTOR_SIZE as usize) {
                        let [b0, b1, b2, b3] = (addr + offset).to_be_bytes();
                        self.wren_cmd_wait(&[OP_WRSPB, b0, b1, b2, b3])?;
                    }
                    Ok(())
                } else {
                    let [b0, b1, b2, b3] = addr.to_be_bytes();
                    self.wren_cmd_wait(&[OP_WRSPB, b0, b1, b2, b3])
                }
            }
            FlashVendor::Micron => {
                let entered_4b = !self.read_micron_fsr()?.addressing_4b();
                self.transfer_req_resp(&[OP_CLFSR_MICRON], &mut [])?;
                if entered_4b {
                    self.set_micron_4b_mode(OP_EN4B_MICRON)?;
                }
                let [b0, b1, b2, b3] = addr.to_be_bytes();
                let res = self
                    .wren_cmd_wait(&[OP_WRSPB, b0, b1, b2, b3])
                    .and_then(|()| self.check_micron_fsr_errors(false));
                if entered_4b {
                    let exit_res = self.set_micron_4b_mode(OP_EX4B_MICRON);
                    return res.and(exit_res);
                }
                res
            }
        }
    }

    /// Erases all SPB / PPB bits, unprotecting all sectors (`ESSPB 0xE4`).
    pub fn spb_erase_all(&self) -> Result<(), E> {
        self.require_asp_mode()?;
        match self.vendor {
            FlashVendor::Macronix => self.wren_cmd_wait(&[OP_ESSPB]),
            FlashVendor::Micron => {
                self.transfer_req_resp(&[OP_CLFSR_MICRON], &mut [])?;
                self.wren_cmd_wait(&[OP_ESSPB])?;
                self.check_micron_fsr_errors(true)
            }
        }
    }

    /// Returns `Ok(true)` if `PWDMLB = 0`, `Ok(false)` if uncommitted, or an error on `PSTMLB = 0` / invalid bits.
    pub fn asp_password_lock(&self) -> Result<bool, E> {
        self.require_asp_mode()?;
        let lock_reg = self.read_lock_register()?;
        let password_mode = (lock_reg & LOCK_REG_PWDMLB) == 0;
        let persistent_mode = (lock_reg & LOCK_REG_PSTMLB) == 0;

        match (password_mode, persistent_mode) {
            (false, false) => Ok(false),
            (true, false) => Ok(true),
            (false, true) => Err(E::from(FLASH_GENERIC_SECURITY_MODE_LOCK_CONFLICT)),
            (true, true) => Err(E::from(FLASH_GENERIC_SECURITY_INVALID_LOCK_REGISTER)),
        }
    }

    /// Locks the SPB / Global Freeze Bit (`SPBLK 0xA6`), blocking further `WRSPB`/`ESSPB` modifications,
    /// and verifies read-back via `RDSPBLK (0xA7)`.
    pub fn spb_lock(&self) -> Result<(), E> {
        self.require_asp_mode()?;
        match self.vendor {
            FlashVendor::Macronix => self.wren_cmd_wait(&[OP_SPBLK])?,
            FlashVendor::Micron => {
                self.transfer_req_resp(&[OP_CLFSR_MICRON], &mut [])?;
                self.wren_cmd_wait(&[OP_SPBLK])?;
                self.check_micron_fsr_errors(false)?;
            }
        }
        if (self.spb_read_lock_status()? & SPB_LOCK_STATUS_UNLOCKED) == 0 {
            Ok(())
        } else {
            Err(E::from(FLASH_GENERIC_SECURITY_OPERATION_FAILED))
        }
    }

    /// Restores a uniform post-reset security state across all supported vendors:
    /// waits for `WIP` clearance, clears volatile DPBs (e.g. Macronix `GBULK`),
    /// disables Micron automotive wear leveling (`-0AAT`), and re-locks SPBs
    /// (`SPBLK 0xA6`) when password protection (`PWDMLB = 0`) is active.
    pub fn finalize_reset(&self) -> Result<(), E> {
        self.wait_for_busy_to_clear()?;
        self.clear_all_dpb()?;
        let wl_res = if self.vendor == FlashVendor::Micron {
            self.disable_micron_wear_leveling()
        } else {
            Ok(())
        };
        if self.is_asp_mode()? && self.asp_password_lock()? {
            self.spb_lock()?;
        }
        wl_res
    }

    /// Reports whether `WRSPB` / `ESSPB` can take effect (`SPBLK` deasserted in ASP mode).
    pub fn spb_modifiable(&self) -> Result<bool, E> {
        self.require_asp_mode()?;
        Ok((self.spb_read_lock_status()? & SPB_LOCK_STATUS_UNLOCKED) != 0)
    }
}
