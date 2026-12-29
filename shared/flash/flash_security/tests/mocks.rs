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

//! Test fixture built on [`openprot_spi_fake::FakeSpiHost`] and [`crate::SecureSpiFlash`].

use crate::SecureSpiFlash;
use crate::config::FlashVendor;
use crate::macronix::OP_RDSCUR;
use crate::macronix::SecurityRegister;
use crate::registers::LOCK_REG_PWD_LOCKED;
use crate::registers::OP_PASSULK;
use crate::registers::OP_RDLR;
use crate::registers::OP_RDPASS;
use crate::registers::OP_RDSPBLK;
use crate::registers::OP_RDSR;
use crate::registers::OP_WRITE_EN;
use crate::registers::OP_WRLR;
use crate::registers::OP_WRPASS;
use crate::registers::SPB_LOCK_STATUS_UNLOCKED;
use crate::registers::SR_WIP;
use core::num::NonZero;
use openprot_flash_spi::SfCmd;
use openprot_flash_spi::SpiFlash;
use openprot_flash_spi::SpiFlashConfig;
use openprot_spi_fake::FakeSpiHost;
use openprot_error::ErrorCode;

pub(crate) const SCUR_WPSEL: u8 = SecurityRegister::new().with_wpsel(true).into_bits();
pub(crate) const SCUR_P_FAIL: u8 = SecurityRegister::new().with_p_fail(true).into_bits();

pub(crate) fn test_spi_flash_config() -> SpiFlashConfig {
    SpiFlashConfig {
        read: SfCmd::READ,
        program: SfCmd::PROGRAM,
        erase4k: SfCmd::ERASE,
        erase64k: SfCmd::ERASE64K,
        size: NonZero::new(1 << 20).unwrap(),
        quad_enable_req: None,
    }
}

/// Test harness coupling [`SpiFlash<FakeSpiHost>`] with a [`FlashVendor`] to exercise [`SecureSpiFlash`].
pub(crate) struct FakeFlash {
    pub(crate) spi: FakeSpiHost<'static>,
    pub(crate) flash: SpiFlash<FakeSpiHost<'static>>,
    pub(crate) vendor: FlashVendor,
}

impl FakeFlash {
    pub(crate) fn new(vendor: FlashVendor) -> Self {
        let spi = FakeSpiHost::new();
        let flash = SpiFlash::new(spi.clone(), test_spi_flash_config());
        Self { spi, flash, vendor }
    }

    pub(crate) const fn sec(&self) -> SecureSpiFlash<'_, FakeSpiHost<'static>> {
        SecureSpiFlash::new_for_test(&self.flash, self.vendor)
    }

    pub(crate) fn preprogram_tx(&self, req: &[u8]) {
        self.spi
            .preprogram_data_response(req.to_vec().into(), (&[]).into());
    }

    pub(crate) fn preprogram_rx(&self, req: &[u8], resp: &[u8]) {
        self.spi
            .preprogram_data_response(req.to_vec().into(), resp.to_vec().into());
    }

    pub(crate) fn preprogram_err(&self, req: &[u8], err: ErrorCode) {
        self.spi.preprogram_error_response(req.to_vec().into(), err);
    }

    pub(crate) fn preprogram_wait(&self, wip_polls: u32) {
        for _ in 0..wip_polls {
            self.preprogram_rx(&[OP_RDSR], &[SR_WIP]);
        }
        self.preprogram_rx(&[OP_RDSR], &[0x00]);
    }

    pub(crate) fn preprogram_wren_cmd(&self, cmd_frame: &[u8]) {
        self.preprogram_tx(&[OP_WRITE_EN]);
        self.preprogram_tx(cmd_frame);
        self.preprogram_wait(0);
    }

    pub(crate) fn opcodes(&self) -> Vec<u8> {
        self.spi
            .log()
            .iter()
            .filter_map(|transfer| transfer.tx.first().copied())
            .collect()
    }

    pub(crate) fn frame_for(&self, op: u8) -> Option<Vec<u8>> {
        self.spi
            .log()
            .iter()
            .find(|transfer| transfer.tx.first() == Some(&op))
            .map(|transfer| transfer.tx.clone())
    }

    pub(crate) fn preprogram_mode_lock(&self, lock_reg: u16) {
        self.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
        self.preprogram_rx(&[OP_RDLR], &lock_reg.to_le_bytes());
    }

    pub(crate) fn silent(&self) -> bool {
        self.spi.log().is_empty()
    }

    pub(crate) fn preprogram_passulk_ok(&self, pwd: &[u8; 8]) {
        let mut frame = vec![OP_PASSULK];
        frame.extend_from_slice(pwd);
        self.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
        self.preprogram_rx(&[OP_RDLR], &LOCK_REG_PWD_LOCKED.to_le_bytes());
        self.preprogram_wren_cmd(&frame);
        self.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
        self.preprogram_rx(&[OP_RDSPBLK], &[SPB_LOCK_STATUS_UNLOCKED]);
    }

    pub(crate) fn preprogram_wrpass_ok(&self, pwd: &[u8; 8], actual: &[u8; 8]) {
        let mut frame = vec![OP_WRPASS];
        frame.extend_from_slice(pwd);
        self.preprogram_wren_cmd(&frame);
        self.preprogram_rx(&[OP_RDPASS], actual);
    }

    pub(crate) fn preprogram_wrlr_pwd_lock(&self) {
        let locked = LOCK_REG_PWD_LOCKED.to_le_bytes();
        self.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
        self.preprogram_rx(&[OP_RDLR], &0xFFFFu16.to_le_bytes());
        self.preprogram_wren_cmd(&[OP_WRLR, locked[0], locked[1]]);
        self.preprogram_rx(&[OP_RDLR], &locked);
    }
}
