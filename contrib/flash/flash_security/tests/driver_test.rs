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

// Tests for `SecureSpiFlash` status polling, zeroization, and SPI frame encoding.

use super::mocks::*;
use crate::config::FlashVendor;
use crate::macronix::OP_RDSCUR;
use crate::registers::*;
use mutask_types::error::ErrorCode;

#[test]
fn test_wait_for_busy_to_clear_polls_wip() {
    let flash = FakeFlash::new(FlashVendor::Macronix);
    flash.preprogram_wait(3);
    assert_eq!(flash.sec().wait_for_busy_to_clear(), Ok(()));
    assert_eq!(
        flash.opcodes().iter().filter(|&&op| op == OP_RDSR).count(),
        4
    );
}

#[test]
fn test_spi_error_propagation() {
    let err_spi = ErrorCode::new_const(0xDEAD);
    let spi_failing = FakeFlash::new(FlashVendor::Macronix);
    spi_failing.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    spi_failing.preprogram_rx(&[OP_RDLR], &LOCK_REG_PWD_LOCKED.to_le_bytes());
    spi_failing.preprogram_err(&[OP_WRITE_EN], err_spi);
    spi_failing.preprogram_tx(&[OP_WRITE_DI]);
    spi_failing.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    spi_failing.preprogram_err(&[OP_WRITE_EN], err_spi);
    spi_failing.preprogram_tx(&[OP_WRITE_DI]);
    spi_failing.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    spi_failing.preprogram_err(&[OP_WRITE_EN], err_spi);
    spi_failing.preprogram_tx(&[OP_WRITE_DI]);
    spi_failing.preprogram_err(&[OP_RDSPBLK], err_spi);
    spi_failing.preprogram_err(&[OP_RDLR], err_spi);
    spi_failing.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    spi_failing.preprogram_err(&[OP_WRITE_EN], err_spi);
    spi_failing.preprogram_tx(&[OP_WRITE_DI]);

    assert_eq!(spi_failing.sec().unlock_password(&[0; 8]), Err(err_spi));
    assert_eq!(spi_failing.sec().spb_program(0x1000), Err(err_spi));
    assert_eq!(spi_failing.sec().spb_erase_all(), Err(err_spi));
    assert_eq!(spi_failing.sec().spb_read_lock_status(), Err(err_spi));
    assert_eq!(spi_failing.sec().read_lock_register(), Err(err_spi));
    assert_eq!(spi_failing.sec().clear_all_dpb(), Err(err_spi));

    let err_ready = ErrorCode::new_const(0xBEEF);
    let ready_failing = FakeFlash::new(FlashVendor::Macronix);
    let preprogram_fail_wait = |f: &FakeFlash, cmd: &[u8]| {
        f.preprogram_tx(&[OP_WRITE_EN]);
        f.preprogram_tx(cmd);
        f.preprogram_err(&[OP_RDSR], err_ready);
    };

    let mut passulk_zero = vec![OP_PASSULK];
    passulk_zero.extend_from_slice(&[0; 8]);
    ready_failing.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    ready_failing.preprogram_rx(&[OP_RDLR], &LOCK_REG_PWD_LOCKED.to_le_bytes());
    preprogram_fail_wait(&ready_failing, &passulk_zero);
    ready_failing.preprogram_tx(&[OP_WRITE_DI]);

    ready_failing.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    preprogram_fail_wait(&ready_failing, &[OP_WRSPB, 0x00, 0x00, 0x10, 0x00]);
    ready_failing.preprogram_tx(&[OP_WRITE_DI]);
    ready_failing.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    preprogram_fail_wait(&ready_failing, &[OP_ESSPB]);
    ready_failing.preprogram_tx(&[OP_WRITE_DI]);

    assert_eq!(ready_failing.sec().unlock_password(&[0; 8]), Err(err_ready));
    assert_eq!(ready_failing.sec().spb_program(0x1000), Err(err_ready));
    assert_eq!(ready_failing.sec().spb_erase_all(), Err(err_ready));
}

#[test]
fn test_flash_security_u32_address_serialization() {
    let dummy = FakeFlash::new(FlashVendor::Macronix);
    dummy.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    dummy.preprogram_wren_cmd(&[OP_WRSPB, 0x12, 0x34, 0x56, 0x78]);

    assert_eq!(dummy.sec().spb_program(0x1234_5678), Ok(()));
    assert_eq!(
        dummy.frame_for(OP_WRSPB),
        Some(vec![OP_WRSPB, 0x12, 0x34, 0x56, 0x78])
    );
}

#[test]
fn test_password_and_lock_register_frame_encoding() {
    let pwd = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
    let flash = FakeFlash::new(FlashVendor::Macronix);
    let mut expected_passulk = vec![OP_PASSULK];
    expected_passulk.extend_from_slice(&pwd);
    flash.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    flash.preprogram_rx(&[OP_RDLR], &LOCK_REG_PWD_LOCKED.to_le_bytes());
    flash.preprogram_wren_cmd(&expected_passulk);
    flash.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    flash.preprogram_rx(&[OP_RDSPBLK], &[SPB_LOCK_STATUS_UNLOCKED]);
    flash.preprogram_rx(&[OP_RDLR], &[0x34, 0x12]);

    assert_eq!(flash.sec().unlock_password(&pwd), Ok(()));
    assert_eq!(flash.sec().read_lock_register(), Ok(0x1234));

    assert_eq!(flash.frame_for(OP_PASSULK), Some(expected_passulk));
    assert_eq!(flash.frame_for(OP_RDLR), Some(vec![OP_RDLR, 0x00, 0x00]));
}

#[test]
fn test_is_asp_mode_and_clear_all_dpb() {
    let mx = FakeFlash::new(FlashVendor::Macronix);
    mx.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    mx.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    assert_eq!(mx.sec().is_asp_mode(), Ok(false));
    assert_eq!(mx.sec().clear_all_dpb(), Ok(()));
    assert!(!mx.opcodes().contains(&OP_GBULK));

    mx.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    mx.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    mx.preprogram_wren_cmd(&[OP_GBULK]);
    assert_eq!(mx.sec().is_asp_mode(), Ok(true));
    assert_eq!(mx.sec().clear_all_dpb(), Ok(()));
    assert!(mx.opcodes().contains(&OP_GBULK));
}
