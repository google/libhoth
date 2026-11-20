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

// Tests for password unlock and lock-register mode queries on `SecureSpiFlash`.

use super::mocks::*;
use crate::config::FlashVendor;
use crate::macronix::OP_RDSCUR;
use crate::registers::*;
use mutask_types::error::ErrorCode;
use mutask_types::error::FLASH_GENERIC_SECURITY_AUTH_FAILED;
use mutask_types::error::FLASH_GENERIC_SECURITY_INVALID_LOCK_REGISTER;
use mutask_types::error::FLASH_GENERIC_SECURITY_MODE_LOCK_CONFLICT;
use mutask_types::error::FLASH_GENERIC_SECURITY_NOT_ASP_MODE;
use mutask_types::error::FLASH_GENERIC_SECURITY_PASSWORD_NOT_LOCKED;

fn passulk_frame(pwd: &[u8; 8]) -> [u8; 9] {
    let mut frame = [0u8; 9];
    frame[0] = OP_PASSULK;
    frame[1..].copy_from_slice(pwd);
    frame
}

#[test]
fn test_unlock_password_succeeds_when_spblk_unlocked() {
    let pwd = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let flash = FakeFlash::new(FlashVendor::Macronix);
    flash.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    flash.preprogram_rx(&[OP_RDLR], &LOCK_REG_PWD_LOCKED.to_le_bytes());
    flash.preprogram_wren_cmd(&passulk_frame(&pwd));
    flash.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    flash.preprogram_rx(&[OP_RDSPBLK], &[SPB_LOCK_STATUS_UNLOCKED]);

    assert_eq!(flash.sec().unlock_password(&pwd), Ok(()));
    assert_eq!(
        flash
            .opcodes()
            .iter()
            .filter(|&&op| op == OP_RDSPBLK)
            .count(),
        1,
    );
}

#[test]
fn test_unlock_password_rejects_macronix_p_fail_even_when_spblk_unlocked() {
    let wrong_pwd = [0xBA, 0xD0, 0xBA, 0xD0, 0xBA, 0xD0, 0xBA, 0xD0];

    // On Macronix, `PASSULK` with a wrong password while SPBs were already unlocked earlier in the
    // power cycle leaves `RDSPBLK = 1` and only latches `SCUR.P_FAIL = 1`.
    let flash = FakeFlash::new(FlashVendor::Macronix);
    flash.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    flash.preprogram_rx(&[OP_RDLR], &LOCK_REG_PWD_LOCKED.to_le_bytes());
    flash.preprogram_wren_cmd(&passulk_frame(&wrong_pwd));
    flash.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL | SCUR_P_FAIL]);

    assert_eq!(
        flash.sec().unlock_password(&wrong_pwd),
        Err(FLASH_GENERIC_SECURITY_AUTH_FAILED)
    );
    assert!(
        !flash.opcodes().contains(&OP_RDSPBLK),
        "must fail on RDSCUR.P_FAIL before reading RDSPBLK"
    );

    // Post-`PASSULK` `RDSCUR` SPI error must propagate the bus error.
    let err_spi = ErrorCode::new_const(0xCAFE);
    let flash_err = FakeFlash::new(FlashVendor::Macronix);
    flash_err.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    flash_err.preprogram_rx(&[OP_RDLR], &LOCK_REG_PWD_LOCKED.to_le_bytes());
    flash_err.preprogram_wren_cmd(&passulk_frame(&wrong_pwd));
    flash_err.preprogram_err(&[OP_RDSCUR], err_spi);
    assert_eq!(flash_err.sec().unlock_password(&wrong_pwd), Err(err_spi));
}

#[test]
fn test_unlock_password_fails_when_spblk_remains_locked() {
    let pwd = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let flash = FakeFlash::new(FlashVendor::Macronix);
    flash.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    flash.preprogram_rx(&[OP_RDLR], &LOCK_REG_PWD_LOCKED.to_le_bytes());
    flash.preprogram_wren_cmd(&passulk_frame(&pwd));
    flash.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    flash.preprogram_rx(&[OP_RDSPBLK], &[0x00]);

    assert_eq!(
        flash.sec().unlock_password(&pwd),
        Err(FLASH_GENERIC_SECURITY_AUTH_FAILED)
    );
    assert_eq!(
        flash
            .opcodes()
            .iter()
            .filter(|&&op| op == OP_RDSPBLK)
            .count(),
        1,
    );
}

#[test]
fn test_unlock_password_rejects_bp_mode_and_uncommitted_pwdmlb() {
    let bp_flash = FakeFlash::new(FlashVendor::Macronix);
    bp_flash.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    assert_eq!(
        bp_flash.sec().unlock_password(&[0x11; 8]),
        Err(FLASH_GENERIC_SECURITY_NOT_ASP_MODE)
    );

    let unlocked_pwdmlb = FakeFlash::new(FlashVendor::Macronix);
    unlocked_pwdmlb.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    unlocked_pwdmlb.preprogram_rx(&[OP_RDLR], &0xFFFFu16.to_le_bytes());
    assert_eq!(
        unlocked_pwdmlb.sec().unlock_password(&[0xAA; 8]),
        Err(FLASH_GENERIC_SECURITY_PASSWORD_NOT_LOCKED)
    );
    assert!(!unlocked_pwdmlb.opcodes().contains(&OP_PASSULK));
}

#[test]
fn test_asp_password_lock_query() {
    let dev_bp = FakeFlash::new(FlashVendor::Macronix);
    dev_bp.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    assert_eq!(
        dev_bp.sec().asp_password_lock(),
        Err(FLASH_GENERIC_SECURITY_NOT_ASP_MODE)
    );

    let dev_asp = FakeFlash::new(FlashVendor::Macronix);
    dev_asp.preprogram_mode_lock(0xFFFF);
    assert_eq!(dev_asp.sec().asp_password_lock(), Ok(false));

    dev_asp.preprogram_mode_lock(LOCK_REG_PWD_LOCKED);
    assert_eq!(dev_asp.sec().asp_password_lock(), Ok(true));

    dev_asp.preprogram_mode_lock(!LOCK_REG_PSTMLB);
    assert_eq!(
        dev_asp.sec().asp_password_lock(),
        Err(FLASH_GENERIC_SECURITY_MODE_LOCK_CONFLICT)
    );

    dev_asp.preprogram_mode_lock(!(LOCK_REG_PSTMLB | LOCK_REG_PWDMLB));
    assert_eq!(
        dev_asp.sec().asp_password_lock(),
        Err(FLASH_GENERIC_SECURITY_INVALID_LOCK_REGISTER)
    );
}
