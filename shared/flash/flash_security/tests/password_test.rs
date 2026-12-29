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

// Tests for password unlock, lock-register mode queries, and OTP stage helpers on `SecureSpiFlash`.

use super::mocks::*;
use crate::config::FlashVendor;
use crate::macronix::OP_RDSCUR;
use crate::macronix::OP_WPSEL;
use crate::micron::FlagStatusRegister;
use crate::micron::OP_CLFSR_MICRON;
use crate::micron::OP_RDFSR_MICRON;
use crate::registers::*;
use mutask_types::error::ErrorCode;
use mutask_types::error::FLASH_GENERIC_SECURITY_AUTH_FAILED;
use mutask_types::error::FLASH_GENERIC_SECURITY_INVALID_LOCK_REGISTER;
use mutask_types::error::FLASH_GENERIC_SECURITY_MODE_LOCK_CONFLICT;
use mutask_types::error::FLASH_GENERIC_SECURITY_NOT_ASP_MODE;
use mutask_types::error::FLASH_GENERIC_SECURITY_OPERATION_FAILED;
use mutask_types::error::FLASH_GENERIC_SECURITY_PASSWORD_MISMATCH;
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
fn test_provision_password_end_to_end_from_legacy_bp_mode_macronix() {
    let dev = FakeFlash::new(FlashVendor::Macronix);
    let pwd = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    // Stage 0: `enable_advanced_protection`
    dev.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    dev.preprogram_wren_cmd(&[OP_WPSEL]);
    dev.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    dev.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    dev.preprogram_wren_cmd(&[OP_GBULK]);

    // Stage 1: `set_password`
    dev.preprogram_mode_lock(0xFFFF);
    dev.preprogram_rx(&[OP_RDPASS], &[0xFF; 8]);
    dev.preprogram_wrpass_ok(&pwd, &pwd);

    // Stage 2: `lock_password` + `unlock_password`
    dev.preprogram_wrlr_pwd_lock();
    dev.preprogram_passulk_ok(&pwd);

    assert_eq!(dev.sec().provision_otp_password(&pwd), Ok(()));
    assert!(dev.opcodes().contains(&OP_WPSEL));
    assert!(dev.opcodes().contains(&OP_GBULK));
    assert!(dev.opcodes().contains(&OP_WRPASS));
    assert!(dev.opcodes().contains(&OP_WRLR));
    assert!(dev.opcodes().contains(&OP_PASSULK));
}

#[test]
fn test_provision_password_idempotent_when_already_locked() {
    let dev = FakeFlash::new(FlashVendor::Macronix);
    let pwd = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    // Stage 0: already in ASP mode -> clears DPB
    dev.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    dev.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    dev.preprogram_wren_cmd(&[OP_GBULK]);

    // Stage 1: `asp_password_lock() == true` -> skips `RDPASS` and `WRPASS`
    dev.preprogram_mode_lock(LOCK_REG_PWD_LOCKED);

    // Stage 2: `lock_password` sees `PWDMLB == 0` -> skips `WRLR`; `unlock_password` succeeds
    dev.preprogram_mode_lock(LOCK_REG_PWD_LOCKED);
    dev.preprogram_passulk_ok(&pwd);

    assert_eq!(dev.sec().provision_otp_password(&pwd), Ok(()));
    assert!(!dev.opcodes().contains(&OP_WPSEL));
    assert!(!dev.opcodes().contains(&OP_RDPASS));
    assert!(!dev.opcodes().contains(&OP_WRPASS));
    assert!(!dev.opcodes().contains(&OP_WRLR));
    assert!(dev.opcodes().contains(&OP_PASSULK));
}

#[test]
fn test_provision_password_rejects_all_ones_and_mismatched_password() {
    let dev_ones = FakeFlash::new(FlashVendor::Macronix);
    assert_eq!(
        dev_ones.sec().provision_otp_password(&[0xFF; 8]),
        Err(FLASH_GENERIC_SECURITY_PASSWORD_MISMATCH)
    );
    assert!(dev_ones.silent());
    assert_eq!(
        dev_ones.sec().set_password(&[0xFF; 8]),
        Err(FLASH_GENERIC_SECURITY_PASSWORD_MISMATCH)
    );

    // Pre-existing different password in OTP must fail with `PASSWORD_MISMATCH` without issuing `WRPASS`.
    let dev_mismatch = FakeFlash::new(FlashVendor::Macronix);
    dev_mismatch.preprogram_mode_lock(0xFFFF);
    dev_mismatch.preprogram_rx(&[OP_RDPASS], &[0xAA; 8]);
    assert_eq!(
        dev_mismatch.sec().set_password(&[0x55; 8]),
        Err(FLASH_GENERIC_SECURITY_PASSWORD_MISMATCH)
    );
    assert!(!dev_mismatch.opcodes().contains(&OP_WRPASS));

    // Conflicting `0` bit on readback after `WRPASS` (`0xF1` -> `0xF0`) must disarm `WEL` and fail with `PASSWORD_MISMATCH`.
    let dev_flip = FakeFlash::new(FlashVendor::Macronix);
    let target = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1];
    let flipped = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
    dev_flip.preprogram_mode_lock(0xFFFF);
    dev_flip.preprogram_rx(&[OP_RDPASS], &[0xFF; 8]);
    dev_flip.preprogram_wrpass_ok(&target, &flipped);
    dev_flip.preprogram_tx(&[OP_WRITE_DI]);
    assert_eq!(
        dev_flip.sec().set_password(&target),
        Err(FLASH_GENERIC_SECURITY_PASSWORD_MISMATCH)
    );
    assert!(dev_flip.opcodes().contains(&OP_WRITE_DI));

    // Dropped `WRPASS` (readback remains `[0xFF; 8]`) must disarm `WEL` and return `OPERATION_FAILED`.
    let dev_dropped = FakeFlash::new(FlashVendor::Macronix);
    dev_dropped.preprogram_mode_lock(0xFFFF);
    dev_dropped.preprogram_rx(&[OP_RDPASS], &[0xFF; 8]);
    dev_dropped.preprogram_wrpass_ok(&target, &[0xFF; 8]);
    dev_dropped.preprogram_tx(&[OP_WRITE_DI]);
    assert_eq!(
        dev_dropped.sec().set_password(&target),
        Err(FLASH_GENERIC_SECURITY_OPERATION_FAILED)
    );
    assert!(dev_dropped.opcodes().contains(&OP_WRITE_DI));
}

#[test]
fn test_stage_helpers_error_handling() {
    // Stage 0: `WPSEL` fails to set bit 7 in `RDSCUR` -> returns `AUTH_FAILED` and disarms `WEL`.
    let dev_wpsel = FakeFlash::new(FlashVendor::Macronix);
    dev_wpsel.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    dev_wpsel.preprogram_wren_cmd(&[OP_WPSEL]);
    dev_wpsel.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    dev_wpsel.preprogram_tx(&[OP_WRITE_DI]);
    assert_eq!(
        dev_wpsel.sec().enable_advanced_protection(),
        Err(FLASH_GENERIC_SECURITY_AUTH_FAILED)
    );
    assert!(dev_wpsel.opcodes().contains(&OP_WRITE_DI));

    // Stage 2: `lock_password` rejects BP mode, conflicting `PSTMLB = 0`, and invalid `0x0000` lock reg.
    let dev_bp = FakeFlash::new(FlashVendor::Macronix);
    dev_bp.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    assert_eq!(
        dev_bp.sec().lock_password(),
        Err(FLASH_GENERIC_SECURITY_NOT_ASP_MODE)
    );

    let dev_pst = FakeFlash::new(FlashVendor::Macronix);
    dev_pst.preprogram_mode_lock(!LOCK_REG_PSTMLB);
    assert_eq!(
        dev_pst.sec().lock_password(),
        Err(FLASH_GENERIC_SECURITY_MODE_LOCK_CONFLICT)
    );

    let dev_invalid = FakeFlash::new(FlashVendor::Macronix);
    dev_invalid.preprogram_mode_lock(!(LOCK_REG_PSTMLB | LOCK_REG_PWDMLB));
    assert_eq!(
        dev_invalid.sec().lock_password(),
        Err(FLASH_GENERIC_SECURITY_INVALID_LOCK_REGISTER)
    );

    // Stage 2: `WRLR` fails to clear `PWDMLB` on readback -> returns `AUTH_FAILED` and disarms `WEL`.
    let dev_wrlr = FakeFlash::new(FlashVendor::Macronix);
    let locked = LOCK_REG_PWD_LOCKED.to_le_bytes();
    dev_wrlr.preprogram_mode_lock(0xFFFF);
    dev_wrlr.preprogram_wren_cmd(&[OP_WRLR, locked[0], locked[1]]);
    dev_wrlr.preprogram_rx(&[OP_RDLR], &0xFFFFu16.to_le_bytes());
    dev_wrlr.preprogram_tx(&[OP_WRITE_DI]);
    assert_eq!(
        dev_wrlr.sec().lock_password(),
        Err(FLASH_GENERIC_SECURITY_AUTH_FAILED)
    );
    assert!(dev_wrlr.opcodes().contains(&OP_WRITE_DI));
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

#[test]
fn test_provision_password_end_to_end_micron_always_advanced() {
    let dev = FakeFlash::new(FlashVendor::Micron);
    let pwd = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x11, 0x22, 0x33];
    let locked = LOCK_REG_PWD_LOCKED.to_le_bytes();

    // Stage 0: no-op on Micron (no `RDSCUR`, `WPSEL`, or `GBULK`)
    // Stage 1: `asp_password_lock` reads `RDLR == 0xFFFF`, `RDPASS == [0xFF; 8]`, `WRPASS`, `RDPASS == pwd`
    dev.preprogram_rx(&[OP_RDLR], &0xFFFFu16.to_le_bytes());
    dev.preprogram_rx(&[OP_RDPASS], &[0xFF; 8]);
    dev.preprogram_wrpass_ok(&pwd, &pwd);

    // Stage 2: `lock_password` reads `RDLR == 0xFFFF`, writes `WRLR`, reads `RDLR == locked`
    dev.preprogram_rx(&[OP_RDLR], &0xFFFFu16.to_le_bytes());
    dev.preprogram_wren_cmd(&[OP_WRLR, locked[0], locked[1]]);
    dev.preprogram_rx(&[OP_RDLR], &locked);

    // `unlock_password` reads `RDLR == locked`, clears `CLFSR`, sends `PASSULK`, reads `RDFSR == 0x00`, polls `RDSPBLK`
    dev.preprogram_rx(&[OP_RDLR], &locked);
    dev.preprogram_tx(&[OP_CLFSR_MICRON]);
    let mut passulk = vec![OP_PASSULK];
    passulk.extend_from_slice(&pwd);
    dev.preprogram_wren_cmd(&passulk);
    dev.preprogram_rx(&[OP_RDFSR_MICRON], &[0x00]);
    dev.preprogram_rx(&[OP_RDSPBLK], &[SPB_LOCK_STATUS_UNLOCKED]);

    assert_eq!(dev.sec().provision_otp_password(&pwd), Ok(()));
    assert!(!dev.opcodes().contains(&OP_RDSCUR));
    assert!(!dev.opcodes().contains(&OP_WPSEL));
    assert!(!dev.opcodes().contains(&OP_GBULK));
}

#[test]
fn test_provision_password_resumes_partial_otp_and_clears_sticky_micron_fsr() {
    let pwd = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let partial = [0x11, 0x22, 0x33, 0x44, 0xFF, 0xFF, 0xFF, 0xFF];
    let locked = LOCK_REG_PWD_LOCKED.to_le_bytes();

    // 1. Partial OTP burn (`(partial & pwd) == pwd`): first attempt only burns `partial` -> returns
    //    `OPERATION_FAILED` and disarms `WEL` + clears `CLFSR` without locking `PWDMLB`.
    let dev = FakeFlash::new(FlashVendor::Micron);
    dev.preprogram_rx(&[OP_RDLR], &0xFFFFu16.to_le_bytes());
    dev.preprogram_rx(&[OP_RDPASS], &[0xFF; 8]);
    dev.preprogram_wrpass_ok(&pwd, &partial);
    dev.preprogram_tx(&[OP_CLFSR_MICRON]);
    dev.preprogram_tx(&[OP_WRITE_DI]);
    assert_eq!(
        dev.sec().provision_otp_password(&pwd),
        Err(FLASH_GENERIC_SECURITY_OPERATION_FAILED)
    );

    // Retry on the same partially-programmed device:
    dev.preprogram_rx(&[OP_RDLR], &0xFFFFu16.to_le_bytes());
    dev.preprogram_rx(&[OP_RDPASS], &partial);
    dev.preprogram_wrpass_ok(&pwd, &pwd);
    dev.preprogram_rx(&[OP_RDLR], &0xFEFFu16.to_le_bytes());
    dev.preprogram_wren_cmd(&[OP_WRLR, locked[0], locked[1]]);
    dev.preprogram_rx(&[OP_RDLR], &locked);
    dev.preprogram_rx(&[OP_RDLR], &locked);
    dev.preprogram_tx(&[OP_CLFSR_MICRON]);
    let mut passulk = vec![OP_PASSULK];
    passulk.extend_from_slice(&pwd);
    dev.preprogram_wren_cmd(&passulk);
    dev.preprogram_rx(&[OP_RDFSR_MICRON], &[0x00]);
    dev.preprogram_rx(&[OP_RDSPBLK], &[SPB_LOCK_STATUS_UNLOCKED]);
    assert_eq!(dev.sec().provision_otp_password(&pwd), Ok(()));

    // 2. Already-locked-down Micron device (`PWDMLB = 0`) where `PASSULK` fails with `PROT_E`:
    let locked_micron = FakeFlash::new(FlashVendor::Micron);
    locked_micron.preprogram_rx(&[OP_RDLR], &locked);
    locked_micron.preprogram_rx(&[OP_RDLR], &locked);
    locked_micron.preprogram_rx(&[OP_RDLR], &locked);
    locked_micron.preprogram_tx(&[OP_CLFSR_MICRON]);
    locked_micron.preprogram_wren_cmd(&passulk);
    let prot_err = FlagStatusRegister::new().with_prot_err(true).into_bits();
    locked_micron.preprogram_rx(&[OP_RDFSR_MICRON], &[prot_err]);
    locked_micron.preprogram_tx(&[OP_CLFSR_MICRON]);
    locked_micron.preprogram_tx(&[OP_WRITE_DI]);
    assert_eq!(
        locked_micron.sec().provision_otp_password(&pwd),
        Err(FLASH_GENERIC_SECURITY_AUTH_FAILED)
    );
}
