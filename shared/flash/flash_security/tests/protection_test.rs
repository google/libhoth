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

// Tests for SPB sector protection (`spb_program`, `spb_erase_all`, `spb_lock`, `spb_modifiable`).

use super::mocks::*;
use crate::config::FlashVendor;
use crate::macronix::OP_RDSCUR;
use crate::micron::EFI_SUBOP_READ_WEAR_LEVELING_STATUS_MICRON;
use crate::micron::EFI_SUBOP_WEAR_LEVELING_OFF_MICRON;
use crate::micron::EFI_WEAR_LEVELING_OFF_CFG_MICRON;
use crate::micron::EFI_WEAR_LEVELING_OFF_INV_MICRON;
use crate::micron::FlagStatusRegister;
use crate::micron::OP_CLFSR_MICRON;
use crate::micron::OP_EFI_MICRON;
use crate::micron::OP_EN4B_MICRON;
use crate::micron::OP_EX4B_MICRON;
use crate::micron::OP_GPRR_MICRON;
use crate::micron::OP_RDFSR_MICRON;
use crate::micron::WEAR_LEVELING_STATUS_OFF_MICRON;
use crate::micron::WEAR_LEVELING_STATUS_ON_MICRON;
use crate::registers::*;
use mutask_types::error::ErrorCode;
use mutask_types::error::FLASH_GENERIC_SECURITY_NOT_ASP_MODE;
use mutask_types::error::FLASH_GENERIC_SECURITY_OPERATION_FAILED;

const SPB_TEST_ADDR_A: u32 = 0x0001_0000;
const SPB_TEST_ADDR_B: u32 = 0x0002_0000;

#[test]
fn test_spb_operations_reject_legacy_bp_mode() {
    let dev = FakeFlash::new(FlashVendor::Macronix);
    dev.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    dev.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    dev.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    dev.preprogram_rx(&[OP_RDSCUR], &[0x00]);

    assert_eq!(
        dev.sec().spb_program(SPB_TEST_ADDR_A),
        Err(FLASH_GENERIC_SECURITY_NOT_ASP_MODE)
    );
    assert_eq!(
        dev.sec().spb_erase_all(),
        Err(FLASH_GENERIC_SECURITY_NOT_ASP_MODE)
    );
    assert_eq!(
        dev.sec().spb_lock(),
        Err(FLASH_GENERIC_SECURITY_NOT_ASP_MODE)
    );
    assert_eq!(
        dev.sec().spb_modifiable(),
        Err(FLASH_GENERIC_SECURITY_NOT_ASP_MODE)
    );
    assert!(!dev.opcodes().contains(&OP_WRSPB));
    assert!(!dev.opcodes().contains(&OP_ESSPB));
    assert!(!dev.opcodes().contains(&OP_SPBLK));
}

#[test]
fn test_spb_program_and_erase_all_in_asp_mode() {
    let dev = FakeFlash::new(FlashVendor::Macronix);

    // Check `spb_modifiable` when `RDSPBLK` is unlocked (`0x01`) vs locked (`0x00`)
    dev.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    dev.preprogram_rx(&[OP_RDSPBLK], &[SPB_LOCK_STATUS_UNLOCKED]);
    assert_eq!(dev.sec().spb_modifiable(), Ok(true));

    dev.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    dev.preprogram_rx(&[OP_RDSPBLK], &[0x00]);
    assert_eq!(dev.sec().spb_modifiable(), Ok(false));

    // Program two 64-KiB blocks via `spb_program` (`WRSPB 0xE3`)
    dev.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    dev.preprogram_wren_cmd(&[OP_WRSPB, 0x00, 0x01, 0x00, 0x00]);
    dev.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    dev.preprogram_wren_cmd(&[OP_WRSPB, 0x00, 0x02, 0x00, 0x00]);

    assert_eq!(dev.sec().spb_program(SPB_TEST_ADDR_A), Ok(()));
    assert_eq!(dev.sec().spb_program(SPB_TEST_ADDR_B), Ok(()));

    // Unlock all blocks via `spb_erase_all` (`ESSPB 0xE4`)
    dev.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    dev.preprogram_wren_cmd(&[OP_ESSPB]);
    assert_eq!(dev.sec().spb_erase_all(), Ok(()));

    // Re-lock SPBs via `spb_lock` (`SPBLK 0xA6`) and verify `RDSPBLK` read-back.
    dev.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    dev.preprogram_wren_cmd(&[OP_SPBLK]);
    dev.preprogram_rx(&[OP_RDSPBLK], &[0x00]);
    assert_eq!(dev.sec().spb_lock(), Ok(()));

    // `spb_lock` must fail if `RDSPBLK` read-back still reports unlocked.
    dev.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    dev.preprogram_wren_cmd(&[OP_SPBLK]);
    dev.preprogram_rx(&[OP_RDSPBLK], &[SPB_LOCK_STATUS_UNLOCKED]);
    assert_eq!(
        dev.sec().spb_lock(),
        Err(FLASH_GENERIC_SECURITY_OPERATION_FAILED)
    );
}

#[test]
fn test_spb_program_macronix_bottom_and_top_split_blocks() {
    const BLOCK_SIZE: u32 = 64 * 1024;
    const SECTOR_SIZE: u32 = 4 * 1024;
    let top_block: u32 = (1 << 20) - BLOCK_SIZE;

    let dev = FakeFlash::new(FlashVendor::Macronix);
    for block in [0u32, top_block] {
        dev.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
        for offset in (0..BLOCK_SIZE).step_by(SECTOR_SIZE as usize) {
            let [b0, b1, b2, b3] = (block + offset).to_be_bytes();
            dev.preprogram_wren_cmd(&[OP_WRSPB, b0, b1, b2, b3]);
        }
    }

    assert_eq!(dev.sec().spb_program(0), Ok(()));
    assert_eq!(dev.sec().spb_program(top_block), Ok(()));
    assert_eq!(
        dev.opcodes().iter().filter(|&&op| op == OP_WRSPB).count(),
        32,
        "bottom and top 64-KiB blocks on Macronix must each issue 16 4-KiB WRSPB commands"
    );
}

#[test]
fn test_spb_program_and_erase_all_on_micron() {
    let fsr_4b = FlagStatusRegister::new()
        .with_addressing_4b(true)
        .into_bits();
    let fsr_3b = 0x00u8;
    let top_block: u32 = (1 << 20) - 64 * 1024;
    let dev = FakeFlash::new(FlashVendor::Micron);

    dev.preprogram_rx(&[OP_RDSPBLK], &[SPB_LOCK_STATUS_UNLOCKED]);

    // When `FSR.ADS == 1` (already 4-byte mode), `WRSPB` runs without `EN4B`/`EX4B`.
    for addr in [0u32, SPB_TEST_ADDR_A, top_block] {
        let [b0, b1, b2, b3] = addr.to_be_bytes();
        dev.preprogram_rx(&[OP_RDFSR_MICRON], &[fsr_4b]);
        dev.preprogram_tx(&[OP_CLFSR_MICRON]);
        dev.preprogram_wren_cmd(&[OP_WRSPB, b0, b1, b2, b3]);
        dev.preprogram_rx(&[OP_RDFSR_MICRON], &[fsr_4b]);
    }

    // `spb_erase_all` clears sticky FSR, sends `ESSPB`, and verifies `RDFSR`.
    dev.preprogram_tx(&[OP_CLFSR_MICRON]);
    dev.preprogram_wren_cmd(&[OP_ESSPB]);
    dev.preprogram_rx(&[OP_RDFSR_MICRON], &[fsr_4b]);

    // `spb_lock` clears sticky FSR, sends `SPBLK` (`0xA6`), verifies `RDFSR`, and checks `RDSPBLK`.
    dev.preprogram_tx(&[OP_CLFSR_MICRON]);
    dev.preprogram_wren_cmd(&[OP_SPBLK]);
    dev.preprogram_rx(&[OP_RDFSR_MICRON], &[fsr_4b]);
    dev.preprogram_rx(&[OP_RDSPBLK], &[0x00]);

    assert_eq!(dev.sec().spb_modifiable(), Ok(true));
    assert_eq!(dev.sec().spb_program(0), Ok(()));
    assert_eq!(dev.sec().spb_program(SPB_TEST_ADDR_A), Ok(()));
    assert_eq!(dev.sec().spb_program(top_block), Ok(()));
    assert_eq!(dev.sec().spb_erase_all(), Ok(()));
    assert_eq!(dev.sec().spb_lock(), Ok(()));
    assert!(!dev.opcodes().contains(&OP_RDSCUR));
    assert!(!dev.opcodes().contains(&OP_EN4B_MICRON));
    assert!(!dev.opcodes().contains(&OP_EX4B_MICRON));

    // When `FSR.ADS == 0` (3-byte mode), `spb_program` wraps `WRSPB` with `EN4B`/`EX4B`
    // so addresses >= 16 MiB (e.g. `0x01FF_0000`) are framed with 4 address bytes.
    let high_addr: u32 = 0x01FF_0000;
    let [b0, b1, b2, b3] = high_addr.to_be_bytes();
    let dev_3b = FakeFlash::new(FlashVendor::Micron);
    dev_3b.preprogram_rx(&[OP_RDFSR_MICRON], &[fsr_3b]);
    dev_3b.preprogram_tx(&[OP_CLFSR_MICRON]);
    dev_3b.preprogram_tx(&[OP_WRITE_EN]);
    dev_3b.preprogram_tx(&[OP_EN4B_MICRON]);
    dev_3b.preprogram_wren_cmd(&[OP_WRSPB, b0, b1, b2, b3]);
    dev_3b.preprogram_rx(&[OP_RDFSR_MICRON], &[fsr_4b]);
    dev_3b.preprogram_tx(&[OP_WRITE_EN]);
    dev_3b.preprogram_tx(&[OP_EX4B_MICRON]);
    assert_eq!(dev_3b.sec().spb_program(high_addr), Ok(()));
    assert!(dev_3b.opcodes().contains(&OP_EN4B_MICRON));
    assert!(dev_3b.opcodes().contains(&OP_EX4B_MICRON));

    // Micron FSR `prot_err` on `WRSPB` (in 3-byte mode) must clear `CLFSR`, disarm `WEL`,
    // restore 3-byte mode via `EX4B`, and return `OPERATION_FAILED`.
    let fsr_prot_err = FlagStatusRegister::new().with_prot_err(true).into_bits();
    let dev_err = FakeFlash::new(FlashVendor::Micron);
    dev_err.preprogram_rx(&[OP_RDFSR_MICRON], &[fsr_3b]);
    dev_err.preprogram_tx(&[OP_CLFSR_MICRON]);
    dev_err.preprogram_tx(&[OP_WRITE_EN]);
    dev_err.preprogram_tx(&[OP_EN4B_MICRON]);
    dev_err.preprogram_wren_cmd(&[OP_WRSPB, 0x00, 0x01, 0x00, 0x00]);
    dev_err.preprogram_rx(&[OP_RDFSR_MICRON], &[fsr_prot_err]);
    dev_err.preprogram_tx(&[OP_CLFSR_MICRON]);
    dev_err.preprogram_tx(&[OP_WRITE_DI]);
    dev_err.preprogram_tx(&[OP_WRITE_EN]);
    dev_err.preprogram_tx(&[OP_EX4B_MICRON]);
    assert_eq!(
        dev_err.sec().spb_program(SPB_TEST_ADDR_A),
        Err(FLASH_GENERIC_SECURITY_OPERATION_FAILED)
    );

    // Micron FSR `e_err` on `ESSPB` must clear `CLFSR`, disarm `WEL`, and return `OPERATION_FAILED`.
    let fsr_e_err = FlagStatusRegister::new().with_e_err(true).into_bits();
    dev_err.preprogram_tx(&[OP_CLFSR_MICRON]);
    dev_err.preprogram_wren_cmd(&[OP_ESSPB]);
    dev_err.preprogram_rx(&[OP_RDFSR_MICRON], &[fsr_e_err]);
    dev_err.preprogram_tx(&[OP_CLFSR_MICRON]);
    dev_err.preprogram_tx(&[OP_WRITE_DI]);
    assert_eq!(
        dev_err.sec().spb_erase_all(),
        Err(FLASH_GENERIC_SECURITY_OPERATION_FAILED)
    );
}

#[test]
fn test_finalize_reset_across_modes_and_vendors() {
    // 1. Macronix legacy BP mode (`WPSEL = 0`): no `GBULK`, no `SPBLK`.
    let mx_bp = FakeFlash::new(FlashVendor::Macronix);
    mx_bp.preprogram_rx(&[OP_RDSR], &[0x00]);
    mx_bp.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    mx_bp.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    assert_eq!(mx_bp.sec().finalize_reset(), Ok(()));
    assert!(!mx_bp.opcodes().contains(&OP_GBULK));
    assert!(!mx_bp.opcodes().contains(&OP_SPBLK));

    // 2. Macronix unprovisioned ASP (`PWDMLB = 1`): clears DPBs via `GBULK`, skips `SPBLK`.
    let mx_unprov = FakeFlash::new(FlashVendor::Macronix);
    mx_unprov.preprogram_rx(&[OP_RDSR], &[0x00]);
    mx_unprov.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    mx_unprov.preprogram_wren_cmd(&[OP_GBULK]);
    mx_unprov.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    mx_unprov.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    mx_unprov.preprogram_rx(&[OP_RDLR], &0xFFFFu16.to_le_bytes());
    assert_eq!(mx_unprov.sec().finalize_reset(), Ok(()));
    assert!(mx_unprov.opcodes().contains(&OP_GBULK));
    assert!(!mx_unprov.opcodes().contains(&OP_SPBLK));

    // 3. Macronix password-locked ASP (`PWDMLB = 0`): clears DPBs and issues `SPBLK 0xA6`.
    let mx_locked = FakeFlash::new(FlashVendor::Macronix);
    mx_locked.preprogram_rx(&[OP_RDSR], &[0x00]);
    mx_locked.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    mx_locked.preprogram_wren_cmd(&[OP_GBULK]);
    mx_locked.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    mx_locked.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    mx_locked.preprogram_rx(&[OP_RDLR], &LOCK_REG_PWD_LOCKED.to_le_bytes());
    mx_locked.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    mx_locked.preprogram_wren_cmd(&[OP_SPBLK]);
    mx_locked.preprogram_rx(&[OP_RDSPBLK], &[0x00]);
    assert_eq!(mx_locked.sec().finalize_reset(), Ok(()));
    assert!(mx_locked.opcodes().contains(&OP_GBULK));
    assert!(mx_locked.opcodes().contains(&OP_SPBLK));

    // 4. Micron unprovisioned ASP (`PWDMLB = 1`, `-0SIT`): probes wear leveling (`0xFF`), skips `SPBLK`.
    let rd_wl_status_cmd = [
        OP_EFI_MICRON,
        EFI_SUBOP_READ_WEAR_LEVELING_STATUS_MICRON,
        0x00,
        0x00,
        0x00,
        0x00,
    ];
    let wl_off_cmd = [
        OP_EFI_MICRON,
        EFI_SUBOP_WEAR_LEVELING_OFF_MICRON,
        EFI_WEAR_LEVELING_OFF_CFG_MICRON,
        EFI_WEAR_LEVELING_OFF_INV_MICRON,
    ];
    let mt_unprov = FakeFlash::new(FlashVendor::Micron);
    mt_unprov.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_unprov.preprogram_tx(&rd_wl_status_cmd);
    mt_unprov.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_unprov.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[0xFF]);
    mt_unprov.preprogram_tx(&[OP_CLFSR_MICRON]);
    mt_unprov.preprogram_tx(&[OP_WRITE_DI]);
    mt_unprov.preprogram_rx(&[OP_RDLR], &0xFFFFu16.to_le_bytes());
    assert_eq!(mt_unprov.sec().finalize_reset(), Ok(()));
    assert!(!mt_unprov.opcodes().contains(&OP_SPBLK));

    // 5. Micron password-locked ASP (`PWDMLB = 0`, `-0AAT`): disables wear leveling, then issues `CLFSR`, `SPBLK 0xA6`, `RDFSR`, and `RDSPBLK`.
    let mt_locked = FakeFlash::new(FlashVendor::Micron);
    mt_locked.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_locked.preprogram_tx(&rd_wl_status_cmd);
    mt_locked.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_locked.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[WEAR_LEVELING_STATUS_ON_MICRON]);
    mt_locked.preprogram_wren_cmd(&wl_off_cmd);
    mt_locked.preprogram_tx(&rd_wl_status_cmd);
    mt_locked.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_locked.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[WEAR_LEVELING_STATUS_OFF_MICRON]);
    mt_locked.preprogram_tx(&[OP_CLFSR_MICRON]);
    mt_locked.preprogram_tx(&[OP_WRITE_DI]);
    mt_locked.preprogram_rx(&[OP_RDLR], &LOCK_REG_PWD_LOCKED.to_le_bytes());
    mt_locked.preprogram_tx(&[OP_CLFSR_MICRON]);
    mt_locked.preprogram_wren_cmd(&[OP_SPBLK]);
    mt_locked.preprogram_rx(&[OP_RDFSR_MICRON], &[0x00]);
    mt_locked.preprogram_rx(&[OP_RDSPBLK], &[0x00]);
    assert_eq!(mt_locked.sec().finalize_reset(), Ok(()));
    assert!(mt_locked.opcodes().contains(&OP_SPBLK));

    // 6. Micron password-locked ASP (`PWDMLB = 0`, `-0AAT`) when wear-leveling disable fails:
    //    still issues `SPBLK 0xA6` before returning the wear-leveling error.
    let mt_wl_err = FakeFlash::new(FlashVendor::Micron);
    mt_wl_err.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_wl_err.preprogram_tx(&rd_wl_status_cmd);
    mt_wl_err.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_wl_err.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[WEAR_LEVELING_STATUS_ON_MICRON]);
    mt_wl_err.preprogram_wren_cmd(&wl_off_cmd);
    mt_wl_err.preprogram_tx(&rd_wl_status_cmd);
    mt_wl_err.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_wl_err.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[WEAR_LEVELING_STATUS_ON_MICRON]);
    mt_wl_err.preprogram_tx(&[OP_CLFSR_MICRON]);
    mt_wl_err.preprogram_tx(&[OP_WRITE_DI]);
    mt_wl_err.preprogram_rx(&[OP_RDLR], &LOCK_REG_PWD_LOCKED.to_le_bytes());
    mt_wl_err.preprogram_tx(&[OP_CLFSR_MICRON]);
    mt_wl_err.preprogram_wren_cmd(&[OP_SPBLK]);
    mt_wl_err.preprogram_rx(&[OP_RDFSR_MICRON], &[0x00]);
    mt_wl_err.preprogram_rx(&[OP_RDSPBLK], &[0x00]);
    assert_eq!(
        mt_wl_err.sec().finalize_reset(),
        Err(FLASH_GENERIC_SECURITY_OPERATION_FAILED)
    );
    assert!(mt_wl_err.opcodes().contains(&OP_SPBLK));
}

#[test]
fn test_disable_micron_wear_leveling() {
    let wl_off_cmd = [
        OP_EFI_MICRON,
        EFI_SUBOP_WEAR_LEVELING_OFF_MICRON,
        EFI_WEAR_LEVELING_OFF_CFG_MICRON,
        EFI_WEAR_LEVELING_OFF_INV_MICRON,
    ];
    let rd_wl_status_cmd = [
        OP_EFI_MICRON,
        EFI_SUBOP_READ_WEAR_LEVELING_STATUS_MICRON,
        0x00,
        0x00,
        0x00,
        0x00,
    ];

    // 1. Micron `-0AAT` enabled (`0x01` -> `0x00`): probes status (`0x01`), issues `WREN` +
    //    `9Bh/17h/01h/FEh`, re-reads status (`0x00`), and runs `CLFSR` + `WRDI`.
    let mt_ok = FakeFlash::new(FlashVendor::Micron);
    mt_ok.preprogram_tx(&rd_wl_status_cmd);
    mt_ok.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_ok.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[WEAR_LEVELING_STATUS_ON_MICRON]);
    mt_ok.preprogram_wren_cmd(&wl_off_cmd);
    mt_ok.preprogram_tx(&rd_wl_status_cmd);
    mt_ok.preprogram_rx(&[OP_RDSR], &[SR_WIP]);
    mt_ok.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_ok.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[WEAR_LEVELING_STATUS_OFF_MICRON]);
    mt_ok.preprogram_tx(&[OP_CLFSR_MICRON]);
    mt_ok.preprogram_tx(&[OP_WRITE_DI]);
    assert_eq!(mt_ok.sec().disable_micron_wear_leveling(), Ok(()));

    // 2. Micron `-0AAT` with sector 0 excluded (`0x00`): still issues idempotent global
    //    `WEAR LEVELING OFF` (`9Bh/17h/01h/FEh`) in case other sectors remain active, verifies
    //    `0x00`, and runs `CLFSR` + `WRDI`.
    let mt_sector0_off = FakeFlash::new(FlashVendor::Micron);
    mt_sector0_off.preprogram_tx(&rd_wl_status_cmd);
    mt_sector0_off.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_sector0_off.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[WEAR_LEVELING_STATUS_OFF_MICRON]);
    mt_sector0_off.preprogram_wren_cmd(&wl_off_cmd);
    mt_sector0_off.preprogram_tx(&rd_wl_status_cmd);
    mt_sector0_off.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_sector0_off.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[WEAR_LEVELING_STATUS_OFF_MICRON]);
    mt_sector0_off.preprogram_tx(&[OP_CLFSR_MICRON]);
    mt_sector0_off.preprogram_tx(&[OP_WRITE_DI]);
    assert_eq!(mt_sector0_off.sec().disable_micron_wear_leveling(), Ok(()));

    // 3. Micron `-0SIT` unsupported (`0xFF`): skips `WEAR LEVELING OFF`, clears `FSR`/`WEL`, returns `Ok(())`.
    let mt_sit = FakeFlash::new(FlashVendor::Micron);
    mt_sit.preprogram_tx(&rd_wl_status_cmd);
    mt_sit.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_sit.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[0xFF]);
    mt_sit.preprogram_tx(&[OP_CLFSR_MICRON]);
    mt_sit.preprogram_tx(&[OP_WRITE_DI]);
    assert_eq!(mt_sit.sec().disable_micron_wear_leveling(), Ok(()));

    // 4. Micron `-0AAT` failure (stays `0x01` after `WEAR LEVELING OFF`): clears `FSR`/`WEL`,
    //    returns `OPERATION_FAILED`.
    let mt_err = FakeFlash::new(FlashVendor::Micron);
    mt_err.preprogram_tx(&rd_wl_status_cmd);
    mt_err.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_err.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[WEAR_LEVELING_STATUS_ON_MICRON]);
    mt_err.preprogram_wren_cmd(&wl_off_cmd);
    mt_err.preprogram_tx(&rd_wl_status_cmd);
    mt_err.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_err.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[WEAR_LEVELING_STATUS_ON_MICRON]);
    mt_err.preprogram_tx(&[OP_CLFSR_MICRON]);
    mt_err.preprogram_tx(&[OP_WRITE_DI]);
    assert_eq!(
        mt_err.sec().disable_micron_wear_leveling(),
        Err(FLASH_GENERIC_SECURITY_OPERATION_FAILED)
    );

    // 5. Cleanup SPI error (`CLFSR` fails) propagates when primary succeeds, while `WRDI` still runs.
    let err_clfsr = ErrorCode::new_const(0xDEAD);
    let mt_clfsr_err = FakeFlash::new(FlashVendor::Micron);
    mt_clfsr_err.preprogram_tx(&rd_wl_status_cmd);
    mt_clfsr_err.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_clfsr_err.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[0xFF]);
    mt_clfsr_err.preprogram_err(&[OP_CLFSR_MICRON], err_clfsr);
    mt_clfsr_err.preprogram_tx(&[OP_WRITE_DI]);
    assert_eq!(
        mt_clfsr_err.sec().disable_micron_wear_leveling(),
        Err(err_clfsr)
    );
    assert_eq!(mt_clfsr_err.opcodes().last(), Some(&OP_WRITE_DI));

    // 6. Cleanup SPI error (`WRDI` fails) propagates when primary and `CLFSR` succeed.
    let err_wrdi = ErrorCode::new_const(0xBEEF);
    let mt_wrdi_err = FakeFlash::new(FlashVendor::Micron);
    mt_wrdi_err.preprogram_tx(&rd_wl_status_cmd);
    mt_wrdi_err.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_wrdi_err.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[0xFF]);
    mt_wrdi_err.preprogram_tx(&[OP_CLFSR_MICRON]);
    mt_wrdi_err.preprogram_err(&[OP_WRITE_DI], err_wrdi);
    assert_eq!(
        mt_wrdi_err.sec().disable_micron_wear_leveling(),
        Err(err_wrdi)
    );
    assert_eq!(mt_wrdi_err.opcodes().last(), Some(&OP_CLFSR_MICRON));

    // 7. Primary error is preserved when cleanup (`CLFSR`) also fails, and `WRDI` still runs.
    let mt_both_err = FakeFlash::new(FlashVendor::Micron);
    mt_both_err.preprogram_tx(&rd_wl_status_cmd);
    mt_both_err.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_both_err.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[WEAR_LEVELING_STATUS_ON_MICRON]);
    mt_both_err.preprogram_wren_cmd(&wl_off_cmd);
    mt_both_err.preprogram_tx(&rd_wl_status_cmd);
    mt_both_err.preprogram_rx(&[OP_RDSR], &[0x00]);
    mt_both_err.preprogram_rx(&[OP_GPRR_MICRON, 0x00], &[WEAR_LEVELING_STATUS_ON_MICRON]);
    mt_both_err.preprogram_err(&[OP_CLFSR_MICRON], err_clfsr);
    mt_both_err.preprogram_tx(&[OP_WRITE_DI]);
    assert_eq!(
        mt_both_err.sec().disable_micron_wear_leveling(),
        Err(FLASH_GENERIC_SECURITY_OPERATION_FAILED)
    );
    assert_eq!(mt_both_err.opcodes().last(), Some(&OP_WRITE_DI));
}
