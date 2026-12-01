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

// Tests for SPB sector protection (`spb_program`, `spb_erase_all`, `spb_modifiable`).

use super::mocks::*;
use crate::config::FlashVendor;
use crate::macronix::OP_RDSCUR;
use crate::registers::*;
use mutask_types::error::FLASH_GENERIC_SECURITY_NOT_ASP_MODE;

const SPB_TEST_ADDR_A: u32 = 0x0001_0000;
const SPB_TEST_ADDR_B: u32 = 0x0002_0000;

#[test]
fn test_spb_operations_reject_legacy_bp_mode() {
    let dev = FakeFlash::new(FlashVendor::Macronix);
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
        dev.sec().spb_modifiable(),
        Err(FLASH_GENERIC_SECURITY_NOT_ASP_MODE)
    );
    assert!(!dev.opcodes().contains(&OP_WRSPB));
    assert!(!dev.opcodes().contains(&OP_ESSPB));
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
