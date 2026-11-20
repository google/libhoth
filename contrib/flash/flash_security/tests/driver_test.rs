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

// Tests for `SecureSpiFlash` status polling and ASP mode detection.

use super::mocks::*;
use crate::config::FlashVendor;
use crate::macronix::OP_RDSCUR;
use crate::registers::OP_RDSR;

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
fn test_is_asp_mode() {
    let mx = FakeFlash::new(FlashVendor::Macronix);
    mx.preprogram_rx(&[OP_RDSCUR], &[0x00]);
    assert_eq!(mx.sec().is_asp_mode(), Ok(false));

    mx.preprogram_rx(&[OP_RDSCUR], &[SCUR_WPSEL]);
    assert_eq!(mx.sec().is_asp_mode(), Ok(true));
}
