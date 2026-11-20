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

//! Opcodes and register layouts shared across supported SPI NOR flash families.

/// Status Register (`RDSR 0x05`) and Write In Progress (`WIP`) bit used in unit test expectations.
#[cfg(test)]
pub(crate) const OP_RDSR: u8 = 0x05;
#[cfg(test)]
pub(crate) const SR_WIP: u8 = 1 << 0;

/// Write Enable (`WREN 0x06`) and Write Disable (`WRDI 0x04`).
pub(crate) const OP_WRITE_EN: u8 = 0x06;
pub(crate) const OP_WRITE_DI: u8 = 0x04;

/// 64-bit Password (`RDPASS`, `WRPASS`, `PASSULK`) and 16-bit Lock / ASP Register (`WRLR`, `RDLR`) opcodes.
pub(crate) const OP_RDPASS: u8 = 0x27;
pub(crate) const OP_WRPASS: u8 = 0x28;
pub(crate) const OP_PASSULK: u8 = 0x29;
pub(crate) const OP_WRLR: u8 = 0x2C;
pub(crate) const OP_RDLR: u8 = 0x2D;

/// Sector protection opcodes (`SPBLK 0xA6` is omitted as `PWDMLB = 0` locks SPBs on reset).
/// `OP_WRSPB` (`0xE3`) always uses 4-byte big-endian sector addressing on the wire.
pub(crate) const OP_GBULK: u8 = 0x98;
pub(crate) const OP_RDSPBLK: u8 = 0xA7;
pub(crate) const OP_WRSPB: u8 = 0xE3;
pub(crate) const OP_ESSPB: u8 = 0xE4;

/// `RDSPBLK` bit 0 (`1` = SPB unlocked/modifiable, `0` = SPB locked).
pub(crate) const SPB_LOCK_STATUS_UNLOCKED: u8 = 1 << 0;

/// Lock / ASP register bit 1 (`PSTMLB`): burning to `0` permanently selects Solid/Persistent Protection Mode.
pub(crate) const LOCK_REG_PSTMLB: u16 = 1 << 1;

/// Lock / ASP register bit 2 (`PWDMLB`): burning to `0` permanently selects Password Protection Mode.
pub(crate) const LOCK_REG_PWDMLB: u16 = 1 << 2;

/// Lock Register value with `PWDMLB` burned (`0xFFFB`).
pub(crate) const LOCK_REG_PWD_LOCKED: u16 = !LOCK_REG_PWDMLB;
