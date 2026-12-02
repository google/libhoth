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

//! Micron (`0x20`, `MT25QL256` / `MT25QL01G`): Extended Device ID `MT25Q` vs. `N25Q` check and [`FlagStatusRegister`].

use bitfield_struct::bitfield;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

/// JEDEC Manufacturer ID (`9Fh` byte 0) for Micron NOR flash (MT25QL256 Table 17, p. 31).
pub(crate) const JEDEC_MFG_ID_MICRON: u8 = 0x20;

/// Micron `READ ID` (`9Fh` byte 1) memory type for 3V Multiple I/O SPI (`MT25QL` / `N25Q`, Table 17).
pub(crate) const MEM_TYPE_MT25QL_3V: u8 = 0xBA;

/// Micron `READ ID` (`9Fh` byte 2) capacity code for 256 Mb (`0x19`, MT25QL256 Table 17).
pub(crate) const CAPACITY_256MBIT_MICRON: u8 = 0x19;

/// Micron `READ ID` (`9Fh` byte 2) capacity code for 1 Gb (`0x21`, MT25QL01G Table 17).
pub(crate) const CAPACITY_1GBIT_MICRON: u8 = 0x21;

/// 3-byte JEDEC ID (`9Fh`) for 3V 256 Mb Micron `MT25QL256` / `N25Q256` (generation checked by [`supports_asp`]).
pub(crate) const JEDEC_ID_MT25QL256: [u8; 3] = [
    JEDEC_MFG_ID_MICRON,
    MEM_TYPE_MT25QL_3V,
    CAPACITY_256MBIT_MICRON,
];

/// 3-byte JEDEC ID (`9Fh`) for 3V 1 Gb Micron `MT25QL01G` / `N25Q00` (generation checked by [`supports_asp`]).
///
/// `MT25QL01GBBB` is a stacked dual-die package (2x512 Mb behind one `S#`): non-addressed ASP
/// commands (`RDLR`/`WRLR`, `RDPASS`/`WRPASS`/`PASSULK`, `SPBLK`/`RDSPBLK`, `ESSPB`) apply
/// package-wide, `WRSPB` uses 4-byte addressing (`EN4B`) to select either die directly, and
/// `RDSR.WIP` polls across both dies.
pub(crate) const JEDEC_ID_MT25QL01G: [u8; 3] = [
    JEDEC_MFG_ID_MICRON,
    MEM_TYPE_MT25QL_3V,
    CAPACITY_1GBIT_MICRON,
];

/// Micron Extended Device ID (`9Fh` byte 4) bit 6 (`1` = 2nd-gen `MT25Q` with ASP, `0` = 1st-gen `N25Q`, Table 18).
pub(crate) const EDID_2ND_GEN_MASK_MICRON: u8 = 1 << 6;

/// Returns whether a 5-byte Micron `READ ID` (`9Fh`) identifies a verified ASP-capable 2nd-generation `MT25QL` part.
#[must_use]
pub(crate) const fn supports_asp(read_id: &[u8; 5]) -> bool {
    let jedec_id = [read_id[0], read_id[1], read_id[2]];
    let is_verified_mt25ql = matches!(jedec_id, JEDEC_ID_MT25QL256 | JEDEC_ID_MT25QL01G);
    is_verified_mt25ql && (read_id[4] & EDID_2ND_GEN_MASK_MICRON) != 0
}

/// Read Flag Status Register (`RDFSR 0x70`) and Clear Flag Status Register (`CLFSR 0x50`, MT25QL256 Table 20).
pub(crate) const OP_RDFSR_MICRON: u8 = 0x70;
pub(crate) const OP_CLFSR_MICRON: u8 = 0x50;

/// Enter / Exit 4-Byte Address Mode (`EN4B 0xB7`, `EX4B 0xE9`, MT25QL256 Table 20).
pub(crate) const OP_EN4B_MICRON: u8 = 0xB7;
pub(crate) const OP_EX4B_MICRON: u8 = 0xE9;

/// 1-byte Micron Flag Status Register (`RDFSR 0x70`, MT25QL256 Table 25).
#[bitfield(u8)]
#[derive(PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
pub(crate) struct FlagStatusRegister {
    /// Bit 0 (`ADS`): Addressing mode (`0` = 3-byte addressing, `1` = 4-byte addressing).
    pub(crate) addressing_4b: bool,
    /// Bit 1 (`PROT_E`): Protection error (`0` = Clear, `1` = Failure or protection error).
    pub(crate) prot_err: bool,
    /// Bit 2 (`P_SUSP`): Program suspend (`0` = Clear, `1` = Suspend in effect).
    p_susp: bool,
    /// Bit 3: Reserved (`0`).
    #[bits(1)]
    _reserved3: u8,
    /// Bit 4 (`P_ERR`): Program / password protection error (`0` = Clear, `1` = Failure or protection error).
    pub(crate) p_err: bool,
    /// Bit 5 (`E_ERR`): Erase error (`0` = Clear, `1` = Failure or protection error).
    pub(crate) e_err: bool,
    /// Bit 6 (`E_SUSP`): Erase suspend (`0` = Clear, `1` = Suspend in effect).
    e_susp: bool,
    /// Bit 7 (`RDY`): Program or erase controller (`0` = Busy, `1` = Ready).
    ready: bool,
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_micron_flag_status_register_bits() {
        assert_eq!(
            FlagStatusRegister::new().with_prot_err(true).into_bits(),
            1 << 1
        );
        assert_eq!(
            FlagStatusRegister::new().with_p_err(true).into_bits(),
            1 << 4
        );
    }

    #[test]
    fn test_micron_supports_asp_identification() {
        // 2nd-gen MT25QL256 (3V) with EDID bit 6 (`0x40`) set (MT25QL256 Table 17 & Table 18, p. 31).
        assert!(supports_asp(&[
            JEDEC_MFG_ID_MICRON,
            MEM_TYPE_MT25QL_3V,
            CAPACITY_256MBIT_MICRON,
            0x10,
            EDID_2ND_GEN_MASK_MICRON,
        ]));
        assert!(supports_asp(&[
            JEDEC_MFG_ID_MICRON,
            MEM_TYPE_MT25QL_3V,
            CAPACITY_256MBIT_MICRON,
            0x10,
            0x44,
        ]));
        // 2nd-gen MT25QL01G (3V, 1 Gb) with EDID bit 6 (`0x40`) set must be accepted.
        assert!(supports_asp(&[
            JEDEC_MFG_ID_MICRON,
            MEM_TYPE_MT25QL_3V,
            CAPACITY_1GBIT_MICRON,
            0x10,
            0x44,
        ]));
        // 1st-gen N25Q256 / N25Q00 (3V) with EDID bit 6 = 0 must be rejected.
        assert!(!supports_asp(&[
            JEDEC_MFG_ID_MICRON,
            MEM_TYPE_MT25QL_3V,
            CAPACITY_256MBIT_MICRON,
            0x10,
            0x00,
        ]));
        assert!(!supports_asp(&[
            JEDEC_MFG_ID_MICRON,
            MEM_TYPE_MT25QL_3V,
            CAPACITY_1GBIT_MICRON,
            0x10,
            0x00,
        ]));
        assert!(!supports_asp(&[
            JEDEC_MFG_ID_MICRON,
            MEM_TYPE_MT25QL_3V,
            CAPACITY_256MBIT_MICRON,
            0x10,
            0x3F,
        ]));
        // Unqualified memory type/density or wrong manufacturer ID must be rejected.
        assert!(!supports_asp(&[
            JEDEC_MFG_ID_MICRON,
            0xBB,
            CAPACITY_256MBIT_MICRON,
            0x10,
            EDID_2ND_GEN_MASK_MICRON,
        ]));
        assert!(!supports_asp(&[
            JEDEC_MFG_ID_MICRON,
            MEM_TYPE_MT25QL_3V,
            0x20,
            0x10,
            EDID_2ND_GEN_MASK_MICRON,
        ]));
        assert!(!supports_asp(&[
            0xC2,
            MEM_TYPE_MT25QL_3V,
            CAPACITY_256MBIT_MICRON,
            0x10,
            EDID_2ND_GEN_MASK_MICRON,
        ]));
    }
}
