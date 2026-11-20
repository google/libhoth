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

//! Macronix (`MX66L1G45G`): JEDEC ID constants, ASP opcodes, and Security Register (`RDSCUR 0x2B`).

use bitfield_struct::bitfield;

/// JEDEC Manufacturer ID (`9Fh` byte 0) for Macronix NOR flash (MX66L1G45G Table 5).
pub(crate) const JEDEC_MFG_ID_MACRONIX: u8 = 0xC2;

/// Macronix `RDID` (`9Fh` byte 1) memory type for 3V `MX66L` / `MX25L` series (MX66L1G45G Table 5).
pub(crate) const MEM_TYPE_MX66L_3V: u8 = 0x20;

/// Macronix `RDID` (`9Fh` byte 2) memory capacity code for 1 Gb / 128 MiB (MX66L1G45G Table 5).
pub(crate) const CAPACITY_1GBIT_MACRONIX: u8 = 0x1B;

/// Verified 3-byte JEDEC ID (`9Fh`) for Macronix `MX66L1G45G` (3V 1 Gb, MX66L1G45G Table 5).
pub(crate) const JEDEC_ID_MX66L1G45G: [u8; 3] = [
    JEDEC_MFG_ID_MACRONIX,
    MEM_TYPE_MX66L_3V,
    CAPACITY_1GBIT_MACRONIX,
];

/// Read Security Register (`RDSCUR 0x2B`, MX66L1G45G Section 9-5).
pub(crate) const OP_RDSCUR: u8 = 0x2B;

/// Write Protection Selection (`WPSEL 0x68`, MX66L1G45G Section 9-5): irreversibly enables ASP mode.
pub(crate) const OP_WPSEL: u8 = 0x68;

/// 1-byte Macronix Security Register (`RDSCUR 0x2B`, MX66L1G45G Section 9-5 / Table 9).
#[bitfield(u8)]
#[derive(PartialEq, Eq)]
pub(crate) struct SecurityRegister {
    /// Bit 0: Secured OTP Indicator bit (`1` = factory-locked).
    otp_indicator: bool,
    /// Bit 1 (`LDSO`): Lock-down Secured OTP bit (`1` = customer-locked; OTP region is permanently read-only).
    ldso: bool,
    /// Bit 2 (`PSB`): Program Suspend status bit (`1` = program suspended).
    psb: bool,
    /// Bit 3 (`ESB`): Erase Suspend status bit (`1` = erase suspended).
    esb: bool,
    /// Bit 4: Reserved on `MX66L1G45G`.
    #[bits(1)]
    _reserved4: u8,
    /// Bit 5 (`P_FAIL`): Program Fail flag (`1` = last program or lock-register write failed/aborted).
    pub(crate) p_fail: bool,
    /// Bit 6 (`E_FAIL`): Erase Fail flag (`1` = last erase operation failed/aborted).
    e_fail: bool,
    /// Bit 7 (`WPSEL`): Write Protection Selection (`0` = Block Protection / BP mode, `1` = Individual Block / ASP mode).
    pub(crate) wpsel: bool,
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_security_register_bits() {
        assert_eq!(SecurityRegister::new().with_wpsel(true).into_bits(), 0x80);
        assert_eq!(SecurityRegister::new().with_e_fail(true).into_bits(), 0x40);
        assert_eq!(SecurityRegister::new().with_p_fail(true).into_bits(), 0x20);
    }
}
