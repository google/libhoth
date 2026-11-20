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

//! Macronix (`MX66L1G45G`): JEDEC ID constants.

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
