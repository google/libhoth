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

//! Verified SPI NOR flash vendor identification (`9Fh`).

use crate::macronix::JEDEC_ID_MX66L1G45G;
use crate::micron::JEDEC_ID_MT25QL01G;
use crate::micron::JEDEC_ID_MT25QL256;
use crate::micron::supports_asp;
use mutask_flash_spi::SpiFlash;
use mutask_spi::SpiHost;
use mutask_types::error::ErrorCode;
use mutask_types::error::FLASH_GENERIC_SECURITY_UNKNOWN_DEVICE;

/// Supported ASP-capable SPI NOR flash families verified by JEDEC ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlashVendor {
    Macronix,
    Micron,
}

impl FlashVendor {
    /// Probes the JEDEC ID (`9Fh`, plus Extended Device ID on Micron) on `flash` and matches verified silicon.
    pub(crate) fn probe<E: From<ErrorCode>, S: SpiHost<Error = E>>(
        flash: &SpiFlash<S>,
    ) -> Result<Self, E> {
        let mut jedec_id = [0u8; 3];
        flash.read_jedec_id(&mut jedec_id)?;
        match jedec_id {
            JEDEC_ID_MX66L1G45G => Ok(Self::Macronix),
            JEDEC_ID_MT25QL256 | JEDEC_ID_MT25QL01G => {
                // Distinguish 2nd-gen ASP-capable `MT25Q` from 1st-gen `N25Q` via Extended Device ID byte 4 bit 6.
                let mut micron_id = [0u8; 5];
                flash.read_jedec_id(&mut micron_id)?;
                if supports_asp(&micron_id) {
                    Ok(Self::Micron)
                } else {
                    Err(E::from(FLASH_GENERIC_SECURITY_UNKNOWN_DEVICE))
                }
            }
            _ => Err(E::from(FLASH_GENERIC_SECURITY_UNKNOWN_DEVICE)),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use core::num::NonZero;
    use mutask_flash_spi::SfCmd;
    use mutask_flash_spi::SpiFlashConfig;
    use mutask_spi_fake::FakeSpiHost;

    const OP_READ_JEDEC_ID: u8 = 0x9F;

    fn test_config() -> SpiFlashConfig {
        SpiFlashConfig {
            read: SfCmd::READ,
            program: SfCmd::PROGRAM,
            erase4k: SfCmd::ERASE,
            erase64k: SfCmd::ERASE64K,
            size: NonZero::new(1 << 20).unwrap(),
            quad_enable_req: None,
        }
    }

    fn flash_with_jedec_id(jedec_id: [u8; 3]) -> SpiFlash<FakeSpiHost<'static>> {
        let spi = FakeSpiHost::new();
        spi.preprogram_data_response((&[OP_READ_JEDEC_ID]).into(), jedec_id.to_vec().into());
        SpiFlash::new(spi, test_config())
    }

    #[test]
    fn test_flash_vendor_probe() {
        assert_eq!(
            FlashVendor::probe(&flash_with_jedec_id(JEDEC_ID_MX66L1G45G)),
            Ok(FlashVendor::Macronix)
        );

        let mt25q_spi = FakeSpiHost::new();
        mt25q_spi
            .preprogram_data_response((&[OP_READ_JEDEC_ID]).into(), (&JEDEC_ID_MT25QL256).into());
        mt25q_spi.preprogram_data_response(
            (&[OP_READ_JEDEC_ID]).into(),
            (&[0x20, 0xBA, 0x19, 0x10, 0x44]).into(),
        );
        let mt25q_flash = SpiFlash::new(mt25q_spi, test_config());
        assert_eq!(FlashVendor::probe(&mt25q_flash), Ok(FlashVendor::Micron));

        let mt25q_1g_spi = FakeSpiHost::new();
        mt25q_1g_spi
            .preprogram_data_response((&[OP_READ_JEDEC_ID]).into(), (&JEDEC_ID_MT25QL01G).into());
        mt25q_1g_spi.preprogram_data_response(
            (&[OP_READ_JEDEC_ID]).into(),
            (&[0x20, 0xBA, 0x21, 0x10, 0x44]).into(),
        );
        let mt25q_1g_flash = SpiFlash::new(mt25q_1g_spi, test_config());
        assert_eq!(FlashVendor::probe(&mt25q_1g_flash), Ok(FlashVendor::Micron));

        // Unverified Macronix/Micron parts must be rejected.
        for unverified in [
            [0xC2, 0x25, 0x38],
            [0xC2, 0x00, 0x00],
            [0x20, 0xBB, 0x19],
            [0x20, 0x00, 0x00],
            [0x00, 0x00, 0x00],
            [0xEF, 0x40, 0x18],
        ] {
            assert_eq!(
                FlashVendor::probe(&flash_with_jedec_id(unverified)),
                Err(FLASH_GENERIC_SECURITY_UNKNOWN_DEVICE)
            );
        }
    }
}
