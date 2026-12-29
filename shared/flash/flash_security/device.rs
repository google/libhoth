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

//! [`SecureSpiFlash`]: borrows a [`SpiFlash`] and binds its verified [`FlashVendor`].

use crate::config::FlashVendor;
use openprot_flash_spi::SpiFlash;
use openprot_spi::SpiHost;
use openprot_error::ErrorCode;

/// Borrows a [`openprot_flash_spi::SpiFlash`] after verifying an allowlisted ASP-capable JEDEC ID.
pub struct SecureSpiFlash<'a, S: SpiHost> {
    pub(crate) flash: &'a SpiFlash<S>,
    pub(crate) vendor: FlashVendor,
}

impl<'a, S: SpiHost> SecureSpiFlash<'a, S> {
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn new_for_test(flash: &'a SpiFlash<S>, vendor: FlashVendor) -> Self {
        Self { flash, vendor }
    }

    /// Returns the underlying [`SpiFlash`] driver.
    #[must_use]
    pub const fn spi_flash(&self) -> &'a SpiFlash<S> {
        self.flash
    }
}

impl<'a, E: From<ErrorCode>, S: SpiHost<Error = E>> SecureSpiFlash<'a, S> {
    /// Probes the JEDEC ID (`9Fh`) on `flash` and binds its verified vendor state machine.
    pub fn try_new(flash: &'a SpiFlash<S>) -> Result<Self, E> {
        flash.wait_for_busy_to_clear()?;
        let vendor = FlashVendor::probe(flash)?;
        Ok(Self { flash, vendor })
    }
}

impl<'a, E: From<ErrorCode>, S: SpiHost<Error = E>> TryFrom<&'a SpiFlash<S>>
    for SecureSpiFlash<'a, S>
{
    type Error = E;

    fn try_from(flash: &'a SpiFlash<S>) -> Result<Self, Self::Error> {
        Self::try_new(flash)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::macronix::JEDEC_ID_MX66L1G45G;
    use crate::registers::OP_RDSR;
    use core::num::NonZero;
    use openprot_flash_spi::SfCmd;
    use openprot_flash_spi::SpiFlashConfig;
    use openprot_spi_fake::FakeSpiHost;
    use openprot_error::FLASH_GENERIC_SECURITY_UNKNOWN_DEVICE;

    const OP_READ_JEDEC_ID: u8 = 0x9F;

    fn test_spi_flash_config() -> SpiFlashConfig {
        SpiFlashConfig {
            read: SfCmd::READ,
            program: SfCmd::PROGRAM,
            erase4k: SfCmd::ERASE,
            erase64k: SfCmd::ERASE64K,
            size: NonZero::new(1 << 20).unwrap(),
            quad_enable_req: None,
        }
    }

    #[test]
    fn test_try_new() {
        let known_spi = FakeSpiHost::new();
        known_spi.preprogram_data_response((&[OP_RDSR]).into(), (&[0x00]).into());
        known_spi
            .preprogram_data_response((&[OP_READ_JEDEC_ID]).into(), (&JEDEC_ID_MX66L1G45G).into());

        let flash = SpiFlash::new(known_spi, test_spi_flash_config());
        let known =
            SecureSpiFlash::try_from(&flash).expect("expected Macronix MX66L1G45G to match");
        assert_eq!(known.vendor, FlashVendor::Macronix);
        assert!(core::ptr::eq(known.spi_flash(), &flash));

        // Unverified Macronix part (MX25U12835F `[0xC2, 0x25, 0x38]`) must be rejected.
        let unverified_mx_spi = FakeSpiHost::new();
        unverified_mx_spi.preprogram_data_response((&[OP_RDSR]).into(), (&[0x00]).into());
        unverified_mx_spi
            .preprogram_data_response((&[OP_READ_JEDEC_ID]).into(), (&[0xC2, 0x25, 0x38]).into());
        let unverified_mx_flash = SpiFlash::new(unverified_mx_spi, test_spi_flash_config());
        assert_eq!(
            SecureSpiFlash::try_new(&unverified_mx_flash).err(),
            Some(FLASH_GENERIC_SECURITY_UNKNOWN_DEVICE),
        );

        // Unknown manufacturer must be rejected.
        let unknown_spi = FakeSpiHost::new();
        unknown_spi.preprogram_data_response((&[OP_RDSR]).into(), (&[0x00]).into());
        unknown_spi
            .preprogram_data_response((&[OP_READ_JEDEC_ID]).into(), (&[0xEF, 0x00, 0x00]).into());
        let unknown_flash = SpiFlash::new(unknown_spi, test_spi_flash_config());
        assert_eq!(
            SecureSpiFlash::try_new(&unknown_flash).err(),
            Some(FLASH_GENERIC_SECURITY_UNKNOWN_DEVICE),
        );

        // JEP106 continuation prefix `[0x7F, 0xC2, 0x20]` must not collide with bank-1 `[0xC2]`.
        let jep106_spi = FakeSpiHost::new();
        jep106_spi.preprogram_data_response((&[OP_RDSR]).into(), (&[0x00]).into());
        jep106_spi
            .preprogram_data_response((&[OP_READ_JEDEC_ID]).into(), (&[0x7F, 0xC2, 0x20]).into());
        let jep106_flash = SpiFlash::new(jep106_spi, test_spi_flash_config());
        assert_eq!(
            SecureSpiFlash::try_new(&jep106_flash).err(),
            Some(FLASH_GENERIC_SECURITY_UNKNOWN_DEVICE),
        );

        // 2nd-gen Micron MT25QL256 (`0x20, 0xBA, 0x19` with EDID byte 4 bit 6 `0x40` set) matches `FlashVendor::Micron`.
        let mt25q_spi = FakeSpiHost::new();
        mt25q_spi.preprogram_data_response((&[OP_RDSR]).into(), (&[0x00]).into());
        mt25q_spi
            .preprogram_data_response((&[OP_READ_JEDEC_ID]).into(), (&[0x20, 0xBA, 0x19]).into());
        mt25q_spi.preprogram_data_response(
            (&[OP_READ_JEDEC_ID]).into(),
            (&[0x20, 0xBA, 0x19, 0x10, 0x44]).into(),
        );
        let mt25q_flash = SpiFlash::new(mt25q_spi, test_spi_flash_config());
        let mt25q =
            SecureSpiFlash::try_new(&mt25q_flash).expect("expected 2nd-gen Micron MT25QL256");
        assert_eq!(mt25q.vendor, FlashVendor::Micron);

        // 2nd-gen Micron MT25QL01G (`0x20, 0xBA, 0x21` with EDID byte 4 bit 6 `0x40` set) matches `FlashVendor::Micron`.
        let mt25q_1g_spi = FakeSpiHost::new();
        mt25q_1g_spi.preprogram_data_response((&[OP_RDSR]).into(), (&[0x00]).into());
        mt25q_1g_spi
            .preprogram_data_response((&[OP_READ_JEDEC_ID]).into(), (&[0x20, 0xBA, 0x21]).into());
        mt25q_1g_spi.preprogram_data_response(
            (&[OP_READ_JEDEC_ID]).into(),
            (&[0x20, 0xBA, 0x21, 0x10, 0x44]).into(),
        );
        let mt25q_1g_flash = SpiFlash::new(mt25q_1g_spi, test_spi_flash_config());
        let mt25q_1g =
            SecureSpiFlash::try_new(&mt25q_1g_flash).expect("expected 2nd-gen Micron MT25QL01G");
        assert_eq!(mt25q_1g.vendor, FlashVendor::Micron);

        // 1st-gen Micron N25Q00 (`0x20, 0xBA, 0x21` with EDID byte 4 bit 6 = `0`) must be rejected.
        let n25q_1g_spi = FakeSpiHost::new();
        n25q_1g_spi.preprogram_data_response((&[OP_RDSR]).into(), (&[0x00]).into());
        n25q_1g_spi
            .preprogram_data_response((&[OP_READ_JEDEC_ID]).into(), (&[0x20, 0xBA, 0x21]).into());
        n25q_1g_spi.preprogram_data_response(
            (&[OP_READ_JEDEC_ID]).into(),
            (&[0x20, 0xBA, 0x21, 0x10, 0x00]).into(),
        );
        let n25q_1g_flash = SpiFlash::new(n25q_1g_spi, test_spi_flash_config());
        assert_eq!(
            SecureSpiFlash::try_new(&n25q_1g_flash).err(),
            Some(FLASH_GENERIC_SECURITY_UNKNOWN_DEVICE),
        );

        // 1st-gen Micron N25Q256 (`0x20, 0xBA, 0x19` with EDID byte 4 bit 6 = `0`) must be rejected.
        let n25q_spi = FakeSpiHost::new();
        n25q_spi.preprogram_data_response((&[OP_RDSR]).into(), (&[0x00]).into());
        n25q_spi
            .preprogram_data_response((&[OP_READ_JEDEC_ID]).into(), (&[0x20, 0xBA, 0x19]).into());
        n25q_spi.preprogram_data_response(
            (&[OP_READ_JEDEC_ID]).into(),
            (&[0x20, 0xBA, 0x19, 0x10, 0x00]).into(),
        );
        let n25q_flash = SpiFlash::new(n25q_spi, test_spi_flash_config());
        assert_eq!(
            SecureSpiFlash::try_new(&n25q_flash).err(),
            Some(FLASH_GENERIC_SECURITY_UNKNOWN_DEVICE),
        );
    }
}
