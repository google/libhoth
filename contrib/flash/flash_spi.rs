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

#![cfg_attr(not(test), no_std)]

use bitfield_struct::bitfield;
use core::cmp::min;
use core::num::NonZero;
use mutask_subtle::PowerOf2Usize;
use zerocopy::FromZeros;
use zerocopy::IntoBytes;
use zerocopy_derive::FromBytes;
use zerocopy_derive::Immutable;
use zerocopy_derive::IntoBytes;

use mutask_flash::Flash;
use mutask_flash::FlashPageSize;
use mutask_io::RandomRead;
use mutask_sfdp::SfdpReader;
use mutask_spi::SpiHost;
use mutask_types::error;
use mutask_types::error::ErrorCode;
use mutask_types::error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS;
use mutask_types::error::FLASH_GENERIC_BAD_ALIGNMENT;

// The maximum number of bytes the opcode + address + dummy bytes at the start
// of a transaction will need.
const MAX_PREFIX_LEN: usize = 6;

pub struct SpiFlashConfig {
    pub read_opcode: u8,
    pub program_opcode: u8,
    pub erase4k_opcode: u8,
    pub addr_mode: AddressingMode,

    /// The total size of the flash in bytes
    pub size: NonZero<usize>,
}
impl SpiFlashConfig {
    pub fn from_sfdp_conservative(sfdp_bytes: impl RandomRead) -> Result<Self, ErrorCode> {
        let mut sfdp = SfdpReader::new(sfdp_bytes)?;
        let table = sfdp.basic_flash_parameters()?;

        let size = usize::try_from(table.table_jesd216().memory_density.byte_len()?).unwrap();
        let size = NonZero::new(size).ok_or(error::FLASH_GENERIC_INVALID_SIZE)?;
        let config = if size.get() <= (1 << 24) {
            SpiFlashConfig {
                size,
                addr_mode: AddressingMode::_3Byte,
                read_opcode: OP_READ,
                erase4k_opcode: OP_ERASE_4K,
                program_opcode: OP_PROGRAM,
            }
        } else {
            // TODO: Check that chip supports read4b
            SpiFlashConfig {
                size,
                addr_mode: AddressingMode::_4Byte,
                read_opcode: OP_READ4B,
                erase4k_opcode: OP_ERASE4B_4K,
                program_opcode: OP_PROGRAM4B,
            }
        };
        Ok(config)
    }
}

/// "Driver" for SPI NOR flash.
pub struct SpiFlash<S: SpiHost> {
    spi: S,
    config: SpiFlashConfig,
}

impl<S: SpiHost> SpiFlash<S> {
    pub fn new(spi: S, config: SpiFlashConfig) -> Self {
        Self { spi, config }
    }

    pub fn new_from_sfdp_conservative(mut spi: S) -> Result<Self, ErrorCode> {
        let config = SpiFlashConfig::from_sfdp_conservative(SfdpRandRead::new(&mut spi))?;
        Ok(Self::new(spi, config))
    }

    pub fn reset_device(&mut self) -> Result<(), ErrorCode> {
        self.spi.transfer_req_resp(&[OP_RESET_ENABLE], &mut [])?;
        self.spi.transfer_req_resp(&[OP_RESET], &mut [])?;
        Ok(())
    }

    pub fn config(&self) -> &SpiFlashConfig {
        &self.config
    }

    fn wait_for_busy_to_clear(&mut self) -> Result<(), ErrorCode> {
        let mut status = Status::new_zeroed();
        loop {
            self.spi
                .transfer_req_resp(&[OP_STATUS], status.as_mut_bytes())?;
            if !status.busy() {
                return Ok(());
            }
            // FIXME: Timeout?
        }
    }

    #[inline(always)]
    fn check_valid_size(&self, start_addr: usize, len: usize) -> Result<(), ErrorCode> {
        let Some(end_addr) = start_addr.checked_add(len) else {
            return Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS);
        };
        if end_addr > self.size().get() {
            return Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS);
        }
        Ok(())
    }
}

impl<S: SpiHost> FlashPageSize for SpiFlash<S> {
    const PAGE_SIZE: usize = 4096;
}

impl<S: SpiHost> Flash for SpiFlash<S> {
    fn page_size(&self) -> PowerOf2Usize {
        const { PowerOf2Usize::new(Self::PAGE_SIZE).unwrap() }
    }
    fn size(&self) -> core::num::NonZero<usize> {
        self.config.size
    }

    fn read(
        &mut self,
        start_addr: usize,
        buf: &mut [u8],
    ) -> Result<(), mutask_types::error::ErrorCode> {
        read_common(
            &mut self.spi,
            start_addr,
            buf,
            self.config.read_opcode,
            self.config.addr_mode,
            self.config.size.get(),
        )
    }
    fn program(&mut self, start_addr: usize, mut data: &[u8]) -> Result<(), ErrorCode> {
        // A single program transaction must not span 256-byte pages; writes
        // the span multiple pages must be split into multiple chunks.
        const PROGRAM_PAGE_LEN: usize = 256;

        self.check_valid_size(start_addr, data.len())?;

        // TODO: Eliminate this buffer once the drivers support vectored I/O.
        let mut buf = [0_u8; MAX_PREFIX_LEN + PROGRAM_PAGE_LEN];

        let mut addr = start_addr;
        while !data.is_empty() {
            self.spi.transfer_req_resp(&[OP_WRITE_EN], &mut [])?;
            let prefix_len = self
                .config
                .addr_mode
                .write_prefix(
                    <&mut [u8; MAX_PREFIX_LEN]>::try_from(&mut buf[..MAX_PREFIX_LEN]).unwrap(),
                    self.config.program_opcode,
                    addr,
                )?
                .len();

            // Find the number bytes to program that fit into this page.
            let chunk_len = min(data.len(), PROGRAM_PAGE_LEN - (addr % PROGRAM_PAGE_LEN));
            buf[prefix_len..][..chunk_len].copy_from_slice(&data[..chunk_len]);
            self.spi
                .transfer_req_resp(&buf[..prefix_len + chunk_len], &mut [])?;

            self.wait_for_busy_to_clear()?;
            data = &data[chunk_len..];
            addr += chunk_len;
        }
        Ok(())
    }
    fn erase_page(&mut self, start_addr: usize) -> Result<(), ErrorCode> {
        if start_addr % Self::PAGE_SIZE != 0 {
            return Err(FLASH_GENERIC_BAD_ALIGNMENT);
        }
        self.check_valid_size(start_addr, Self::PAGE_SIZE)?;

        self.spi.transfer_req_resp(&[OP_WRITE_EN], &mut [])?;

        let mut buf = [0_u8; MAX_PREFIX_LEN];
        const {
            // Confirm that the page size is indeed 4k, as we are using the erase4k opcode.
            assert!(Self::PAGE_SIZE == 4096);
        }
        let cmd =
            self.config
                .addr_mode
                .write_prefix(&mut buf, self.config.erase4k_opcode, start_addr)?;
        self.spi.transfer_req_resp(cmd, &mut [])?;

        self.wait_for_busy_to_clear()
    }
}

#[bitfield(u8)]
#[derive(PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
pub struct Status {
    busy: bool,
    write_en: bool,
    bp0: bool,
    bp1: bool,
    bp2: bool,
    bp3: bool,
    reserved6: bool,
    reserved7: bool,
}

const OP_STATUS: u8 = 0x05;
const OP_WRITE_EN: u8 = 0x06;
const OP_READ: u8 = 0x03;
const OP_READ4B: u8 = 0x13;
const OP_ERASE_4K: u8 = 0x20;
const OP_ERASE4B_4K: u8 = 0x21;
const OP_PROGRAM: u8 = 0x02;
const OP_PROGRAM4B: u8 = 0x12;
const OP_SFDP_READ: u8 = 0x5a;
const OP_RESET_ENABLE: u8 = 0x66;
const OP_RESET: u8 = 0x99;

/// A RandomRead implementation that can be used to access SFDP bytes.
pub struct SfdpRandRead<'a, S: SpiHost> {
    spi: &'a mut S,
}
impl<'a, S: SpiHost> SfdpRandRead<'a, S> {
    pub fn new(spi: &'a mut S) -> Self {
        Self { spi }
    }
}
const SFDP_MEM_SIZE: usize = 1 << 24;
impl<S: SpiHost> RandomRead for SfdpRandRead<'_, S> {
    fn read(&mut self, start_addr: usize, buf: &mut [u8]) -> Result<(), ErrorCode> {
        read_common(
            self.spi,
            start_addr,
            buf,
            OP_SFDP_READ,
            AddressingMode::_3ByteWithDummy,
            SFDP_MEM_SIZE,
        )
    }
    fn size(&self) -> usize {
        SFDP_MEM_SIZE
    }
}

fn read_common(
    spi: &mut impl SpiHost,
    start_addr: usize,
    buf: &mut [u8],
    opcode: u8,
    addr_size: AddressingMode,
    src_total_len: usize,
) -> Result<(), ErrorCode> {
    let Some(end_addr) = start_addr.checked_add(buf.len()) else {
        return Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS);
    };
    if end_addr > src_total_len {
        return Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS);
    }
    let mut cmd_buf = [0; MAX_PREFIX_LEN];
    let cmd_buf = addr_size.write_prefix(&mut cmd_buf, opcode, start_addr)?;
    spi.transfer_req_resp(cmd_buf, buf)
}

const _: () = assert!(
    size_of::<usize>() >= size_of::<u32>(),
    "on supported platforms, usize must be at least 32-bits"
);

/// Describes how addresses should be formatting on the wire
#[derive(Clone, Copy)]
pub enum AddressingMode {
    _3Byte = 0,
    _4Byte = 1,
    _3ByteWithDummy = 2,
    _4ByteWithDummy = 3,
}
impl AddressingMode {
    /// Writes the opcode, address and (if needed) dummy byte to `buf`, and
    /// returns a slice to the part of `buf` that should be sent as the initial
    /// bytes of the transaction.
    #[inline]
    fn write_prefix(
        self,
        buf: &mut [u8; MAX_PREFIX_LEN],
        opcode: u8,
        addr: usize,
    ) -> Result<&[u8], ErrorCode> {
        buf[0] = opcode;
        if !self.is_valid_addr(addr) {
            return Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS);
        }
        let shift = if matches!(self, Self::_3Byte | Self::_3ByteWithDummy) {
            8
        } else {
            0
        };
        let addr_bytes = u32::try_from(addr << shift).unwrap().to_be_bytes();
        *<&mut [u8; 4]>::try_from(&mut buf[1..5]).unwrap() = addr_bytes;
        let len = match self {
            Self::_3Byte => 4,
            Self::_4Byte => 5,
            Self::_3ByteWithDummy => 5,
            Self::_4ByteWithDummy => {
                buf[5] = 0;
                6
            }
        };
        Ok(&buf[..len])
    }

    /// Returns true if `addr` can be represented fully by this address mode.
    #[inline]
    fn is_valid_addr(self, addr: usize) -> bool {
        if addr < (1 << 24) {
            return true;
        }
        match self {
            Self::_3Byte | Self::_3ByteWithDummy => addr < (1 << 24),
            Self::_4Byte | Self::_4ByteWithDummy => u32::try_from(addr).is_ok(),
        }
    }
}

#[cfg(test)]
mod test {
    use mutask_sfdp::AccessProtocol;
    use mutask_sfdp::BasicFlashParameterTable;
    use mutask_sfdp::MemoryDensity;
    use mutask_sfdp::SfdpHeader;
    use mutask_sfdp::SfdpSignature;
    use mutask_sfdp::U24;
    use mutask_spi_fake::FakeSpiHost;
    use mutask_spi_fake::FakeSpiTransfer;

    use super::*;

    /// Generates some generic SFDP for a flash of a specific size (in bytes).
    fn gen_sfdp(flash_total_len: u32) -> Vec<u8> {
        const SFDP_HEADER: SfdpHeader = SfdpHeader {
            sig: SfdpSignature::EXPECTED_VALUE,
            major_rev: 1,
            minor_rev: 0,
            access_protocol: AccessProtocol::LEGACY,
            num_parameter_header: 0, // 0-based => 0 means 1 header
        };
        const SFDP_PARAMETER_HEADER: mutask_sfdp::ParameterHeader = mutask_sfdp::ParameterHeader {
            parameter_id_lsb: 0x00,
            major_rev: 1,
            minor_rev: 0,
            len_in_dwords: 9,
            ptr: U24::new(16),
            parameter_id_msb: 0xff,
        };
        let mut result = vec![];
        result.extend_from_slice(SFDP_HEADER.as_bytes());
        result.extend_from_slice(SFDP_PARAMETER_HEADER.as_bytes());
        let mut bpt = BasicFlashParameterTable::new_zeroed();
        bpt.table_jesd216.memory_density = MemoryDensity::from_byte_len(flash_total_len).unwrap();
        result.extend_from_slice(bpt.as_bytes());
        result
    }

    /// Configure the FakeSpiHost to playback the expected SFDP read pattern
    /// when requested.
    fn preprogram_sfdp(fake_spi: &mut FakeSpiHost, sfdp_bytes: Vec<u8>) {
        fake_spi.preprogram_data_response(
            (&[0x5a, 0, 0, 0, 0]).into(),
            sfdp_bytes[..8].to_vec().into(),
        );
        fake_spi.preprogram_data_response(
            (&[0x5a, 0, 0, 8, 0]).into(),
            sfdp_bytes[8..16].to_vec().into(),
        );
        fake_spi.preprogram_data_response(
            (&[0x5a, 0, 0, 16, 0]).into(),
            sfdp_bytes[16..][..9 * 4].to_vec().into(),
        );
    }

    #[test]
    fn test_size_8mb() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * 1024 * 1024));
        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();
        assert_eq!(8 * 1024 * 1024, flash.size().get());
        assert_eq!(8 * 1024 * 1024, flash.random_reader().size());
    }
    #[test]
    fn test_size_128mb() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(128 * 1024 * 1024));
        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();
        assert_eq!(128 * 1024 * 1024, flash.size().get());
        assert_eq!(128 * 1024 * 1024, flash.random_reader().size());
    }

    #[test]
    fn test_read_3b() {
        let mut fake_spi = FakeSpiHost::new();
        // 8 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * 1024 * 1024));
        fake_spi
            .preprogram_data_response((&[0x03, 0x12, 0x34, 0x56]).into(), b"Hello World!".into());
        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();
        let mut buf = [0x55_u8; 12];
        flash.read(0x12_3456, &mut buf).unwrap();
        assert_eq!(&buf, b"Hello World!");
        assert_eq!(
            flash.read(0x1234_5678, &mut buf),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
        assert_eq!(
            flash.read(8 * 1024 * 1024, &mut buf),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
    }

    #[test]
    fn test_read_4b() {
        let mut fake_spi = FakeSpiHost::new();
        // 32 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(32 * 1024 * 1024));
        fake_spi
            .preprogram_data_response((&[0x13, 0x01, 0x23, 0x45, 0x67]).into(), b"World".into());
        fake_spi
            .preprogram_data_response((&[0x13, 0x00, 0x12, 0x34, 0x56]).into(), b"Hello".into());
        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();
        let mut buf = [0x55_u8; 5];
        flash.read(0x0012_3456, &mut buf).unwrap();
        assert_eq!(&buf, b"Hello");
        flash.read(0x0123_4567, &mut buf).unwrap();
        assert_eq!(&buf, b"World");
    }

    #[test]
    fn test_erase_3b() {
        let mut fake_spi = FakeSpiHost::new();
        // 16 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(16 * 1024 * 1024));
        fake_spi.preprogram_data_response((&[0x06]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[0x20, 0xba, 0x10, 0x00]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x03]).into());
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x01]).into());
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x00]).into());

        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase_page(0xba_1000).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 5..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![0x06],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // erase
                    tx: vec![0x20, 0xba, 0x10, 0b00],
                    rx: vec![0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=1, WIP=1
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x03],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x01],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x00],
                },
            ]
        );
        assert_eq!(
            flash.erase_page(0xba_1001),
            Err(FLASH_GENERIC_BAD_ALIGNMENT)
        );
        assert_eq!(
            flash.erase_page(16 * 1024 * 1024),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
    }

    #[test]
    fn test_erase_4b() {
        let mut fake_spi = FakeSpiHost::new();
        // 1 GiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(1024 * 1024 * 1024));
        fake_spi.preprogram_data_response((&[0x06]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[0x21, 0x1a, 0x5e, 0xb0, 0x00]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x03]).into());
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x00]).into());

        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase_page(0x1a5e_b000).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 4..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![0x06],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // erase (4-byte addr)
                    tx: vec![0x21, 0x1a, 0x5e, 0xb0, 0x00],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=1, WIP=1
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x03],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x00],
                },
            ]
        );
        assert_eq!(
            flash.erase_page(0xba_1001),
            Err(FLASH_GENERIC_BAD_ALIGNMENT)
        );
        assert_eq!(
            flash.erase_page(1024 * 1024 * 1024),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
    }

    #[test]
    fn test_erase_last_page() {
        let mut fake_spi = FakeSpiHost::new();
        // 8 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * 1024 * 1024));
        fake_spi.preprogram_data_response((&[0x06]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[0x20, 0x7f, 0xf0, 0x00]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x00]).into());

        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase_page(8 * 1024 * 1024 - 4096).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 3..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![0x06],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // erase (4-byte addr)
                    tx: vec![0x20, 0x7f, 0xf0, 0x00],
                    rx: vec![0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x00],
                },
            ]
        );

        assert_eq!(
            flash.erase_page(8 * 1024 * 1024 - 1),
            Err(FLASH_GENERIC_BAD_ALIGNMENT)
        );
        assert_eq!(
            flash.erase_page(8 * 1024 * 1024),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
    }

    #[test]
    fn test_program_3b() {
        let mut fake_spi = FakeSpiHost::new();
        // 8 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * 1024 * 1024));
        fake_spi.preprogram_data_response((&[0x06]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[0x02, 0x74, 0x11, 0x40, 0xba, 0x5e, 0xba, 0x11]).into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x01]).into());
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x00]).into());

        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.program(0x74_1140, &[0xba, 0x5e, 0xba, 0x11]).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 4..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![0x06],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program
                    tx: vec![0x02, 0x74, 0x11, 0x40, 0xba, 0x5e, 0xba, 0x11],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x01],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x00],
                },
            ]
        );
    }

    #[test]
    fn test_program_4b() {
        let mut fake_spi = FakeSpiHost::new();
        // 128 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(128 * 1024 * 1024));
        fake_spi.preprogram_data_response((&[0x06]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[0x12, 0x02, 0x74, 0x11, 0x40, 0xba, 0x5e, 0xba, 0x11]).into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x01]).into());
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x00]).into());

        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash
            .program(0x0274_1140, &[0xba, 0x5e, 0xba, 0x11])
            .unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 4..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![0x06],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program
                    tx: vec![0x12, 0x02, 0x74, 0x11, 0x40, 0xba, 0x5e, 0xba, 0x11],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x01],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x00],
                },
            ]
        );
    }

    #[test]
    fn test_program_last_byte() {
        let mut fake_spi = FakeSpiHost::new();
        // 8 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * 1024 * 1024));
        fake_spi.preprogram_data_response((&[0x06]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[0x02, 0x7f, 0xff, 0xff, 0x42]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x00]).into());

        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.program(0x7f_ffff, &[0x42]).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 3..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![0x06],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program
                    tx: vec![0x02, 0x7f, 0xff, 0xff, 0x42],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x00],
                },
            ]
        );
        // Programming past the end of the flash should result in an error
        assert_eq!(
            flash.program(0x7f_ffff, &[0x42, 0x42]),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
    }

    #[test]
    fn test_program_spans_pages() {
        let mut fake_spi = FakeSpiHost::new();
        // 8 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * 1024 * 1024));
        fake_spi.preprogram_data_response((&[0x06]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[0x02, 0x74, 0x11, 0xfd, 0xba, 0x5e, 0xba]).into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x01]).into());
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x00]).into());
        fake_spi.preprogram_data_response((&[0x06]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[0x02, 0x74, 0x12, 0x00, 0x11]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x01]).into());
        fake_spi.preprogram_data_response((&[0x05]).into(), (&[0x00]).into());

        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.program(0x74_11fd, &[0xba, 0x5e, 0xba, 0x11]).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 8..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![0x06],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program end of first page
                    tx: vec![0x02, 0x74, 0x11, 0xfd, 0xba, 0x5e, 0xba],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x01],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x00],
                },
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![0x06],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program start of next page
                    tx: vec![0x02, 0x74, 0x12, 0x00, 0x11],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x01],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![0x05, 0x00],
                    rx: vec![0x00, 0x00],
                },
            ]
        );
    }

    #[test]
    fn address_size_is_valid_addr() {
        assert!(AddressingMode::_3Byte.is_valid_addr(0));
        assert!(AddressingMode::_3Byte.is_valid_addr(16777215));
        assert!(!AddressingMode::_3Byte.is_valid_addr(16777216));

        assert!(AddressingMode::_4Byte.is_valid_addr(16777216));
        assert!(AddressingMode::_4Byte.is_valid_addr(0xffff_ffff));

        #[cfg(target_pointer_width = "8")]
        assert!(!AddressingMode::_4Byte.is_valid_addr(0x1_0000_0000));

        #[cfg(target_pointer_width = "8")]
        assert!(!AddressingMode::_4Byte.is_valid_addr(0xffff_ffff_ffff_ffff));
    }

    #[test]
    fn address_size_write_prefix() {
        let mut buf = [0xdd; MAX_PREFIX_LEN];
        assert_eq!(
            Ok([0x03_u8, 0x12, 0x34, 0x56].as_slice()),
            AddressingMode::_3Byte.write_prefix(&mut buf, 0x03, 0x12_3456)
        );

        let mut buf = [0xdd; MAX_PREFIX_LEN];
        assert_eq!(
            Ok([0x03_u8, 0x12, 0x34, 0x56, 0x00].as_slice()),
            AddressingMode::_3ByteWithDummy.write_prefix(&mut buf, 0x03, 0x12_3456)
        );

        let mut buf = [0xdd; MAX_PREFIX_LEN];
        assert_eq!(
            Ok([0x03_u8, 0x12, 0x34, 0x56, 0x78].as_slice()),
            AddressingMode::_4Byte.write_prefix(&mut buf, 0x03, 0x1234_5678)
        );

        let mut buf = [0xdd; MAX_PREFIX_LEN];
        assert_eq!(
            Ok([0x03_u8, 0x12, 0x34, 0x56, 0x78, 0x00].as_slice()),
            AddressingMode::_4ByteWithDummy.write_prefix(&mut buf, 0x03, 0x1234_5678)
        );

        assert_eq!(
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS),
            AddressingMode::_3Byte.write_prefix(&mut buf, 0x03, 0x1234_5678)
        );
        assert_eq!(
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS),
            AddressingMode::_3ByteWithDummy.write_prefix(&mut buf, 0x03, 0x1234_5678)
        );
    }
}
