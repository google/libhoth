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

use aligned::A4;
use aligned::Aligned;
use bitfield_struct::bitfield;
use core::cmp::min;
use core::num::NonZero;
use openprot_sfdp::QuadEnableRequirements;
use openprot_spi::SpiOpts;
use openprot_spi::SpiTxnWidth;
use openprot_subtle::PowerOf2Usize;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

use openprot_flash::Flash;
use openprot_flash::FlashPageSize;
use openprot_flash::FlashStreamingRead;
use openprot_io::RandomRead;
use openprot_sfdp::SfdpReader;
use openprot_spi::SpiHost;
use openprot_spi::SpiHostExt;
use openprot_error as error;
use openprot_error::ErrorCode;
use openprot_error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS;
use openprot_error::FLASH_GENERIC_ERASE_LEN_NOT_PAGE_ALIGNED;
use openprot_error::FLASH_GENERIC_ERASE_START_NOT_PAGE_ALIGNED;

// TODO: Replace with stronger "byte count" type.
const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

// The maximum number of bytes the opcode + address + dummy bytes at the start
// of a transaction will need.
const MAX_PREFIX_LEN: usize = 6;
const MAX_3B_SIZE: usize = 16 * MIB;

/// Maximum number of bytes that can be written in a single SPI NOR flash
/// page program transaction (writes must not span a 256-byte page boundary).
pub const PROGRAM_PAGE_LEN: usize = 256;

#[derive(Clone)]
pub struct SfCmd {
    pub opcode: u8,
    pub width: SpiTxnWidth,
    pub addr_mode: AddressingMode,
}

impl SfCmd {
    pub const READ: Self = Self {
        opcode: OP_READ,
        width: SpiTxnWidth::STANDARD,
        addr_mode: AddressingMode::_3Byte,
    };
    pub const PROGRAM: Self = Self {
        opcode: OP_PROGRAM,
        width: SpiTxnWidth::STANDARD,
        addr_mode: AddressingMode::_3Byte,
    };
    pub const ERASE: Self = Self {
        opcode: OP_ERASE_4K,
        width: SpiTxnWidth::STANDARD,
        addr_mode: AddressingMode::_3Byte,
    };
    pub const READ4B: Self = Self {
        opcode: OP_READ4B,
        width: SpiTxnWidth::STANDARD,
        addr_mode: AddressingMode::_4Byte,
    };
    pub const PROGRAM4B: Self = Self {
        opcode: OP_PROGRAM4B,
        width: SpiTxnWidth::STANDARD,
        addr_mode: AddressingMode::_4Byte,
    };
    pub const ERASE4B: Self = Self {
        opcode: OP_ERASE4B_4K,
        width: SpiTxnWidth::STANDARD,
        addr_mode: AddressingMode::_4Byte,
    };
    pub const ERASE64K: Self = Self {
        opcode: OP_ERASE_64K,
        width: SpiTxnWidth::STANDARD,
        addr_mode: AddressingMode::_3Byte,
    };
    pub const ERASE4B_64K: Self = Self {
        opcode: OP_ERASE4B_64K,
        width: SpiTxnWidth::STANDARD,
        addr_mode: AddressingMode::_4Byte,
    };
    pub const QREAD: Self = Self {
        opcode: OP_QREAD,
        width: SpiTxnWidth::QUAD,
        addr_mode: AddressingMode::_3ByteWithDummy,
    };
    pub const QREAD4B: Self = Self {
        opcode: OP_QREAD4B,
        width: SpiTxnWidth::QUAD,
        addr_mode: AddressingMode::_4ByteWithDummy,
    };
    pub const QPROGRAM: Self = Self {
        opcode: OP_QPROGRAM,
        width: SpiTxnWidth::QUAD,
        addr_mode: AddressingMode::_3Byte,
    };
    pub const QPROGRAM4B: Self = Self {
        opcode: OP_QPROGRAM4B,
        width: SpiTxnWidth::QUAD,
        addr_mode: AddressingMode::_4Byte,
    };
}

#[derive(Clone)]
pub struct SpiFlashConfig {
    pub read: SfCmd,
    pub program: SfCmd,
    pub erase4k: SfCmd,
    pub erase64k: SfCmd,

    /// The total size of the flash in bytes
    pub size: NonZero<usize>,
    pub quad_enable_req: Option<QuadEnableRequirements>,
}
impl SpiFlashConfig {
    pub fn from_sfdp_conservative<R: RandomRead<Error: From<ErrorCode>>>(
        sfdp_bytes: R,
    ) -> Result<Self, R::Error> {
        let mut sfdp = SfdpReader::new(sfdp_bytes)?;
        let table = sfdp.basic_flash_parameters()?;

        let size = usize::try_from(table.table_jesd216().memory_density.byte_len()?).unwrap();
        let size = NonZero::new(size).ok_or(error::FLASH_GENERIC_INVALID_SIZE)?;
        let config = if size.get() <= MAX_3B_SIZE {
            SpiFlashConfig {
                size,
                read: SfCmd::READ,
                erase4k: SfCmd::ERASE,
                erase64k: SfCmd::ERASE64K,
                program: SfCmd::PROGRAM,
                quad_enable_req: None,
            }
        } else {
            // TODO: Check that chip supports read4b
            SpiFlashConfig {
                size,
                read: SfCmd::READ4B,
                erase4k: SfCmd::ERASE4B,
                erase64k: SfCmd::ERASE4B_64K,
                program: SfCmd::PROGRAM4B,
                quad_enable_req: None,
            }
        };
        Ok(config)
    }

    pub fn from_sfdp<R: RandomRead<Error: From<ErrorCode>>>(
        sfdp_bytes: R,
    ) -> Result<Self, R::Error> {
        let mut sfdp = SfdpReader::new(sfdp_bytes)?;
        let table = sfdp.basic_flash_parameters()?;

        let size = usize::try_from(table.table_jesd216().memory_density.byte_len()?).unwrap();
        let size = NonZero::new(size).ok_or(error::FLASH_GENERIC_INVALID_SIZE)?;

        let config = if size.get() <= MAX_3B_SIZE {
            SpiFlashConfig {
                size,
                read: SfCmd::READ,
                erase4k: SfCmd::ERASE,
                erase64k: SfCmd::ERASE64K,
                program: SfCmd::PROGRAM,
                quad_enable_req: None,
            }
        } else {
            //FIXME: Also check for quad program
            if table.table_jesd216().word1.supports_1s_1s_4s_read()
                && let Some(jesd216a) = table.table_jesd216a()
            {
                SpiFlashConfig {
                    size,
                    read: SfCmd::QREAD4B,
                    erase4k: SfCmd::ERASE4B,
                    erase64k: SfCmd::ERASE4B_64K,
                    program: SfCmd::PROGRAM4B,
                    quad_enable_req: Some(jesd216a.word15.quad_enable_requirements()),
                }
            } else {
                SpiFlashConfig {
                    size,
                    read: SfCmd::READ4B,
                    erase4k: SfCmd::ERASE4B,
                    erase64k: SfCmd::ERASE4B_64K,
                    program: SfCmd::PROGRAM4B,
                    quad_enable_req: None,
                }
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

impl<E: From<ErrorCode>, S: SpiHost<Error = E>> SpiFlash<S> {
    pub fn new(spi: S, config: SpiFlashConfig) -> Self {
        Self { spi, config }
    }

    pub fn new_from_sfdp_conservative(spi: S) -> Result<Self, E> {
        let config = SpiFlashConfig::from_sfdp_conservative(SfdpRandRead::new(&spi))?;
        Ok(Self::new(spi, config))
    }

    pub fn new_from_sfdp(spi: S) -> Result<Self, E> {
        let config = SpiFlashConfig::from_sfdp(SfdpRandRead::new(&spi))?;
        let qer = config.quad_enable_req;

        let mut status = Status::new_zeroed();
        spi.transfer_req_resp(&[OP_STATUS], status.as_mut_bytes())?;

        let mut sf = Self::new(spi, config);

        if status.busy() {
            sf.wait_for_busy_to_clear()?;
        }

        if let Some(qer) = qer {
            match qer {
                //FIXME: Add the rest for other QSPI parts
                //       and build a better understanding for the Quad enable bit
                //       on some flash parts, since it is not documented very well.
                QuadEnableRequirements::NoQeBit => {}
                QuadEnableRequirements::QeBit6SR1 => {
                    if !status.maybe_quad_en() {
                        status.set_maybe_quad_en(true);
                        sf.spi.transfer_req_resp(&[OP_WRITE_EN], &mut [])?;
                        sf.spi
                            .transfer_req_resp(&[OP_WR_STATUS, status.into()], &mut [])?;
                    }
                }
                _ => {
                    // Unrecognized requirement for enabling quad-spi, defer to read4b
                    sf.config.read = SfCmd::READ4B;
                }
            }
        }

        Ok(sf)
    }

    pub fn reset_device(&self) -> Result<(), E> {
        self.spi.transfer_req_resp(&[OP_RESET_ENABLE], &mut [])?;
        self.spi.transfer_req_resp(&[OP_RESET], &mut [])?;
        Ok(())
    }

    pub fn read_jedec_id(&self, buf: &mut [u8]) -> Result<(), E> {
        self.spi.transfer_req_resp(&[OP_READ_JEDEC_ID], buf)
    }
    pub fn sfdp_bytes(&self) -> SfdpRandRead<'_, S> {
        SfdpRandRead::new(&self.spi)
    }
    pub fn sfdp(&self) -> Result<SfdpReader<SfdpRandRead<'_, S>>, E> {
        SfdpReader::new(self.sfdp_bytes())
    }

    pub fn spi(&self) -> &S {
        &self.spi
    }

    pub fn config(&self) -> &SpiFlashConfig {
        &self.config
    }

    pub fn set_ear(&self, bank: u8) -> Result<(), E> {
        self.spi.transfer_req_resp(&[OP_WRITE_EN], &mut [])?;
        self.spi.transfer_req_resp(&[OP_WR_EAR, bank], &mut [])?;
        Ok(())
    }

    pub fn read_ear(&self) -> Result<u8, E> {
        let mut buf = [0_u8; 1];
        self.spi.transfer_req_resp(&[OP_RD_EAR], &mut buf)?;
        Ok(buf[0])
    }

    /// Erase the entire chip.
    pub fn erase_all(&self) -> Result<(), E> {
        self.spi.transfer_req_resp(&[OP_WRITE_EN], &mut [])?;
        self.spi.transfer_req_resp(&[OP_CHIP_ERASE], &mut [])?;
        self.wait_for_busy_to_clear()
    }

    pub fn wait_for_busy_to_clear(&self) -> Result<(), E> {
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

    fn erase_cmd(&self, start_addr: usize, cmd: &SfCmd) -> Result<(), E> {
        self.spi.transfer_req_resp(&[OP_WRITE_EN], &mut [])?;

        let mut buf = [0_u8; MAX_PREFIX_LEN];
        let op = cmd
            .addr_mode
            .write_prefix(&mut buf, cmd.opcode, start_addr)?;
        self.spi.transfer_req_resp(op, &mut [])?;

        self.wait_for_busy_to_clear()
    }
}

impl<S: SpiHost> FlashPageSize for SpiFlash<S> {
    const PAGE_SIZE: usize = 4096;
}

impl<E: From<ErrorCode>, S: SpiHost<Error = E>> Flash for SpiFlash<S> {
    type Error = E;
    fn page_size(&self) -> PowerOf2Usize {
        const { PowerOf2Usize::new(Self::PAGE_SIZE).unwrap() }
    }
    fn size(&self) -> core::num::NonZero<usize> {
        self.config.size
    }

    fn read(&self, start_addr: usize, buf: &mut [u8]) -> Result<(), Self::Error> {
        read_common(
            &self.spi,
            start_addr,
            buf,
            self.config.read.opcode,
            self.config.read.width,
            self.config.read.addr_mode,
            self.config.size.get(),
        )
    }
    fn program(&self, start_addr: usize, mut data: &[u8]) -> Result<(), Self::Error> {
        self.check_valid_size(start_addr, data.len())?;

        // TODO: Eliminate this buffer once the drivers support vectored I/O.
        let mut buf = [0_u8; MAX_PREFIX_LEN + PROGRAM_PAGE_LEN];

        let mut addr = start_addr;
        while !data.is_empty() {
            self.spi.transfer_req_resp(&[OP_WRITE_EN], &mut [])?;
            let prefix_len = self
                .config
                .program
                .addr_mode
                .write_prefix(
                    <&mut [u8; MAX_PREFIX_LEN]>::try_from(&mut buf[..MAX_PREFIX_LEN]).unwrap(),
                    self.config.program.opcode,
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
    fn erase_page(&self, start_addr: usize) -> Result<(), Self::Error> {
        const {
            // Confirm that the page size is indeed 4k, as we are using the erase4k opcode.
            assert!(Self::PAGE_SIZE == 4096);
        }
        if !start_addr.is_multiple_of(Self::PAGE_SIZE) {
            return Err(FLASH_GENERIC_ERASE_START_NOT_PAGE_ALIGNED.into());
        }
        self.check_valid_size(start_addr, Self::PAGE_SIZE)?;
        self.erase_cmd(start_addr, &self.config.erase4k)
    }

    fn erase(&self, mut addr: usize, mut len: usize) -> Result<(), Self::Error> {
        const {
            assert!(Self::PAGE_SIZE == 4096);
        }
        if !addr.is_multiple_of(Self::PAGE_SIZE) {
            return Err(FLASH_GENERIC_ERASE_START_NOT_PAGE_ALIGNED.into());
        }
        if !len.is_multiple_of(Self::PAGE_SIZE) {
            return Err(FLASH_GENERIC_ERASE_LEN_NOT_PAGE_ALIGNED.into());
        }
        self.check_valid_size(addr, len)?;
        while len > 0 {
            const KIB_64: usize = 64 * 1024;
            let can_erase_block = addr.is_multiple_of(KIB_64) && (len >= KIB_64);
            let (cmd, erased) = if can_erase_block {
                (&self.config.erase64k, KIB_64)
            } else {
                (&self.config.erase4k, Self::PAGE_SIZE)
            };
            self.erase_cmd(addr, cmd)?;
            addr += erased;
            len -= erased;
        }
        Ok(())
    }
}

impl<S: SpiHostExt<Error = ErrorCode>> FlashStreamingRead for SpiFlash<S> {
    type Chunk = Aligned<A4, [u8]>;
    fn streaming_read(
        &self,
        start_addr: usize,
        len: NonZero<usize>,
        mut f: impl FnMut(&mut Self::Chunk),
    ) -> Result<(), Self::Error> {
        let Some(end_addr) = start_addr.checked_add(len.into()) else {
            return Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS);
        };
        if end_addr > self.size().get() {
            return Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS);
        }

        const CHUNK_LEN: usize = 64;
        const {
            assert!(CHUNK_LEN <= S::MAX_CHUNK_LEN);
        }

        let buf: &mut Aligned<A4, [u8]> = &mut Aligned([0u8; CHUNK_LEN]);

        let prefix: &mut [u8; MAX_PREFIX_LEN] =
            <&mut [u8; MAX_PREFIX_LEN]>::try_from(&mut (**buf)[..MAX_PREFIX_LEN]).unwrap();
        let prefix =
            self.config
                .read
                .addr_mode
                .write_prefix(prefix, self.config.read.opcode, start_addr)?;

        let mut opts = SpiOpts {
            width: SpiTxnWidth::STANDARD,
            hold_cs: true,
        };

        self.spi.write(prefix, &opts)?;

        opts.width = self.config.read.width;

        let mut left = len.get();
        let mut fetch_left = len.get();

        while left > 0 {
            if fetch_left > 0 && self.spi.is_ready() {
                let fetch_len = min(fetch_left, CHUNK_LEN);
                if fetch_len == fetch_left {
                    opts.hold_cs = false;
                }

                self.spi.prefetch(&opts, fetch_len)?;
                fetch_left -= fetch_len;
            }

            let fifo_chunk = self.spi.aligned_drain_fifo(buf)?;
            let fifo_chunk_len = fifo_chunk.len();
            left -= fifo_chunk.len();
            f(&mut buf[..fifo_chunk_len]);
        }

        Ok(())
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
    maybe_quad_en: bool,
    reserved7: bool,
}

const OP_STATUS: u8 = 0x05;
const OP_WRITE_EN: u8 = 0x06;
const OP_WR_STATUS: u8 = 0x01;
const OP_WR_EAR: u8 = 0xC5;
const OP_RD_EAR: u8 = 0xC8;
const OP_READ: u8 = 0x03;
const OP_QREAD: u8 = 0x6B;
const OP_READ4B: u8 = 0x13;
const OP_QREAD4B: u8 = 0x6C;
const OP_CHIP_ERASE: u8 = 0xC7;
const OP_ERASE_4K: u8 = 0x20;
const OP_ERASE4B_4K: u8 = 0x21;
const OP_ERASE_64K: u8 = 0xD8;
const OP_ERASE4B_64K: u8 = 0xDC;
const OP_PROGRAM: u8 = 0x02;
const OP_QPROGRAM: u8 = 0x32;
const OP_PROGRAM4B: u8 = 0x12;
const OP_QPROGRAM4B: u8 = 0x34;
const OP_SFDP_READ: u8 = 0x5a;
const OP_RESET_ENABLE: u8 = 0x66;
const OP_RESET: u8 = 0x99;
const OP_READ_JEDEC_ID: u8 = 0x9f;

/// A RandomRead implementation that can be used to access SFDP bytes.
pub struct SfdpRandRead<'a, S: SpiHost> {
    spi: &'a S,
}
impl<'a, S: SpiHost> SfdpRandRead<'a, S> {
    pub fn new(spi: &'a S) -> Self {
        Self { spi }
    }
}
const SFDP_MEM_SIZE: usize = 1 << 24;
impl<S: SpiHost<Error: From<ErrorCode>>> RandomRead for SfdpRandRead<'_, S> {
    type Error = S::Error;
    fn read(&mut self, start_addr: usize, buf: &mut [u8]) -> Result<(), Self::Error> {
        read_common(
            self.spi,
            start_addr,
            buf,
            OP_SFDP_READ,
            SpiTxnWidth::STANDARD,
            AddressingMode::_3ByteWithDummy,
            SFDP_MEM_SIZE,
        )
    }
    fn size(&self) -> usize {
        SFDP_MEM_SIZE
    }
}

fn read_common<S: SpiHost<Error: From<ErrorCode>>>(
    spi: &S,
    start_addr: usize,
    buf: &mut [u8],
    opcode: u8,
    width: SpiTxnWidth,
    addr_size: AddressingMode,
    src_total_len: usize,
) -> Result<(), S::Error> {
    let Some(end_addr) = start_addr.checked_add(buf.len()) else {
        return Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS.into());
    };
    if end_addr > src_total_len {
        return Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS.into());
    }
    let mut cmd_buf = [0; MAX_PREFIX_LEN];
    let cmd_buf = addr_size.write_prefix(&mut cmd_buf, opcode, start_addr)?;

    spi.write(
        cmd_buf,
        &SpiOpts {
            width: SpiTxnWidth::STANDARD,
            hold_cs: true,
        },
    )?;
    spi.read(
        buf,
        &SpiOpts {
            width,
            hold_cs: false,
        },
    )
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
        if addr < MAX_3B_SIZE {
            return true;
        }
        match self {
            Self::_3Byte | Self::_3ByteWithDummy => addr < MAX_3B_SIZE,
            Self::_4Byte | Self::_4ByteWithDummy => u32::try_from(addr).is_ok(),
        }
    }
}

#[cfg(test)]
mod test {
    use openprot_sfdp::AccessProtocol;
    use openprot_sfdp::BasicFlashParameterTable;
    use openprot_sfdp::MemoryDensity;
    use openprot_sfdp::SfdpHeader;
    use openprot_sfdp::SfdpSignature;
    use openprot_sfdp::U24;
    use openprot_spi_fake::FakeSpiHost;
    use openprot_spi_fake::FakeSpiTransfer;

    use super::*;

    const GIB: usize = 1024 * MIB;

    const STATUS_WIP_WEL: u8 = 0x03;
    const STATUS_WIP: u8 = 0x01;
    const STATUS_READY: u8 = 0x00;
    // Note: Some parts use a different bit position.
    // See "6.4.18 JEDEC Basic Flash Parameter Table: 15th DWORD" of JESD216 and
    // `QuadEnableRequirements`.
    const STATUS_QE: u8 = 0x40;

    /// Generates some generic SFDP for a flash of a specific size (in bytes).
    fn gen_sfdp(flash_total_len: usize) -> Vec<u8> {
        const SFDP_HEADER: SfdpHeader = SfdpHeader {
            sig: SfdpSignature::EXPECTED_VALUE,
            major_rev: 1,
            minor_rev: 0,
            access_protocol: AccessProtocol::LEGACY,
            num_parameter_header: 0, // 0-based => 0 means 1 header
        };
        const SFDP_PARAMETER_HEADER: openprot_sfdp::ParameterHeader = openprot_sfdp::ParameterHeader {
            parameter_id_lsb: 0x00,
            major_rev: 1,
            minor_rev: 0,
            len_in_dwords: 23,
            ptr: U24::new(16),
            parameter_id_msb: 0xff,
        };
        let mut result = vec![];
        result.extend_from_slice(SFDP_HEADER.as_bytes());
        result.extend_from_slice(SFDP_PARAMETER_HEADER.as_bytes());
        let mut bpt = BasicFlashParameterTable::new_zeroed();
        bpt.table_jesd216.memory_density =
            MemoryDensity::from_byte_len(u32::try_from(flash_total_len).unwrap()).unwrap();
        //FIXME: Add test cases for the rest of the SFDP Quad support variations
        bpt.table_jesd216.word1.set_supports_1s_1s_4s_read(true);
        bpt.table_jesd216a
            .word15
            .set_quad_enable_requirements(QuadEnableRequirements::QeBit6SR1);
        result.extend_from_slice(bpt.as_bytes());
        result
    }

    /// Configure the FakeSpiHost to playback the expected SFDP read pattern
    /// when requested.
    fn preprogram_sfdp(fake_spi: &mut FakeSpiHost, sfdp_bytes: Vec<u8>) {
        fake_spi.preprogram_data_response(
            (&[OP_SFDP_READ, 0, 0, 0, 0]).into(),
            sfdp_bytes[..8].to_vec().into(),
        );
        fake_spi.preprogram_data_response(
            (&[OP_SFDP_READ, 0, 0, 8, 0]).into(),
            sfdp_bytes[8..16].to_vec().into(),
        );
        fake_spi.preprogram_data_response(
            (&[OP_SFDP_READ, 0, 0, 16, 0]).into(),
            sfdp_bytes[16..][..23 * 4].to_vec().into(),
        );
    }

    #[test]
    fn test_size_8mb() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * MIB));
        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();
        assert_eq!(8 * MIB, flash.size().get());
        assert_eq!(8 * MIB, flash.random_reader().size());
    }
    #[test]
    fn test_size_128mb() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(128 * MIB));
        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();
        assert_eq!(128 * MIB, flash.size().get());
        assert_eq!(128 * MIB, flash.random_reader().size());
    }

    #[test]
    fn test_read_3b() {
        let mut fake_spi = FakeSpiHost::new();
        // 8 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * MIB));
        fake_spi.preprogram_data_response(
            (&[OP_READ, 0x12, 0x34, 0x56]).into(),
            b"Hello World!".into(),
        );
        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();
        let mut buf = [0x55_u8; 12];
        flash.read(0x12_3456, &mut buf).unwrap();
        assert_eq!(&buf, b"Hello World!");
        assert_eq!(
            flash.read(0x1234_5678, &mut buf),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
        assert_eq!(
            flash.read(8 * MIB, &mut buf),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
    }

    #[test]
    fn test_read_4b() {
        let mut fake_spi = FakeSpiHost::new();
        // 32 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(32 * MIB));
        fake_spi.preprogram_data_response(
            (&[OP_READ4B, 0x01, 0x23, 0x45, 0x67]).into(),
            b"World".into(),
        );
        fake_spi.preprogram_data_response(
            (&[OP_READ4B, 0x00, 0x12, 0x34, 0x56]).into(),
            b"Hello".into(),
        );
        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();
        let mut buf = [0x55_u8; 5];
        flash.read(0x0012_3456, &mut buf).unwrap();
        assert_eq!(&buf, b"Hello");
        flash.read(0x0123_4567, &mut buf).unwrap();
        assert_eq!(&buf, b"World");
    }

    #[test]
    fn test_streaming_read() {
        let mut fake_spi = FakeSpiHost::new();
        // 32 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(32 * MIB));
        fake_spi.preprogram_data_response(
            (&[OP_READ4B, 0x01, 0x23, 0x45, 0x67]).into(),
            b"World".into(),
        );
        fake_spi.preprogram_data_response(
            (&[OP_READ4B, 0x00, 0x12, 0x34, 0x56]).into(),
            b"Hello".into(),
        );
        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();

        flash
            .streaming_read(0x0012_3456, NonZero::new(5).unwrap(), |data| {
                assert_eq!(&&**data, b"Hello");
            })
            .unwrap();

        flash
            .streaming_read(0x0123_4567, NonZero::new(5).unwrap(), |data| {
                assert_eq!(&&**data, b"World");
            })
            .unwrap();
    }

    #[test]
    fn test_streaming_read_chunks() {
        let mut fake_spi = FakeSpiHost::new();
        // 32 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(32 * MIB));

        let reply: Vec<u8> = std::iter::repeat(*b"BEEF").flatten().take(200).collect();

        fake_spi.preprogram_data_response(
            (&[OP_READ4B, 0x00, 0x12, 0x34, 0x56]).into(),
            reply.clone().into(),
        );
        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();

        let mut expected = reply.chunks(64);
        flash
            .streaming_read(0x0012_3456, NonZero::new(reply.len()).unwrap(), |data| {
                assert_eq!(expected.next().unwrap(), &**data);
            })
            .unwrap();

        assert_eq!(expected.next(), None);
    }

    #[test]
    fn test_read_4b_qspi() {
        enum Variant {
            QSpiAlreadyEnabled,
            QSpiNotEnabled,
        }
        fn test_impl(variant: Variant) -> Vec<FakeSpiTransfer> {
            let mut fake_spi = FakeSpiHost::new();
            // 32 MiB flash
            preprogram_sfdp(&mut fake_spi, gen_sfdp(32 * MIB));
            fake_spi.preprogram_data_response(
                (&[OP_QREAD4B, 0x01, 0x23, 0x45, 0x67, 0x00]).into(),
                b"World".into(),
            );
            fake_spi.preprogram_data_response(
                (&[OP_QREAD4B, 0x00, 0x12, 0x34, 0x56, 0x00]).into(),
                b"Hello".into(),
            );
            if matches!(variant, Variant::QSpiNotEnabled) {
                // write-enable
                fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), b"".into());
                // quad-enable
                fake_spi.preprogram_data_response((&[OP_WR_STATUS, STATUS_QE]).into(), b"".into());
            }

            let status = [u8::from(
                Status::new().with_maybe_quad_en(matches!(variant, Variant::QSpiAlreadyEnabled)),
            )];
            fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&status).into());
            let flash = SpiFlash::new_from_sfdp(fake_spi).unwrap();
            assert_eq!(
                flash.config.quad_enable_req,
                Some(QuadEnableRequirements::QeBit6SR1)
            );
            let mut buf = [0x55_u8; 5];
            flash.read(0x0012_3456, &mut buf).unwrap();
            assert_eq!(&buf, b"Hello");
            flash.read(0x0123_4567, &mut buf).unwrap();
            assert_eq!(&buf, b"World");
            flash.spi.log().iter().cloned().collect()
        }
        assert_eq!(
            &test_impl(Variant::QSpiAlreadyEnabled)[3..],
            &[
                FakeSpiTransfer {
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_QE],
                },
                FakeSpiTransfer {
                    tx: vec![
                        OP_QREAD4B, 0x00, 0x12, 0x34, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
                    ],
                    rx: vec![
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0x65, 0x6c, 0x6c, 0x6f
                    ],
                },
                FakeSpiTransfer {
                    tx: vec![
                        OP_QREAD4B, 0x01, 0x23, 0x45, 0x67, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
                    ],
                    rx: vec![
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x57, 0x6f, 0x72, 0x6c, 0x64
                    ],
                },
            ]
        );

        assert_eq!(
            &test_impl(Variant::QSpiNotEnabled)[3..],
            &[
                FakeSpiTransfer {
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
                },
                FakeSpiTransfer {
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    tx: vec![OP_WR_STATUS, STATUS_QE],
                    rx: vec![0x00, 0x00],
                },
                FakeSpiTransfer {
                    tx: vec![
                        OP_QREAD4B, 0x00, 0x12, 0x34, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
                    ],
                    rx: vec![
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0x65, 0x6c, 0x6c, 0x6f
                    ],
                },
                FakeSpiTransfer {
                    tx: vec![
                        OP_QREAD4B, 0x01, 0x23, 0x45, 0x67, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
                    ],
                    rx: vec![
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x57, 0x6f, 0x72, 0x6c, 0x64
                    ],
                },
            ]
        );
    }

    #[test]
    fn test_qread_3b() {
        let mut fake_spi = FakeSpiHost::new();
        // 8 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * MIB));
        fake_spi.preprogram_data_response(
            (&[OP_QREAD, 0x12, 0x34, 0x56, 0x00]).into(),
            b"Hello World!".into(),
        );
        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();
        flash.config.read = SfCmd::QREAD;
        let mut buf = [0x55_u8; 12];
        flash.read(0x12_3456, &mut buf).unwrap();
        assert_eq!(&buf, b"Hello World!");
        assert_eq!(
            flash.read(0x1234_5678, &mut buf),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
        assert_eq!(
            flash.read(8 * MIB, &mut buf),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
    }

    #[test]
    fn test_qread_4b() {
        let mut fake_spi = FakeSpiHost::new();
        // 32 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(32 * MIB));
        fake_spi.preprogram_data_response(
            (&[OP_QREAD4B, 0x01, 0x23, 0x45, 0x67, 0x00]).into(),
            b"World".into(),
        );
        fake_spi.preprogram_data_response(
            (&[OP_QREAD4B, 0x00, 0x12, 0x34, 0x56, 0x00]).into(),
            b"Hello".into(),
        );
        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();
        flash.config.read = SfCmd::QREAD4B;
        let mut buf = [0x55_u8; 5];
        flash.read(0x0012_3456, &mut buf).unwrap();
        assert_eq!(&buf, b"Hello");
        flash.read(0x0123_4567, &mut buf).unwrap();
        assert_eq!(&buf, b"World");
    }

    #[test]
    fn test_qread_streaming() {
        let mut fake_spi = FakeSpiHost::new();
        // 32 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(32 * MIB));
        fake_spi.preprogram_data_response(
            (&[OP_QREAD4B, 0x01, 0x23, 0x45, 0x67, 0x00]).into(),
            b"World".into(),
        );
        fake_spi.preprogram_data_response(
            (&[OP_QREAD4B, 0x00, 0x12, 0x34, 0x56, 0x00]).into(),
            b"Hello".into(),
        );
        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();
        flash.config.read = SfCmd::QREAD4B;

        flash
            .streaming_read(0x0012_3456, NonZero::new(5).unwrap(), |data| {
                assert_eq!(&&**data, b"Hello");
            })
            .unwrap();

        flash
            .streaming_read(0x0123_4567, NonZero::new(5).unwrap(), |data| {
                assert_eq!(&&**data, b"World");
            })
            .unwrap();
    }

    #[test]
    fn test_qread_streaming_chunks() {
        let mut fake_spi = FakeSpiHost::new();
        // 32 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(32 * MIB));

        let reply: Vec<u8> = std::iter::repeat(*b"BEEF").flatten().take(200).collect();

        fake_spi.preprogram_data_response(
            (&[OP_QREAD4B, 0x00, 0x12, 0x34, 0x56, 0x00]).into(),
            reply.clone().into(),
        );
        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();
        flash.config.read = SfCmd::QREAD4B;

        let mut expected = reply.chunks(64);
        flash
            .streaming_read(0x0012_3456, NonZero::new(reply.len()).unwrap(), |data| {
                assert_eq!(expected.next().unwrap(), &**data);
            })
            .unwrap();

        assert_eq!(expected.next(), None);
    }

    #[test]
    fn test_erase_3b() {
        let mut fake_spi = FakeSpiHost::new();
        // 16 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(16 * MIB));
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[OP_ERASE_4K, 0xba, 0x10, 0x00]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_WIP_WEL]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_WIP]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase_page(0xba_1000).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 5..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // erase
                    tx: vec![OP_ERASE_4K, 0xba, 0x10, 0b00],
                    rx: vec![0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=1, WIP=1
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_WIP_WEL],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_WIP],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
                },
            ]
        );
        assert_eq!(
            flash.erase_page(0xba_1001),
            Err(FLASH_GENERIC_ERASE_START_NOT_PAGE_ALIGNED)
        );
        assert_eq!(
            flash.erase_page(16 * MIB),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
    }

    #[test]
    fn test_erase_4b() {
        let mut fake_spi = FakeSpiHost::new();
        // 1 GiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(GIB));
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[OP_ERASE4B_4K, 0x1a, 0x5e, 0xb0, 0x00]).into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_WIP_WEL]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase_page(0x1a5e_b000).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 4..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // erase (4-byte addr)
                    tx: vec![OP_ERASE4B_4K, 0x1a, 0x5e, 0xb0, 0x00],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=1, WIP=1
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_WIP_WEL],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
                },
            ]
        );
        assert_eq!(
            flash.erase_page(0xba_1001),
            Err(FLASH_GENERIC_ERASE_START_NOT_PAGE_ALIGNED)
        );
        assert_eq!(flash.erase_page(GIB), Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS));
    }

    #[test]
    fn test_erase_last_page() {
        let mut fake_spi = FakeSpiHost::new();
        // 8 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * MIB));
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[OP_ERASE_4K, 0x7f, 0xf0, 0x00]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash
            .erase_page(8 * MIB - SpiFlash::<FakeSpiHost>::PAGE_SIZE)
            .unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 3..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // erase (4-byte addr)
                    tx: vec![OP_ERASE_4K, 0x7f, 0xf0, 0x00],
                    rx: vec![0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
                },
            ]
        );

        assert_eq!(
            flash.erase_page(8 * MIB - 1),
            Err(FLASH_GENERIC_ERASE_START_NOT_PAGE_ALIGNED)
        );
        assert_eq!(
            flash.erase_page(8 * MIB),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
    }

    #[test]
    fn test_erase_single_page_3b() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(16 * MIB));

        const ADDRESS: usize = 0x1000;
        const LEN: usize = 4 * KIB;

        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[OP_ERASE_4K, 0x00, 0x10, 0x00]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase(ADDRESS, LEN).unwrap();

        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 3..],
            &[
                FakeSpiTransfer {
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00]
                },
                FakeSpiTransfer {
                    tx: vec![OP_ERASE_4K, 0x00, 0x10, 0x00],
                    rx: vec![0, 0, 0, 0]
                },
                FakeSpiTransfer {
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0, STATUS_READY]
                },
            ]
        );
    }

    #[test]
    fn test_erase_single_page_4b() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(32 * MIB));

        const ADDRESS: usize = 0x1000;
        const LEN: usize = 4 * KIB;

        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[OP_ERASE4B_4K, 0x00, 0x00, 0x10, 0x00]).into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase(ADDRESS, LEN).unwrap();

        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 3..],
            &[
                FakeSpiTransfer {
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00]
                },
                FakeSpiTransfer {
                    tx: vec![OP_ERASE4B_4K, 0x00, 0x00, 0x10, 0x00],
                    rx: vec![0, 0, 0, 0, 0]
                },
                FakeSpiTransfer {
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0, STATUS_READY]
                },
            ]
        );
    }

    #[test]
    fn test_erase_single_block_64k_3b() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(16 * MIB));

        const ADDRESS: usize = 0x10000;
        const LEN: usize = 64 * KIB;

        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[OP_ERASE_64K, 0x01, 0x00, 0x00]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase(ADDRESS, LEN).unwrap();

        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 3..],
            &[
                FakeSpiTransfer {
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00]
                },
                FakeSpiTransfer {
                    tx: vec![OP_ERASE_64K, 0x01, 0x00, 0x00],
                    rx: vec![0, 0, 0, 0]
                },
                FakeSpiTransfer {
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0, STATUS_READY]
                },
            ]
        );
    }

    #[test]
    fn test_erase_single_block_64k_4b() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(32 * MIB));

        const ADDRESS: usize = 0x01230000;
        const LEN: usize = 64 * KIB;

        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[OP_ERASE4B_64K, 0x01, 0x23, 0x00, 0x00]).into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase(ADDRESS, LEN).unwrap();

        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 3..],
            &[
                FakeSpiTransfer {
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00]
                },
                FakeSpiTransfer {
                    tx: vec![OP_ERASE4B_64K, 0x01, 0x23, 0x00, 0x00],
                    rx: vec![0, 0, 0, 0, 0]
                },
                FakeSpiTransfer {
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0, STATUS_READY]
                },
            ]
        );
    }

    #[test]
    fn test_erase_mixed_granularity_3b() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(16 * MIB));

        // Erase sequence: page, page, block, block, page, page.
        const ADDRESS: usize = 56 * KIB;
        const LEN: usize = 144 * KIB;

        let expectations = [
            (OP_ERASE_4K, 0x00, 0xE0, 0x00),
            (OP_ERASE_4K, 0x00, 0xF0, 0x00),
            (OP_ERASE_64K, 0x01, 0x00, 0x00),
            (OP_ERASE_64K, 0x02, 0x00, 0x00),
            (OP_ERASE_4K, 0x03, 0x00, 0x00),
            (OP_ERASE_4K, 0x03, 0x10, 0x00),
        ];

        for (op, a1, a2, a3) in expectations {
            fake_spi.preprogram_data_response(vec![OP_WRITE_EN].into(), vec![].into());
            fake_spi.preprogram_data_response(vec![op, a1, a2, a3].into(), vec![].into());
            fake_spi.preprogram_data_response(vec![OP_STATUS].into(), vec![STATUS_READY].into());
        }

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase(ADDRESS, LEN).unwrap();

        let log = fake_spi.log();
        let log = &log[log.len() - 3 * expectations.len()..];
        for (i, (op, a1, a2, a3)) in expectations.iter().enumerate() {
            let offset = i * 3;
            assert_eq!(log[offset].tx, vec![OP_WRITE_EN]);
            assert_eq!(log[offset + 1].tx, vec![*op, *a1, *a2, *a3]);
            assert_eq!(log[offset + 2].tx, vec![OP_STATUS, 0x00]);
        }
    }

    #[test]
    fn test_erase_mixed_granularity_4b() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(32 * MIB));

        // Erase sequence: page, page, block, block, page, page.
        const ADDRESS: usize = MAX_3B_SIZE - 8 * KIB;
        const LEN: usize = 144 * KIB;

        let expectations = [
            (OP_ERASE4B_4K, 0x00, 0xFF, 0xE0, 0x00),
            (OP_ERASE4B_4K, 0x00, 0xFF, 0xF0, 0x00),
            (OP_ERASE4B_64K, 0x01, 0x00, 0x00, 0x00),
            (OP_ERASE4B_64K, 0x01, 0x01, 0x00, 0x00),
            (OP_ERASE4B_4K, 0x01, 0x02, 0x00, 0x00),
            (OP_ERASE4B_4K, 0x01, 0x02, 0x10, 0x00),
        ];

        for (op, a1, a2, a3, a4) in expectations {
            fake_spi.preprogram_data_response(vec![OP_WRITE_EN].into(), vec![].into());
            fake_spi.preprogram_data_response(vec![op, a1, a2, a3, a4].into(), vec![].into());
            fake_spi.preprogram_data_response(vec![OP_STATUS].into(), vec![STATUS_READY].into());
        }

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase(ADDRESS, LEN).unwrap();

        let log = fake_spi.log();
        let log = &log[log.len() - 3 * expectations.len()..];
        for (i, (op, a1, a2, a3, a4)) in expectations.iter().enumerate() {
            let offset = i * 3;
            assert_eq!(log[offset].tx, vec![OP_WRITE_EN]);
            assert_eq!(log[offset + 1].tx, vec![*op, *a1, *a2, *a3, *a4]);
            assert_eq!(log[offset + 2].tx, vec![OP_STATUS, 0x00]);
        }
    }

    #[test]
    fn test_erase_alignment_errors() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(16 * MIB));
        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();

        // Start address not page aligned
        assert_eq!(
            flash.erase(1, 4096),
            Err(FLASH_GENERIC_ERASE_START_NOT_PAGE_ALIGNED)
        );

        // Length not page aligned
        assert_eq!(
            flash.erase(0, 1),
            Err(FLASH_GENERIC_ERASE_LEN_NOT_PAGE_ALIGNED)
        );
    }

    #[test]
    fn test_erase_out_of_bounds() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(16 * MIB));
        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();

        assert_eq!(
            flash.erase(16 * MIB - 4 * KIB, 8 * KIB),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );

        // 4B flash (32 MiB)
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(32 * MIB));
        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();

        assert_eq!(
            flash.erase(32 * MIB, 4 * KIB),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
    }

    #[test]
    fn test_erase_entire_flash_3b() {
        let mut fake_spi = FakeSpiHost::new();
        const SIZE: usize = 128 * KIB;
        preprogram_sfdp(&mut fake_spi, gen_sfdp(SIZE));

        let expectations = [
            (OP_ERASE_64K, vec![0x00, 0x00, 0x00]),
            (OP_ERASE_64K, vec![0x01, 0x00, 0x00]),
        ];

        for (op, addr_bytes) in &expectations {
            fake_spi.preprogram_data_response(vec![OP_WRITE_EN].into(), vec![].into());
            let mut tx = vec![*op];
            tx.extend_from_slice(addr_bytes);
            fake_spi.preprogram_data_response(tx.into(), vec![].into());
            fake_spi.preprogram_data_response(vec![OP_STATUS].into(), vec![STATUS_READY].into());
        }

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase(0, SIZE).unwrap();

        let log = fake_spi.log();
        let log = &log[log.len() - 3 * expectations.len()..];
        for (i, (op, addr_bytes)) in expectations.iter().enumerate() {
            let offset = i * 3;
            assert_eq!(log[offset].tx, vec![OP_WRITE_EN]);
            let mut expected_tx = vec![*op];
            expected_tx.extend_from_slice(addr_bytes);
            assert_eq!(log[offset + 1].tx, expected_tx);
            assert_eq!(log[offset + 2].tx, vec![OP_STATUS, 0x00]);
        }
    }

    #[test]
    fn test_erase_all() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(128 * KIB));

        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[OP_CHIP_ERASE]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_WIP]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase_all().unwrap();

        let log = fake_spi.log();
        let log = &log[(log.len() - 4)..];
        assert_eq!(
            log,
            &[
                FakeSpiTransfer {
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00]
                },
                FakeSpiTransfer {
                    tx: vec![OP_CHIP_ERASE],
                    rx: vec![0x00]
                },
                FakeSpiTransfer {
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0, 0x01]
                },
                FakeSpiTransfer {
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0, 0x00]
                },
            ]
        );
    }

    #[test]
    fn test_erase_entire_flash_4b() {
        let mut fake_spi = FakeSpiHost::new();
        const SIZE: usize = 32 * MIB;
        preprogram_sfdp(&mut fake_spi, gen_sfdp(SIZE));

        const NUM_BLOCKS: usize = SIZE / (64 * KIB);
        for i in 0..NUM_BLOCKS {
            let addr = (i * 64 * KIB) as u32;
            let addr_bytes = addr.to_be_bytes();
            fake_spi.preprogram_data_response(vec![OP_WRITE_EN].into(), vec![].into());
            let mut tx = vec![OP_ERASE4B_64K];
            tx.extend_from_slice(&addr_bytes);
            fake_spi.preprogram_data_response(tx.into(), vec![].into());
            fake_spi.preprogram_data_response(vec![OP_STATUS].into(), vec![STATUS_READY].into());
        }

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase(0, SIZE).unwrap();

        let log = fake_spi.log();
        let log = &log[log.len() - 3 * NUM_BLOCKS..];
        for i in 0..NUM_BLOCKS {
            let addr = (i * 64 * KIB) as u32;
            let addr_bytes = addr.to_be_bytes();
            let offset = i * 3;
            assert_eq!(log[offset].tx, vec![OP_WRITE_EN]);
            let mut expected_tx = vec![OP_ERASE4B_64K];
            expected_tx.extend_from_slice(&addr_bytes);
            assert_eq!(log[offset + 1].tx, expected_tx);
            assert_eq!(log[offset + 2].tx, vec![OP_STATUS, 0x00]);
        }
    }

    #[test]
    fn test_erase_multiple_4k_pages_3b() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(16 * MIB));

        // Erase sequence: three 4K pages.
        const ADDRESS: usize = 0x1000;
        const LEN: usize = 12 * KIB;

        for i in 1..=3 {
            fake_spi.preprogram_data_response(vec![OP_WRITE_EN].into(), vec![].into());
            fake_spi.preprogram_data_response(
                vec![OP_ERASE_4K, 0x00, (i * 0x10) as u8, 0x00].into(),
                vec![].into(),
            );
            fake_spi.preprogram_data_response(vec![OP_STATUS].into(), vec![STATUS_READY].into());
        }

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase(ADDRESS, LEN).unwrap();

        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 9..],
            &[
                FakeSpiTransfer {
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00]
                },
                FakeSpiTransfer {
                    tx: vec![OP_ERASE_4K, 0x00, 0x10, 0x00],
                    rx: vec![0, 0, 0, 0]
                },
                FakeSpiTransfer {
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0, STATUS_READY]
                },
                FakeSpiTransfer {
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00]
                },
                FakeSpiTransfer {
                    tx: vec![OP_ERASE_4K, 0x00, 0x20, 0x00],
                    rx: vec![0, 0, 0, 0]
                },
                FakeSpiTransfer {
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0, STATUS_READY]
                },
                FakeSpiTransfer {
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00]
                },
                FakeSpiTransfer {
                    tx: vec![OP_ERASE_4K, 0x00, 0x30, 0x00],
                    rx: vec![0, 0, 0, 0]
                },
                FakeSpiTransfer {
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0, STATUS_READY]
                },
            ]
        );
    }

    #[test]
    fn test_erase_zero_length() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(16 * MIB));
        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();

        let initial_log_len = fake_spi.log().len();
        flash.erase(0x1000, 0).unwrap();

        // No new SPI transactions should occur.
        assert_eq!(fake_spi.log().len(), initial_log_len);
    }

    #[test]
    fn test_erase_block_aligned_small_len_3b() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(16 * MIB));

        // Address is 64K aligned, but length is < 64K. Should use 4K erases.
        const ADDRESS: usize = 0x10000;
        const LEN: usize = 8 * KIB;

        for i in 0..2 {
            fake_spi.preprogram_data_response(vec![OP_WRITE_EN].into(), vec![].into());
            fake_spi.preprogram_data_response(
                vec![OP_ERASE_4K, 0x01, (i * 0x10) as u8, 0x00].into(),
                vec![].into(),
            );
            fake_spi.preprogram_data_response(vec![OP_STATUS].into(), vec![STATUS_READY].into());
        }

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.erase(ADDRESS, LEN).unwrap();

        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 6..],
            &[
                FakeSpiTransfer {
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00]
                },
                FakeSpiTransfer {
                    tx: vec![OP_ERASE_4K, 0x01, 0x00, 0x00],
                    rx: vec![0, 0, 0, 0]
                },
                FakeSpiTransfer {
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0, STATUS_READY]
                },
                FakeSpiTransfer {
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00]
                },
                FakeSpiTransfer {
                    tx: vec![OP_ERASE_4K, 0x01, 0x10, 0x00],
                    rx: vec![0, 0, 0, 0]
                },
                FakeSpiTransfer {
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0, STATUS_READY]
                },
            ]
        );
    }

    #[test]
    fn test_program_3b() {
        let mut fake_spi = FakeSpiHost::new();
        // 8 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * MIB));
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[OP_PROGRAM, 0x74, 0x11, 0x40, 0xba, 0x5e, 0xba, 0x11]).into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_WIP]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.program(0x74_1140, &[0xba, 0x5e, 0xba, 0x11]).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 4..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program
                    tx: vec![OP_PROGRAM, 0x74, 0x11, 0x40, 0xba, 0x5e, 0xba, 0x11],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_WIP],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
                },
            ]
        );
    }

    #[test]
    fn test_program_4b() {
        let mut fake_spi = FakeSpiHost::new();
        // 128 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(128 * MIB));
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[OP_PROGRAM4B, 0x02, 0x74, 0x11, 0x40, 0xba, 0x5e, 0xba, 0x11]).into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_WIP]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash
            .program(0x0274_1140, &[0xba, 0x5e, 0xba, 0x11])
            .unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 4..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program
                    tx: vec![OP_PROGRAM4B, 0x02, 0x74, 0x11, 0x40, 0xba, 0x5e, 0xba, 0x11],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_WIP],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
                },
            ]
        );
    }

    #[test]
    fn test_qprogram_3b() {
        let mut fake_spi = FakeSpiHost::new();
        // 8 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * MIB));
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[OP_QPROGRAM, 0x74, 0x11, 0x40, 0xba, 0x5e, 0xba, 0x11]).into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_WIP]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.config.program = SfCmd::QPROGRAM;
        flash.program(0x74_1140, &[0xba, 0x5e, 0xba, 0x11]).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 4..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program
                    tx: vec![OP_QPROGRAM, 0x74, 0x11, 0x40, 0xba, 0x5e, 0xba, 0x11],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_WIP],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
                },
            ]
        );
    }

    #[test]
    fn test_qprogram_4b() {
        let mut fake_spi = FakeSpiHost::new();
        // 128 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(128 * MIB));
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[
                OP_QPROGRAM4B,
                0x02,
                0x74,
                0x11,
                0x40,
                0xba,
                0x5e,
                0xba,
                0x11,
            ])
                .into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_WIP]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.config.program = SfCmd::QPROGRAM4B;
        flash
            .program(0x0274_1140, &[0xba, 0x5e, 0xba, 0x11])
            .unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 4..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program
                    tx: vec![
                        OP_QPROGRAM4B,
                        0x02,
                        0x74,
                        0x11,
                        0x40,
                        0xba,
                        0x5e,
                        0xba,
                        0x11
                    ],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_WIP],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
                },
            ]
        );
    }

    #[test]
    fn test_program_last_byte() {
        let mut fake_spi = FakeSpiHost::new();
        // 8 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * MIB));
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi
            .preprogram_data_response((&[OP_PROGRAM, 0x7f, 0xff, 0xff, 0x42]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.program(0x7f_ffff, &[0x42]).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 3..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program
                    tx: vec![OP_PROGRAM, 0x7f, 0xff, 0xff, 0x42],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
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
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * MIB));
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[OP_PROGRAM, 0x74, 0x11, 0xfd, 0xba, 0x5e, 0xba]).into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_WIP]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi
            .preprogram_data_response((&[OP_PROGRAM, 0x74, 0x12, 0x00, 0x11]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_WIP]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.program(0x74_11fd, &[0xba, 0x5e, 0xba, 0x11]).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 8..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program end of first page
                    tx: vec![OP_PROGRAM, 0x74, 0x11, 0xfd, 0xba, 0x5e, 0xba],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_WIP],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
                },
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program start of next page
                    tx: vec![OP_PROGRAM, 0x74, 0x12, 0x00, 0x11],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_WIP],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
                },
            ]
        );
    }

    #[test]
    fn test_qprogram_last_byte() {
        let mut fake_spi = FakeSpiHost::new();
        // 8 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * MIB));
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[OP_QPROGRAM, 0x7f, 0xff, 0xff, 0x42]).into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.config.program = SfCmd::QPROGRAM;
        flash.program(0x7f_ffff, &[0x42]).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 3..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program
                    tx: vec![OP_QPROGRAM, 0x7f, 0xff, 0xff, 0x42],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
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
    fn test_qprogram_spans_pages() {
        let mut fake_spi = FakeSpiHost::new();
        // 8 MiB flash
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * MIB));
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[OP_QPROGRAM, 0x74, 0x11, 0xfd, 0xba, 0x5e, 0xba]).into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_WIP]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response(
            (&[OP_QPROGRAM, 0x74, 0x12, 0x00, 0x11]).into(),
            (&[]).into(),
        );
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_WIP]).into());
        fake_spi.preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());

        let mut flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.config.program = SfCmd::QPROGRAM;
        flash.program(0x74_11fd, &[0xba, 0x5e, 0xba, 0x11]).unwrap();
        assert_eq!(
            &fake_spi.log()[fake_spi.log().len() - 8..],
            &[
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program end of first page
                    tx: vec![OP_QPROGRAM, 0x74, 0x11, 0xfd, 0xba, 0x5e, 0xba],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_WIP],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
                },
                FakeSpiTransfer {
                    // write-enable
                    tx: vec![OP_WRITE_EN],
                    rx: vec![0x00],
                },
                FakeSpiTransfer {
                    // program start of next page
                    tx: vec![OP_QPROGRAM, 0x74, 0x12, 0x00, 0x11],
                    rx: vec![0x00, 0x00, 0x00, 0x00, 0x00],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0, WIP=1
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_WIP],
                },
                FakeSpiTransfer {
                    // get-status: WRITE_EN=0,WIP=0
                    tx: vec![OP_STATUS, 0x00],
                    rx: vec![0x00, STATUS_READY],
                },
            ]
        );
    }

    #[test]
    fn test_set_ear() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(128 * MIB));
        fake_spi.preprogram_data_response((&[OP_WRITE_EN]).into(), (&[]).into());
        fake_spi.preprogram_data_response((&[OP_WR_EAR, 0x02]).into(), (&[]).into());
        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi.clone()).unwrap();
        flash.set_ear(0x02).unwrap();
    }

    #[test]
    fn address_size_is_valid_addr() {
        assert!(AddressingMode::_3Byte.is_valid_addr(0));
        assert!(AddressingMode::_3Byte.is_valid_addr(MAX_3B_SIZE - 1));
        assert!(!AddressingMode::_3Byte.is_valid_addr(MAX_3B_SIZE));

        assert!(AddressingMode::_4Byte.is_valid_addr(MAX_3B_SIZE));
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
            Ok([OP_READ, 0x12, 0x34, 0x56].as_slice()),
            AddressingMode::_3Byte.write_prefix(&mut buf, OP_READ, 0x12_3456)
        );

        let mut buf = [0xdd; MAX_PREFIX_LEN];
        assert_eq!(
            Ok([OP_READ, 0x12, 0x34, 0x56, 0x00].as_slice()),
            AddressingMode::_3ByteWithDummy.write_prefix(&mut buf, OP_READ, 0x12_3456)
        );

        let mut buf = [0xdd; MAX_PREFIX_LEN];
        assert_eq!(
            Ok([OP_READ, 0x12, 0x34, 0x56, 0x78].as_slice()),
            AddressingMode::_4Byte.write_prefix(&mut buf, OP_READ, 0x1234_5678)
        );

        let mut buf = [0xdd; MAX_PREFIX_LEN];
        assert_eq!(
            Ok([OP_READ, 0x12, 0x34, 0x56, 0x78, 0x00].as_slice()),
            AddressingMode::_4ByteWithDummy.write_prefix(&mut buf, OP_READ, 0x1234_5678)
        );

        assert_eq!(
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS),
            AddressingMode::_3Byte.write_prefix(&mut buf, OP_READ, 0x1234_5678)
        );
        assert_eq!(
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS),
            AddressingMode::_3ByteWithDummy.write_prefix(&mut buf, OP_READ, 0x1234_5678)
        );
    }

    #[test]
    fn test_spi_accessor_and_wait_for_busy_to_clear() {
        let mut fake_spi = FakeSpiHost::new();
        preprogram_sfdp(&mut fake_spi, gen_sfdp(8 * MIB));
        let flash = SpiFlash::new_from_sfdp_conservative(fake_spi).unwrap();

        flash
            .spi()
            .preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_WIP]).into());
        flash
            .spi()
            .preprogram_data_response((&[OP_STATUS]).into(), (&[STATUS_READY]).into());
        assert_eq!(flash.wait_for_busy_to_clear(), Ok(()));
    }
}
