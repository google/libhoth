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
pub use checked_tpm_addr::CheckedTpmAddr;

pub const ACCESS_ADDR: u16 = 0x0000;
pub const INT_ENABLE_ADDR: u16 = 0x0008;
pub const INT_VECTOR_ADDR: u16 = 0x000C;
pub const INT_STATUS_ADDR: u16 = 0x0010;
pub const INTF_CAPABILITY_ADDR: u16 = 0x0014;
pub const STS_ADDR: u16 = 0x0018;
pub const DATA_FIFO_ADDR: u16 = 0x0024;
pub const INTERFACE_ID_ADDR: u16 = 0x0030;
pub const XDATA_FIFO_ADDR: u16 = 0x0080;
pub const DID_VID_ADDR: u16 = 0x0F00;
pub const RID_ADDR: u16 = 0x0F04;

// End addresses for multi-byte registers (inclusive)
pub const INT_STATUS_ADDR_END: u16 = INT_STATUS_ADDR + 3;
pub const INT_ENABLE_ADDR_END: u16 = INT_ENABLE_ADDR + 3;
pub const STS_ADDR_END: u16 = STS_ADDR + 3;
pub const INTF_CAPABILITY_ADDR_END: u16 = INTF_CAPABILITY_ADDR + 3;
pub const INTERFACE_ID_ADDR_END: u16 = INTERFACE_ID_ADDR + 3;
pub const DID_VID_ADDR_END: u16 = DID_VID_ADDR + 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Register {
    Access,
    IntEnable,
    IntVector,
    IntStatus,
    IntfCapability,
    Sts,
    DataFifo,
    InterfaceId,
    XDataFifo,
    DidVid,
    Rid,
}

impl Register {
    pub fn from_offset(offset: u16) -> Option<Self> {
        match offset {
            // Single-byte registers
            ACCESS_ADDR => Some(Self::Access),
            INT_VECTOR_ADDR => Some(Self::IntVector),

            // FIFO stream addresses
            DATA_FIFO_ADDR => Some(Self::DataFifo),
            XDATA_FIFO_ADDR => Some(Self::XDataFifo),

            // 4-byte registers mapped by ranges
            INT_ENABLE_ADDR..=INT_ENABLE_ADDR_END => Some(Self::IntEnable),
            INT_STATUS_ADDR..=INT_STATUS_ADDR_END => Some(Self::IntStatus),
            INTF_CAPABILITY_ADDR..=INTF_CAPABILITY_ADDR_END => Some(Self::IntfCapability),
            STS_ADDR..=STS_ADDR_END => Some(Self::Sts),
            INTERFACE_ID_ADDR..=INTERFACE_ID_ADDR_END => Some(Self::InterfaceId),
            DID_VID_ADDR..=DID_VID_ADDR_END => Some(Self::DidVid),
            RID_ADDR => Some(Self::Rid),
            _ => None,
        }
    }

    pub fn offset(&self) -> u16 {
        match self {
            Self::Access => ACCESS_ADDR,
            Self::IntVector => INT_VECTOR_ADDR,
            Self::DataFifo => DATA_FIFO_ADDR,
            Self::XDataFifo => XDATA_FIFO_ADDR,
            Self::IntEnable => INT_ENABLE_ADDR,
            Self::IntStatus => INT_STATUS_ADDR,
            Self::IntfCapability => INTF_CAPABILITY_ADDR,
            Self::Sts => STS_ADDR,
            Self::InterfaceId => INTERFACE_ID_ADDR,
            Self::DidVid => DID_VID_ADDR,
            Self::Rid => RID_ADDR,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
pub enum Locality {
    L0 = 0,
    L1 = 1,
    L2 = 2,
    L3 = 3,
    L4 = 4,
}

impl TryFrom<u8> for Locality {
    type Error = ();
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::L0),
            1 => Ok(Self::L1),
            2 => Ok(Self::L2),
            3 => Ok(Self::L3),
            4 => Ok(Self::L4),
            _ => Err(()),
        }
    }
}

#[bitfield(u32)]
pub struct DidVid {
    pub vid: u16,
    pub did: u16,
}

#[bitfield(u8)]
pub struct Rid {
    pub rid: u8,
}

#[bitfield(u8)]
pub struct Access {
    #[bits(1)]
    pub establishment: bool,
    #[bits(1)]
    pub request_use: bool,
    #[bits(1)]
    pub pending_request: bool,
    #[bits(1)]
    pub seize: bool,
    #[bits(1)]
    pub been_seized: bool,
    #[bits(1)]
    pub active_locality: bool,
    #[bits(1)]
    pub _reserved: bool,
    #[bits(1)]
    pub valid: bool,
}

#[derive(Debug, PartialEq)]
pub enum TpmFamily {
    Tpm12 = 0,
    Tpm20 = 1,
    Reserved = 2,
    Reserved2 = 3,
}

impl TpmFamily {
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b00 => Self::Tpm12,
            0b01 => Self::Tpm20,
            0b10 => Self::Reserved,
            0b11 => Self::Reserved2,
            _ => unreachable!(),
        }
    }
    pub const fn into_bits(self) -> u8 {
        self as u8
    }
}

#[bitfield(u32)]
pub struct Sts {
    #[bits(1)]
    _reserved: bool,

    #[bits(1)]
    pub response_retry: bool,

    #[bits(1)]
    pub self_test_done: bool,

    #[bits(1)]
    pub expect: bool,

    #[bits(1)]
    pub data_avail: bool,

    #[bits(1)]
    pub go: bool,

    #[bits(1)]
    pub command_ready: bool,

    #[bits(1)]
    pub valid: bool,

    pub burst_count: u16,

    #[bits(1)]
    pub command_cancel: bool,

    #[bits(1)]
    pub reset_establishment: bool,

    #[bits(2)]
    pub family: TpmFamily,

    #[bits(4)]
    _reserved2: u8,
}

#[derive(Debug, PartialEq)]
pub enum TypePolarity {
    HighLevel = 0,
    LowLevel = 1,
    RisingEdge = 2,
    FallingEdge = 3,
}

impl TypePolarity {
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b00 => Self::HighLevel,
            0b01 => Self::LowLevel,
            0b10 => Self::RisingEdge,
            0b11 => Self::FallingEdge,
            _ => unreachable!(),
        }
    }
    pub const fn into_bits(self) -> u8 {
        self as u8
    }
}

// 6.6.1.1 TPM_INT_ENABLE
#[bitfield(u32)]
pub struct IntEnable {
    #[bits(1)]
    pub data_avail: bool,

    #[bits(1)]
    pub sts_valid: bool,

    #[bits(1)]
    pub locality_change: bool,

    #[bits(2)]
    pub type_polarity: TypePolarity,

    #[bits(2)]
    _reserved: u8,

    #[bits(1)]
    pub command_ready: bool,

    #[bits(23)]
    _reserved2: u32,

    #[bits(1)]
    pub global_enable: bool,
}

#[bitfield(u32)]
pub struct IntStatus {
    #[bits(1)]
    pub data_avail: bool,

    #[bits(1)]
    pub sts_valid: bool,

    #[bits(1)]
    pub locality_change: bool,

    #[bits(4)]
    pub _reserved: u8,

    #[bits(1)]
    pub command_ready: bool,

    #[bits(24)]
    _reserved2: u32,
}

#[derive(Debug, PartialEq)]
pub enum DataTransferSizeSupport {
    Legacy = 0,
    Max8B = 1,
    Max32B = 2,
    Max64B = 3,
}
impl DataTransferSizeSupport {
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b00 => Self::Legacy,
            0b01 => Self::Max8B,
            0b10 => Self::Max32B,
            0b11 => Self::Max64B,
            _ => unreachable!(),
        }
    }
    pub const fn into_bits(self) -> u8 {
        self as u8
    }
}

/// Table 23 — Interface Capability in TCG PC Client Platform TPM Profile Specification for TPM 2.0 | Version 1.05 | Revision 14 | 9/4/2020
#[derive(Debug, PartialEq)]
pub enum InterfaceVersion {
    Intf1_21OrEarlier = 0,
    Reserved = 1,
    Intf1_3 = 2,
    Intf1_3ForTpm2_0 = 3,
}
impl InterfaceVersion {
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b111 {
            0b000 => Self::Intf1_21OrEarlier,
            0b001 => Self::Reserved,
            0b010 => Self::Intf1_3,
            0b011 => Self::Intf1_3ForTpm2_0,
            0b100..=0b111 => Self::Reserved,
            _ => unreachable!(),
        }
    }
    pub const fn into_bits(self) -> u8 {
        self as u8
    }
}

#[bitfield(u8)]
pub struct IntVector {
    #[bits(4)]
    pub sirq_vec: u8,

    #[bits(4)]
    _reserved: u8,
}

/// Table 34 in TCG PC Client Platform TPM Profile Specification for TPM 2.0 | Version 1.07
#[bitfield(u32)]
pub struct IntfCapability {
    #[bits(1)]
    pub data_avail_int_supported: bool,

    #[bits(1)]
    pub sts_valid_int_supported: bool,

    #[bits(1)]
    pub locality_change_int_supported: bool,

    #[bits(1)]
    pub int_high_level_supported: bool,

    #[bits(1)]
    pub int_low_level_supported: bool,

    #[bits(1)]
    pub int_rising_edge_supported: bool,

    #[bits(1)]
    pub int_falling_edge_supported: bool,

    #[bits(1)]
    pub command_ready_int_supported: bool,

    #[bits(1)]
    pub is_burst_cnt_static: bool,

    #[bits(2)]
    pub data_transfer_size_support: DataTransferSizeSupport,

    #[bits(17)]
    _reserved: u32,

    #[bits(3)]
    pub interface_version: InterfaceVersion,

    #[bits(1)]
    _reserved2: u8,
}

#[derive(Debug, PartialEq)]
pub enum InterfaceType {
    FifoTpm20 = 0,
    Crb = 1,
    FifoTis1_3 = 0xf,
}

impl InterfaceType {
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b1111 {
            0b0000 => Self::FifoTpm20,
            0b0001 => Self::Crb,
            0b1111 => Self::FifoTis1_3,
            _ => unreachable!(),
        }
    }
    pub const fn into_bits(self) -> u8 {
        self as u8
    }
}

#[bitfield(u32)]
pub struct FifoInterfaceId {
    #[bits(4)]
    pub intf_type: InterfaceType,

    #[bits(4)]
    _unimplemented: u8,

    #[bits(1)]
    pub cap_locality: bool,

    #[bits(4)]
    _reserved: u8,

    #[bits(1)]
    pub cap_tis: bool,

    #[bits(1)]
    pub cap_crb: bool,

    #[bits(2)]
    pub cap_if_res: u8,

    #[bits(2)]
    pub interface_selector: u8,

    #[bits(1)]
    pub interface_select_lock: bool,

    #[bits(12)]
    _reserved2: u16,
}

#[bitfield(u32)]
pub struct TpmAddr {
    #[bits(12)]
    pub offset: u16, // identifies the register
    #[bits(4)]
    pub locality: u8, // 0-4 define the locality
    #[bits(8)]
    pub base: u8, // should always be 0xD4
    #[bits(8)]
    _padding: u8,
}

mod checked_tpm_addr {
    use super::*;

    #[derive(Clone, Copy, Debug)]
    pub struct CheckedTpmAddr(TpmAddr);

    impl CheckedTpmAddr {
        pub fn from_addr(addr: u32) -> Option<Self> {
            let tpm_addr = TpmAddr::from(addr);

            if tpm_addr.base() != 0xD4 {
                return None;
            }

            if tpm_addr.locality() > 4 {
                return None;
            }

            Register::from_offset(tpm_addr.offset())?;
            Some(Self(tpm_addr))
        }

        #[inline(always)]
        pub fn locality(&self) -> Locality {
            unsafe {
                // SAFETY:
                // self.locality is guaranteed to be <= 4 because
                // it is a pre-condition for creating this type
                core::hint::assert_unchecked(self.0.locality() <= 4);
            }

            Locality::try_from(self.0.locality()).unwrap()
        }

        #[inline(always)]
        pub fn register(&self) -> Register {
            unsafe {
                // SAFETY:
                // self.register is guaranteed to be valid because
                // it is a pre-condition for creating this type
                Register::from_offset(self.0.offset()).unwrap_unchecked()
            }
        }

        pub fn offset(&self) -> u16 {
            self.0.offset()
        }
    }
}

#[cfg(test)]
mod tests {
    pub use super::*;

    #[test]
    fn addr_parsing_test() {
        let tpm_addr = TpmAddr::from(0xD42100);
        assert_eq!(tpm_addr.base(), 0xD4);
        assert_eq!(tpm_addr.locality(), 2);
        assert_eq!(tpm_addr.offset(), 0x100);
    }

    #[test]
    fn checked_tpm_addr_test() {
        // Invalid base
        assert!(CheckedTpmAddr::from_addr(0xD52100).is_none());
        // Invalid locality
        assert!(CheckedTpmAddr::from_addr(0xD45100).is_none());
        // Invalid register
        assert!(CheckedTpmAddr::from_addr(0xD44F08).is_none());
        assert_eq!(
            CheckedTpmAddr::from_addr(0xD44000).unwrap().locality(),
            Locality::L4
        );
        assert_eq!(
            CheckedTpmAddr::from_addr(0xD44F04).unwrap().register(),
            Register::Rid
        );
        assert_eq!(
            CheckedTpmAddr::from_addr(0xD44011).unwrap().register(),
            Register::IntStatus
        );
        assert_eq!(CheckedTpmAddr::from_addr(0xD44011).unwrap().offset(), 0x011);
    }

    #[test]
    fn register_addr_back_forth_test() {
        // Walk the whole address space and make sure conversions
        // of enum <=> address back and forth match
        for offset in 0..0x1000 {
            if let Some(tpm_addr) = Register::from_offset(offset) {
                assert_eq!(tpm_addr.offset(), offset & !3);
            }
        }
    }
}
