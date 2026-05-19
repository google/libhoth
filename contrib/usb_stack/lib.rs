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

#![no_std]

use aligned::A4;
use aligned::Aligned;
use core::mem::size_of;
use mutask_types::error::ErrorCode;
use mutask_types::error::USB_TRANSFER_BUFFER_OVERFLOW;
use mutask_usb_types::DescriptorInfo;
use mutask_usb_types::DescriptorType;
use mutask_usb_types::Request;
use mutask_usb_types::SetupPacket;
use mutask_usb_types::StringDescriptorRef;
use mutask_usb_types::StringHandle;
use mutask_usb_types::driver::UsbDriver;
use mutask_usb_types::driver::UsbEvent;
use mutask_usb_types::driver::UsbPacket;
use zerocopy::IntoBytes;

pub trait DescriptorSource {
    const DEVICE_DESC_BYTES: &'static Aligned<A4, [u8]>;
    const CONFIG_DESC_BYTES: &'static Aligned<A4, [u8]>;
    const STRING_DESC_0_BYTES: &'static Aligned<A4, [u8]>;

    fn get_string(&self, handle: StringHandle, lang: u16) -> Option<StringDescriptorRef<'_>>;
}

pub const EMPTY: &Aligned<A4, [u8]> = &Aligned([]);
pub const CONFIG_0: Aligned<A4, [u8; 1]> = Aligned([0]);
pub const CONFIG_1: Aligned<A4, [u8; 1]> = Aligned([1]);
pub const STATUS_OK: Aligned<A4, [u8; 2]> = Aligned([0, 0]);
pub const STATUS_HALTED: Aligned<A4, [u8; 2]> = Aligned([1, 0]);

#[inline(always)]
const fn endpoint_number(endpoint_addr: u8) -> u8 {
    endpoint_addr & 0x0f
}

#[inline(always)]
const fn endpoint_is_in(endpoint_addr: u8) -> bool {
    (endpoint_addr & 0x80) != 0
}

#[inline(always)]
const fn endpoint_bit_index(endpoint_addr: u8) -> u32 {
    let num = endpoint_number(endpoint_addr) as u32;
    if endpoint_is_in(endpoint_addr) {
        16 + num
    } else {
        num
    }
}

pub struct SimpleEp0 {
    new_address: Option<u8>,
    configuration: u8,
    halted_endpoints: u32,
    pending_halt: Option<(u8, bool)>,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum UsbActionRun {
    NoOp,
    HasMoreData,
    Done,
}

pub enum UsbAction<'a> {
    None,
    TransferIn {
        endpoint: u8,
        data: &'a Aligned<A4, [u8]>,
        /// If zlp=true and `data.len()` is a multiple of MAX_PACKET_SIZE,
        /// send a zero-length packet after sending all the data.
        zlp: bool,
    },
    StallInAndOut {
        endpoint: u8,
    },
    SetAddress {
        new_address: u8,
    },
    EndpointHalt {
        endpoint_addr: u8,
        halted: bool,
    },
}
impl<'a> UsbAction<'a> {
    #[inline(always)]
    #[track_caller]
    pub fn control_transfer_in_or_stall(
        endpoint: u8,
        pkt: &SetupPacket,
        data: &'a Aligned<A4, [u8]>,
    ) -> Self {
        if data.len() > pkt.length().into() {
            Self::StallInAndOut { endpoint }
        } else {
            Self::TransferIn {
                endpoint,
                data,
                // Per USB Specs 5.5.3, we need to send ZLP for control transfers
                // if the response is less than requested.
                zlp: data.is_empty() || data.len() < pkt.length().into(),
            }
        }
    }
    pub fn merge(&mut self, new_action: UsbAction<'a>) {
        match new_action {
            UsbAction::None => {}
            _ => *self = new_action,
        }
    }

    pub fn run<TDriver: UsbDriver>(&mut self, driver: &mut TDriver) -> UsbActionRun {
        match self {
            Self::None => return UsbActionRun::NoOp,
            Self::TransferIn {
                endpoint,
                data,
                zlp,
            } => {
                let bytes_transferred = driver.transfer_in(*endpoint, data, *zlp);
                // Note: bytes_transferred is guaranteed to be a multiple of
                // UsbDriver::MAX_PACKET_SIZE, which is guaranteed to be a
                // multiple of 4.
                if bytes_transferred < data.len() && (bytes_transferred & 3) == 0 {
                    // We're not done yet...
                    *data = &data[bytes_transferred..];
                    return UsbActionRun::HasMoreData;
                }
            }
            Self::SetAddress { new_address } => driver.set_address(*new_address),
            Self::StallInAndOut { endpoint } => {
                driver.stall_in(*endpoint, true);
                driver.stall_out(*endpoint, true);
            }
            Self::EndpointHalt {
                endpoint_addr,
                halted,
            } => {
                let num = endpoint_number(*endpoint_addr);
                if endpoint_is_in(*endpoint_addr) {
                    driver.stall_in(num, *halted);
                } else {
                    driver.stall_out(num, *halted);
                }
            }
        }
        *self = UsbAction::None;
        UsbActionRun::Done
    }
}

impl SimpleEp0 {
    pub fn new() -> Self {
        Self {
            new_address: None,
            configuration: 0,
            halted_endpoints: 0,
            pending_halt: None,
        }
    }

    pub fn is_endpoint_halted(&self, endpoint_addr: u8) -> bool {
        let idx = endpoint_bit_index(endpoint_addr);
        (self.halted_endpoints & (1 << idx)) != 0
    }

    pub fn set_endpoint_halted(&mut self, endpoint_addr: u8, halted: bool) {
        let idx = endpoint_bit_index(endpoint_addr);
        if halted {
            self.halted_endpoints |= 1 << idx;
        } else {
            self.halted_endpoints &= !(1 << idx);
        }
    }
    /// A helper function to process a driver UsbEvent.
    ///
    /// This function returns the action that should be performed on the driver
    /// (we can't take the driver as a parameter because the UsbPacket in the
    /// event may capture the driver's lifetime).
    pub fn handle_event<'a>(
        &mut self,
        ev: UsbEvent<impl UsbPacket>,
        descriptor_source: &'a impl DescriptorSource,
    ) -> UsbAction<'a> {
        match ev {
            UsbEvent::SetupPacket { endpoint, pkt } => {
                if endpoint == 0 {
                    return self.handle_setup(pkt, descriptor_source);
                }
            }
            UsbEvent::PacketSent { endpoint } => {
                if endpoint == 0 {
                    return self.handle_packet_sent();
                }
            }
            UsbEvent::UsbReset => {
                self.configuration = 0;
                self.new_address = None;
                self.halted_endpoints = 0;
                self.pending_halt = None;
            }
            _ => {}
        }
        UsbAction::None
    }

    /// Process a SETUP transfer, and return the action that should be performed.
    fn handle_setup<'a, TDescriptorSource: DescriptorSource>(
        &mut self,
        setup_pkt: SetupPacket,
        descriptor_source: &'a TDescriptorSource,
    ) -> UsbAction<'a> {
        match setup_pkt.request() {
            Request::DEVICE_GET_DESCRIPTOR => {
                let descriptor = DescriptorInfo::from(&setup_pkt);
                #[rustfmt::skip]
                let mut response: Option<&Aligned<A4, [u8]>> = match descriptor {
                    DescriptorInfo { ty: DescriptorType::DEVICE, index: 0, .. } => {
                        Some(TDescriptorSource::DEVICE_DESC_BYTES)
                    }
                    DescriptorInfo { ty: DescriptorType::CONFIGURATION, index: 0, .. } => {
                        Some(TDescriptorSource::CONFIG_DESC_BYTES)
                    }
                    DescriptorInfo { ty: DescriptorType::STRING, index: 0, .. } => {
                        Some(TDescriptorSource::STRING_DESC_0_BYTES)
                    }
                    DescriptorInfo { ty: DescriptorType::STRING, index, .. } => {
                        descriptor_source
                            .get_string(StringHandle(index), setup_pkt.index())
                            .map(|desc| desc.as_bytes())
                    }
                    _ => None,
                };
                if let Some(response) = &mut response {
                    if response.len() > setup_pkt.length().into() {
                        *response = &(*response)[..setup_pkt.length().into()];
                    }
                    UsbAction::control_transfer_in_or_stall(0, &setup_pkt, response)
                } else {
                    UsbAction::StallInAndOut { endpoint: 0 }
                }
            }
            Request::DEVICE_SET_ADDRESS => {
                self.new_address = Some(setup_pkt.value() as u8);
                UsbAction::TransferIn {
                    endpoint: 0,
                    data: EMPTY,
                    zlp: true,
                }
            }
            // Only support config 1 (or 0 to deconfigure) as DescriptorSource is statically constrained to 1 configuration.
            Request::DEVICE_SET_CONFIGURATION => {
                let val = setup_pkt.value();
                if val == 0 || val == 1 {
                    self.configuration = val as u8;
                    UsbAction::TransferIn {
                        endpoint: 0,
                        data: EMPTY,
                        zlp: true,
                    }
                } else {
                    UsbAction::StallInAndOut { endpoint: 0 }
                }
            }
            // INTERFACE_SET_INTERFACE: fallback accepting only alternate setting 0 for standard interfaces.
            Request::INTERFACE_SET_INTERFACE => {
                if setup_pkt.value() == 0 {
                    UsbAction::TransferIn {
                        endpoint: 0,
                        data: EMPTY,
                        zlp: true,
                    }
                } else {
                    UsbAction::StallInAndOut { endpoint: 0 }
                }
            }
            // DEVICE_GET_CONFIGURATION: returns the active configuration index (0 or 1).
            Request::DEVICE_GET_CONFIGURATION => {
                let data = match self.configuration {
                    1 => &CONFIG_1,
                    _ => &CONFIG_0,
                };
                UsbAction::control_transfer_in_or_stall(0, &setup_pkt, data)
            }
            // INTERFACE_GET_INTERFACE: fallback returning alternate setting 0 for standard interfaces.
            Request::INTERFACE_GET_INTERFACE => {
                UsbAction::control_transfer_in_or_stall(0, &setup_pkt, &CONFIG_0)
            }
            // DEVICE_GET_STATUS and INTERFACE_GET_STATUS: return 2-bytes of 0x0000 (bus-powered, no remote wakeup, reserved interface status).
            Request::DEVICE_GET_STATUS | Request::INTERFACE_GET_STATUS => {
                UsbAction::control_transfer_in_or_stall(0, &setup_pkt, &STATUS_OK)
            }
            // ENDPOINT_GET_STATUS: returns the 2-byte halt status of the requested endpoint address.
            Request::ENDPOINT_GET_STATUS => {
                let ep_addr = u8::try_from(setup_pkt.index() & 0xff).unwrap();
                let data = if self.is_endpoint_halted(ep_addr) {
                    &STATUS_HALTED
                } else {
                    &STATUS_OK
                };
                UsbAction::control_transfer_in_or_stall(0, &setup_pkt, data)
            }
            // ENDPOINT_SET_FEATURE: standard request to halt a functional endpoint.
            Request::ENDPOINT_SET_FEATURE => {
                match setup_pkt.value() {
                    0 => {
                        // ENDPOINT_HALT
                        let ep_addr = u8::try_from(setup_pkt.index() & 0xff).unwrap();
                        if endpoint_number(ep_addr) == 0 {
                            // Endpoint 0 cannot be halted. Stall the control pipe to reject the request.
                            UsbAction::StallInAndOut { endpoint: 0 }
                        } else {
                            self.set_endpoint_halted(ep_addr, true);
                            self.pending_halt = Some((ep_addr, true));
                            UsbAction::TransferIn {
                                endpoint: 0,
                                data: EMPTY,
                                zlp: true,
                            }
                        }
                    }
                    _ => {
                        // Feature not supported.
                        UsbAction::StallInAndOut { endpoint: 0 }
                    }
                }
            }
            // ENDPOINT_CLEAR_FEATURE: standard request to clear/unstall a functional endpoint halt.
            Request::ENDPOINT_CLEAR_FEATURE => {
                match setup_pkt.value() {
                    0 => {
                        // ENDPOINT_HALT
                        let ep_addr = u8::try_from(setup_pkt.index() & 0xff).unwrap();
                        if endpoint_number(ep_addr) == 0 {
                            // Endpoint 0 cannot be cleared. Stall the control pipe to reject the request.
                            UsbAction::StallInAndOut { endpoint: 0 }
                        } else {
                            self.set_endpoint_halted(ep_addr, false);
                            self.pending_halt = Some((ep_addr, false));
                            UsbAction::TransferIn {
                                endpoint: 0,
                                data: EMPTY,
                                zlp: true,
                            }
                        }
                    }
                    _ => {
                        // Feature not supported.
                        UsbAction::StallInAndOut { endpoint: 0 }
                    }
                }
            }
            _ => UsbAction::StallInAndOut { endpoint: 0 },
        }
    }
    fn handle_packet_sent(&mut self) -> UsbAction<'static> {
        if let Some(new_address) = self.new_address.take() {
            // Now that the transfer is complete it's safe to change the address..
            return UsbAction::SetAddress { new_address };
        }
        if let Some((endpoint_addr, halted)) = self.pending_halt.take() {
            return UsbAction::EndpointHalt {
                endpoint_addr,
                halted,
            };
        }
        UsbAction::None
    }
}

impl Default for SimpleEp0 {
    fn default() -> Self {
        Self::new()
    }
}

/// A helper struct to handle multi-packet USB transfers.
///
/// It accumulates incoming USB packets into an internal buffer until a short
/// packet or a zero-length packet (ZLP) is received, indicating the end of a transfer.
///
/// `N` is the number of **words** (`u32`s) in the internal buffer and NOT bytes.
#[derive(Debug, PartialEq, Eq)]
pub struct Transfer<const N: usize> {
    buffer: [u32; N],
    word_offset: usize,
}

impl<const N: usize> Transfer<N> {
    // TODO: ckungler - This could be a const generic if we need to support
    // other packet sizes.
    pub const MAX_PACKET_SIZE: usize = 64;

    pub fn new() -> Self {
        Self {
            buffer: [0; N],
            word_offset: 0,
        }
    }

    /// Splices a USB packet into the buffer.
    ///
    /// Returns `Ok(Some(slice))` if the transfer is complete, `Ok(None)` otherwise.
    pub fn splice(
        &mut self,
        packet: impl UsbPacket,
    ) -> Result<Option<&Aligned<A4, [u8]>>, ErrorCode> {
        const {
            assert!(Self::MAX_PACKET_SIZE % size_of::<u32>() == 0);
        }
        let packet_len = packet.len();
        let dest = {
            let start = self.word_offset;
            let end = start + packet_len.div_ceil(size_of::<u32>());
            self.buffer
                .get_mut(start..end)
                .ok_or(USB_TRANSFER_BUFFER_OVERFLOW)?
        };
        packet.copy_to(dest);
        if packet_len < Self::MAX_PACKET_SIZE {
            let result = &self
                .buffer
                .as_bytes()
                .get(..self.word_offset * size_of::<u32>() + packet_len)
                .ok_or(USB_TRANSFER_BUFFER_OVERFLOW)?;
            self.word_offset = 0;
            // This is safe because `self.buffer` is `[u32]` which has alignment of 4.
            Ok(Some(unsafe {
                core::mem::transmute::<&[u8], &Aligned<A4, [u8]>>(result)
            }))
        } else {
            self.word_offset += Self::MAX_PACKET_SIZE / size_of::<u32>();
            Ok(None)
        }
    }
}

impl<const N: usize> Default for Transfer<N> {
    fn default() -> Self {
        Self::new()
    }
}

pub mod testing {
    use aligned::A4;
    use aligned::Aligned;
    use mutask_usb_types::driver::UsbPacket;
    use zerocopy::IntoBytes;

    #[derive(Debug)]
    pub struct FakeUsbPacket<'a> {
        pub data: &'a [u8],
        pub ep: usize,
    }

    impl UsbPacket for FakeUsbPacket<'_> {
        fn endpoint_index(&self) -> usize {
            self.ep
        }

        fn len(&self) -> usize {
            self.data.len()
        }

        fn copy_to_uninit(self, _dest: &mut [core::mem::MaybeUninit<u32>]) -> &Aligned<A4, [u8]> {
            unimplemented!()
        }

        fn copy_to(self, dest: &mut [u32]) -> &Aligned<A4, [u8]> {
            let dest_bytes = dest.as_mut_bytes();
            let copy_len = self.data.len().min(dest_bytes.len());
            dest_bytes[..copy_len].copy_from_slice(&self.data[..copy_len]);
            // This is safe because `dest` is a `&mut [u32]`, which is guaranteed to be 4-byte
            // aligned. `dest_bytes` is a byte slice view of the same memory, so it's also
            // 4-byte aligned. The subslice `&dest_bytes[..copy_len]` maintains this alignment.
            unsafe { core::mem::transmute::<&[u8], &Aligned<A4, [u8]>>(&dest_bytes[..copy_len]) }
        }
    }
}

#[cfg(test)]
mod splice_tests {
    use super::testing::FakeUsbPacket;
    use super::*;

    const MAX_PACKET_SIZE: usize = Transfer::<0>::MAX_PACKET_SIZE;

    #[test]
    fn test_splice_single_short_packet() {
        let packet_data = [1, 2, 3, 4];
        let packet = FakeUsbPacket {
            data: &packet_data,
            ep: 0,
        };

        let mut transfer = Transfer::<32>::new();
        let result = transfer.splice(packet).unwrap();

        assert!(result.is_some());
        assert_eq!(result.unwrap().as_ref(), &packet_data[..]);
    }

    #[test]
    fn test_splice_single_full_packet_then_zlp() {
        let packet_data = [42; MAX_PACKET_SIZE];
        let packet = FakeUsbPacket {
            data: &packet_data,
            ep: 0,
        };

        let mut transfer = Transfer::<32>::new();
        let result = transfer.splice(packet).unwrap();

        assert!(result.is_none());

        let zlp = FakeUsbPacket { data: &[], ep: 0 };
        let result = transfer.splice(zlp).unwrap();
        assert!(result.is_some());
        assert_eq!(result.unwrap().as_ref(), &packet_data[..]);
    }

    #[test]
    fn test_splice_multiple_packets() {
        let packet1_data = [1; MAX_PACKET_SIZE];
        let packet2_data = [2; MAX_PACKET_SIZE];
        let packet3_data = [3; 32];

        // Packet 1
        let packet1 = FakeUsbPacket {
            data: &packet1_data,
            ep: 0,
        };
        let mut transfer = Transfer::<64>::new();
        let result = transfer.splice(packet1).unwrap();
        assert!(result.is_none());

        // Packet 2
        let packet2 = FakeUsbPacket {
            data: &packet2_data,
            ep: 0,
        };
        let result = transfer.splice(packet2).unwrap();
        assert!(result.is_none());

        // Packet 3 (short packet)
        let packet3 = FakeUsbPacket {
            data: &packet3_data,
            ep: 0,
        };
        let result = transfer.splice(packet3).unwrap();
        assert!(result.is_some());

        let mut expected_data = [0u8; 2 * MAX_PACKET_SIZE + 32];
        expected_data[..MAX_PACKET_SIZE].copy_from_slice(&packet1_data);
        expected_data[MAX_PACKET_SIZE..2 * MAX_PACKET_SIZE].copy_from_slice(&packet2_data);
        expected_data[2 * MAX_PACKET_SIZE..].copy_from_slice(&packet3_data);

        assert_eq!(result.unwrap().as_ref(), &expected_data[..]);
    }

    #[test]
    fn test_splice_buffer_overflow() {
        let packet_data = [1; 1];
        let packet = FakeUsbPacket {
            data: &packet_data,
            ep: 0,
        };

        let mut transfer = Transfer::<16>::new();
        transfer
            .splice(FakeUsbPacket {
                data: &[0; MAX_PACKET_SIZE],
                ep: 0,
            })
            .unwrap();
        let result = transfer.splice(packet);
        assert_eq!(result.err(), Some(USB_TRANSFER_BUFFER_OVERFLOW));
    }

    #[test]
    fn test_full_capacity_with_full_packets_then_partial_packet() {
        const PARTIAL_SIZE: usize = 16;
        const FULL1_DATA: &[u8] = &[0xaa; MAX_PACKET_SIZE];
        const FULL2_DATA: &[u8] = &[0xbb; MAX_PACKET_SIZE];
        const PARTIAL_DATA: &[u8] = &[0xcc; PARTIAL_SIZE];
        const RECEIVE_BUFFER_WORDS: usize =
            (FULL1_DATA.len() + FULL2_DATA.len() + PARTIAL_DATA.len()) / size_of::<u32>();
        let full1 = FakeUsbPacket {
            data: FULL1_DATA,
            ep: 0,
        };
        let full2 = FakeUsbPacket {
            data: FULL2_DATA,
            ep: 0,
        };
        let partial = FakeUsbPacket {
            data: PARTIAL_DATA,
            ep: 0,
        };
        let mut transfer = Transfer::<RECEIVE_BUFFER_WORDS>::new();
        assert!(transfer.splice(full1).unwrap().is_none());
        assert!(transfer.splice(full2).unwrap().is_none());
        let buffer = transfer.splice(partial).unwrap().unwrap().as_ref();
        assert_eq!(&buffer[..MAX_PACKET_SIZE], FULL1_DATA);
        assert_eq!(&buffer[MAX_PACKET_SIZE..2 * MAX_PACKET_SIZE], FULL2_DATA);
        assert_eq!(&buffer[2 * MAX_PACKET_SIZE..], PARTIAL_DATA);
    }
}

#[cfg(test)]
mod simple_ep0_tests {
    use super::*;
    use aligned::A4;
    use aligned::Aligned;
    use mutask_usb_types::Request;
    use mutask_usb_types::SetupPacket;
    use mutask_usb_types::StringDescriptorRef;
    use mutask_usb_types::StringHandle;

    struct DummyDescriptors;
    impl DescriptorSource for DummyDescriptors {
        const DEVICE_DESC_BYTES: &'static Aligned<A4, [u8]> = &Aligned([]);
        const CONFIG_DESC_BYTES: &'static Aligned<A4, [u8]> = &Aligned([]);
        const STRING_DESC_0_BYTES: &'static Aligned<A4, [u8]> = &Aligned([]);

        fn get_string(&self, _handle: StringHandle, _lang: u16) -> Option<StringDescriptorRef<'_>> {
            None
        }
    }

    #[test]
    fn test_set_configuration() {
        let mut ep0 = SimpleEp0::new();
        let descriptors = DummyDescriptors;

        // Value = 0 (de-configure/address state) should be accepted
        let req = Request::DEVICE_SET_CONFIGURATION;
        let buf0 = u16::from(req) as u32;
        let setup_pkt = SetupPacket::new([buf0, 0]);
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        assert!(matches!(
            action,
            UsbAction::TransferIn {
                endpoint: 0,
                zlp: true,
                ..
            }
        ));

        // Value = 1 (active configuration) should be accepted
        let buf0 = (u16::from(req) as u32) | (1u32 << 16);
        let setup_pkt = SetupPacket::new([buf0, 0]);
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        assert!(matches!(
            action,
            UsbAction::TransferIn {
                endpoint: 0,
                zlp: true,
                ..
            }
        ));

        // Value = 2 (invalid configuration) should be stalled
        let buf0 = (u16::from(req) as u32) | (2u32 << 16);
        let setup_pkt = SetupPacket::new([buf0, 0]);
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        assert!(matches!(action, UsbAction::StallInAndOut { endpoint: 0 }));
    }

    #[test]
    fn test_get_configuration() {
        let mut ep0 = SimpleEp0::new();
        let descriptors = DummyDescriptors;

        // Initial state should be unconfigured (0)
        let req = Request::DEVICE_GET_CONFIGURATION;
        let buf0 = u16::from(req) as u32;
        let setup_pkt = SetupPacket::new([buf0, 0x0001_0000]); // Length = 1
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        if let UsbAction::TransferIn {
            endpoint: 0, data, ..
        } = action
        {
            assert_eq!(data.as_ref(), &[0]);
        } else {
            panic!("Expected TransferIn action");
        }

        // Set configuration to 1
        let req_set = Request::DEVICE_SET_CONFIGURATION;
        let buf0 = (u16::from(req_set) as u32) | (1u32 << 16);
        let setup_pkt = SetupPacket::new([buf0, 0]);
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        ep0.handle_event(ev, &descriptors);

        // Now GET_CONFIGURATION should return 1
        let req_get = Request::DEVICE_GET_CONFIGURATION;
        let buf0 = u16::from(req_get) as u32;
        let setup_pkt = SetupPacket::new([buf0, 0x0001_0000]); // Length = 1
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        if let UsbAction::TransferIn {
            endpoint: 0, data, ..
        } = action
        {
            assert_eq!(data.as_ref(), &[1]);
        } else {
            panic!("Expected TransferIn action");
        }

        // USB reset should reset configuration back to 0
        let ev_reset: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::UsbReset;
        ep0.handle_event(ev_reset, &descriptors);

        // Now GET_CONFIGURATION should return 0
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        if let UsbAction::TransferIn {
            endpoint: 0, data, ..
        } = action
        {
            assert_eq!(data.as_ref(), &[0]);
        } else {
            panic!("Expected TransferIn action");
        }
    }

    #[test]
    fn test_get_status() {
        let mut ep0 = SimpleEp0::new();
        let descriptors = DummyDescriptors;

        // Device recipient
        let req = Request::DEVICE_GET_STATUS;
        let buf0 = u16::from(req) as u32;
        let setup_pkt = SetupPacket::new([buf0, 0x0002_0000]); // Length = 2
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        if let UsbAction::TransferIn {
            endpoint: 0, data, ..
        } = action
        {
            assert_eq!(data.as_ref(), &[0, 0]);
        } else {
            panic!("Expected TransferIn action");
        }

        // Interface recipient
        let req = Request::INTERFACE_GET_STATUS;
        let buf0 = u16::from(req) as u32;
        let setup_pkt = SetupPacket::new([buf0, 0x0002_0000]); // Length = 2
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        if let UsbAction::TransferIn {
            endpoint: 0, data, ..
        } = action
        {
            assert_eq!(data.as_ref(), &[0, 0]);
        } else {
            panic!("Expected TransferIn action");
        }

        // Endpoint recipient
        let req = Request::ENDPOINT_GET_STATUS;
        let buf0 = u16::from(req) as u32;
        let setup_pkt = SetupPacket::new([buf0, 0x0002_0000]); // Length = 2
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        if let UsbAction::TransferIn {
            endpoint: 0, data, ..
        } = action
        {
            assert_eq!(data.as_ref(), &[0, 0]);
        } else {
            panic!("Expected TransferIn action");
        }
    }

    #[test]
    fn test_fallback_interface_requests() {
        let mut ep0 = SimpleEp0::new();
        let descriptors = DummyDescriptors;

        // GET_INTERFACE should return alternate setting 0
        let req = Request::INTERFACE_GET_INTERFACE;
        let buf0 = u16::from(req) as u32;
        let setup_pkt = SetupPacket::new([buf0, 0x0001_0000]); // Length = 1
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        if let UsbAction::TransferIn {
            endpoint: 0, data, ..
        } = action
        {
            assert_eq!(data.as_ref(), &[0]);
        } else {
            panic!("Expected TransferIn action");
        }

        // SET_INTERFACE with alternate setting 0 should succeed
        let req = Request::INTERFACE_SET_INTERFACE;
        let buf0 = u16::from(req) as u32; // Value = 0
        let setup_pkt = SetupPacket::new([buf0, 0]);
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        assert!(matches!(
            action,
            UsbAction::TransferIn {
                endpoint: 0,
                zlp: true,
                ..
            }
        ));

        // SET_INTERFACE with alternate setting 1 should be stalled (only 0 supported as fallback)
        let buf0 = (u16::from(req) as u32) | (1u32 << 16); // Value = 1
        let setup_pkt = SetupPacket::new([buf0, 0]);
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        assert!(matches!(action, UsbAction::StallInAndOut { endpoint: 0 }));
    }

    #[test]
    fn test_endpoint_halt_requests() {
        let mut ep0 = SimpleEp0::new();
        let descriptors = DummyDescriptors;

        // 1. Check Endpoint 1 IN status (initially not halted)
        let req = Request::ENDPOINT_GET_STATUS;
        let buf0 = u16::from(req) as u32;
        let setup_pkt = SetupPacket::new([buf0, 0x0002_0081]); // Length = 2, Endpoint = 0x81 (1 IN)
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        if let UsbAction::TransferIn {
            endpoint: 0, data, ..
        } = action
        {
            assert_eq!(data.as_ref(), &[0, 0]);
        } else {
            panic!("Expected TransferIn action");
        }

        // 2. SET_FEATURE(ENDPOINT_HALT) to Endpoint 1 IN
        let req = Request::ENDPOINT_SET_FEATURE;
        let buf0 = u16::from(req) as u32; // Value = 0 (ENDPOINT_HALT)
        let setup_pkt = SetupPacket::new([buf0, 0x0000_0081]); // Endpoint = 0x81
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        assert!(matches!(
            action,
            UsbAction::TransferIn {
                endpoint: 0,
                zlp: true,
                ..
            }
        ));

        // Verify that handle_packet_sent returns EndpointHalt action
        let action_sent = ep0.handle_packet_sent();
        assert!(matches!(
            action_sent,
            UsbAction::EndpointHalt {
                endpoint_addr: 0x81,
                halted: true
            }
        ));

        // 3. Check Endpoint 1 IN status again (should be halted)
        let req = Request::ENDPOINT_GET_STATUS;
        let buf0 = u16::from(req) as u32;
        let setup_pkt = SetupPacket::new([buf0, 0x0002_0081]); // Length = 2, Endpoint = 0x81
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        if let UsbAction::TransferIn {
            endpoint: 0, data, ..
        } = action
        {
            assert_eq!(data.as_ref(), &[1, 0]); // Halt bit set
        } else {
            panic!("Expected TransferIn action");
        }

        // 4. CLEAR_FEATURE(ENDPOINT_HALT) to Endpoint 1 IN
        let req = Request::ENDPOINT_CLEAR_FEATURE;
        let buf0 = u16::from(req) as u32; // Value = 0 (ENDPOINT_HALT)
        let setup_pkt = SetupPacket::new([buf0, 0x0000_0081]); // Endpoint = 0x81
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        assert!(matches!(
            action,
            UsbAction::TransferIn {
                endpoint: 0,
                zlp: true,
                ..
            }
        ));

        // Verify that handle_packet_sent returns EndpointHalt action (halted = false)
        let action_sent = ep0.handle_packet_sent();
        assert!(matches!(
            action_sent,
            UsbAction::EndpointHalt {
                endpoint_addr: 0x81,
                halted: false
            }
        ));

        // 5. Check Endpoint 1 IN status again (should be not halted)
        let req = Request::ENDPOINT_GET_STATUS;
        let buf0 = u16::from(req) as u32;
        let setup_pkt = SetupPacket::new([buf0, 0x0002_0081]); // Length = 2, Endpoint = 0x81
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        if let UsbAction::TransferIn {
            endpoint: 0, data, ..
        } = action
        {
            assert_eq!(data.as_ref(), &[0, 0]);
        } else {
            panic!("Expected TransferIn action");
        }

        // 6. Trying to halt Endpoint 0 should fail/stall
        let req = Request::ENDPOINT_SET_FEATURE;
        let buf0 = u16::from(req) as u32;
        let setup_pkt = SetupPacket::new([buf0, 0x0000_0000]); // Endpoint = 0
        let ev: UsbEvent<testing::FakeUsbPacket<'static>> = UsbEvent::SetupPacket {
            endpoint: 0,
            pkt: setup_pkt,
        };
        let action = ep0.handle_event(ev, &descriptors);
        assert!(matches!(action, UsbAction::StallInAndOut { endpoint: 0 }));
    }
}
