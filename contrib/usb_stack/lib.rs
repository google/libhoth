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
use mutask_usb_types::DescriptorInfo;
use mutask_usb_types::DescriptorType;
use mutask_usb_types::Request;
use mutask_usb_types::SetupPacket;
use mutask_usb_types::StringDescriptorRef;
use mutask_usb_types::StringHandle;
use mutask_usb_types::driver::UsbDriver;
use mutask_usb_types::driver::UsbEvent;
use mutask_usb_types::driver::UsbPacket;

pub trait DescriptorSource {
    const DEVICE_DESC_BYTES: &'static Aligned<A4, [u8]>;
    const CONFIG_DESC_BYTES: &'static Aligned<A4, [u8]>;
    const STRING_DESC_0_BYTES: &'static Aligned<A4, [u8]>;

    fn get_string(&self, handle: StringHandle, lang: u16) -> Option<StringDescriptorRef<'_>>;
}

pub const EMPTY: &Aligned<A4, [u8]> = &Aligned([]);

pub struct SimpleEp0 {
    new_address: Option<u8>,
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
    pub fn run<TDriver: UsbDriver>(&mut self, driver: &mut TDriver) {
        match self {
            Self::None => {}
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
                    return;
                }
            }
            Self::SetAddress { new_address } => driver.set_address(*new_address),
            Self::StallInAndOut { endpoint } => {
                driver.stall_in(*endpoint, true);
                driver.stall_out(*endpoint, true);
            }
        }
        *self = UsbAction::None
    }
}

impl SimpleEp0 {
    pub fn new() -> Self {
        Self { new_address: None }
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
            Request::DEVICE_SET_CONFIGURATION => {
                if setup_pkt.value() == 1 {
                    UsbAction::TransferIn {
                        endpoint: 0,
                        data: EMPTY,
                        zlp: true,
                    }
                } else {
                    UsbAction::StallInAndOut { endpoint: 0 }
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
        UsbAction::None
    }
}

impl Default for SimpleEp0 {
    fn default() -> Self {
        Self::new()
    }
}
