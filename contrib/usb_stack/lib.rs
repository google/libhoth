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

use aligned::Aligned;
use aligned::A4;
use mutask_usb_types::driver::{UsbDriver, UsbEvent, UsbPacket};
use mutask_usb_types::DescriptorInfo;
use mutask_usb_types::DescriptorType;
use mutask_usb_types::Request;
use mutask_usb_types::SetupPacket;
use mutask_usb_types::StringDescriptorRef;
use mutask_usb_types::StringHandle;

pub trait DescriptorSource {
    const DEVICE_DESC_BYTES: &'static Aligned<A4, [u8]>;
    const CONFIG_DESC_BYTES: &'static Aligned<A4, [u8]>;
    const STRING_DESC_0_BYTES: &'static Aligned<A4, [u8]>;

    fn get_string(&self, handle: StringHandle, lang: u16) -> Option<StringDescriptorRef>;
}

pub const EMPTY: &Aligned<A4, [u8]> = &Aligned([]);

pub struct SimpleEp0<TDescriptorSource: DescriptorSource> {
    new_address: Option<u8>,
    descriptor_source: TDescriptorSource,
}

impl<TDescriptorSource: DescriptorSource> SimpleEp0<TDescriptorSource> {
    /// A helper function to process a driver UsbEvent. This function should not
    /// be called if the [`Self::handle_setup()`] and [`Self::handle_packet_sent()`] functions
    /// are used instead.
    pub fn handle_event<TDriver: UsbDriver>(
        &mut self,
        driver: &mut TDriver,
        ev: UsbEvent<TDriver::Packet<'_>>,
    ) {
        match ev {
            UsbEvent::SetupPacket(pkt) => {
                if pkt.endpoint_index() == 0 {
                    let mut packet = [0_u32; 2];
                    pkt.copy_to(&mut packet);
                    let setup = SetupPacket::new(packet);
                    if let Some(data) = self.handle_setup(setup) {
                        driver.transfer_in(0, data, data.is_empty());
                    } else {
                        driver.stall_in(0, true);
                        driver.stall_out(0, true);
                    }
                }
            }
            UsbEvent::PacketSent { endpoint } => {
                if endpoint == 0 {
                    self.handle_packet_sent(driver)
                }
            }
            _ => {}
        }
    }

    /// Process a SETUP transfer. If the request is accepted, the function should return Some() including the response data, or None
    /// if the transfer should be stalled (for example, an unsupported request).
    fn handle_setup(&mut self, setup_pkt: SetupPacket) -> Option<&Aligned<A4, [u8]>> {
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
                        self.descriptor_source
                            .get_string(StringHandle(index), setup_pkt.index())
                            .map(|desc| desc.as_bytes())
                    }
                    _ => None,
                };
                if let Some(response) = &mut response {
                    if response.len() > setup_pkt.length().into() {
                        *response = &(*response)[..setup_pkt.length().into()];
                    }
                }
                response
            }
            Request::DEVICE_SET_ADDRESS => {
                self.new_address = Some(setup_pkt.value() as u8);
                Some(EMPTY)
            }
            Request::DEVICE_SET_CONFIGURATION => {
                if setup_pkt.value() == 1 {
                    Some(EMPTY)
                } else {
                    None
                }
            }
            _ => None,
        }
    }
    fn handle_packet_sent<TDriver: UsbDriver>(&mut self, driver: &mut TDriver) {
        if let Some(new_address) = self.new_address.take() {
            // Now that the transfer is complete it's safe to change the address..
            driver.set_address(new_address);
        }
    }
}
