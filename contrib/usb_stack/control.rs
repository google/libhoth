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

use aligned::{Aligned, A4};
use mutask_usb_types::{driver::UsbPacket, Direction, SetupPacket};

use crate::{UsbAction, EMPTY};

pub trait UsbControlHandler {
    type Event<'a>
    where
        Self: 'a;

    fn handle_setup_in<'a>(
        &mut self,
        setup: &SetupPacket,
        buf: &'a mut Aligned<A4, [u8]>,
    ) -> (SetupInAction<'a>, Option<Self::Event<'_>>);
    fn handle_setup_out(
        &mut self,
        setup: &SetupPacket,
    ) -> (SetupOutAction, Option<Self::Event<'_>>);
    fn handle_data_out(&mut self, pkt: impl UsbPacket) -> (DataOutAction, Option<Self::Event<'_>>);

    fn handle_setup<'a>(
        &mut self,
        setup: &SetupPacket,
        buf: &'a mut Aligned<A4, [u8]>,
    ) -> (UsbAction<'a>, Option<Self::Event<'_>>) {
        match setup.request().direction() {
            Direction::DeviceToHost => {
                let (action, ev) = self.handle_setup_in(setup, buf);
                (action.into_usb_action(), ev)
            }
            Direction::HostToDevice => {
                let (action, ev) = self.handle_setup_out(setup);
                (action.into_usb_action(), ev)
            }
        }
    }

    fn handle_data<'a>(&mut self, pkt: impl UsbPacket) -> (UsbAction<'a>, Option<Self::Event<'_>>) {
        let (action, ev) = self.handle_data_out(pkt);
        (action.into_usb_action(), ev)
    }
}

pub enum SetupInAction<'a> {
    TransferIn(&'a Aligned<A4, [u8]>),
    Stall,
}
impl<'a> SetupInAction<'a> {
    fn into_usb_action(self) -> UsbAction<'a> {
        match self {
            Self::TransferIn(data) => UsbAction::TransferIn {
                endpoint: 0,
                data,
                zlp: data.is_empty(),
            },
            Self::Stall => UsbAction::StallInAndOut { endpoint: 0 },
        }
    }
}

pub enum SetupOutAction {
    Accept,
    Stall,
}
impl SetupOutAction {
    fn into_usb_action(self) -> UsbAction<'static> {
        match self {
            Self::Accept => UsbAction::TransferIn {
                endpoint: 0,
                data: EMPTY,
                zlp: true,
            },
            Self::Stall => UsbAction::StallInAndOut { endpoint: 0 },
        }
    }
}

pub enum DataOutAction {
    Continue,
    Stall,
}
impl DataOutAction {
    fn into_usb_action(self) -> UsbAction<'static> {
        match self {
            Self::Continue => UsbAction::None,
            Self::Stall => UsbAction::StallInAndOut { endpoint: 0 },
        }
    }
}
