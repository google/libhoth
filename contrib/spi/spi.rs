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

use mutask_types::error::ErrorCode;

pub trait SpiHost {
    /// Drives chip-select low, clocks the SPI bus for `(req.len() +
    /// resp_len()) * 8` cycles, then drives chip-select high. The data in `req`
    /// will be transmitted followed by zeroes. The first `req.len()` bytes of
    /// received data will be ignored, and then rest of the received data will
    /// be written to `resp`.
    fn transfer_req_resp(&mut self, req: &[u8], resp: &mut [u8]) -> Result<(), ErrorCode>;
}
