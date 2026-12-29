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

#[derive(Clone, Copy)]
pub enum SpiTxnWidth {
    STANDARD,
    DUAL,
    QUAD,
}

pub struct SpiOpts {
    pub width: SpiTxnWidth,
    /// If true, the chip select will remain active after the current transaction.
    pub hold_cs: bool,
}

pub trait SpiHost {
    type Error;

    /// Writes `req` onto the SPI bus.  This clocks req.len() bytes onto
    /// the bus, ignoring all MISO bytes if SpiTxnWidth::STANDARD is used.
    fn write(&self, req: &[u8], opts: &SpiOpts) -> Result<(), Self::Error>;
    // Blocking read from the SPI bus to fill `resp`. All MOSI bytes are 0 if
    // SpiTxnWidth::STANDARD is used. The data may be filled from a previous invocation of `prefetch()` if SpiHostExt
    // is implemented.
    fn read(&self, resp: &mut [u8], opts: &SpiOpts) -> Result<(), Self::Error>;
    /// Optional functions with alignement guarantees.  Driver can choose to override these
    /// for performance gains.
    fn aligned_read(
        &self,
        resp: &mut Aligned<A4, [u8]>,
        opts: &SpiOpts,
    ) -> Result<(), Self::Error> {
        self.read(resp, opts)
    }
    fn aligned_write(&self, req: &Aligned<A4, [u8]>, opts: &SpiOpts) -> Result<(), Self::Error> {
        self.write(req, opts)
    }
    /// Drives chip-select low, clocks the SPI bus for `(req.len() +
    /// resp_len()) * 8` cycles, then drives chip-select high. The data in `req`
    /// will be transmitted followed by zeroes. The first `req.len()` bytes of
    /// received data will be ignored, and then rest of the received data will
    /// be written to `resp`.
    fn transfer_req_resp(&self, req: &[u8], resp: &mut [u8]) -> Result<(), Self::Error> {
        let mut opts = SpiOpts {
            width: SpiTxnWidth::STANDARD,
            hold_cs: !resp.is_empty(),
        };

        self.write(req, &opts)?;
        opts.hold_cs = false;
        self.read(resp, &opts)
    }
}

pub trait SpiHostFullDuplex: SpiHost {
    fn read_write(&self, req: &[u8], resp: &mut [u8], hold_cs: bool) -> Result<(), Self::Error>;
}

pub trait SpiHostExt: SpiHost {
    const MAX_CHUNK_LEN: usize;

    /// Starts a read from the SPI bus, filling an internal FIFO.  Will block
    /// until `is_ready()` is true.  `len` must be < MAX_CHUNK_LEN
    fn prefetch(&self, opts: &SpiOpts, len: usize) -> Result<(), Self::Error>;
    /// Non-blocking read of the current contents of the internal FIFO.  Will
    /// return a maximum of MAX_CHUNK_LEN
    fn drain_fifo<'a>(&self, resp: &'a mut [u8]) -> Result<&'a mut [u8], Self::Error>;
    /// True if the driver is currently processing a command (e.g. from a `prefetch()`)
    fn is_active(&self) -> bool;
    /// True if the driver will accept a new command.
    fn is_ready(&self) -> bool;

    fn aligned_drain_fifo<'a>(
        &self,
        resp: &'a mut Aligned<A4, [u8]>,
    ) -> Result<&'a mut Aligned<A4, [u8]>, Self::Error> {
        let resp_len = self.drain_fifo(resp)?.len();
        Ok(&mut resp[..resp_len])
    }
}
