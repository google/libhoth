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

use core::num::NonZero;
use mutask_flash::Flash;
use mutask_flash::FlashStreamingRead;
use mutask_subtle::PowerOf2Usize;
use mutask_types::error::FLASH_GENERIC_ERASE_INVALID_ADDR;
use mutask_types::error::FLASH_GENERIC_INVALID_SIZE;

/// A partition of a flash device.
///
/// This struct wraps a `Flash` implementation and presents a view of a sub-region of it.
#[derive(Debug)]
pub struct FlashPartition<'a, T: Flash> {
    flash: &'a T,
    start_address: usize,
    size_in_bytes: NonZero<usize>,
}

impl<'a, T: Flash> FlashPartition<'a, T> {
    /// Creates a new `FlashPartition`.
    ///
    /// # Arguments
    ///
    /// * `flash`: The underlying flash device.
    /// * `start_address`: The start address of the partition in bytes. Must be page-aligned.
    /// * `size_in_bytes`: The size of the partition in bytes. Must be a multiple of page size.
    ///
    /// # Returns
    ///
    /// A `Result` containing the new `FlashPartition` or an `ErrorCode` if the
    /// partition is invalid (e.g., extends beyond the end of the flash device).
    pub fn new(flash: &'a T, start_address: usize, size_in_bytes: usize) -> Result<Self, T::Error> {
        let Some(size_in_bytes) = NonZero::new(size_in_bytes) else {
            return Err(FLASH_GENERIC_INVALID_SIZE.into());
        };
        let page_size = flash.page_size().get();

        if !start_address.is_multiple_of(page_size) {
            return Err(FLASH_GENERIC_ERASE_INVALID_ADDR.into());
        }

        if size_in_bytes.get() % page_size != 0 {
            return Err(FLASH_GENERIC_INVALID_SIZE.into());
        }

        flash.check_valid_size(start_address, size_in_bytes.get())?;

        Ok(Self {
            flash,
            start_address,
            size_in_bytes,
        })
    }
}

impl<'a, T: Flash> Flash for FlashPartition<'a, T> {
    type Error = T::Error;
    fn page_size(&self) -> PowerOf2Usize {
        self.flash.page_size()
    }

    fn size(&self) -> NonZero<usize> {
        self.size_in_bytes
    }

    fn erase_page(&self, start_addr: usize) -> Result<(), Self::Error> {
        let page_size = self.page_size().get();
        if !start_addr.is_multiple_of(page_size) {
            return Err(FLASH_GENERIC_ERASE_INVALID_ADDR.into());
        }
        self.check_valid_size(start_addr, page_size)?;

        self.flash.erase_page(self.start_address + start_addr)
    }

    fn program(&self, start_addr: usize, data: &[u8]) -> Result<(), Self::Error> {
        self.check_valid_size(start_addr, data.len())?;
        self.flash.program(self.start_address + start_addr, data)
    }

    fn read(&self, start_addr: usize, buf: &mut [u8]) -> Result<(), Self::Error> {
        self.check_valid_size(start_addr, buf.len())?;
        self.flash.read(self.start_address + start_addr, buf)
    }

    fn erase(&self, start_addr: usize, len: usize) -> Result<(), Self::Error> {
        self.check_valid_size(start_addr, len)?;
        self.flash.erase(self.start_address + start_addr, len)
    }
}

impl<'a, T: Flash + FlashStreamingRead> FlashStreamingRead for FlashPartition<'a, T> {
    type Chunk = T::Chunk;

    fn streaming_read(
        &self,
        start_addr: usize,
        len: NonZero<usize>,
        f: impl FnMut(&mut Self::Chunk),
    ) -> Result<(), Self::Error> {
        self.check_valid_size(start_addr, len.get())?;
        self.flash
            .streaming_read(self.start_address + start_addr, len, f)
    }
}

#[cfg(test)]
mod test {
    extern crate alloc;
    use super::*;
    use mutask_flash_fake::FlashFake;
    use mutask_types::error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS;

    #[test]
    fn test_new_ok() {
        let flash = FlashFake::new(1024, 256);
        let partition = FlashPartition::new(&flash, 256, 512).unwrap();
        assert_eq!(partition.size().get(), 512);
    }

    #[test]
    fn test_new_err_zero_size() {
        let flash = FlashFake::new(1024, 256);
        let err = FlashPartition::new(&flash, 256, 0).unwrap_err();
        assert_eq!(err, FLASH_GENERIC_INVALID_SIZE);
    }

    #[test]
    fn test_new_err_too_large() {
        let flash = FlashFake::new(1024, 256);
        // Starts at addr 256, size 768 bytes. 256 + 768 = 1024. OK.
        FlashPartition::new(&flash, 256, 768).unwrap();
        // Starts at addr 256, size 1024 bytes. 256 + 1024 = 1280. Out of bounds.
        let err = FlashPartition::new(&flash, 256, 1024).unwrap_err();
        assert_eq!(err, FLASH_GENERIC_ADDR_OUT_OF_BOUNDS);
    }

    #[test]
    fn test_new_err_misaligned_start() {
        let flash = FlashFake::new(1024, 256);
        let err = FlashPartition::new(&flash, 1, 512).unwrap_err();
        assert_eq!(err, FLASH_GENERIC_ERASE_INVALID_ADDR);
    }

    #[test]
    fn test_new_err_misaligned_size() {
        let flash = FlashFake::new(1024, 256);
        let err = FlashPartition::new(&flash, 256, 511).unwrap_err();
        assert_eq!(err, FLASH_GENERIC_INVALID_SIZE);
    }

    #[test]
    fn test_read_write_erase() {
        let flash = FlashFake::new(1024, 256);

        // Write to the partition and read it back.
        {
            let partition = FlashPartition::new(&flash, 256, 512).unwrap(); // Partition is at addr 256, size 512
            partition.program(10, &[0xaa, 0xbb]).unwrap();

            let mut buf = [0; 2];
            partition.read(10, &mut buf).unwrap();
            assert_eq!(buf, [0xaa, 0xbb]);
        }

        // Check the underlying flash
        let mut buf = [0; 12];
        flash.read(256, &mut buf).unwrap();
        let mut expected = [0xff; 12];
        expected[10] = 0xaa;
        expected[11] = 0xbb;
        assert_eq!(buf, &expected[..]);

        // Erase a page in the partition and check it.
        {
            let partition = FlashPartition::new(&flash, 256, 512).unwrap();
            partition.erase_page(256).unwrap();

            let mut buf = [0; 256];
            partition.read(256, &mut buf).unwrap();
            assert_eq!(buf, [0xff; 256]);
        }

        // Check the underlying flash
        let mut buf = [0; 256];
        flash.read(256 + 256, &mut buf).unwrap();
        assert_eq!(buf, [0xff; 256]);
    }

    #[test]
    fn test_out_of_bounds() {
        let flash = FlashFake::new(1024, 256);
        let partition = FlashPartition::new(&flash, 256, 512).unwrap(); // size 512

        // Read out of bounds
        let mut buf = [0; 1];
        assert_eq!(
            partition.read(512, &mut buf),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
        assert_eq!(partition.read(511, &mut buf), Ok(()));
        assert_eq!(
            partition.read(511, &mut [0; 2]),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );

        // Write out of bounds
        assert_eq!(
            partition.program(512, &[0xaa]),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
        assert_eq!(
            partition.program(511, &[0xaa, 0xbb]),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );

        // Erase out of bounds
        assert_eq!(
            partition.erase_page(512),
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
        // Erase misaligned
        assert_eq!(
            partition.erase_page(1),
            Err(FLASH_GENERIC_ERASE_INVALID_ADDR)
        );
    }
}
