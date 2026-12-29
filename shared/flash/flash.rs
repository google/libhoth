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

use core::cmp::min;
use core::num::NonZero;
use mutask_flash_driver::FlashDriver;
use mutask_io::RandomRead;
use mutask_subtle::PowerOf2Usize;
use mutask_types::Blocking;
use mutask_types::error::ErrorCode;
use mutask_types::error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS;
use mutask_types::error::FLASH_GENERIC_ERASE_LEN_NOT_PAGE_ALIGNED;
use mutask_types::error::FLASH_GENERIC_ERASE_START_NOT_PAGE_ALIGNED;

pub trait Flash {
    type Error: From<ErrorCode>;
    /// The size (and alignment) of erase operations.
    // By returning a non-zero type, we can prevent divide-by-zero
    // panic-handling code from being generated at the call-site.
    fn page_size(&self) -> PowerOf2Usize;

    fn size(&self) -> NonZero<usize>;
    fn read(&self, start_addr: usize, buf: &mut [u8]) -> Result<(), Self::Error>;
    fn erase_page(&self, start_addr: usize) -> Result<(), Self::Error>;
    fn erase(&self, start_addr: usize, len: usize) -> Result<(), Self::Error> {
        self.check_valid_size(start_addr, len)?;
        let page_size = self.page_size().get();
        if !start_addr.is_multiple_of(page_size) {
            return Err(FLASH_GENERIC_ERASE_START_NOT_PAGE_ALIGNED.into());
        }
        if !len.is_multiple_of(page_size) {
            return Err(FLASH_GENERIC_ERASE_LEN_NOT_PAGE_ALIGNED.into());
        }
        for page in (start_addr..start_addr + len).step_by(page_size) {
            // TODO: Use 64-KiB erases when possible.
            self.erase_page(page)?;
        }
        Ok(())
    }

    fn program(&self, start_addr: usize, data: &[u8]) -> Result<(), Self::Error>;

    fn random_reader(&self) -> impl RandomRead<Error = Self::Error>
    where
        Self: Sized,
    {
        FlashRandomReader(self)
    }

    /// Checks if the given address and length are within the flash bounds.
    fn check_valid_size(&self, start_addr: usize, len: usize) -> Result<(), Self::Error> {
        start_addr
            .checked_add(len)
            .filter(|&end_addr| end_addr <= self.size().get())
            .ok_or(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)?;
        Ok(())
    }
}

pub trait FlashStreamingRead: Flash {
    type Chunk: ?Sized + core::ops::Deref<Target = [u8]> + core::ops::DerefMut;
    fn streaming_read(
        &self,
        start_addr: usize,
        len: NonZero<usize>,
        f: impl FnMut(&mut Self::Chunk),
    ) -> Result<(), Self::Error>;
}

impl<F: ?Sized + FlashStreamingRead> FlashStreamingRead for &F {
    type Chunk = F::Chunk;

    fn streaming_read(
        &self,
        start_addr: usize,
        len: NonZero<usize>,
        f: impl FnMut(&mut Self::Chunk),
    ) -> Result<(), Self::Error> {
        (**self).streaming_read(start_addr, len, f)
    }
}

impl<F: ?Sized + Flash> Flash for &F {
    type Error = F::Error;
    #[inline(always)]
    fn page_size(&self) -> PowerOf2Usize {
        (**self).page_size()
    }
    #[inline(always)]
    fn size(&self) -> NonZero<usize> {
        (**self).size()
    }
    #[inline(always)]
    fn read(&self, start_addr: usize, buf: &mut [u8]) -> Result<(), Self::Error> {
        (**self).read(start_addr, buf)
    }
    #[inline(always)]
    fn program(&self, start_addr: usize, data: &[u8]) -> Result<(), Self::Error> {
        (**self).program(start_addr, data)
    }
    #[inline(always)]
    fn erase_page(&self, start_addr: usize) -> Result<(), Self::Error> {
        (**self).erase_page(start_addr)
    }
    #[inline(always)]
    fn erase(&self, start_addr: usize, len: usize) -> Result<(), Self::Error> {
        (**self).erase(start_addr, len)
    }
}

/// A trait that can be used to constrain the page-size of the flash. If you
/// just need to read the page size at runtime, use Flash::page_size() instead.
pub trait FlashPageSize {
    const PAGE_SIZE: usize;
}

pub struct BlockingFlash<TDriver: FlashDriver, TBlocking: Blocking> {
    pub driver: TDriver,
    pub blocking: TBlocking,
}

impl<TDriver: FlashDriver, TBlocking: Blocking> FlashPageSize
    for BlockingFlash<TDriver, TBlocking>
{
    const PAGE_SIZE: usize = TDriver::PAGE_SIZE;
}

impl<TDriver: FlashDriver, TBlocking: Blocking> Flash for BlockingFlash<TDriver, TBlocking> {
    type Error = ErrorCode;
    fn page_size(&self) -> PowerOf2Usize {
        const { PowerOf2Usize::new(TDriver::PAGE_SIZE).unwrap() }
    }
    fn size(&self) -> NonZero<usize> {
        self.driver.size()
    }
    fn read(&self, start_addr: usize, mut buf: &mut [u8]) -> Result<(), ErrorCode> {
        let mut addr = start_addr;
        let align_skip_len = addr & (TDriver::READ_ALIGNMENT - 1);
        if (align_skip_len) != 0 {
            assert!(TDriver::READ_ALIGNMENT <= 16);
            let mut tmp = [0_u8; 16];
            let prefix_count = min(TDriver::READ_ALIGNMENT - align_skip_len, buf.len());
            self.driver
                .read(addr & !(TDriver::READ_ALIGNMENT - 1), &mut tmp)?;
            buf[..prefix_count].copy_from_slice(&tmp[align_skip_len..][..prefix_count]);
            buf = &mut buf[prefix_count..];
            addr += prefix_count;
        }
        for buf_chunk in buf.chunks_mut(TDriver::MAX_READ_SIZE) {
            self.driver.read(addr, buf_chunk)?;
            addr += buf_chunk.len();
        }
        Ok(())
    }
    fn erase_page(&self, start_addr: usize) -> Result<(), ErrorCode> {
        self.driver.start_erase_page(start_addr)?;
        self.wait_complete()
    }
    fn program(&self, start_addr: usize, mut data: &[u8]) -> Result<(), ErrorCode> {
        assert!(
            TDriver::PROGRAM_WINDOW_SIZE.count_ones() == 1,
            "TDriver::PROGRAM_WINDOW_SIZE must be a power of 2"
        );
        let window_mask = TDriver::PROGRAM_WINDOW_SIZE - 1;
        let mut addr = start_addr;
        while !data.is_empty() {
            let chunk = &data[..min(
                data.len(),
                TDriver::PROGRAM_WINDOW_SIZE - (addr & window_mask),
            )];
            self.driver.start_program(addr, chunk)?;
            self.wait_complete()?;
            data = &data[chunk.len()..];
            addr += chunk.len();
        }
        Ok(())
    }
}
impl<TDriver: FlashDriver, TBlocking: Blocking> BlockingFlash<TDriver, TBlocking> {
    fn wait_complete(&self) -> Result<(), ErrorCode> {
        loop {
            self.blocking.wait_for_notification();
            if !self.driver.is_busy() {
                break;
            }
            // It's possible we were woken by a old notification pending in the
            // task's notification mask; if the peripheral is still busy, go to
            // sleep until the next notification.
        }
        self.driver.complete_op()
    }
}

struct FlashRandomReader<'a, F: Flash>(&'a F);
impl<F: Flash> RandomRead for FlashRandomReader<'_, F> {
    type Error = F::Error;
    fn read(&mut self, start_addr: usize, buf: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read(start_addr, buf)
    }
    fn size(&self) -> usize {
        self.0.size().get()
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use core::cell::Cell;
    use core::cell::RefCell;

    pub struct FakeBlocking();
    impl Blocking for FakeBlocking {
        fn wait_for_notification(&self) {}
    }

    #[derive(Clone)]
    pub struct FakeFlashDriver {
        pub data: RefCell<Vec<u8>>,
        pub check_err_result: Result<(), ErrorCode>,

        /// The number of times is_busy() should return true
        pub busy_count: Cell<u32>,
    }
    impl FakeFlashDriver {
        pub fn new(data: Vec<u8>) -> Self {
            Self {
                data: RefCell::new(data),
                check_err_result: Ok(()),
                busy_count: Cell::new(0),
            }
        }
    }
    impl FlashDriver for FakeFlashDriver {
        const PAGE_SIZE: usize = 2048;
        const PROGRAM_WINDOW_SIZE: usize = 64;
        const MAX_READ_SIZE: usize = 4096;
        const READ_ALIGNMENT: usize = 4;
        const PROGRAM_ALIGNMENT: usize = 8;

        fn size(&self) -> NonZero<usize> {
            NonZero::new(self.data.borrow().len()).unwrap()
        }
        fn read(&self, start_addr: usize, buf: &mut [u8]) -> Result<(), ErrorCode> {
            let data = self.data.borrow();
            assert!(start_addr.checked_add(buf.len()).unwrap() <= data.len());
            assert!(buf.len() <= Self::MAX_READ_SIZE);
            assert!(start_addr.is_multiple_of(Self::READ_ALIGNMENT));
            buf.copy_from_slice(&data[start_addr..][..buf.len()]);
            Ok(())
        }
        fn start_erase_page(&self, start_addr: usize) -> Result<(), ErrorCode> {
            let mut data = self.data.borrow_mut();
            assert!(start_addr.checked_add(Self::PAGE_SIZE).unwrap() <= data.len());
            assert!(start_addr.is_multiple_of(Self::PAGE_SIZE));
            data[start_addr..][..Self::PAGE_SIZE].fill(0xff);
            Ok(())
        }
        fn start_program(&self, start_addr: usize, program_data: &[u8]) -> Result<(), ErrorCode> {
            let mut data = self.data.borrow_mut();
            assert!(start_addr.checked_add(program_data.len()).unwrap() <= data.len());
            assert!(
                program_data.len() <= Self::PROGRAM_WINDOW_SIZE,
                "Program window violation"
            );
            let end_addr = start_addr.wrapping_add(program_data.len());
            assert!(
                start_addr / Self::PROGRAM_WINDOW_SIZE
                    == (end_addr - 1) / Self::PROGRAM_WINDOW_SIZE,
                "Program window violation"
            );
            for (dest, src) in data[start_addr..end_addr].iter_mut().zip(program_data) {
                *dest &= *src;
            }
            Ok(())
        }
        fn is_busy(&self) -> bool {
            if self.busy_count.get() > 0 {
                self.busy_count.update(|c| c - 1);
                true
            } else {
                false
            }
        }
        fn complete_op(&self) -> Result<(), ErrorCode> {
            self.check_err_result
        }
    }

    #[test]
    #[should_panic(expected = "Program window violation")]
    pub fn test_fake_flash_program_window_violation_0() {
        let flash_driver = FakeFlashDriver::new((0..255).collect());
        flash_driver.start_program(0x3c, &[0x42; 5]).unwrap();
    }

    #[test]
    #[should_panic(expected = "Program window violation")]
    pub fn test_fake_flash_program_window_violation_1() {
        let flash_driver = FakeFlashDriver::new((0..255).collect());
        flash_driver.start_program(0x0, &[0; 68]).unwrap();
    }

    #[test]
    pub fn test_fake_flash_full_program_window() {
        let flash_driver = FakeFlashDriver::new((0..255).collect());
        flash_driver.start_program(0x40, &[0; 0x40]).unwrap();
        assert_eq!(flash_driver.data.borrow()[0x40..0x80], [0; 0x40]);
    }

    #[test]
    pub fn test_size() {
        let flash_driver = FakeFlashDriver::new((0..255).collect());
        let flash = BlockingFlash {
            driver: flash_driver,
            blocking: FakeBlocking(),
        };

        assert_eq!(flash.size().get(), 255);
        assert_eq!(flash.random_reader().size(), 255);
    }

    #[test]
    pub fn test_read() {
        let flash_driver = FakeFlashDriver::new((0..255).collect());

        let flash = BlockingFlash {
            driver: flash_driver,
            blocking: FakeBlocking(),
        };

        let mut buf = [0_u8; 4];
        flash.read(0, &mut buf).unwrap();
        assert_eq!(buf, [0_u8, 1, 2, 3]);

        let mut buf = [0_u8; 4];
        flash.read(1, &mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3, 4]);

        let mut buf = [0_u8; 4];
        flash.read(2, &mut buf).unwrap();
        assert_eq!(buf, [2, 3, 4, 5]);

        let mut buf = [0_u8; 4];
        flash.random_reader().read(2, &mut buf).unwrap();
        assert_eq!(buf, [2, 3, 4, 5]);

        let mut buf = [0_u8; 4];
        flash.read(3, &mut buf).unwrap();
        assert_eq!(buf, [3, 4, 5, 6]);

        let mut buf = [0_u8; 6];
        flash.read(3, &mut buf).unwrap();
        assert_eq!(buf, [3, 4, 5, 6, 7, 8]);

        for i in 0..32 {
            let mut buf = [0_u8; 32];
            flash.read(0, &mut buf[..i]).unwrap();
            assert_eq!(&buf[..i], &flash.driver.data.borrow()[..i]);
        }

        for i in 0..32 {
            let mut buf = [0_u8; 32];
            flash.read(32 - i, &mut buf[..i]).unwrap();
            assert_eq!(&buf[..i], &flash.driver.data.borrow()[32 - i..32]);
        }
    }

    #[test]
    pub fn test_erase() {
        let flash = BlockingFlash {
            driver: FakeFlashDriver::new(vec![0x42; 0x4000]),
            blocking: FakeBlocking(),
        };
        flash.erase_page(0x0800).unwrap();
        assert_eq!(flash.driver.data.borrow()[0x0000..0x0800], [0x42; 0x0800]);
        assert_eq!(flash.driver.data.borrow()[0x0800..0x1000], [0xff; 0x0800]);
        assert_eq!(flash.driver.data.borrow()[0x1000..0x4000], [0x42; 0x3000]);

        flash.erase_page(0x3000).unwrap();
        assert_eq!(flash.driver.data.borrow()[0x0000..0x0800], [0x42; 0x0800]);
        assert_eq!(flash.driver.data.borrow()[0x0800..0x1000], [0xff; 0x0800]);
        assert_eq!(flash.driver.data.borrow()[0x1000..0x3000], [0x42; 0x2000]);
        assert_eq!(flash.driver.data.borrow()[0x3000..0x3800], [0xff; 0x0800]);
        assert_eq!(flash.driver.data.borrow()[0x3800..0x4000], [0x42; 0x0800]);
    }

    #[test]
    pub fn test_program() {
        let flash = BlockingFlash {
            driver: FakeFlashDriver::new(vec![0xff; 8192]),
            blocking: FakeBlocking(),
        };

        flash
            .program(0x3c, &[0x10, 0x11, 0x12, 0x13, 0x14, 0x15])
            .unwrap();
        assert_eq!(
            flash.driver.data.borrow()[0x38..0x44],
            [
                0xff, 0xff, 0xff, 0xff, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0xff, 0xff
            ]
        );

        flash.program(0x40, &[0x24, 0x25]).unwrap();
        assert_eq!(
            flash.driver.data.borrow()[0x38..0x44],
            [
                0xff, 0xff, 0xff, 0xff, 0x10, 0x11, 0x12, 0x13, 0x04, 0x05, 0xff, 0xff
            ]
        );
    }

    #[test]
    pub fn test_program_spurious_wakeup() {
        let flash_driver = FakeFlashDriver::new(vec![0xff; 8192]);
        flash_driver.busy_count.set(2);
        let flash = BlockingFlash {
            driver: flash_driver,
            blocking: FakeBlocking(),
        };
        flash
            .program(0x3c, &[0x10, 0x11, 0x12, 0x13, 0x14, 0x15])
            .unwrap();
        assert_eq!(
            flash.driver.data.borrow()[0x38..0x44],
            [
                0xff, 0xff, 0xff, 0xff, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0xff, 0xff
            ]
        );

        flash.program(0x40, &[0x24, 0x25]).unwrap();
        assert_eq!(
            flash.driver.data.borrow()[0x38..0x44],
            [
                0xff, 0xff, 0xff, 0xff, 0x10, 0x11, 0x12, 0x13, 0x04, 0x05, 0xff, 0xff
            ]
        );
    }

    #[test]
    pub fn test_erase_multipage() {
        let flash = BlockingFlash {
            driver: FakeFlashDriver::new(vec![0x42; 0x4000]),
            blocking: FakeBlocking(),
        };

        // Erase 2 pages starting at 0x0800
        flash.erase(0x0800, 0x1000).unwrap();
        assert_eq!(flash.driver.data.borrow()[0x0000..0x0800], [0x42; 0x0800]);
        assert_eq!(flash.driver.data.borrow()[0x0800..0x1800], [0xff; 0x1000]);
        assert_eq!(flash.driver.data.borrow()[0x1800..0x4000], [0x42; 0x2800]);
    }

    #[test]
    pub fn test_erase_errors() {
        let flash = BlockingFlash {
            driver: FakeFlashDriver::new(vec![0x42; 0x4000]),
            blocking: FakeBlocking(),
        };

        // Start address not aligned
        assert_eq!(
            flash.erase(0x0801, 0x800),
            Err(FLASH_GENERIC_ERASE_START_NOT_PAGE_ALIGNED)
        );

        // Length not aligned
        assert_eq!(
            flash.erase(0x0800, 0x801),
            Err(FLASH_GENERIC_ERASE_LEN_NOT_PAGE_ALIGNED)
        );

        // Out of bounds
        assert_eq!(
            flash.erase(0x3800, 0x1000), // 0x3800 + 0x1000 = 0x4800 > 0x4000
            Err(FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
    }
}
