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

use core::cell::RefCell;
use std::collections::HashMap;
use std::num::NonZero;

use openprot_flash::Flash;
use openprot_flash_fake::FlashFake;
use openprot_subtle::PowerOf2Usize;
use openprot_error::ErrorCode;

/// A wrapper around a `Flash` implementation that records operations for testing purposes.
///
/// This struct tracks:
/// - The total number of writes to each "write unit".
/// - The number of writes to each "write unit" since the last erase.
/// - The total number of erasures for each page.
///
/// By default, this struct will panic if any write unit is written to more than once
/// since the last erase. This behavior can be disabled using the
/// `set_panic_on_saturated_write` method for tests that need to verify write counts.
///
/// The "write unit" is a configurable power-of-two size that determines the granularity
/// of write tracking. For example, with a `write_granularity` of 4, any program
/// operation that touches bytes in the range `[4, 7]` will be counted as a single
/// write to the write unit at address 4. A program operation that spans multiple
/// units (e.g., writing 6 bytes from address 2 with a granularity of 4) will
/// count as a write to each of the affected units (in this case, units at address
/// 0 and 4).
#[derive(Debug)]
pub struct InstrumentalizedFlash {
    flash: FlashFake,
    write_granularity: PowerOf2Usize,
    total_writes: RefCell<HashMap<usize, usize>>,
    writes_since_erase: RefCell<HashMap<usize, usize>>,
    erase_counts: RefCell<HashMap<usize, usize>>,
    panic_on_saturated_write: RefCell<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidWriteGranularity,
}

impl InstrumentalizedFlash {
    /// Creates a new `InstrumentalizedFlash`.
    ///
    /// # Arguments
    ///
    /// * `total_size`: The total size of the fake flash in bytes.
    /// * `page_size`: The size of an erase page in bytes.
    /// * `write_granularity`: The size of a "write unit" in bytes. Must be a power of two, otherwise an error is returned.
    pub fn new(
        total_size: usize,
        page_size: usize,
        write_granularity: usize,
    ) -> Result<Self, Error> {
        let write_granularity =
            PowerOf2Usize::new(write_granularity).ok_or(Error::InvalidWriteGranularity)?;
        Ok(Self {
            flash: FlashFake::new(total_size, page_size),
            write_granularity,
            total_writes: RefCell::new(HashMap::new()),
            writes_since_erase: RefCell::new(HashMap::new()),
            erase_counts: RefCell::new(HashMap::new()),
            panic_on_saturated_write: RefCell::new(true),
        })
    }

    fn get_unit_addr(&self, address: usize) -> usize {
        address & !(self.write_granularity.get() - 1)
    }

    /// Returns the total number of writes for the write unit containing the given address.
    pub fn total_writes(&self, address: usize) -> usize {
        self.total_writes
            .borrow()
            .get(&self.get_unit_addr(address))
            .copied()
            .unwrap_or(0)
    }

    /// Returns the number of writes since the last erase for the write unit
    /// containing the given address.
    pub fn writes_since_erase(&self, address: usize) -> usize {
        self.writes_since_erase
            .borrow()
            .get(&self.get_unit_addr(address))
            .copied()
            .unwrap_or(0)
    }

    /// Returns the number of erasures for a given page address.
    pub fn erase_count(&self, page_address: usize) -> usize {
        self.erase_counts
            .borrow()
            .get(&page_address)
            .copied()
            .unwrap_or(0)
    }

    /// Sets whether to panic when a write unit is written to more than once.
    pub fn set_panic_on_saturated_write(&self, value: bool) {
        *self.panic_on_saturated_write.borrow_mut() = value;
    }

    /// Finds the starting address of `data` in the flash.
    pub fn find_data(&self, data: &[u8]) -> Option<usize> {
        self.flash
            .data()
            .windows(data.len())
            .position(|window| window == data)
    }
}

impl Flash for InstrumentalizedFlash {
    type Error = ErrorCode;
    fn page_size(&self) -> PowerOf2Usize {
        self.flash.page_size()
    }

    fn size(&self) -> NonZero<usize> {
        self.flash.size()
    }

    fn erase_page(&self, start_addr: usize) -> Result<(), ErrorCode> {
        *self
            .erase_counts
            .borrow_mut()
            .entry(start_addr)
            .or_insert(0) += 1;
        let mut writes = self.writes_since_erase.borrow_mut();
        for addr in
            (start_addr..start_addr + self.page_size().get()).step_by(self.write_granularity.get())
        {
            writes.remove(&addr);
        }
        self.flash.erase_page(start_addr)
    }

    /// Programs data to the flash.
    ///
    /// # Panics
    ///
    /// This method will panic if `panic_on_saturated_write` is true (the default)
    /// and a write unit is written to more than once since the last erase.
    fn program(&self, start_addr: usize, data: &[u8]) -> Result<(), ErrorCode> {
        let current_addr = self.get_unit_addr(start_addr);
        let end_addr = start_addr + data.len();

        for addr in (current_addr..end_addr).step_by(self.write_granularity.get()) {
            *self.total_writes.borrow_mut().entry(addr).or_insert(0) += 1;
            let count = *self
                .writes_since_erase
                .borrow_mut()
                .entry(addr)
                .and_modify(|c| *c += 1)
                .or_insert(1);
            if *self.panic_on_saturated_write.borrow() && count > 1 {
                panic!("Write unit at address {addr:#x} written to {count} times since last erase",);
            }
        }
        self.flash.program(start_addr, data)
    }

    fn read(&self, start_addr: usize, buf: &mut [u8]) -> Result<(), ErrorCode> {
        self.flash.read(start_addr, buf)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_counts() {
        let flash = InstrumentalizedFlash::new(1024, 256, 4).unwrap();
        flash.set_panic_on_saturated_write(false);

        // Program some data and check the counts.
        flash.program(10, &[0xaa, 0xbb]).unwrap();
        assert_eq!(flash.total_writes(8), 1);
        assert_eq!(flash.writes_since_erase(8), 1);
        assert_eq!(flash.erase_count(0), 0);

        // Program again and check that the counts increase.
        flash.program(10, &[0xcc, 0xdd]).unwrap();
        assert_eq!(flash.total_writes(8), 2);
        assert_eq!(flash.writes_since_erase(8), 2);

        // Erase a page and check the counts.
        flash.erase_page(0).unwrap();
        assert_eq!(flash.erase_count(0), 1);
        assert_eq!(flash.erase_count(256), 0);
        assert_eq!(flash.total_writes(8), 2);
        assert_eq!(flash.writes_since_erase(8), 0);

        // Program after erase.
        flash.program(10, &[0xee, 0xff]).unwrap();
        assert_eq!(flash.total_writes(8), 3);
        assert_eq!(flash.writes_since_erase(8), 1);

        // Erase another page.
        flash.erase_page(256).unwrap();
        assert_eq!(flash.erase_count(0), 1);
        assert_eq!(flash.erase_count(256), 1);

        // Erase the first page again.
        flash.erase_page(0).unwrap();
        assert_eq!(flash.erase_count(0), 2);
        assert_eq!(flash.erase_count(256), 1);
    }

    #[test]
    fn test_overlapping_writes() {
        let flash = InstrumentalizedFlash::new(1024, 256, 4).unwrap();
        flash.set_panic_on_saturated_write(false);

        flash.program(0, &[0xaa, 0xbb]).unwrap();
        assert_eq!(flash.total_writes(0), 1);
        assert_eq!(flash.writes_since_erase(0), 1);

        flash.program(2, &[0xcc, 0xdd]).unwrap();
        assert_eq!(flash.total_writes(0), 2);
        assert_eq!(flash.writes_since_erase(0), 2);
    }

    #[test]
    #[should_panic(expected = "Write unit at address 0x8 written to 2 times since last erase")]
    fn test_panic_on_saturated_write() {
        let flash = InstrumentalizedFlash::new(1024, 256, 4).unwrap();
        flash.program(10, &[0xaa, 0xbb]).unwrap();
        flash.program(10, &[0xcc, 0xdd]).unwrap();
    }

    #[test]
    fn test_disable_panic_on_saturated_write() {
        let flash = InstrumentalizedFlash::new(1024, 256, 4).unwrap();
        flash.set_panic_on_saturated_write(false);
        flash.program(10, &[0xaa, 0xbb]).unwrap();
        flash.program(10, &[0xcc, 0xdd]).unwrap();
        assert_eq!(flash.writes_since_erase(8), 2);
    }
}
