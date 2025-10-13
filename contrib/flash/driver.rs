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

use mutask_types::error::ErrorCode;

/// A low level flash driver interface typically used to expose internal
/// microcontroller flash. Application code should not use this interface
/// directly, preferring to use [`mutask_flash::BlockingFlash`] wrapper that
/// provides a higher-level interface.
pub trait FlashDriver {
    /// The size of erase pages.
    const PAGE_SIZE: usize;

    /// The program window. When calling start_program(), the region between
    /// `start_address` and `start_address + data.len()` must not cross an
    /// address at any multiple of [`Self::PROGRAM_WINDOW_SIZE`]
    const PROGRAM_WINDOW_SIZE: usize;

    /// The maximum number of bytes that can be read using `read()`.
    const MAX_READ_SIZE: usize;

    /// `start_addr` must be a multiple of this alignment for read operations.
    const READ_ALIGNMENT: usize;

    /// `start_addr` must be a multiple of this alignment for program operations.
    const PROGRAM_ALIGNMENT: usize;

    /// Return the total size of the flash.
    fn size(&self) -> NonZero<usize>;

    /// Read `buf.len()` bytes from `start_addr`.
    fn read(&mut self, start_addr: usize, buf: &mut [u8]) -> Result<(), ErrorCode>;

    /// Start erasing `[Self::PAGE_SIZE]` bytes at `start_addr`. `start_addr`
    /// MUST be aligned with [`Self::PAGE_SIZE`]. After calling this function,
    /// the user MUST call [`Self::complete_op`] before calling `read()`,
    /// `start_program()`, or `start_erase_page()`.
    fn start_erase_page(&mut self, start_addr: usize) -> Result<(), ErrorCode>;

    /// Start programming data at start_address. The region between
    /// `start_address` and `start_address + data.len()` must not cross an
    /// address at any multiple of [`Self::PROGRAM_WINDOW_SIZE`], and
    /// `start_address` should be a multiple of PROGRAM_ALIGNMENT. After calling
    /// this function, the user MUST call [`Self::complete_op`] before calling
    /// `read()`, `start_program()`, or `start_erase_page()`.
    fn start_program(&mut self, start_address: usize, data: &[u8]) -> Result<(), ErrorCode>;

    /// Returns true if a erase or program operation is still busy; can poll
    /// this waiting for false before calling `complete_op()`.
    fn is_busy(&mut self) -> bool;

    /// Complete the pending operation started with `start_erase_page()` or
    /// `start_program()`. This method MUST be called before calling `read()`,
    /// `start_program()`, or `start_erase_page()`.
    fn complete_op(&mut self) -> Result<(), ErrorCode>;
}
