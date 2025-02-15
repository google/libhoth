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

#[derive(Debug, ufmt::derive::uDebug, Clone, Copy)]
pub enum FlashErr {
    Busy,
    EraseInvalidAddress,
    BadAlignment,
    ReadTooLong,
    ProgramExceedsWindowSize,
    ProgramSpansWindowBoundary,
    FlashErr(u8),
}

pub trait FlashDriver {
    const PAGE_SIZE: usize;
    const PROGRAM_WINDOW_SIZE: usize;
    const MAX_READ_SIZE: usize;
    const READ_ALIGNMENT: usize;
    const PROGRAM_ALIGNMENT: usize;

    fn read(&mut self, start_addr: usize, buf: &mut [u8]) -> Result<(), FlashErr>;
    fn start_erase_page(&mut self, start_addr: usize) -> Result<(), FlashErr>;
    fn start_program(&mut self, start_address: usize, data: &[u8]) -> Result<(), FlashErr>;
    fn is_busy(&mut self) -> bool;
    fn complete_op(&mut self) -> Result<(), FlashErr>;
}
