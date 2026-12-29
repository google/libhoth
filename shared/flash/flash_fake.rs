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

use std::cell::Ref;
use std::cell::RefCell;
use std::cell::RefMut;
use std::num::NonZero;
use std::ops::Deref;
use std::ops::DerefMut;
use std::rc::Rc;

use openprot_flash::Flash;
use openprot_subtle::PowerOf2Usize;
use openprot_error as error;
use openprot_error::ErrorCode;

#[derive(Clone, Debug)]
pub struct FlashFake {
    page_size: PowerOf2Usize,
    data: Rc<RefCell<Vec<u8>>>,
    total_size: NonZero<usize>,
}
impl FlashFake {
    #[track_caller]
    pub fn new(total_size: usize, page_size: usize) -> Self {
        assert!(total_size > 0);
        Self {
            data: Rc::new(RefCell::new(vec![0xff; total_size])),
            page_size: PowerOf2Usize::new(page_size).unwrap(),
            total_size: NonZero::new(total_size).unwrap(),
        }
    }
    pub fn data(&self) -> impl Deref<Target = [u8]> + use<'_> {
        Ref::map(self.data.borrow(), |d| d.as_slice())
    }
    pub fn data_mut(&mut self) -> impl DerefMut<Target = [u8]> + use<'_> {
        RefMut::map(self.data.borrow_mut(), |d| d.as_mut_slice())
    }

    fn data_mut_slice(
        &self,
        start_addr: usize,
        len: usize,
    ) -> Result<impl DerefMut<Target = [u8]> + use<'_>, ErrorCode> {
        let end_addr = start_addr
            .checked_add(len)
            .ok_or(error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)?;
        if end_addr > self.total_size.get() {
            return Err(error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS);
        }
        Ok(RefMut::map(self.data.borrow_mut(), |d| {
            &mut d[start_addr..][..len]
        }))
    }
}
impl Flash for FlashFake {
    type Error = ErrorCode;
    fn size(&self) -> NonZero<usize> {
        self.total_size
    }
    fn page_size(&self) -> PowerOf2Usize {
        self.page_size
    }
    fn erase_page(&self, start_addr: usize) -> Result<(), ErrorCode> {
        if !start_addr.is_multiple_of(self.page_size.get()) {
            return Err(error::FLASH_GENERIC_ERASE_INVALID_ADDR);
        }
        self.data_mut_slice(start_addr, self.page_size.get())?
            .fill(0xff);
        Ok(())
    }
    fn program(&self, start_addr: usize, data: &[u8]) -> Result<(), ErrorCode> {
        let mut dest = self.data_mut_slice(start_addr, data.len())?;
        for (d, s) in dest.iter_mut().zip(data.iter()) {
            *d &= *s;
        }
        Ok(())
    }
    fn read(&self, start_addr: usize, buf: &mut [u8]) -> Result<(), ErrorCode> {
        buf.copy_from_slice(&self.data_mut_slice(start_addr, buf.len())?);
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_basics() {
        let flash = FlashFake::new(8, 4);
        let clone = flash.clone();
        let mut buf = [0_u8; 8];
        flash.read(0, &mut buf).unwrap();
        assert_eq!(buf, [0xff; 8]);

        flash.program(1, &[0x01, 0x02, 0x03]).unwrap();
        flash.read(0, &mut buf).unwrap();
        assert_eq!(buf, [0xff, 0x01, 0x02, 0x03, 0xff, 0xff, 0xff, 0xff]);

        let mut buf = [0xdd_u8; 7];
        flash.read(1, &mut buf[..7]).unwrap();
        assert_eq!(buf, [0x01, 0x02, 0x03, 0xff, 0xff, 0xff, 0xff]);

        let mut buf = [0_u8; 8];
        flash.program(1, &[0x00, 0x02, 0xff]).unwrap();
        flash.read(0, &mut buf).unwrap();
        assert_eq!(buf, [0xff, 0x00, 0x02, 0x03, 0xff, 0xff, 0xff, 0xff]);

        flash.program(4, &[0x04, 0x05, 0x06, 0x7]).unwrap();
        flash.read(0, &mut buf).unwrap();
        assert_eq!(buf, [0xff, 0x00, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);

        flash.program(4, &[0x04, 0x05, 0x06, 0x7]).unwrap();
        flash.read(0, &mut buf).unwrap();
        assert_eq!(buf, [0xff, 0x00, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);

        assert_eq!(
            &*clone.data(),
            &[0xff, 0x00, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]
        );

        flash.erase_page(4).unwrap();
        flash.read(0, &mut buf).unwrap();
        assert_eq!(buf, [0xff, 0x00, 0x02, 0x03, 0xff, 0xff, 0xff, 0xff]);

        flash.erase_page(0).unwrap();
        flash.read(0, &mut buf).unwrap();
        assert_eq!(buf, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    }

    #[test]
    fn test_errors() {
        let flash = FlashFake::new(8, 4);

        assert_eq!(
            flash.erase_page(1),
            Err(error::FLASH_GENERIC_ERASE_INVALID_ADDR)
        );
        assert_eq!(
            flash.erase_page(8),
            Err(error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
        assert_eq!(
            flash.erase_page(usize::MAX - 3),
            Err(error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );

        assert_eq!(
            flash.program(7, b"Hi"),
            Err(error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
        assert_eq!(
            flash.program(8, b"h"),
            Err(error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
        assert_eq!(
            flash.program(usize::MAX, b"h"),
            Err(error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
        assert_eq!(
            flash.program(usize::MAX, b"hi"),
            Err(error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );

        assert_eq!(
            flash.read(7, &mut [0_u8; 2]),
            Err(error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
        assert_eq!(
            flash.read(8, &mut [0_u8; 1]),
            Err(error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
        assert_eq!(
            flash.read(usize::MAX, &mut [0_u8; 1]),
            Err(error::FLASH_GENERIC_ADDR_OUT_OF_BOUNDS)
        );
    }
}
